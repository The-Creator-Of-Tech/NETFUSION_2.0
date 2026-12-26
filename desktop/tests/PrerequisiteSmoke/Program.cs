using NetFusion.Desktop;

internal static class Program
{
    private static void Check(bool ok, string why)
    {
        if (!ok) throw new InvalidOperationException(why);
    }

    private static void ExpectRefused(Action action, string why)
    {
        bool refused = false;
        try { action(); }
        catch (ArgumentException) { refused = true; }
        catch (InvalidOperationException) { refused = true; }
        Check(refused, why);
    }

    private static void CheckCompatibility(PrerequisiteDefinition d, Version good, Version bad)
    {
        Check(PrerequisiteCatalog.IsCompatible(d, good), $"Compatible synthetic {d.Key} version rejected.");
        Check(!PrerequisiteCatalog.IsCompatible(d, bad), $"Wrong synthetic {d.Key} version accepted.");
        Check(PrerequisiteCatalog.Classify(d, [good]) == PrerequisiteState.Ready, $"{d.Key} ready classification wrong.");
        Check(PrerequisiteCatalog.Classify(d, [bad]) == PrerequisiteState.Incompatible, $"{d.Key} incompatible classification wrong.");
        Check(PrerequisiteCatalog.Classify(d, [bad, good]) == PrerequisiteState.Ready, $"{d.Key} mixed-version classification wrong.");
        Check(PrerequisiteCatalog.Classify(d, []) == PrerequisiteState.Missing, $"{d.Key} empty classification wrong.");
        Check(PrerequisiteCatalog.Classify(d, [], true) == PrerequisiteState.Unknown, $"{d.Key} inaccessible/unverified binary classified as missing.");
    }

    // This harness constructs commands only. It must not invoke WinGet download,
    // installers, package agreements, elevated shells, or persistently alter PATH/registry.
    private static void CheckDownloadArguments(PrerequisiteDefinition d, string destination)
    {
        var args = PrerequisiteCatalog.BuildDownloadArguments(d, destination);
        string[] expected = d.WingetVersion is { Length: > 0 } version
            ? ["download", "--id", d.WingetId!, "--exact", "--source", "winget", "--version", version,
               "--download-directory", destination, "--architecture", "x64", "--skip-dependencies"]
            : ["download", "--id", d.WingetId!, "--exact", "--source", "winget",
               "--download-directory", destination, "--architecture", "x64", "--skip-dependencies"];
        Check(args.Length == expected.Length && expected.All(x => args.Contains(x)), $"Wrong download argv for {d.Key}.");
        foreach (var key in new [] {"--id", "--source", "--download-directory", "--architecture"}) {
            int i = Array.IndexOf(args, key), j = Array.IndexOf(expected, key);
            Check(i >= 0 && i + 1 < args.Length && args[i+1] == expected[j+1],
                $"Mispaired argument {key} for {d.Key}.");
        }
        if (d.WingetVersion is not null) {
            int v = Array.IndexOf(args, "--version");
            Check(v >= 0 && v+1 < args.Length && args[v+1] == d.WingetVersion, "Pin ignored or mispaired.");
        }
        Check(args[0] == "download", "Prerequisite action must download only, never install or upgrade.");
        Check(args.Count(x => x == destination) == 1, "Download path must be exactly one argv item.");
        foreach (string flag in new [] {"--accept-source-agreements", "--accept-package-agreements",
            "--disable-interactivity", "--silent", "--force", "--ignore-security-hash", "install", "upgrade", "uninstall",
            "--override", "--custom", "--manifest", "--source-identifier", "--header", "--skip-dependencies=false"}) {
            Check(!args.Contains(flag), "Unexpected agreement bypass, installer or broad package flag: " + flag);
        }
        ExpectRefused(() => PrerequisiteCatalog.BuildDownloadArguments(d, "relative-directory"),
            "Relative download directory accepted.");
        ExpectRefused(() => PrerequisiteCatalog.BuildDownloadArguments(d with { WingetId = "Unapproved.Package&echo fixture" }, destination),
            "Unapproved package ID accepted.");
        ExpectRefused(() => PrerequisiteCatalog.BuildDownloadArguments(d with { WingetVersion = "0.0.0 --force" }, destination),
            "Unapproved version accepted.");
    }

    private static void CheckDirectWireshark()
    {
        // Independent exact release metadata from official Wireshark archive
        // and release announcement 16 Dec 2026 (File Hashes, x64 EXE):
        // https://lists.wireshark.org/archives/wireshark-announce/202612/msg00002.html
        // https://www.wireshark.org/download/win64/all-versions/
        const string name = "Wireshark-4.6.11-x64.exe";
        const string sha = "d86fc02ed255ef0b6bd337711da04d8c9195cdefa4e288704cc7c8e39b69a6fb";
        const long size = 97950680L;
        const string official = "https://www.wireshark.org/download/win64/all-versions/" + name;
        const string mirror = "https://2.na.dl.wireshark.org/win64/all-versions/" + name;
        Check(WiresharkDownload.FileName == name && WiresharkDownload.ExpectedLength == size &&
              WiresharkDownload.ExpectedSha256.Equals(sha, StringComparison.OrdinalIgnoreCase) &&
              WiresharkDownload.InitialUri.AbsoluteUri == official,
              "Wireshark direct package release metadata does not match vendor announcement.");
        Check(WiresharkDownload.IsAllowedUri(new Uri(official)) && WiresharkDownload.IsAllowedUri(new Uri(mirror)),
            "Expected official download or exact approved mirror URI rejected.");
        foreach (var uri in new[] {
            official.Replace("https:", "http:"),
            official.Replace("www.wireshark.org", "example.invalid"),
            official.Replace("www.wireshark.org", "www.wireshark.org.example.invalid"),
            official.Replace("www.wireshark.org", "synthetic-user@www.wireshark.org"),
            official.Replace("www.wireshark.org", "www.wireshark.org:8443"),
            official.Replace(name, "Wireshark-4.6.10-x64.exe"),
            official.Replace(name, "Wireshark-4.6.11-arm64.exe"),
            official.Replace(name, "Wireshark-4.6.11-x64.msi"),
            official.Replace("/download/win64/", "/win64/"),
            mirror.Replace("/win64/", "/download/win64/"),
            official + "?redirect=example.invalid", official + "#fragment"
        }) Check(!WiresharkDownload.IsAllowedUri(new Uri(uri)), "Unsafe or different direct download URI accepted.");
        Check(!WiresharkDownload.IsAllowedUri(new Uri(name, UriKind.Relative)), "Relative installer URI accepted.");
        byte[] hash = Convert.FromHexString(sha);
        Check(WiresharkDownload.MatchesPayload(size, hash), "Official expected checksum and size rejected.");
        Check(!WiresharkDownload.MatchesPayload(0, hash) &&
              !WiresharkDownload.MatchesPayload(size - 1, hash) &&
              !WiresharkDownload.MatchesPayload(size + 1, hash) &&
              !WiresharkDownload.MatchesPayload(size, hash.AsSpan(0, 31)),
            "Zero, truncated, oversized payload or invalid digest length accepted.");
        hash[31] ^= 1;
        Check(!WiresharkDownload.MatchesPayload(size, hash), "Correct-size altered payload digest accepted.");
        ExpectRefused(() => WiresharkDownload.DownloadAsync("relative-directory").GetAwaiter().GetResult(),
            "Direct downloader accepted a relative destination.");
        // No valid destination passed: never contacts network nor executes any
        // executable. Real signed official package is separately installed in CI.
        Console.WriteLine("PASS: direct Wireshark release URL/redirect allowlist, SHA256 and exact size, unsafe destination refusal; no download executed.");
    }

    private static void CheckNpcap(PrerequisiteDefinition npcap)
    {
        Check(npcap.Required && npcap.WingetId is null && npcap.WingetVersion is null &&
              !PrerequisiteCatalog.CanDownload(npcap) && npcap.VendorUrl == "https://npcap.com/#download",
              "Npcap must be a required vendor-only independently licensed component.");
        var good = new Version(1, 90);
        var old = new Version(1, 89);
        CheckCompatibility(npcap, good, old);
        Check(PrerequisiteInventory.DecodeNpcapFileVersion(new Version(5, 1, 90, 1234)) == good,
            "Official Npcap native file version encoding not decoded.");
        Check(PrerequisiteInventory.DecodeNpcapFileVersion(new Version(4, 1, 3, 0)) is null &&
              PrerequisiteInventory.DecodeNpcapFileVersion(new Version(5, 1)) is null,
            "Legacy WinPcap or incomplete binary version accepted as Npcap.");
        var actualLibpcap = new Version(1, 10, 7, 0);
        var encodedGood = new Version(5, 1, 90, 1020);
        Check(PrerequisiteInventory.NpcapServiceRegistryKey == @"SYSTEM\CurrentControlSet\Services\" + "npcap",
            "Npcap service key must contain exact registry separators (no embedded line break).");
        Check(PrerequisiteInventory.ClassifyNpcap(false, false, false, null, null, null) == PrerequisiteState.Missing,
            "Absent Npcap inventory not reported missing.");
        foreach (var evidence in new[] {
            (false, true, true), (true, false, true), (true, true, false), (true, false, false), (false, true, false), (false, false, true)
        }) Check(PrerequisiteInventory.ClassifyNpcap(evidence.Item1, evidence.Item2, evidence.Item3, good, good, actualLibpcap) == PrerequisiteState.Unknown,
            "Partial Npcap inventory accepted as ready/missing.");
        Check(PrerequisiteInventory.ClassifyNpcap(true, true, true, null, good, actualLibpcap) == PrerequisiteState.Unknown &&
              PrerequisiteInventory.ClassifyNpcap(true, true, true, good, null, actualLibpcap) == PrerequisiteState.Unknown &&
              PrerequisiteInventory.ClassifyNpcap(true, true, true, good, old, actualLibpcap) == PrerequisiteState.Unknown,
            "Unverified or mismatched Npcap driver/Packet.dll versions accepted.");
        foreach (Version? invalidWpcap in new Version?[] { null, new Version(4, 1, 3, 0), new Version(1, 10, 6, 0),
            new Version(0, 0, 0, 0), new Version(1, 11), new Version(5, 1, 89, 1020), new Version(2, 0, 0, 0) })
            Check(PrerequisiteInventory.ClassifyNpcap(true, true, true, good, good, invalidWpcap) == PrerequisiteState.Unknown,
                "Missing, legacy, unreviewed or mismatched wpcap.dll metadata accepted.");
        Check(PrerequisiteInventory.ClassifyNpcap(true, true, true, old, old, actualLibpcap) == PrerequisiteState.Incompatible,
            "Outdated matching Npcap classified as compatible.");
        Check(PrerequisiteInventory.ClassifyNpcap(true, true, true, good, good, actualLibpcap) == PrerequisiteState.Ready &&
              PrerequisiteInventory.ClassifyNpcap(true, true, true, good, good, encodedGood) == PrerequisiteState.Ready,
            "Actual official Npcap 1.90 with libpcap 1.10.7 metadata, or matching encoded metadata, rejected.");

        Console.WriteLine("PASS: synthetic Npcap version, partial/missing/incompatible installation states and no automated download; service/capture runtime not proven by inventory.");
    }

    public static int Main()
    {
        if (!OperatingSystem.IsWindows()) {
            Console.Error.WriteLine("Run prerequisite inventory on a disposable Windows runner.");
            return 2;
        }
        try {
            var catalog = PrerequisiteCatalog.Definitions;
            Check(catalog.Count > 0 && catalog.Select(d => d.Key).Distinct(StringComparer.Ordinal).Count() == catalog.Count,
                "Prerequisite catalog empty or contains duplicate keys.");
            // Independent release allowlist checked against Microsoft WinGet
            // manifest metadata on 2026-12-26 (links in DESKTOP setup docs).
            var approved = new Dictionary<string, string?> {
                ["OpenJS.NodeJS.24"] = "24.22.3",
                ["Python.Python.3.12"] = "3.12.10",
                ["Oracle.MySQL"] = "8.4.9",
                ["PostgreSQL.PostgreSQL.16"] = "16.16-4",
                ["Microsoft.EdgeWebView2Runtime"] = null // Evergreen rolling runtime
            };
            var downloadable = catalog.Where(d => d.WingetId is not null).ToArray();
            Check(downloadable.Length == approved.Count && downloadable.Select(d => d.WingetId).Distinct().Count() == approved.Count,
                "Unexpected download catalog size or duplicate package IDs.");
            foreach (var d in downloadable)
                Check(approved.TryGetValue(d.WingetId!, out var version) && d.WingetVersion == version,
                    $"Unreviewed package/version: {d.WingetId}");
            var node = downloadable.Single(d => d.WingetId == "OpenJS.NodeJS.24");
            var python = downloadable.Single(d => d.WingetId == "Python.Python.3.12");
            var mysql = downloadable.Single(d => d.WingetId == "Oracle.MySQL");
            var pg = downloadable.Single(d => d.WingetId == "PostgreSQL.PostgreSQL.16");
            var web = downloadable.Single(d => d.WingetId == "Microsoft.EdgeWebView2Runtime");
            var wire = catalog.Single(d => d.Key == "tshark");
            Check(wire.WingetId is null && wire.WingetVersion is null && PrerequisiteCatalog.CanDownload(wire),
                "Required TShark must use the fixed direct vendor release, not outdated WinGet packaging.");
            var npcap = catalog.Single(d => d.Key == "npcap");
            CheckNpcap(npcap);
            Check(node.Required && python.Required && mysql.Required && pg.Required && web.Required && wire.Required && npcap.Required && catalog.Count(d => d.Required) == 7,
                "Required vs optional prerequisite classification wrong.");
            CheckCompatibility(node, new Version(24, 22, 3), new Version(26, 13, 0));
            CheckCompatibility(python, new Version(3, 12, 10), new Version(3, 13, 0));
            CheckCompatibility(mysql, new Version(8, 4, 9), new Version(8, 0, 44));
            CheckCompatibility(pg, new Version(16, 16), new Version(15, 10));
            CheckCompatibility(wire, new Version(4, 6, 11), new Version(4, 6, 10));
            CheckCompatibility(wire, new Version(5, 0, 1), new Version(5, 0, 0));
            Check(PrerequisiteCatalog.IsCompatible(wire, new Version(4, 6, 12, 0)), "Newer supported 4.6 patch rejected.");
            Check(PrerequisiteCatalog.IsCompatible(wire, new Version(5, 0, 2, 0)), "Newer supported 5.0 patch rejected.");
            Check(!PrerequisiteCatalog.IsCompatible(wire, new Version(4, 4, 99)), "Outdated decoder family accepted.");
            Check(PrerequisiteCatalog.IsCompatible(pg, new Version(17, 1)), "Supported PostgreSQL 17 rejected.");
            Check(PrerequisiteCatalog.Classify(python, [new Version(3, 12, 16)]) == PrerequisiteState.Ready,
                "Newer compatible Python patch rejected.");
            Check(PrerequisiteCatalog.Classify(web, [], true) == PrerequisiteState.Unknown,
                "Unknown WebView2 version classified as missing.");
            foreach (var def in catalog)
            foreach (var sentinel in new[] { new Version(0, 0), new Version(0, 0, 0), new Version(0, 0, 0, 0) })
            {
                Check(!PrerequisiteCatalog.IsCompatible(def, sentinel), $"{def.Key}: zero-version sentinel accepted.");
                Check(PrerequisiteCatalog.Classify(def, [sentinel]) != PrerequisiteState.Ready,
                    $"{def.Key}: zero-version sentinel classified as installed.");
                Check(PrerequisiteCatalog.Classify(def, [sentinel], true) == PrerequisiteState.Unknown,
                    $"{def.Key}: unverified zero-version sentinel did not remain unknown.");
            }

            PrerequisiteResult Row(PrerequisiteDefinition d, PrerequisiteState state)
                => new(d, state, "synthetic independent fixture");
            var allMissing = catalog.Select(d => Row(d, PrerequisiteState.Missing)).ToArray();
            var allReady = catalog.Select(d => Row(d, PrerequisiteState.Ready)).ToArray();
            Check(!PrerequisiteCatalog.PlanDownloads(allMissing, []).Any(), "Unselected prerequisites planned downloads.");
            Check(!PrerequisiteCatalog.PlanDownloads(allReady, catalog.Select(d => d.Key)).Any(), "Already installed prerequisites planned downloads.");
            Check(PrerequisiteCatalog.PlanDownloads(allMissing, [node.Key, node.Key]).Select(d => d.Key).SequenceEqual([node.Key]),
                "Selected missing package not planned exactly once, or unselected packages included.");
            Check(PrerequisiteCatalog.PlanDownloads(allMissing, [wire.Key]).SequenceEqual([wire]),
                "Required missing TShark did not plan exactly its approved Wireshark download.");
            Check(!PrerequisiteCatalog.PlanDownloads(allReady, [wire.Key]).Any(), "Installed TShark planned a download.");
            Check(!PrerequisiteCatalog.PlanDownloads(allMissing, [node.Key]).Contains(wire),
                "Missing but unselected TShark planned a download.");
            var mixed = allMissing.Where(r => r.Definition.Key != python.Key && r.Definition.Key != mysql.Key)
                .Append(Row(python, PrerequisiteState.Incompatible))
                .Append(Row(mysql, PrerequisiteState.Unknown));
            Check(!PrerequisiteCatalog.PlanDownloads(mixed, [python.Key, mysql.Key]).Any(),
                "Incompatible/unknown prerequisites planned automatic download.");
            foreach (var state in new[] { PrerequisiteState.Unknown, PrerequisiteState.Incompatible }) {
                Check(!PrerequisiteCatalog.PlanDownloads([Row(wire, state)], [wire.Key]).Any(),
                    "Unverified/outdated explicit analyzer planned a download automatically.");
            }
            Check(!PrerequisiteCatalog.PlanDownloads([Row(wire with { VendorUrl = "https://example.invalid/" }, PrerequisiteState.Missing)], [wire.Key]).Any(),
                "Altered direct vendor definition bypassed allowlist.");
            var vendorOnly = catalog.Where(d => !PrerequisiteCatalog.CanDownload(d)).Select(d => d.Key);
            Check(!PrerequisiteCatalog.PlanDownloads(allMissing, vendorOnly).Any(), "Vendor-only prerequisite planned an automatic download.");
            Check(!PrerequisiteCatalog.PlanDownloads(allMissing, [npcap.Key]).Any(), "Npcap vendor-only driver planned an automatic installation/download.");
            Check(!PrerequisiteCatalog.PlanDownloads([Row(node with { WingetId = "Not.Approved" }, PrerequisiteState.Missing)], [node.Key]).Any(),
                "Altered inventory definition bypassed allowlist.");
            Check(!PrerequisiteCatalog.PlanDownloads(allMissing, ["NO SUCH PACKAGE"]).Any(), "Unknown selection planned a download.");
            var conflict = allMissing.Append(Row(node, PrerequisiteState.Ready));
            Check(!PrerequisiteCatalog.PlanDownloads(conflict, [node.Key]).Any(), "Conflicting duplicate inventory rows enabled download.");
            // Official source-export JSON shape from Microsoft Learn:
            // https://learn.microsoft.com/windows/package-manager/winget/source#export
            const string source = """
                {"Arg":"https://cdn.winget.microsoft.com/cache","Data":"Microsoft.Winget.Source_8wekyb3d8bbwe","Explicit":false,"Identifier":"Microsoft.Winget.Source_8wekyb3d8bbwe","Name":"winget","TrustLevel":["Trusted","StoreOrigin"],"Type":"Microsoft.PreIndexed.Package"}
                """;
            Check(TrustedWinGet.IsOfficialSourceExport(source), "Official default source metadata refused.");
            foreach (string wrong in new [] {
                source.Replace("https://cdn.winget.microsoft.com/cache", "https://example.invalid/cache"),
                source.Replace("Microsoft.Winget.Source_8wekyb3d8bbwe", "Unofficial.Package"),
                source.Replace("Microsoft.PreIndexed.Package", "Microsoft.Rest"),
                source.Replace("StoreOrigin", "Custom"),
                source.Replace("winget\"", "other\""),
                "{\"Name\":\"winget\"," + source.TrimStart()[1..],
                new string(' ', 32769) + source,
                "not JSON", "[]"
            }) {
                Check(!TrustedWinGet.IsOfficialSourceExport(wrong), "Malformed or altered source export accepted.");
            }

            foreach (var d in catalog) {
                Check(Uri.TryCreate(d.VendorUrl, UriKind.Absolute, out var official) &&
                      official.Scheme == "https" && official.UserInfo.Length == 0,
                      $"{d.Key} vendor URL not HTTPS/no credentials.");
            }
            // Never create the path; the strange punctuation and whitespace
            // independently prove it remains a literal argument, not a shell.
            string destination = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "NF prereq fixture & literal", Guid.NewGuid().ToString("N")));
            Check(!Directory.Exists(destination), "Disposable test path unexpectedly already exists.");
            foreach (var d in catalog.Where(d => d.WingetId is not null))
                CheckDownloadArguments(d, destination);
            ExpectRefused(() => PrerequisiteCatalog.BuildDownloadArguments(wire, destination),
                "Direct-only Wireshark unexpectedly allowed through WinGet.");
            CheckDirectWireshark();
            Check(!Directory.Exists(destination), "Pure download planning created a directory.");
            Console.WriteLine("PASS: synthetic compatibility and exact argv safety; no download/installer executed.");

            // Actual Windows read-only inventory from production code. Report
            // observed status only; package installation is not tested here.
            var probeDir = Path.Combine(Path.GetTempPath(), "nf-prereq-readonly-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(probeDir);
            string marker = "fictional-private-marker-" + Guid.NewGuid().ToString("N");
            File.WriteAllText(Path.Combine(probeDir, ".env.native"), marker);
            string fakeWinget = Path.Combine(probeDir, "winget.exe");
            File.WriteAllText(fakeWinget, "not an executable; never execute PATH canary");
            var oldPath = Environment.GetEnvironmentVariable("PATH");
            IReadOnlyList<PrerequisiteResult> actual;
            try {
                Environment.SetEnvironmentVariable("PATH", probeDir + Path.PathSeparator + oldPath);
                string? trusted = TrustedWinGet.Resolve();
                Check(trusted is null || (Path.IsPathFullyQualified(trusted) &&
                      Path.GetFileName(trusted).Equals("winget.exe", StringComparison.OrdinalIgnoreCase) &&
                      !trusted.Equals(fakeWinget, StringComparison.OrdinalIgnoreCase)),
                      "WinGet resolution used untrusted PATH canary.");
                Console.WriteLine(trusted is null
                    ? "READONLY WinGet package unavailable (supported vendor-link fallback)"
                    : "READONLY registered Microsoft App Installer executable located");
                actual = PrerequisiteInventory.Check(probeDir);
                Check(File.ReadAllText(Path.Combine(probeDir, ".env.native")) == marker &&
                      actual.All(x => !x.Details.Contains(marker, StringComparison.Ordinal)),
                    "Read-only inventory leaked or altered workspace configuration.");
                // The configured decoder is authoritative, even if a different
                // working TShark exists in PATH or Program Files. No executable
                // is launched to inspect these intentionally invalid paths.
                string fakeTshark = Path.Combine(probeDir, "tshark.exe");
                File.WriteAllText(fakeTshark, "fictional non-executable decoder canary");
                foreach (string configured in new[] {
                    "TSHARK_PATH=tshark.exe",
                    "TSHARK_PATH=" + Path.Combine(probeDir, "absent", "tshark.exe"),
                    "TSHARK_PATH=" + fakeWinget,
                    "TSHARK_PATH=" + fakeTshark,
                    "TSHARK_PATH=" + fakeTshark + "\nTSHARK_PATH=" + fakeTshark
                }) {
                    File.WriteAllText(Path.Combine(probeDir, ".env.native"), configured);
                    var configuredResult = PrerequisiteInventory.Check(probeDir).Single(x => x.Definition.Key == wire.Key);
                    Check(configuredResult.State == PrerequisiteState.Unknown,
                        "Invalid explicit TSHARK_PATH silently accepted or replaced by fallback.");
                    Check(File.ReadAllText(Path.Combine(probeDir, ".env.native")) == configured,
                        "TShark inventory modified the explicit configuration.");
                    Check(!PrerequisiteCatalog.PlanDownloads([configuredResult], [wire.Key]).Any(),
                        "Unverified explicit analyzer planned an automatic download.");
                }
                string installedTshark = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Wireshark", "tshark.exe");
                if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true") {
                    Check(File.Exists(installedTshark), "CI required signed TShark prerequisite missing.");
                    File.WriteAllText(Path.Combine(probeDir, ".env.native"), "TSHARK_PATH=" + installedTshark);
                    var configuredResult = PrerequisiteInventory.Check(probeDir).Single(x => x.Definition.Key == wire.Key);
                    Check(configuredResult.State == PrerequisiteState.Ready, "Provisioned official TShark not recognized by production inventory.");
                }
            } finally {
                Environment.SetEnvironmentVariable("PATH", oldPath);
                Directory.Delete(probeDir, true);
            }
            Check(actual.Count == catalog.Count, "Inventory did not return all prerequisite rows.");
            Check(actual.Select(x => x.Definition.Key).Distinct(StringComparer.Ordinal).Count() == catalog.Count,
                "Actual inventory has missing/duplicate keys.");
            foreach (var result in actual) {
                Check(catalog.Any(d => d.Key == result.Definition.Key), "Unknown prerequisite in actual inventory.");
                Check(Enum.IsDefined(result.State), "Actual inventory returned invalid status.");
                Console.WriteLine($"READONLY {result.Definition.Key}: {result.State}");
            }
            Console.WriteLine("PASS: actual Windows prerequisite inventory queried; no installs or downloads were attempted.");
            return 0;
        }
        catch (Exception ex) {
            Console.Error.WriteLine($"{ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }
}
