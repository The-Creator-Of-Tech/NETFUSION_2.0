using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace NetFusion.Desktop;

internal enum PrerequisiteState { Missing, Ready, Incompatible, Unknown }

internal sealed record PrerequisiteDefinition(
    string Key, string Name, bool Required, int Major, int? Minor,
    string? WingetId, string? WingetVersion, string VendorUrl);

internal sealed record PrerequisiteResult(
    PrerequisiteDefinition Definition, PrerequisiteState State, string Details);

internal static class PrerequisiteCatalog
{
    // Pin the validated family/installer version. Evergreen WebView2
    // deliberately follows Microsoft's rolling security-serviced runtime.
    // Package availability can change: WinGet fails rather than using a
    // different ID, source or (where pinned) version.
    internal static IReadOnlyList<PrerequisiteDefinition> Definitions { get; } = Array.AsReadOnly(new[] {
        new PrerequisiteDefinition("node", "Node.js 24", true, 24, null,
            "OpenJS.NodeJS.24", "24.22.3", "https://nodejs.org/en/download"),
        new PrerequisiteDefinition("python", "Python 3.12", true, 3, 12,
            "Python.Python.3.12", "3.12.10", "https://www.python.org/downloads/windows/"),
        new PrerequisiteDefinition("webview", "Microsoft Edge WebView2 Evergreen Runtime", true, 0, null,
            "Microsoft.EdgeWebView2Runtime", null, "https://developer.microsoft.com/en-us/microsoft-edge/webview2/"),
        new PrerequisiteDefinition("mysql", "MySQL Server 8.4", true, 8, 4,
            "Oracle.MySQL", "8.4.9", "https://dev.mysql.com/downloads/mysql/8.4.html"),
        new PrerequisiteDefinition("postgres", "PostgreSQL 16 / 17", true, 16, null,
            "PostgreSQL.PostgreSQL.16", "16.16-4", "https://www.postgresql.org/download/windows/"),
        new PrerequisiteDefinition("tshark", "TShark / Wireshark", true, 0, null,
            null, null, "https://www.wireshark.org/download.html"),
        // Npcap is a separately licensed kernel driver. End users obtain
        // it from its vendor, not a bundled or automated NetFusion installer.
        new PrerequisiteDefinition("npcap", "Npcap packet capture driver", true, 1, null,
            null, null, "https://npcap.com/#download"),
        // The Nmap catalog listing checked contains only outdated 7.60/7.80.
        // Do not silently download an obsolete installer or packet driver.
        new PrerequisiteDefinition("nmap", "Nmap", false, 0, null,
            null, null, "https://nmap.org/download.html")
    });

    internal static bool IsCompatible(PrerequisiteDefinition def, Version version)
    {
        if (version.Major == 0 && version.Minor == 0 && version.Build <= 0 && version.Revision <= 0) return false;
        if (def.Key == "tshark") return (version.Major == 4 && version.Minor == 6 && version.Build >= 11)
            || (version.Major == 5 && version.Minor == 0 && version.Build >= 1);
        if (def.Key == "postgres") return version.Major is 16 or 17;
        if (def.Key == "npcap") return version.Major == 1 && version.Minor >= 90;
        return (def.Major == 0 || version.Major == def.Major)
            && (def.Minor is null || version.Minor == def.Minor);
    }

    internal static PrerequisiteState Classify(PrerequisiteDefinition def, IEnumerable<Version> versions,
        bool unverifiedCandidate = false)
    {
        var found = versions.ToArray();
        if (found.Any(v => IsCompatible(def, v))) return PrerequisiteState.Ready;
        if (unverifiedCandidate) return PrerequisiteState.Unknown;
        return found.Length > 0 ? PrerequisiteState.Incompatible : PrerequisiteState.Missing;
    }

    internal static bool CanDownload(PrerequisiteDefinition def) =>
        Definitions.Contains(def) && (def.WingetId is not null || def.Key == "tshark");

    internal static IReadOnlyList<PrerequisiteDefinition> PlanDownloads(
        IEnumerable<PrerequisiteResult> results, IEnumerable<string> selected)
    {
        var keys = selected.ToHashSet(StringComparer.Ordinal);
        var rows = results.ToArray();
        return Definitions.Where(d => CanDownload(d) && keys.Contains(d.Key)
            && rows.Count(r => r.Definition.Key == d.Key) == 1
            && rows.Any(r => r.Definition == d && r.State == PrerequisiteState.Missing)).ToArray();
    }

    internal static string[] BuildDownloadArguments(PrerequisiteDefinition def, string directory)
    {
        if (!Definitions.Contains(def) || def.WingetId is null
            || !Path.IsPathFullyQualified(directory))
            throw new InvalidOperationException("Only an exact approved catalog download is supported.");
        var args = new List<string> { "download", "--id", def.WingetId, "--exact", "--source", "winget" };
        if (def.WingetVersion is not null) args.AddRange(["--version", def.WingetVersion]);
        args.AddRange(["--download-directory", Path.GetFullPath(directory), "--architecture", "x64", "--skip-dependencies"]);
        return args.ToArray();
    }
}

internal static class PrerequisiteInventory
{
    private sealed record Observation(Version? Version, string Detail, bool OnPath);
    private static readonly Regex VersionPrefix = new(@"^(?:v)?(\d+\.\d+(?:\.\d+){0,2})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly string[] ProgramFolders = [
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
    ];
    private static readonly string UserData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static Version? ReadVersion(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var match = VersionPrefix.Match(s.Trim());
        return match.Success && Version.TryParse(match.Groups[1].Value, out var v)
            && (v.Major != 0 || v.Minor != 0 || v.Build > 0 || v.Revision > 0) ? v : null;
    }

    private static bool LocalPath(string? path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)
                || path.StartsWith(@"\\", StringComparison.Ordinal)) return false;
            return new DriveInfo(Path.GetPathRoot(path)!).DriveType is DriveType.Fixed or DriveType.Removable;
        }
        catch { return false; }
    }

    private static IEnumerable<string> PathExecutables(string name)
    {
        foreach (var part in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator).Take(256))
        {
            var folder = part.Trim().Trim('"');
            if (LocalPath(folder))
            {
                string? file = null;
                try { file = Path.Combine(folder, name); } catch { }
                if (file is not null && File.Exists(file))
                {
                    // The Windows Store's python execution alias is a
                    // shortcut, not proof of an installed interpreter. Do
                    // not invoke it or count it as a version-bearing binary.
                    string aliases = Path.Combine(UserData,"Microsoft","WindowsApps") + Path.DirectorySeparatorChar;
                    if (name.Equals("python.exe",StringComparison.OrdinalIgnoreCase)
                        && file.StartsWith(aliases,StringComparison.OrdinalIgnoreCase)) continue;
                    yield return file;
                }
            }
        }
    }

    private static IEnumerable<string> ParentInstallations(string parent, string pattern)
    {
        if (!LocalPath(parent)) return [];
        try { return Directory.EnumerateDirectories(parent, pattern, SearchOption.TopDirectoryOnly).Take(64).ToArray(); }
        catch { return []; }
    }

    private static IEnumerable<string> StandardExecutables(string key)
    {
        foreach (var folder in ProgramFolders.Where(LocalPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (key == "node") yield return Path.Combine(folder, "nodejs", "node.exe");
            if (key == "python")
            {
                foreach (var p in ParentInstallations(folder, "Python*"))
                    yield return Path.Combine(p, "python.exe");
            }
            if (key == "mysql")
                foreach (var p in ParentInstallations(Path.Combine(folder, "MySQL"), "MySQL Server *"))
                    yield return Path.Combine(p, "bin", "mysqld.exe");
            if (key == "postgres")
                foreach (var p in ParentInstallations(Path.Combine(folder, "PostgreSQL"), "*"))
                    yield return Path.Combine(p, "bin", "postgres.exe");
            if (key == "tshark") yield return Path.Combine(folder, "Wireshark", "tshark.exe");
            if (key == "nmap") yield return Path.Combine(folder, "Nmap", "nmap.exe");
        }
        if (key == "python" && LocalPath(UserData))
            foreach (var p in ParentInstallations(Path.Combine(UserData,"Programs","Python"),"Python*"))
                yield return Path.Combine(p,"python.exe");
    }

    // Read installed product registrations, never invoke an arbitrary
    // PATH program to determine its version.
    private static List<(Version? Version, string? Location)> RegisteredProducts(string key, out bool inaccessible)
    {
        inaccessible = false;
        var all = new List<(Version?, string?)>();
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            var rows = new List<(Version?, string?)>();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var uninstall = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                if (uninstall is null) continue;
                foreach (var child in uninstall.GetSubKeyNames().Take(4096))
                {
                    using var sub = uninstall.OpenSubKey(child);
                    string name = sub?.GetValue("DisplayName") as string ?? "";
                    bool match = key switch {
                        "node" => name.StartsWith("Node.js", StringComparison.OrdinalIgnoreCase),
                        "python" => Regex.IsMatch(name, @"^Python \d", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
                        "mysql" => name.StartsWith("MySQL Server", StringComparison.OrdinalIgnoreCase),
                        "postgres" => Regex.IsMatch(name, @"^PostgreSQL \d", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant),
                        "tshark" => name.StartsWith("Wireshark", StringComparison.OrdinalIgnoreCase),
                        "nmap" => name.StartsWith("Nmap", StringComparison.OrdinalIgnoreCase),
                        _ => false
                    };
                    if (match)
                        rows.Add((ReadVersion(sub?.GetValue("DisplayVersion") as string),
                            sub?.GetValue("InstallLocation") as string));
                }
            }
            catch { inaccessible = true; /* Registry inventory can be restricted. */ }
            all.AddRange(rows);
        }
        return all;
    }

    private static PrerequisiteResult WebView(PrerequisiteDefinition def)
    {
        const string runtime = @"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
        var versions = new List<Version>();
        bool inaccessible = false;
        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var key = baseKey.OpenSubKey(runtime);
                var v = ReadVersion(key?.GetValue("pv") as string);
                if (v is not null) versions.Add(v);
            }
            catch { inaccessible = true; }
        }
        var state = PrerequisiteCatalog.Classify(def, versions, inaccessible);
        return new(def, state, state == PrerequisiteState.Ready
            ? "Evergreen Runtime registered: " + string.Join(", ", versions.Distinct()) + ". Startup checks runtime usability."
            : inaccessible ? "Runtime registry could not be fully read." : "No nonzero Evergreen runtime registration found.");
    }

    private static Observation Inspect(string path, bool onPath)
    {
        try
        {
            // FileVersionInfo is read-only and does not execute the file.
            var v = FileVersionInfo.GetVersionInfo(path);
            var version = ReadVersion(v.ProductVersion) ?? ReadVersion(v.FileVersion);
            return new(version, (version?.ToString() ?? "version unavailable") + " — " + path, onPath);
        }
        catch { return new(null, "version unavailable — " + path, onPath); }
    }

    // Npcap's documentation describes native binary file version
    // 5.<Npcap major>.<Npcap minor>.<build date>. Use numeric file properties,
    // rather than a product string or executing/loading the capture DLL.
    internal static Version? DecodeNpcapFileVersion(Version version) =>
        version.Major == 5 && version.Build >= 0
            ? new Version(version.Minor,version.Build) : null;

    private static Version? ReadNativeFileVersion(string path)
    {
        if (!File.Exists(path)) return null;
        var info = FileVersionInfo.GetVersionInfo(path);
        return new Version(info.FileMajorPart, info.FileMinorPart,
            info.FileBuildPart, info.FilePrivatePart);
    }

    // Npcap's driver and Packet.dll advertise the Npcap release (5.x format).
    // Official Npcap 1.90's wpcap.dll instead advertises libpcap 1.10.7.0.
    // The latter is separate metadata, not an Npcap release number.
    // Runtime readiness still independently verifies the loaded DLL API,
    // registered/running kernel driver, TShark banner and native interfaces.
    internal static PrerequisiteState ClassifyNpcap(bool serviceRegistered, bool driverPresent,
        bool captureLibrariesPresent, Version? driverVersion, Version? packetVersion, Version? wpcapFileVersion)
    {
        if (!serviceRegistered && !driverPresent && !captureLibrariesPresent)
            return PrerequisiteState.Missing;
        if (!serviceRegistered || !driverPresent || !captureLibrariesPresent ||
            driverVersion is null || packetVersion is null || driverVersion != packetVersion ||
            wpcapFileVersion is null || wpcapFileVersion.Build < 0 || wpcapFileVersion.Revision < 0)
            return PrerequisiteState.Unknown;
        var encodedWpcap = DecodeNpcapFileVersion(wpcapFileVersion);
        bool reviewedLibpcapMetadata = wpcapFileVersion.Major == 1 &&
            (wpcapFileVersion.Minor > 10 ||
                (wpcapFileVersion.Minor == 10 && wpcapFileVersion.Build >= 7));
        if (encodedWpcap is not null ? encodedWpcap != driverVersion : !reviewedLibpcapMetadata)
            return PrerequisiteState.Unknown;
        var def = PrerequisiteCatalog.Definitions.Single(d => d.Key == "npcap");
        return PrerequisiteCatalog.IsCompatible(def,driverVersion)
            ? PrerequisiteState.Ready : PrerequisiteState.Incompatible;
    }

    internal const string NpcapServiceRegistryKey = @"SYSTEM\CurrentControlSet\Services\" + "npcap";

    private static PrerequisiteResult Npcap(PrerequisiteDefinition def)
    {
        using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
        using var service = registry.OpenSubKey(NpcapServiceRegistryKey);
        string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string driver = Path.Combine(system,"drivers","npcap.sys");
        string libraryDir = Path.Combine(system,"Npcap");
        string wpcap = Path.Combine(libraryDir,"wpcap.dll");
        string packet = Path.Combine(libraryDir,"Packet.dll");
        bool hasDriver = File.Exists(driver);
        bool hasLibraries = File.Exists(wpcap) && File.Exists(packet);
        Version? driverRaw = ReadNativeFileVersion(driver);
        Version? packetRaw = ReadNativeFileVersion(packet);
        Version? wpcapRaw = ReadNativeFileVersion(wpcap);
        Version? driverVersion = driverRaw is null ? null : DecodeNpcapFileVersion(driverRaw);
        Version? packetVersion = packetRaw is null ? null : DecodeNpcapFileVersion(packetRaw);
        var state = ClassifyNpcap(service is not null,hasDriver,hasLibraries,driverVersion,packetVersion,wpcapRaw);
        // Detect partial installation even if neither complete pair is present.
        if (state == PrerequisiteState.Missing && (File.Exists(wpcap) || File.Exists(packet)))
            state = PrerequisiteState.Unknown;
        string evidence = $"Npcap driver registration: {(service is null ? "not detected" : "detected")}; " +
            $"driver release: {driverVersion?.ToString() ?? "unverified"}; Packet.dll release: {packetVersion?.ToString() ?? "unverified"}; " +
            $"wpcap.dll file metadata: {wpcapRaw?.ToString() ?? "unverified"}. ";
        return new(def,state,evidence +
            "Compatible installation metadata does not prove capture readiness. Install/repair Npcap 1.90+ manually from its official vendor page under applicable Free/OEM license. " +
            "Startup separately checks service and actual capture availability; no driver is installed or started by inventory.");
    }

    // A selected workspace may explicitly name the required analyzer.
    // Inventory reads only file version metadata, never starts the configured
    // executable. Invalid explicit configuration cannot fall back to another binary.
    private static PrerequisiteResult? ConfiguredTshark(PrerequisiteDefinition def, string? workspace)
    {
        if (string.IsNullOrWhiteSpace(workspace)) return null;
        if (!LocalPath(workspace))
            return new(def, PrerequisiteState.Unknown, "Choose a trusted local workspace to verify TShark configuration.");
        var config = Path.Combine(workspace, ".env.native");
        try
        {
            if (!File.Exists(config)) return null;
            if (new FileInfo(config).Length > 65536)
                return new(def, PrerequisiteState.Unknown, "Workspace configuration exceeds the supported size.");
            string[] configured = File.ReadLines(config)
                .Where(line => line.StartsWith("TSHARK_PATH=", StringComparison.Ordinal))
                .Select(line => line["TSHARK_PATH=".Length..]).ToArray();
            if (configured.Length == 0 || (configured.Length == 1 && configured[0].Length == 0)) return null;
            if (configured.Length != 1 || !LocalPath(configured[0])
                || !Path.GetFileName(configured[0]).Equals("tshark.exe", StringComparison.OrdinalIgnoreCase)
                || !File.Exists(configured[0]))
                return new(def, PrerequisiteState.Unknown,
                    "Invalid configured TSHARK_PATH. Use an absolute local path to installed tshark.exe, without quotes.");
            var observation = Inspect(configured[0], false);
            var state = observation.Version is null ? PrerequisiteState.Unknown
                : PrerequisiteCatalog.IsCompatible(def, observation.Version)
                    ? PrerequisiteState.Ready : PrerequisiteState.Incompatible;
            return new(def, state, "Configured analyzer: " + observation.Detail +
                ". Startup verifies executable behavior. Npcap is separately required for capture capability.");
        }
        catch
        {
            return new(def, PrerequisiteState.Unknown, "Could not verify workspace TShark configuration.");
        }
    }

    private static PrerequisiteResult Inspect(PrerequisiteDefinition def, string? workspace)
    {
        if (def.Key == "webview") return WebView(def);
        if (def.Key == "npcap") return Npcap(def);
        if (def.Key == "tshark" && ConfiguredTshark(def, workspace) is { } configured) return configured;
        string filename = def.Key switch {
            "node" => "node.exe", "python" => "python.exe", "mysql" => "mysqld.exe",
            "postgres" => "postgres.exe", "tshark" => "tshark.exe", "nmap" => "nmap.exe", _ => throw new InvalidOperationException()
        };
        var onPath = PathExecutables(filename).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var standard = StandardExecutables(def.Key).Where(File.Exists).ToList();
        var registry = RegisteredProducts(def.Key, out bool registrationInaccessible).ToArray();
        foreach (var row in registry)
        {
            if (!LocalPath(row.Location)) continue;
            string candidate = Path.Combine(row.Location!, filename);
            string candidateBin = Path.Combine(row.Location!, "bin", filename);
            if (File.Exists(candidate)) standard.Add(candidate);
            if (File.Exists(candidateBin)) standard.Add(candidateBin);
        }

        var found = onPath.Select(p => Inspect(p,true))
            .Concat(standard.Where(p => !onPath.Contains(p,StringComparer.OrdinalIgnoreCase)).Select(p => Inspect(p,false)))
            .DistinctBy(p => p.Detail,StringComparer.OrdinalIgnoreCase).Take(32).ToArray();
        var versions = found.Where(x => x.Version is not null).Select(x => x.Version!).ToArray();
        bool uncertain = registrationInaccessible || found.Any(x => x.Version is null) || (found.Length == 0 && registry.Length > 0);
        var state = PrerequisiteCatalog.Classify(def, versions, uncertain);
        if (state == PrerequisiteState.Ready && def.Key == "node" &&
            (found.FirstOrDefault(x => x.OnPath) is not {Version: { } active} || !PrerequisiteCatalog.IsCompatible(def,active)))
            state = PrerequisiteState.Unknown;
        if (state == PrerequisiteState.Ready && def.Key == "python"
            && !found.Any(x => x.OnPath && x.Version is not null && PrerequisiteCatalog.IsCompatible(def,x.Version))
            && !PathExecutables("py.exe").Any() && !File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"py.exe")))
            state = PrerequisiteState.Unknown;
        var detail = found.Length > 0 ? string.Join(" | ", found.Take(3).Select(x => x.Detail))
            : registry.Length > 0 ? "Product registration found but required executable was not located."
            : registrationInaccessible ? "Some product registrations were inaccessible; component state cannot be verified."
            : "Not detected in local PATH, standard install locations or product registrations.";
        if (def.Key == "tshark" && state == PrerequisiteState.Ready)
        {
            // Match native wrapper: first PATH candidate, else native Program Files.
            var resolved = onPath.FirstOrDefault() ?? Path.Combine(ProgramFolders[0], "Wireshark", "tshark.exe");
            var activeTshark = File.Exists(resolved) ? Inspect(resolved, true).Version : null;
            if (activeTshark is null) state = PrerequisiteState.Unknown;
            else if (!PrerequisiteCatalog.IsCompatible(def, activeTshark)) state = PrerequisiteState.Incompatible;
            if (state != PrerequisiteState.Ready)
                detail += " Configure the patched analyzer using an absolute TSHARK_PATH in .env.native.";
        }
        if (def.Key == "node" && state == PrerequisiteState.Unknown)
            detail += " Check the active PATH; restart this app after changing it.";
        if (def.Key == "python")
            detail += " Windows Store execution aliases are not counted as installed interpreters. 3.12.10 is the last official binary installer; later 3.12 security fixes can be source-only. Compatibility is not patch assurance.";
        if (def.Key is "mysql" or "postgres")
            detail += " Server installation is separate from service and dedicated database configuration.";
        if (def.Key == "tshark")
            detail += " Required for packet analysis (reviewed stable 4.6.11+ or 5.0.1+ branches). Select TShark in the Wireshark installer; Npcap is separately required for capture capability. Startup verifies executable behavior.";
        return new(def,state,detail);
    }

    internal static IReadOnlyList<PrerequisiteResult> Check(string? workspace, bool inspectNpcap = true)
    {
        // Read-only inventory; workspace configuration is checked separately
        // by the production lifecycle and never copied into an installer request.
        return PrerequisiteCatalog.Definitions.Where(def => inspectNpcap || def.Key != "npcap").Select(def =>
        {
            try { return Inspect(def, workspace); }
            catch { return new PrerequisiteResult(def,PrerequisiteState.Unknown,"Local inventory could not verify this component."); }
        }).ToArray();
    }
}

/// <summary>Download a single fixed patched official Wireshark x64 installer; never execute it.</summary>
internal static class WiresharkDownload
{
    internal const string FileName = "Wireshark-4.6.11-x64.exe";
    internal const long ExpectedLength = 97950680;
    internal const string ExpectedSha256 = "d86fc02ed255ef0b6bd337711da04d8c9195cdefa4e288704cc7c8e39b69a6fb";
    internal static readonly Uri InitialUri = new("https://www.wireshark.org/download/win64/all-versions/" + FileName);
    internal static bool IsAllowedUri(Uri uri) =>
        uri.IsAbsoluteUri && uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0
        && uri.Query.Length == 0 && uri.Fragment.Length == 0
        && ((uri.Host == "www.wireshark.org" && uri.AbsolutePath == "/download/win64/all-versions/" + FileName)
            || (uri.Host == "2.na.dl.wireshark.org" && uri.AbsolutePath == "/win64/all-versions/" + FileName));

    internal static bool MatchesPayload(long length, ReadOnlySpan<byte> sha256) =>
        length == ExpectedLength && sha256.Length == 32
        && CryptographicOperations.FixedTimeEquals(sha256,Convert.FromHexString(ExpectedSha256));

    internal static async Task DownloadAsync(string directory)
    {
        if (!Path.IsPathFullyQualified(directory) || (File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Invalid download directory.");
        string destination = Path.Combine(directory, FileName);
        if (File.Exists(destination) || Directory.Exists(destination))
            throw new InvalidOperationException("Installer destination already exists.");
        string temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".partial");
        bool created = false;
        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false, AutomaticDecompression = System.Net.DecompressionMethods.None };
            using var client = new HttpClient(handler);
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
            Uri current = InitialUri;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                if (!IsAllowedUri(current)) throw new InvalidOperationException("Rejected installer redirect.");
                using var response = await client.GetAsync(current, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if ((int)response.StatusCode is >= 300 and < 400)
                {
                    var location = response.Headers.Location ?? throw new InvalidOperationException("Missing installer redirect.");
                    current = location.IsAbsoluteUri ? location : new Uri(current,location);
                    continue;
                }
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength is long size && size != ExpectedLength)
                    throw new InvalidOperationException("Installer length mismatch.");
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var file = new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,true))
                {
                    created = true;
                    await using var input = await response.Content.ReadAsStreamAsync(timeout.Token);
                    byte[] buffer = new byte[65536];
                    long total = 0;
                    while (true)
                    {
                        int read = await input.ReadAsync(buffer,timeout.Token);
                        if (read == 0) break;
                        total += read;
                        if (total > ExpectedLength) throw new InvalidOperationException("Installer exceeds expected length.");
                        hash.AppendData(buffer,0,read);
                        await file.WriteAsync(buffer.AsMemory(0,read),timeout.Token);
                    }
                    if (!MatchesPayload(total,hash.GetHashAndReset()))
                        throw new InvalidOperationException("Installer checksum or length mismatch.");
                    await file.FlushAsync(timeout.Token);
                }
                // Retain internet-origin marking for normal Windows security
                // prompts. Failure to mark a downloaded installer fails closed.
                await File.WriteAllTextAsync(temporary + ":Zone.Identifier",
                    "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=" + InitialUri.AbsoluteUri + "\r\n",timeout.Token);
                File.Move(temporary,destination,overwrite:false);
                created = false;
                return;
            }
            throw new InvalidOperationException("Too many installer redirects.");
        }
        finally
        {
            if (created) try { File.Delete(temporary); } catch { }
        }
    }
}

/// <summary>Resolve the installed Microsoft App Installer package, not PATH, an arbitrary alias, or a shell.</summary>
internal static class TrustedWinGet
{
    private const string Family = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";
    private const int InsufficientBuffer = 122;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackagesByPackageFamily(string family, ref uint count, IntPtr names,
        ref uint bufferLength, IntPtr buffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackagePathByFullName(string name, ref uint pathLength, IntPtr path);

    internal static bool IsOfficialSourceExport(string text)
    {
        if (text.Length > 32768) return false;
        try
        {
            using var doc = JsonDocument.Parse(text);
            var obj = doc.RootElement;
            if (obj.ValueKind != JsonValueKind.Object) return false;
            var properties = obj.EnumerateObject().ToArray();
            if (properties.Select(x=>x.Name).Distinct(StringComparer.Ordinal).Count() != properties.Length) return false;
            string? Get(string key) => obj.TryGetProperty(key,out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            if (!obj.TryGetProperty("TrustLevel",out var trust) || trust.ValueKind != JsonValueKind.Array) return false;
            var levels = trust.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x=>x.GetString()).ToArray();
            return Get("Name") == "winget" && Get("Arg") == "https://cdn.winget.microsoft.com/cache"
                && Get("Type") == "Microsoft.PreIndexed.Package"
                && Get("Identifier") == "Microsoft.Winget.Source_8wekyb3d8bbwe"
                && Get("Data") == "Microsoft.Winget.Source_8wekyb3d8bbwe"
                && levels.Contains("Trusted",StringComparer.Ordinal) && levels.Contains("StoreOrigin",StringComparer.Ordinal);
        }
        catch { return false; }
    }

    internal static string? Resolve()
    {
        IntPtr names = IntPtr.Zero, buffer = IntPtr.Zero;
        try
        {
            uint count = 0, size = 0;
            int rc = GetPackagesByPackageFamily(Family, ref count, IntPtr.Zero, ref size, IntPtr.Zero);
            if (rc != InsufficientBuffer || count is 0 or > 100 || size is 0 or > 50000) return null;
            names = Marshal.AllocHGlobal((int)count * IntPtr.Size);
            buffer = Marshal.AllocHGlobal((int)size * 2);
            if (GetPackagesByPackageFamily(Family, ref count, names, ref size, buffer) != 0) return null;
            for (int i = 0; i < count; i++)
            {
                string? name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(names,i*IntPtr.Size));
                if (name is null || !name.StartsWith("Microsoft.DesktopAppInstaller_",StringComparison.Ordinal)
                   || !name.EndsWith("_8wekyb3d8bbwe",StringComparison.Ordinal)) continue;
                uint length = 0;
                if (GetPackagePathByFullName(name,ref length,IntPtr.Zero) != InsufficientBuffer
                    || length is 0 or > 32768) continue;
                IntPtr path = Marshal.AllocHGlobal((int)length*2);
                try
                {
                    if (GetPackagePathByFullName(name,ref length,path) != 0) continue;
                    string? root = Marshal.PtrToStringUni(path);
                    if (root is null || !Path.IsPathFullyQualified(root) || root.StartsWith(@"\\",StringComparison.Ordinal)) continue;
                    string exe = Path.Combine(root,"winget.exe");
                    if (File.Exists(exe)) return exe;
                }
                finally { Marshal.FreeHGlobal(path); }
            }
            return null;
        }
        catch { return null; }
        finally
        {
            if (names != IntPtr.Zero) Marshal.FreeHGlobal(names);
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
        }
    }
}
