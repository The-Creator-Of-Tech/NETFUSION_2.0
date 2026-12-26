using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace NetFusion.Desktop;

/// <summary>Per-user app-owned runtime provisioning; never alters the machine PATH or installs database services.</summary>
internal static class ManagedSetup
{
    private sealed record Package(string Key, string Name, string Url, string Sha256, string RelativeExecutable, bool Tar = false, string Profile = "full");
    private static readonly Package[] Packages = [
        new("node-24.22.3", "Node.js 24", "https://nodejs.org/dist/v24.22.3/node-v24.22.3-win-x64.zip", "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f", @"node-v24.22.3-win-x64\node.exe"),
        new("python-3.12.16", "Python 3.12.16 (Astral portable CPython)", "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-x86_64-pc-windows-msvc-install_only.tar.gz", "b5bd28026facbca690b9bd546d98e638a1fa9351298de0896f0d31073c4e7a81", @"python\python.exe", true),
        new("mysql-8.4.9", "MySQL Community Server 8.4", "https://cdn.mysql.com/archives/mysql-8.4/mysql-8.4.9-winx64.zip", "5795ba250e89290f7507ed3bcc6a655be373616abb58b877acdea71e1b8f4e8c", @"mysql-8.4.9-winx64\bin\mysqld.exe"),
        new("postgres-17.12", "PostgreSQL 17.12 (EDB)", "https://get.enterprisedb.com/postgresql/postgresql-17.12-4-windows-x64-binaries.zip", "a8cc32b7b87f849fe02f53a07a08f5f3fea1941bd607d347f1454e0502806a08", @"pgsql\bin\postgres.exe", Profile: "postgres-server-cli-v1")
    ];
    internal static string Home => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFusion2", "Managed");

    // PostgreSQL's Windows backend refuses enabled Administrators or Power
    // Users groups. The managed application is a per-user, non-admin process;
    // normal users who happen to belong to Administrators with a filtered
    // (deny-only) role are permitted. Never alter the caller's token.
    internal static void RequireOrdinaryManagedAccount()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        RequireOrdinaryManagedRoles(principal.IsInRole(WindowsBuiltInRole.Administrator),
            principal.IsInRole(WindowsBuiltInRole.PowerUser));
    }

    private const string ManagedAccountInstruction =
        "Close NetFusion and open it normally, not Run as administrator. The managed database needs an ordinary Windows account.";

    private static void RequireOrdinaryManagedRoles(bool administrator, bool powerUser)
    {
        if (administrator || powerUser)
            throw new InvalidOperationException(ManagedAccountInstruction);
    }

    private static bool SelfTestManagedAccountPolicy()
    {
        RequireOrdinaryManagedRoles(false, false);
        foreach (var roles in new[] { (true, false), (false, true), (true, true) })
        {
            try { RequireOrdinaryManagedRoles(roles.Item1, roles.Item2); return false; }
            catch (InvalidOperationException e) { if (e.Message != ManagedAccountInstruction) return false; }
        }
        return true;
    }

    // Restrict generated credentials, evidence, installer cache and application state to the current user,
    // SYSTEM and administrators. Refuse substituted junctions rather than traversing them.
    private static void PrivateDirectory(string path)
    {
        string full = Path.GetFullPath(path);
        for (DirectoryInfo? d = new(full); d is not null; d = d.Parent)
            if (d.Exists && (d.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("A managed setup directory is redirected. Restore a normal local application-data location.");
        Directory.CreateDirectory(full);
        using var identity = WindowsIdentity.GetCurrent();
        var current = identity.User ?? throw new InvalidOperationException("Cannot identify this Windows account.");
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { current, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(full).SetAccessControl(acl);
    }

    private static bool ValidHash(string hash) => hash.Length == 64 && hash.All(Uri.IsHexDigit);
    private static bool ApprovedRedirect(Uri uri) => uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0 &&
        (uri.Host is "nodejs.org" or "github.com" or "release-assets.githubusercontent.com" or "objects.githubusercontent.com"
            or "cdn.mysql.com" or "get.enterprisedb.com");
    private static async Task VerifyArchive(string path, Package p, CancellationToken token)
    {
        if (!ValidHash(p.Sha256)) throw new InvalidOperationException("Trusted runtime checksum is missing. Install a verified NetFusion release.");
        await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);
        if (input.Length <= 0 || input.Length > 1_500_000_000)
            throw new InvalidOperationException("Runtime package length refused.");
        var hash = await SHA256.HashDataAsync(input, token);
        if (!CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(p.Sha256)))
            throw new InvalidOperationException(p.Name + " download failed integrity verification. Nothing from this package was executed.");
    }

    private static async Task Download(string target, Package p, IProgress<string> progress, CancellationToken token)
    {
        if (File.Exists(target))
        {
            try { await VerifyArchive(target, p, token); return; }
            catch (InvalidOperationException)
            {
                // Quarantine only our app's package cache, never an existing workspace.
                File.Move(target, target + ".rejected-" + Guid.NewGuid().ToString("N"));
                progress.Report(p.Name + " cache was corrupt. Downloading a verified copy…");
            }
        }
        string partial = target + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false };
            using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromMinutes(30));
            Uri uri = new(p.Url);
            for (int attempt = 0; attempt < 5; ++attempt)
            {
                if (!ApprovedRedirect(uri)) throw new InvalidOperationException("Unapproved runtime download location.");
                using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if ((int)response.StatusCode is >= 300 and < 400)
                {
                    var location = response.Headers.Location ?? throw new InvalidOperationException("Runtime redirect failed.");
                    uri = location.IsAbsoluteUri ? location : new Uri(uri, location);
                    continue;
                }
                response.EnsureSuccessStatusCode();
                var size = response.Content.Headers.ContentLength;
                if (size is <= 0 or > 1_500_000_000) throw new InvalidOperationException("Runtime package length refused.");
                await using (var file = new FileStream(partial, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true))
                await using (var input = await response.Content.ReadAsStreamAsync(timeout.Token))
                {
                    long total = 0, next = 0;
                    byte[] buffer = new byte[128 * 1024];
                    while (true)
                    {
                        int n = await input.ReadAsync(buffer, timeout.Token);
                        if (n == 0) break;
                        total += n;
                        if (total > 1_500_000_000 || size.HasValue && total > size) throw new InvalidOperationException("Runtime download length exceeded.");
                        await file.WriteAsync(buffer.AsMemory(0, n), timeout.Token);
                        if (total > next)
                        {
                            progress.Report($"Downloading {p.Name} — {total / 1048576:N0} MB" + (size > 0 ? $" / {size / 1048576:N0} MB" : ""));
                            next = total + 8 * 1048576;
                        }
                    }
                    if (size.HasValue && total != size) throw new InvalidOperationException("Runtime package download incomplete.");
                }
                await VerifyArchive(partial, p, token);
                File.Move(partial, target, overwrite:false);
                return;
            }
            throw new InvalidOperationException("Too many runtime download redirects.");
        }
        finally { if (File.Exists(partial)) File.Delete(partial); }
    }

    // ZIP/TAR entries may never create alternate streams, device names, symbolic links, or file system paths outside the new staging directory.
    internal static string EntryPath(string stage, string name)
    {
        string[] parts = name.TrimEnd('/').Split('/');
        if (parts.Length == 0 || parts.Any(s => string.IsNullOrEmpty(s) || s is "." or ".." ||
            s.EndsWith('.') || s.EndsWith(' ') || s.Contains('\\') || s.Contains(':') ||
            s.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || s.Any(c => c < 32) ||
            System.Text.RegularExpressions.Regex.IsMatch(s.Split('.')[0], @"^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)))
            throw new InvalidDataException("Unsafe runtime archive path.");
        string p = Path.GetFullPath(Path.Combine(stage, Path.Combine(parts)));
        if (!p.StartsWith(Path.GetFullPath(stage) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Runtime archive escaped its staging folder.");
        return p;
    }

    private const string PostgresProfile = "postgres-server-cli-v1";
    private static readonly HashSet<string> PostgresOptional = new(
        ["pgAdmin 4", "StackBuilder", "doc", "include"], StringComparer.OrdinalIgnoreCase);
    private static string RuntimeDirectoryName(Package p) =>
        p.Key + "-" + p.Sha256[..12] + (p.Profile == "full" ? "" : "-" + p.Profile);
    private static string ProfileRecord(Package p) => p.Profile + "\n" + p.Sha256.ToLowerInvariant() + "\n";

    // EDB's Windows installer treats pgAdmin and StackBuilder as optional,
    // independent applications. NetFusion runs only the private server and
    // command-line tools. Keep all bin/lib/share and root files/notices; omit
    // only those optional GUI trees and developer/documentation trees from
    // this exact pinned archive. The complete archive itself remains cached,
    // checksummed and available with its original documentation and notices.
    private static bool IncludeEntry(Package p, string name)
    {
        if (p.Profile == "full") return true;
        if (p.Profile != PostgresProfile) throw new InvalidDataException("Unknown runtime extraction profile.");
        string[] parts = name.TrimEnd('/').Split('/');
        if (parts.Length < 2 || !parts[0].Equals("pgsql", StringComparison.OrdinalIgnoreCase))
            return true; // preserve root directories/files and any unknown, non-optional component
        return !PostgresOptional.Contains(parts[1]);
    }

    private static bool RequiredProfileFilesPresent(string target, Package p)
    {
        if (!File.Exists(Path.Combine(target, p.RelativeExecutable))) return false;
        if (p.Profile == "full") return true;
        if (p.Profile != PostgresProfile) return false;
        string pg = Path.Combine(target, "pgsql");
        // A slim runtime retains the entire server and CLI dependency surface,
        // including backup/restore utilities, all libraries/extensions and
        // timezone/locale/message data. Do not use fragile DLL allowlists.
        return new[] { "postgres.exe", "initdb.exe", "pg_ctl.exe", "psql.exe",
                        "pg_isready.exe", "pg_dump.exe", "pg_restore.exe" }
            .All(exe => File.Exists(Path.Combine(pg, "bin", exe))) &&
            Directory.Exists(Path.Combine(pg, "lib")) &&
            Directory.Exists(Path.Combine(pg, "share")) &&
            !PostgresOptional.Any(dir => Directory.Exists(Path.Combine(pg, dir)) || File.Exists(Path.Combine(pg, dir)));
    }

    private static void Extract(string archive, string stage, Package package, CancellationToken ct)
    {
        long total = 0; int entries = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Write(string name, long bytes, bool directory, Stream? data)
        {
            ct.ThrowIfCancellationRequested();
            if (++entries > 150000 || bytes < 0 || bytes > 2_000_000_000 || (total += bytes) > 5_000_000_000)
                throw new InvalidDataException("Runtime archive extraction exceeded limits.");
            string path = EntryPath(stage, name);
            if (!seen.Add(path)) throw new InvalidDataException("Runtime archive duplicate path.");
            // Validate every upstream entry, including omitted optional files.
            // Never skip path/collision/type/size checks merely because an
            // archive record will not be materialized into the runtime tree.
            if (path.Equals(Path.Combine(stage, ".runtime-integrity"), StringComparison.OrdinalIgnoreCase) ||
                path.Equals(Path.Combine(stage, ".runtime-layout"), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Runtime archive contains a reserved integrity marker.");
            if (directory && bytes != 0) throw new InvalidDataException("Invalid directory record.");
            if (!IncludeEntry(package, name)) return;
            if (directory) { Directory.CreateDirectory(path); return; }
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
            if (data is null && bytes != 0) throw new InvalidDataException("Missing archive record.");
            if (data is not null)
            {
                byte[] buf = new byte[131072]; long written = 0;
                while (true)
                {
                    ct.ThrowIfCancellationRequested();
                    int n = data.Read(buf);
                    if (n == 0) break;
                    if ((written += n) > bytes) throw new InvalidDataException("Runtime record grew beyond announced length.");
                    output.Write(buf, 0, n);
                }
                if (written != bytes) throw new InvalidDataException("Runtime record length mismatch.");
            }
        }
        using var input = File.OpenRead(archive);
        if (package.Tar)
        {
            using var gzip = new GZipStream(input, CompressionMode.Decompress);
            using var reader = new TarReader(gzip);
            TarEntry? e;
            while ((e = reader.GetNextEntry()) is not null)
            {
                if (e.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile or TarEntryType.Directory))
                    throw new InvalidDataException("Runtime archive links or special entries refused.");
                Write(e.Name, e.Length, e.EntryType == TarEntryType.Directory, e.DataStream);
            }
        }
        else
        {
            using var zip = new ZipArchive(input, ZipArchiveMode.Read);
            foreach (var e in zip.Entries)
            {
                int mode = (e.ExternalAttributes >> 16) & 0xF000;
                if (mode is not (0 or 0x8000 or 0x4000) || (e.ExternalAttributes & (int)FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Runtime archive links or special entries refused.");
                bool directory = e.FullName.EndsWith('/');
                using var data = directory ? null : e.Open();
                Write(e.FullName, e.Length, directory, data);
            }
        }
    }

    internal static async Task PrepareRuntimesAsync(IProgress<string> progress, CancellationToken token)
    {
        PrivateDirectory(Home);
        string cache = Path.Combine(Home, "Downloads"), runtimes = Path.Combine(Home, "Runtimes");
        PrivateDirectory(cache); PrivateDirectory(runtimes);
        var paths = new List<string>();
        foreach (var p in Packages)
        {
            token.ThrowIfCancellationRequested();
            string archive = Path.Combine(cache, p.Key + (p.Tar ? ".tar.gz" : ".zip"));
            string target = Path.Combine(runtimes, RuntimeDirectoryName(p));
            progress.Report("Verifying " + p.Name + " cached vendor archive…");
            await Download(archive, p, progress, token);
            // Repair only the app-owned, versioned runtime tree. Download has
            // verified the vendor archive (cached unless actually corrupt).
            await PrepareVerifiedTreeAsync(archive, p, target, progress, token);
            string exe = Path.Combine(target, p.RelativeExecutable);
            if (!File.Exists(exe)) throw new InvalidOperationException("Private runtime executable missing.");
            string folder = Path.GetDirectoryName(exe)!;
            paths.Add(folder);
            Environment.SetEnvironmentVariable("NF_MANAGED_" + p.Key.Split('-')[0].ToUpperInvariant(), folder);
        }
        Environment.SetEnvironmentVariable("pythonLocation", paths[1]);
        string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Environment.SetEnvironmentVariable("PATH", string.Join(Path.PathSeparator, paths.Append(system).Append(windows)));
        Environment.SetEnvironmentVariable("NO_PROXY", "localhost,127.0.0.1");
        Environment.SetEnvironmentVariable("PYTHONDONTWRITEBYTECODE", "1");
    }

    private static bool PrivateTreeMatches(string target, Package p, CancellationToken token, IProgress<string>? progress = null)
    {
        var info = new DirectoryInfo(target);
        if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        string marker = Path.Combine(target, ".runtime-integrity");
        var markerInfo = new FileInfo(marker);
        if (!markerInfo.Exists || markerInfo.Length != 64 ||
            (markerInfo.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !RequiredProfileFilesPresent(target, p)) return false;
        if (p.Profile != "full")
        {
            string layout = Path.Combine(target, ".runtime-layout");
            var layoutInfo = new FileInfo(layout);
            if (!layoutInfo.Exists || layoutInfo.Length > 256 ||
                (layoutInfo.Attributes & FileAttributes.ReparsePoint) != 0 ||
                File.ReadAllText(layout) != ProfileRecord(p)) return false;
        }
        string expected = File.ReadAllText(marker);
        return ValidHash(expected) && string.Equals(expected, TreeDigest(target, token, p.Name, progress), StringComparison.Ordinal);
    }

    // Never repair by deleting unexpected individual files or blessing a changed
    // digest. Extract every byte from the verified immutable vendor archive and
    // quarantine an existing ordinary directory only after staging succeeds.
    private static async Task PrepareVerifiedTreeAsync(string archive, Package p, string target, IProgress<string> progress, CancellationToken token)
    {
        bool existing = Directory.Exists(target);
        // Do not rename or traverse redirects. In particular a workspace or
        // another package might sit behind a reparse point.
        if (existing && (File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Private runtime directory is redirected; no files were changed.");
        if (existing) progress.Report("Verifying " + p.Name + " private runtime files…");
        if (existing && await Task.Run(() => PrivateTreeMatches(target, p, token, progress), token))
            return;
        progress.Report(existing ? "Repairing " + p.Name + " from its verified archive…" : "Verifying and unpacking " + p.Name + "…");
        // Keep an explicit integrity check here too, so this routine cannot be
        // accidentally called directly on an unverified cached archive.
        await VerifyArchive(archive, p, token);
        string stage = Path.Combine(Path.GetDirectoryName(target)!, ".stage-" + Guid.NewGuid().ToString("N"));
        PrivateDirectory(stage);
        try
        {
            await Task.Run(() => Extract(archive, stage, p, token), token);
            if (!RequiredProfileFilesPresent(stage, p))
                throw new InvalidDataException("Runtime archive is incomplete.");
            if (p.Profile != "full")
                File.WriteAllText(Path.Combine(stage, ".runtime-layout"), ProfileRecord(p));
            // The stage is our new private extraction of the SHA-verified vendor
            // archive. Hash every staged file exactly once, record that digest,
            // then atomically promote this same directory without executing or
            // modifying its contents. A subsequent launch still checks all files.
            await Task.Run(() => File.WriteAllText(Path.Combine(stage, ".runtime-integrity"),
                TreeDigest(stage, token, p.Name, progress)), token);
            token.ThrowIfCancellationRequested();
            if (existing)
            {
                if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Private runtime directory became redirected; no executable was launched.");
                Directory.Move(target, target + ".rejected-" + Guid.NewGuid().ToString("N"));
            }
            Directory.Move(stage, target);
        }
        finally { if (Directory.Exists(stage)) Directory.Delete(stage, true); }
    }

    private sealed class QuietProgress : IProgress<string> { public void Report(string _) { } }
    private static bool SelfTestRuntimeRepair()
    {
        string parent = Path.Combine(Path.GetTempPath(), "netfusion-runtime-test-" + Guid.NewGuid().ToString("N"));
        PrivateDirectory(parent);
        try
        {
            string archive = Path.Combine(parent, "fixture.zip"), target = Path.Combine(parent, "runtime");
            using (var zip = ZipFile.Open(archive, ZipArchiveMode.Create))
            using (var writer = new StreamWriter(zip.CreateEntry("vendor/tool.exe").Open()))
                writer.Write("synthetic fixture");
            var package = new Package("fixture", "synthetic runtime", "https://nodejs.org/fixture.zip",
                Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(archive))), @"vendor\tool.exe");
            var progress = new QuietProgress();
            void prepare() => PrepareVerifiedTreeAsync(archive, package, target, progress, CancellationToken.None).GetAwaiter().GetResult();
            prepare();
            string tool = Path.Combine(target, package.RelativeExecutable);
            // Known digest from the original ordered metadata + file SHA-256
            // format, independently constructed (not the optimized implementation).
            if (TreeDigest(target, CancellationToken.None) != "A0A3F01636E93349975E895148D703242BABD7DE3EBD7DC2F8D5BA4021611A2F") return false;
            if (File.ReadAllText(tool) != "synthetic fixture" || !PrivateTreeMatches(target, package, CancellationToken.None)) return false;
            // Real first-run regression: a newly created Python bytecode file is
            // unexpected even if all original package bytes are unchanged.
            string bytecode = Path.Combine(target, "vendor", "Lib", "__pycache__", "fixture.pyc");
            Directory.CreateDirectory(Path.GetDirectoryName(bytecode)!);
            File.WriteAllText(bytecode, "unexpected");
            prepare();
            var quarantines = Directory.GetDirectories(parent, "runtime.rejected-*");
            if (File.Exists(bytecode) || quarantines.Length != 1 ||
                !File.Exists(Path.Combine(quarantines[0], "vendor", "Lib", "__pycache__", "fixture.pyc")) ||
                File.ReadAllText(tool) != "synthetic fixture") return false;
            // Subsequent unchanged launches have nothing to repair.
            prepare();
            if (Directory.GetDirectories(parent, "runtime.rejected-*").Length != 1) return false;
            File.WriteAllText(tool, "tampered fixture");
            File.AppendAllText(archive, "tampered archive");
            try { prepare(); return false; } catch (InvalidOperationException) { }
            // An invalid archive was refused before any quarantine/replacement.
            return File.ReadAllText(tool) == "tampered fixture" &&
                   Directory.GetDirectories(parent, "runtime.rejected-*").Length == 1;
        }
        finally { Directory.Delete(parent, true); }
    }

    private static bool SelfTestPostgresProfile()
    {
        string parent = Path.Combine(Path.GetTempPath(), "netfusion-postgres-profile-test-" + Guid.NewGuid().ToString("N"));
        PrivateDirectory(parent);
        try
        {
            var required = new[] { "pgsql/bin/postgres.exe", "pgsql/bin/initdb.exe",
                "pgsql/bin/pg_ctl.exe", "pgsql/bin/psql.exe", "pgsql/bin/pg_isready.exe",
                "pgsql/bin/pg_dump.exe", "pgsql/bin/pg_restore.exe", "pgsql/lib/dependency.dll",
                "pgsql/share/timezone/fixture", "pgsql/LICENSE", "pgsql/README.txt" };
            var omitted = new[] { "pgsql/pgAdmin 4/runtime/optional.dat", "pgsql/StackBuilder/gui.exe",
                "pgsql/doc/html/help.html", "pgsql/include/developer.h" };
            Package fixture(string archive, bool unsafeEntry)
            {
                using (var zip = ZipFile.Open(archive, ZipArchiveMode.Create))
                    foreach (string name in required.Concat(omitted).Concat(unsafeEntry ?
                        new[] { "pgsql/pgAdmin 4/../../../escape.dat" } : Array.Empty<string>()))
                    {
                        using var writer = new StreamWriter(zip.CreateEntry(name).Open());
                        writer.Write(name);
                    }
                return new Package("postgres-fixture", "synthetic EDB runtime", "https://get.enterprisedb.com/fixture.zip",
                    Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(archive))), @"pgsql\bin\postgres.exe", Profile: PostgresProfile);
            }
            string archive = Path.Combine(parent, "fixture.zip");
            var p = fixture(archive, false);
            string target = Path.Combine(parent, RuntimeDirectoryName(p));
            string original = Path.Combine(parent, RuntimeDirectoryName(p with { Profile = "full" }));
            Directory.CreateDirectory(original);
            string sentinel = Path.Combine(original, "preserve-original.fixture");
            File.WriteAllText(sentinel, "full runtime remains untouched");
            if (target == original) return false;
            var progress = new QuietProgress();
            PrepareVerifiedTreeAsync(archive, p, target, progress, CancellationToken.None).GetAwaiter().GetResult();
            if (!PrivateTreeMatches(target, p, CancellationToken.None) ||
                !File.Exists(sentinel) || File.ReadAllText(sentinel) != "full runtime remains untouched" ||
                required.Any(name => File.ReadAllText(EntryPath(target, name)) != name) ||
                omitted.Any(name => File.Exists(EntryPath(target, name))) ||
                File.ReadAllText(Path.Combine(target, ".runtime-layout")) != ProfileRecord(p))
                return false;
            // Every retained file is still hashed. Additional optional files
            // are refused at verification and repaired from the exact archive.
            string unexpected = EntryPath(target, omitted[0]);
            Directory.CreateDirectory(Path.GetDirectoryName(unexpected)!);
            File.WriteAllText(unexpected, "unexpected");
            if (PrivateTreeMatches(target, p, CancellationToken.None)) return false;
            PrepareVerifiedTreeAsync(archive, p, target, progress, CancellationToken.None).GetAwaiter().GetResult();
            if (!PrivateTreeMatches(target, p, CancellationToken.None) || File.Exists(unexpected)) return false;
            string badArchive = Path.Combine(parent, "unsafe.zip");
            var bad = fixture(badArchive, true);
            string badTarget = Path.Combine(parent, RuntimeDirectoryName(bad));
            try
            {
                PrepareVerifiedTreeAsync(badArchive, bad, badTarget, progress, CancellationToken.None).GetAwaiter().GetResult();
                return false;
            }
            catch (InvalidDataException) { }
            return !Directory.Exists(badTarget) && File.Exists(sentinel);
        }
        finally { Directory.Delete(parent, true); }
    }

#if DESKTOP_SMOKE
    // Test-only entry point in the separately compiled CI executable; the
    // shipping desktop does not expose a runtime download/extraction override.
    private static async Task<(string Target, string Bin)> PrepareVerifiedVendorSmokePackageAsync(string root, Package p, CancellationToken token)
    {
        string archive = Path.Combine(root, p.Key + ".zip");
        string target = Path.Combine(root, RuntimeDirectoryName(p));
        var progress = new QuietProgress();
        await Download(archive, p, progress, token);
        await PrepareVerifiedTreeAsync(archive, p, target, progress, token);
        if (!PrivateTreeMatches(target, p, token))
            throw new InvalidDataException("Verified vendor runtime integrity mismatch.");
        await VerifyArchive(archive, p, token);
        return (target, Path.GetDirectoryName(Path.Combine(target, p.RelativeExecutable))!);
    }

    internal static async Task<bool> ManagedDatabaseVendorSmokeAsync(string root)
    {
        // Test binary only, disposable hosted Windows runner only. Never use
        // the desktop's production Home, a user workspace or an existing DB.
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" || !OperatingSystem.IsWindows()) return false;
        // Match the production per-user LocalApplicationData parent, but require
        // a new dedicated QA sibling, never the actual production NetFusion2 Home.
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string? checkout = Environment.GetEnvironmentVariable("GITHUB_WORKSPACE");
        string? pythonDir = Environment.GetEnvironmentVariable("pythonLocation");
        if (checkout is null || pythonDir is null || !Path.IsPathFullyQualified(profile) ||
            !Path.IsPathFullyQualified(checkout) || !Path.IsPathFullyQualified(pythonDir)) return false;
        root = Path.GetFullPath(root);
        if (!string.Equals(Path.GetDirectoryName(root), Path.TrimEndingDirectorySeparator(Path.GetFullPath(profile)), StringComparison.OrdinalIgnoreCase) ||
            !System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(root), @"^NetFusion2-Managed-DB-QA-[a-f0-9]{32}$") ||
            Directory.Exists(root) || File.Exists(root)) return false;
        string python = Path.Combine(pythonDir, "python.exe");
        string script = Path.Combine(checkout, "desktop", "tests", "managed-db-vendor-smoke.py");
        if (!File.Exists(python) || !File.Exists(script)) return false;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(40));
        var token = timeout.Token;
        PrivateDirectory(root);
        Package mysql = Packages.Single(p => p.Key.StartsWith("mysql-", StringComparison.Ordinal));
        Package pg = Packages.Single(p => p.Profile == PostgresProfile);
        var my = await PrepareVerifiedVendorSmokePackageAsync(root, mysql, token);
        var post = await PrepareVerifiedVendorSmokePackageAsync(root, pg, token);
        // Use separate job-owned Python processes at cold start and restart.
        // Reverify the exact same archives and extracted runtime trees in
        // between, like ordinary native restart. No driver or capture needed.
        foreach (string phase in new[] { "cold", "repeat" })
        {
            if (!await Lifecycle.HostedManagedDbSmokeAsync(python, script, root, my.Bin, post.Bin, phase, token)) return false;
            foreach (var pair in new[] {(Package:mysql, Target:my.Target), (Package:pg, Target:post.Target)})
            {
                if (!PrivateTreeMatches(pair.Target, pair.Package, token)) return false;
                await VerifyArchive(Path.Combine(root, pair.Package.Key + ".zip"), pair.Package, token);
            }
        }
        return !Directory.GetDirectories(root, "*.rejected-*").Any();
    }

    internal static async Task<bool> PostgresProfileVendorSmokeAsync(string root)
    {
        root = Path.GetFullPath(root);
        if (Directory.Exists(root) || File.Exists(root))
            throw new InvalidOperationException("Choose a fresh disposable test folder.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(15));
        var token = timeout.Token;
        PrivateDirectory(root);
        Package p = Packages.Single(x => x.Profile == PostgresProfile);
        // Reuse the same pinned download/extraction/verification path as the
        // separate managed MySQL/PostgreSQL lifecycle acceptance.
        await PrepareVerifiedVendorSmokePackageAsync(root, p, token);
        return !Directory.GetDirectories(root, "*.rejected-*").Any();
    }
#endif

    internal static bool SelfTest()
    {
        try
        {
            string stage = Path.Combine(Path.GetTempPath(), "netfusion-test-stage");
            if (EntryPath(stage, "vendor/bin/tool.exe") != Path.Combine(stage, "vendor", "bin", "tool.exe")) return false;
            foreach (string bad in new[] {"../outside", "vendor/../../outside", "C:/bad", "vendor/evil:stream",
                "vendor/NUL.txt", "vendor/COM1.dll", "vendor/space. ", "vendor//bad", "vendor\\bad"})
            {
                try { EntryPath(stage, bad); return false; } catch (InvalidDataException) { }
            }
            if (!Packages.All(p => ValidHash(p.Sha256) && ApprovedRedirect(new Uri(p.Url)))) return false;
            return SelfTestManagedAccountPolicy() && SelfTestRuntimeRepair() && SelfTestPostgresProfile() && SelfTestManagedConfig() && !ApprovedRedirect(new Uri("http://nodejs.org/file")) &&
                   !ApprovedRedirect(new Uri("https://nodejs.org.example.org/file")) &&
                   !ApprovedRedirect(new Uri("https://other.example.org/file"));
        }
        catch { return false; }
    }

    // Digest all entries and paths, not just the launch executables. Same-account deliberate edits
    // are outside the protection of this per-user, non-admin product; no administrative execution is involved.
    private static string TreeDigest(string root, CancellationToken token, string? nameForProgress = null, IProgress<string>? progress = null)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var fileHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[128 * 1024];
        var timing = Stopwatch.StartNew();
        long files = 0, nextProgress = 5000;
        foreach (var item in new DirectoryInfo(root).EnumerateFileSystemInfos("*", SearchOption.TopDirectoryOnly).OrderBy(x => x.Name, StringComparer.Ordinal))
            Add(item, "");
        return Convert.ToHexString(hash.GetHashAndReset());
        void Add(FileSystemInfo item, string prefix)
        {
            token.ThrowIfCancellationRequested();
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Runtime reparse point refused.");
            if (prefix == "" && item.Name == ".runtime-integrity") return;
            string name = prefix + item.Name;
            hash.AppendData(System.Text.Encoding.UTF8.GetBytes(name + "\0" + (item is DirectoryInfo ? "d" : "f")));
            if (item is DirectoryInfo dir)
                foreach (var child in dir.EnumerateFileSystemInfos().OrderBy(x => x.Name, StringComparer.Ordinal)) Add(child, name + "/");
            else
            {
                // Keep the original ordered aggregate and per-file SHA-256
                // format. Stream every byte to EOF; sharing rules match the
                // original File.OpenRead (no optimistic timestamp shortcut).
                using var file = new FileStream(item.FullName, FileMode.Open, FileAccess.Read,
                    FileShare.Read, 4096, FileOptions.SequentialScan);
                int count;
                while ((count = file.Read(buffer, 0, buffer.Length)) != 0)
                {
                    token.ThrowIfCancellationRequested();
                    fileHash.AppendData(buffer, 0, count);
                }
                Span<byte> digest = stackalloc byte[32];
                if (!fileHash.TryGetHashAndReset(digest, out int written) || written != digest.Length)
                    throw new CryptographicException("Runtime file digest failed.");
                hash.AppendData(digest);
                files++;
                if (progress is not null && timing.ElapsedMilliseconds >= nextProgress)
                {
                    progress.Report($"Verifying {nameForProgress} private files — {files:N0} files, {timing.Elapsed.TotalSeconds:N0}s…");
                    nextProgress = timing.ElapsedMilliseconds + 5000;
                }
            }
        }
    }

    // The packaged frontend payload is optional for a local source-only build.
    // Release CI always includes it. On first managed launch verify the exact
    // source/workspace and pinned Node identity, complete payload SHA, safe
    // staged extraction, and all content. On ordinary restarts the Python v2
    // prepared receipt covers the actual execution tree; do not duplicate that
    // full hash in the desktop or trust a corrupt existing payload.
    internal static Task<bool> PreparePrebuiltFrontendAsync(string root, IProgress<string> progress, CancellationToken token)
    {
        if (!root.Equals(WorkspaceInitializer.Destination, StringComparison.OrdinalIgnoreCase)) return Task.FromResult(false);
        return StagePrebuiltFrontendAsync(Path.Combine(AppContext.BaseDirectory, "resources"), root, progress, token);
    }

    private static async Task<bool> StagePrebuiltFrontendAsync(string resources, string root, IProgress<string> progress, CancellationToken token)
    {
        string runtime = Path.Combine(root, "runtime");
        string receipt = Path.Combine(runtime, "prepared-dependencies.json");
        if (File.Exists(receipt)) return false; // actual content still verified by the production receipt reader
        string manifest = Path.Combine(resources, "Frontend-Prebuilt-Manifest.json");
        string archive = Path.Combine(resources, "NetFusion-Frontend-win-x64.zip");
        if (!File.Exists(manifest) && !File.Exists(archive)) return false;
        if (!File.Exists(manifest) || !File.Exists(archive))
            throw new InvalidOperationException("The bundled frontend payload is incomplete. Reinstall the verified setup.");
        if ((File.GetAttributes(manifest) & FileAttributes.ReparsePoint) != 0 ||
            (File.GetAttributes(archive) & FileAttributes.ReparsePoint) != 0 ||
            new FileInfo(manifest).Length > 4096)
            throw new InvalidDataException("Bundled frontend manifest or archive refused.");
        string workspaceSha = File.ReadAllText(Path.Combine(resources,"Workspace-SHA256.txt")).Trim().Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries)[0];
        string revision = File.ReadAllText(Path.Combine(resources,"Source-Revision.txt")).Trim();
        if (!ValidHash(workspaceSha) || revision.Length != 40 || !revision.All(Uri.IsHexDigit) ||
            File.ReadAllText(Path.Combine(root,".managed-workspace")) != workspaceSha)
            throw new InvalidDataException("Bundled frontend does not match the selected managed workspace.");
        using var json = JsonDocument.Parse(File.ReadAllText(manifest));
        var entry = json.RootElement;
        string? archiveHash = entry.GetProperty("archive_sha256").GetString();
        long total = entry.GetProperty("uncompressed_bytes").GetInt64();
        int count = entry.GetProperty("files").GetInt32();
        if (entry.EnumerateObject().Count() != 7 || archiveHash is null || !ValidHash(archiveHash) ||
            entry.GetProperty("layout").GetString() != "frontend-standalone-v1" ||
            entry.GetProperty("node_version").GetString() != "v24.22.3" ||
            entry.GetProperty("source_revision").GetString() != revision ||
            entry.GetProperty("workspace_sha256").GetString() != workspaceSha ||
            count is <= 0 or > 150000 || total is <= 0 or > 5_000_000_000)
            throw new InvalidDataException("Bundled frontend payload identity refused.");
        PrivateDirectory(runtime);
        string target = Path.Combine(runtime, "frontend-prepared");
        var payload = new Package("frontend-prebuilt", "bundled standalone frontend", "", archiveHash, @"app\server.js");
        progress.Report("Verifying bundled frontend package…");
        await VerifyArchive(archive, payload, token);
        await PrepareVerifiedTreeAsync(archive, payload, target, progress, token);
        // Keep the complete post-promotion verification, but run it off the
        // WinForms UI thread so progress and cancellation remain responsive.
        progress.Report("Verifying extracted bundled frontend files…");
        await Task.Run(() =>
        {
            token.ThrowIfCancellationRequested();
            if (!PrivateTreeMatches(target,payload,token,progress) ||
                File.ReadAllText(Path.Combine(target,"layout.txt")) != "frontend-standalone-v1" ||
                !File.Exists(Path.Combine(target,"app","bootstrap.cjs")) ||
                !File.Exists(Path.Combine(target,"app",".next","BUILD_ID")) ||
                !File.Exists(Path.Combine(target,"migrations","node_modules","prisma","build","index.js")) ||
                !File.Exists(Path.Combine(target,"third-party-notices.zip")))
                throw new InvalidDataException("Bundled frontend extracted layout is incomplete.");
            progress.Report("Checking bundled frontend file inventory…");
            long foundSize=0; int foundCount=0;
            var timing = Stopwatch.StartNew();
            long nextProgress = 5000;
            string marker = Path.Combine(target,".runtime-integrity");
            foreach (var file in new DirectoryInfo(target).EnumerateFiles("*",SearchOption.AllDirectories))
            {
                token.ThrowIfCancellationRequested();
                if (file.FullName.Equals(marker,StringComparison.OrdinalIgnoreCase)) continue;
                foundCount++; foundSize+=file.Length;
                if (timing.ElapsedMilliseconds >= nextProgress)
                {
                    progress.Report($"Checking bundled frontend inventory: {foundCount:N0} of {count:N0} files…");
                    nextProgress = timing.ElapsedMilliseconds + 5000;
                }
            }
            if (foundCount != count || foundSize != total)
                throw new InvalidDataException("Bundled frontend extracted file inventory mismatch.");
            token.ThrowIfCancellationRequested();
        }, token);
        token.ThrowIfCancellationRequested();
        progress.Report("Verified bundled standalone frontend ready; no frontend compilation needed.");
        return true;
    }

#if DESKTOP_SMOKE
    internal static async Task<bool> PrebuiltFrontendSmokeAsync(string resources,string root)
    {
        // The production build has no such hook. CI passes the actual extracted
        // release resources and its fresh disposable, source-matching checkout.
        using var marker = new CancellationTokenSource(TimeSpan.FromMinutes(15));
        return await StagePrebuiltFrontendAsync(resources,root,new QuietProgress(),marker.Token);
    }
#endif

    internal static string Workspaces => Path.Combine(Home, "Workspaces");
    private static string Selection => Path.Combine(Home, "active-workspace.txt");

    internal static bool IsManagedWorkspace(string root)
    {
        try
        {
            string full = Path.GetFullPath(root);
            if (!string.Equals(Path.GetDirectoryName(full), Workspaces, StringComparison.OrdinalIgnoreCase) ||
                !Directory.Exists(full)) return false;
            for (DirectoryInfo? d = new(full); d is not null; d = d.Parent)
                if ((d.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            string marker = File.ReadAllText(Path.Combine(full, ".managed-workspace"));
            return ValidHash(marker) && Path.GetFileName(full).Equals(marker[..24], StringComparison.OrdinalIgnoreCase) &&
                File.Exists(Path.Combine(full, ".env.native")) &&
                File.Exists(Path.Combine(full, "scripts", "managed_databases.py")) &&
                File.Exists(Path.Combine(full, "scripts", "start_desktop_native.py"));
        }
        catch { return false; }
    }

    internal static (string? Root, bool CurrentReleaseDecision) LastSelection()
    {
        try
        {
            if (!File.Exists(Selection) || new FileInfo(Selection).Length > 1024) return (null, false);
            var lines = File.ReadAllLines(Selection);
            if (lines.Length != 2 || !ValidHash(lines[0]) || lines[1].Length != 24 || !lines[1].All(Uri.IsHexDigit)) return (null, false);
            string selected = Path.Combine(Workspaces, lines[1]);
            return IsManagedWorkspace(selected) ? (selected, lines[0] == WorkspaceInitializer.BundleHash) : (null, false);
        }
        catch { return (null, false); }
    }

    internal static string[] ExistingWorkspaces()
    {
        if (!Directory.Exists(Workspaces)) return [];
        return Directory.EnumerateDirectories(Workspaces, "*", SearchOption.TopDirectoryOnly)
            .Where(IsManagedWorkspace).OrderByDescending(Directory.GetLastWriteTimeUtc).ToArray();
    }

    internal static void SaveSelection(string root)
    {
        if (!IsManagedWorkspace(root)) throw new InvalidOperationException("Invalid managed workspace selection.");
        PrivateDirectory(Home);
        string tmp = Selection + "-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp, WorkspaceInitializer.BundleHash + "\n" + Path.GetFileName(root) + "\n");
        File.Move(tmp, Selection, overwrite:true);
    }

    internal static string PrepareWorkspace(string destination, CancellationToken token)
    {
        destination = Path.GetFullPath(destination);
        // An explicitly selected previous managed workspace keeps its own engine and data.
        if (!string.Equals(destination, WorkspaceInitializer.Destination, StringComparison.OrdinalIgnoreCase))
        {
            if (!IsManagedWorkspace(destination) || File.ReadAllText(Path.Combine(destination, ".env.native")).Contains("YOUR_LOCAL_PASSWORD", StringComparison.Ordinal))
                throw new InvalidOperationException("Previous managed workspace is incomplete. Existing evidence remains preserved.");
            return destination;
        }
        PrivateDirectory(Path.GetDirectoryName(destination)!);
        if (!Directory.Exists(destination))
            WorkspaceInitializer.Initialize(token);
        if ((File.GetAttributes(destination) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Managed workspace is redirected.");
        InitializeManagedConfig(destination, WorkspaceInitializer.BundleHash);
        return destination;
    }

    private static bool ExistingPrivateState(string root) =>
        new[] { ".env", "private-databases", "runtime/evidence", "runtime/legacy.db", "runtime-data" }
        .Select(relative => Path.Combine(root, relative)).Any(path => File.Exists(path) || Directory.Exists(path));

    private static string ReadPrivateText(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists || info.Length > 65536 || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Managed configuration is missing or redirected. Existing data was not changed.");
        return File.ReadAllText(path);
    }

    private static void PublishPrivateText(string target, string contents, string? expectedPlaceholder = null)
    {
        // Complete, flushed same-directory file first. New markers never replace
        // an existing file. The only permitted replacement is our exact copied
        // placeholder, and only while initialization is still unused.
        string staged = target + ".initializing-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var file = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                byte[] bytes = System.Text.Encoding.UTF8.GetBytes(contents);
                file.Write(bytes, 0, bytes.Length);
                file.Flush(flushToDisk: true);
            }
            if (expectedPlaceholder is not null && ReadPrivateText(target) != expectedPlaceholder)
                throw new InvalidOperationException("Managed placeholder changed during setup. Existing configuration was preserved.");
            File.Move(staged, target, overwrite: expectedPlaceholder is not null);
        }
        finally { if (File.Exists(staged)) File.Delete(staged); }
    }

    // A newly prepared workspace has exactly the packaged placeholder. A
    // committed marker with that same unused placeholder is the only safe
    // interrupted initialization to resume. Preserve all other states.
    private static void InitializeManagedConfig(string destination, string revision)
    {
        if (!ValidHash(revision)) throw new InvalidDataException("Invalid managed workspace revision.");
        string marker = Path.Combine(destination, ".managed-workspace");
        string cfg = Path.Combine(destination, ".env.native");
        string current = ReadPrivateText(cfg);
        bool hasPlaceholder = current.Contains("YOUR_LOCAL_PASSWORD", StringComparison.Ordinal);
        if (!File.Exists(marker))
        {
            if (!hasPlaceholder || current != ReadPrivateText(Path.Combine(destination, ".env.native.example")) || ExistingPrivateState(destination))
                throw new InvalidOperationException("Unrecognized existing workspace configuration or data. Refusing to replace its data.");
            // Atomically publish a complete marker before provisioning the
            // verified placeholder. If interrupted, keep the marker and retry.
            PublishPrivateText(marker, revision);
        }
        if (!string.Equals(ReadPrivateText(marker), revision, StringComparison.Ordinal))
            throw new InvalidOperationException("Workspace revision is not the installed package. Existing evidence remains untouched.");
        if (!hasPlaceholder) return; // retain already generated or operator-modified private configuration
        if (current != ReadPrivateText(Path.Combine(destination, ".env.native.example")) || ExistingPrivateState(destination))
            throw new InvalidOperationException("Managed configuration is incomplete but data or edits exist. Recover the original credentials; existing data was preserved.");
        string password() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        string contents = "NF_NATIVE_MYSQL_URL=mysql://netfusion2local:" + password() + "@127.0.0.1:33307/netfusion2_frontend\n"
            + "NF_NATIVE_POSTGRES_URL=postgresql://netfusion2local:" + password() + "@127.0.0.1:35433/netfusion2_backend?schema=public\n"
            + "TSHARK_PATH=" + Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Wireshark", "tshark.exe") + "\nNMAP_COMMAND=\n";
        // Do not remove or rewrite the committed marker on retry. Credentials
        // are published only over the exact original unused placeholder.
        if (ExistingPrivateState(destination))
            throw new InvalidOperationException("Existing private data prevents fresh credential generation.");
        PublishPrivateText(cfg, contents, current);
    }

    private static bool SelfTestManagedConfig()
    {
        string root = Path.Combine(Path.GetTempPath(), "netfusion-managed-config-test-" + Guid.NewGuid().ToString("N"));
        PrivateDirectory(root);
        const string placeholder = "NF_NATIVE_MYSQL_URL=mysql://fixture:YOUR_LOCAL_PASSWORD@127.0.0.1:33307/netfusion2_frontend\n" +
            "NF_NATIVE_POSTGRES_URL=postgresql://fixture:YOUR_LOCAL_PASSWORD@127.0.0.1:35433/netfusion2_backend?schema=public\n";
        string revision = new('a', 64);
        string fixture(string name)
        {
            string dir = Path.Combine(root, name);
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, ".env.native.example"), placeholder);
            File.WriteAllText(Path.Combine(dir, ".env.native"), placeholder);
            return dir;
        }
        bool refuses(string dir)
        {
            try { InitializeManagedConfig(dir, revision); return false; }
            catch (InvalidOperationException) { return true; }
        }
        try
        {
            string clean = fixture("clean");
            string marker = Path.Combine(clean, ".managed-workspace"), cfg = Path.Combine(clean, ".env.native");
            InitializeManagedConfig(clean, revision);
            if (File.ReadAllText(marker) != revision || File.ReadAllText(cfg).Contains("YOUR_LOCAL_PASSWORD")) return false;
            string original = File.ReadAllText(cfg);
            InitializeManagedConfig(clean, revision);
            if (File.ReadAllText(cfg) != original) return false;
            try { PublishPrivateText(marker, new string('b',64)); return false; }
            catch (IOException) { if (File.ReadAllText(marker) != revision) return false; }

            string retry = fixture("marker only");
            string retryMarker = Path.Combine(retry,".managed-workspace");
            PublishPrivateText(retryMarker, revision);
            InitializeManagedConfig(retry, revision);
            if (File.ReadAllText(retryMarker) != revision || File.ReadAllText(Path.Combine(retry,".env.native")).Contains("YOUR_LOCAL_PASSWORD")) return false;

            string partial = fixture("partial marker");
            File.WriteAllText(Path.Combine(partial,".managed-workspace"), "incomplete");
            if (!refuses(partial) || File.ReadAllText(Path.Combine(partial,".managed-workspace")) != "incomplete" ||
                File.ReadAllText(Path.Combine(partial,".env.native")) != placeholder) return false;

            string data = fixture("retained data");
            PublishPrivateText(Path.Combine(data,".managed-workspace"), revision);
            Directory.CreateDirectory(Path.Combine(data,"private-databases"));
            string sentinel = Path.Combine(data,"private-databases","synthetic.fixture");
            File.WriteAllText(sentinel,"preserve fictional evidence");
            if (!refuses(data) || File.ReadAllText(sentinel) != "preserve fictional evidence" ||
                File.ReadAllText(Path.Combine(data,".env.native")) != placeholder) return false;

            string edited = fixture("partly edited placeholder");
            File.WriteAllText(Path.Combine(edited,".env.native"), placeholder + "# edited\n");
            if (!refuses(edited) || File.Exists(Path.Combine(edited,".managed-workspace")) ||
                File.ReadAllText(Path.Combine(edited,".env.native")) != placeholder + "# edited\n") return false;
            return !Directory.EnumerateFiles(root,"*.initializing-*",SearchOption.AllDirectories).Any();
        }
        finally { Directory.Delete(root, true); }
    }

}
