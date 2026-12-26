using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace NetFusion.Desktop;

/// <summary>Per-user app-owned runtime provisioning; never alters the machine PATH or installs database services.</summary>
internal static class ManagedSetup
{
    private sealed record Package(string Key, string Name, string Url, string Sha256, string RelativeExecutable, bool Tar = false);
    private static readonly Package[] Packages = [
        new("node-24.22.3", "Node.js 24", "https://nodejs.org/dist/v24.22.3/node-v24.22.3-win-x64.zip", "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f", @"node-v24.22.3-win-x64\node.exe"),
        new("python-3.12.16", "Python 3.12.16 (Astral portable CPython)", "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.12.16%2B20261215-x86_64-pc-windows-msvc-install_only.tar.gz", "b5bd28026facbca690b9bd546d98e638a1fa9351298de0896f0d31073c4e7a81", @"python\python.exe", true),
        new("mysql-8.4.9", "MySQL Community Server 8.4", "https://cdn.mysql.com/archives/mysql-8.4/mysql-8.4.9-winx64.zip", "5795ba250e89290f7507ed3bcc6a655be373616abb58b877acdea71e1b8f4e8c", @"mysql-8.4.9-winx64\bin\mysqld.exe"),
        new("postgres-17.12", "PostgreSQL 17.12 (EDB)", "https://get.enterprisedb.com/postgresql/postgresql-17.12-4-windows-x64-binaries.zip", "a8cc32b7b87f849fe02f53a07a08f5f3fea1941bd607d347f1454e0502806a08", @"pgsql\bin\postgres.exe")
    ];
    internal static string Home => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFusion2", "Managed");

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

    private static void Extract(string archive, string stage, bool tar, CancellationToken ct)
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
            if (directory) { if (bytes != 0) throw new InvalidDataException("Invalid directory record."); Directory.CreateDirectory(path); return; }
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
        if (tar)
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
            string target = Path.Combine(runtimes, p.Key + "-" + p.Sha256[..12]);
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
            !File.Exists(Path.Combine(target, p.RelativeExecutable))) return false;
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
            await Task.Run(() => Extract(archive, stage, p.Tar, token), token);
            if (!File.Exists(Path.Combine(stage, p.RelativeExecutable)))
                throw new InvalidDataException("Runtime archive is incomplete.");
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
            return SelfTestRuntimeRepair() && !ApprovedRedirect(new Uri("http://nodejs.org/file")) &&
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
        string marker = Path.Combine(destination, ".managed-workspace");
        string revision = WorkspaceInitializer.BundleHash;
        string cfg = Path.Combine(destination, ".env.native");
        if (!File.Exists(marker))
        {
            if (!File.ReadAllText(cfg).Contains("YOUR_LOCAL_PASSWORD", StringComparison.Ordinal))
                throw new InvalidOperationException("Unrecognized existing workspace configuration. Refusing to replace its data.");
            string password() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            string contents = "NF_NATIVE_MYSQL_URL=mysql://netfusion2local:" + password() + "@127.0.0.1:33307/netfusion2_frontend\n"
                + "NF_NATIVE_POSTGRES_URL=postgresql://netfusion2local:" + password() + "@127.0.0.1:35433/netfusion2_backend?schema=public\n"
                + "TSHARK_PATH=" + Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Wireshark", "tshark.exe") + "\nNMAP_COMMAND=\n";
            // Write a marker first; a crash here leaves a retryable placeholder configuration.
            File.WriteAllText(marker, revision);
            string temp = cfg + "." + Guid.NewGuid().ToString("N") + ".partial";
            File.WriteAllText(temp, contents);
            File.Move(temp, cfg, overwrite:true);
        }
        if (!string.Equals(File.ReadAllText(marker), revision, StringComparison.Ordinal))
            throw new InvalidOperationException("Workspace revision is not the installed package. Existing evidence remains untouched.");
        if (File.ReadAllText(cfg).Contains("YOUR_LOCAL_PASSWORD", StringComparison.Ordinal))
        {
            // No database can have been created against a placeholder. Resume the interrupted configuration write.
            File.Delete(marker);
            return PrepareWorkspace(destination, token);
        }
        return destination;
    }
}
