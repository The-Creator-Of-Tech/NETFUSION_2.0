using System.IO.Compression;
using System.Security.Cryptography;

namespace NetFusion.Desktop;

internal static class WorkspaceInitializer
{
    internal static string Destination => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFusion2", "Managed", "Workspaces", BundleHash[..24]);
    internal static string BundleHash
    {
        get
        {
            string value = File.ReadAllText(Manifest).Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[0];
            if (value.Length != 64 || !value.All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid bundled workspace checksum.");
            return value.ToLowerInvariant();
        }
    }
    private static string Archive => Path.Combine(AppContext.BaseDirectory, "resources", "NetFusion-2.0-Workspace.zip");
    private static string Manifest => Path.Combine(AppContext.BaseDirectory, "resources", "Workspace-SHA256.txt");
    internal static bool Available => File.Exists(Archive) && File.Exists(Manifest);
    private const int MaxEntries = 30000;
    private const long MaxTotal = 512L * 1024 * 1024;
    private const long MaxEntry = 128L * 1024 * 1024;

    private static string[] ValidParts(string path)
    {
        const string prefix = "NetFusion-2.0/";
        if (!path.StartsWith(prefix, StringComparison.Ordinal) || path.Contains('\\') || path.Contains(':'))
            throw new InvalidDataException("Workspace archive path refused.");
        string relative = path[prefix.Length..].TrimEnd('/');
        if (relative.Length == 0) return [];
        string[] parts = relative.Split('/');
        if (parts.Any(s => s.Length == 0 || s == "." || s == ".." || s.EndsWith('.') || s.EndsWith(' ')
            || s.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0
            || s.Any(c => c < ' ')
            || IsDeviceName(s)))
            throw new InvalidDataException("Workspace archive path refused.");
        // Local generated settings, state and dependency trees may not be
        // delivered inside the clean workspace bundle.
        if (parts.Any(s => s.Equals(".git", StringComparison.OrdinalIgnoreCase)
            || s.Equals("node_modules", StringComparison.OrdinalIgnoreCase)
            || s.Equals(".env", StringComparison.OrdinalIgnoreCase)
            || s.Equals(".env.native", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Workspace archive contains disallowed local state.");
        return parts;
    }

    private static bool IsDeviceName(string part)
    {
        string basename = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        return basename is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || (basename.Length == 4 && (basename.StartsWith("COM") || basename.StartsWith("LPT"))
                && (char.IsAsciiDigit(basename[3]) || basename[3] is '¹' or '²' or '³'));
    }

    internal static string Initialize(CancellationToken token)
        => InitializeFromArchive(Archive, Manifest, Destination, token);

    // The independent harness calls this same extractor over disposable
    // fixtures. The release program only supplies the fixed package paths and
    // app-owned local data destination above.
    internal static string InitializeFromArchive(string archive, string manifest, string destination, CancellationToken token)
    {
        if (!Path.IsPathFullyQualified(destination) || !File.Exists(archive) || !File.Exists(manifest))
            throw new InvalidOperationException("Clean workspace archive or destination is invalid.");
        destination = Path.GetFullPath(destination);
        string appData = Path.GetDirectoryName(destination)!;
        Directory.CreateDirectory(appData);
        if ((File.GetAttributes(appData) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Workspace parent must not be a reparse point.");
        if (Directory.Exists(destination) || File.Exists(destination))
            throw new InvalidOperationException("A workspace already exists. Select it or choose another extracted workspace. No files were overwritten.");
        string staging = Path.Combine(appData, ".workspace-stage-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        bool moved = false;
        try
        {
            using var source = new FileStream(archive, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (source.Length > MaxTotal) throw new InvalidDataException("Workspace archive exceeds size limit.");
            var manifestInfo = new FileInfo(manifest);
            if (manifestInfo.Length is < 64 or > 1024) throw new InvalidDataException("Invalid workspace checksum manifest.");
            string expected = File.ReadAllText(manifest).Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[0];
            if (expected.Length != 64 || !expected.All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid workspace checksum manifest.");
            string actual = Convert.ToHexString(SHA256.HashData(source));
            if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Workspace archive checksum does not match.");
            source.Position = 0;
            using var zip = new ZipArchive(source, ZipArchiveMode.Read);
            if (zip.Entries.Count == 0 || zip.Entries.Count > MaxEntries)
                throw new InvalidDataException("Workspace archive entry limit exceeded.");
            long total = 0;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string safePrefix = Path.GetFullPath(staging) + Path.DirectorySeparatorChar;
            foreach (var entry in zip.Entries)
            {
                token.ThrowIfCancellationRequested();
                string[] parts = ValidParts(entry.FullName);
                int unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
                if (unixMode != 0 && unixMode != 0x8000 && unixMode != 0x4000
                    || (entry.ExternalAttributes & (int)FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Workspace archive links or special entries refused.");
                if (parts.Length == 0)
                {
                    if (!entry.FullName.EndsWith('/') || entry.Length != 0)
                        throw new InvalidDataException("Workspace archive root is invalid.");
                    continue;
                }
                string output = Path.GetFullPath(Path.Combine(staging, Path.Combine(parts)));
                if (!output.StartsWith(safePrefix, StringComparison.OrdinalIgnoreCase) || !seen.Add(output))
                    throw new InvalidDataException("Workspace archive path collision refused.");
                if (entry.FullName.EndsWith('/'))
                {
                    if (entry.Length != 0) throw new InvalidDataException("Invalid archive directory.");
                    Directory.CreateDirectory(output);
                    continue;
                }
                if (entry.Length < 0 || entry.Length > MaxEntry || entry.Length > MaxTotal - total)
                    throw new InvalidDataException("Workspace archive extraction limit exceeded.");
                total += entry.Length;
                Directory.CreateDirectory(Path.GetDirectoryName(output)!);
                using var input = entry.Open();
                using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var buffer = new byte[64 * 1024];
                long count = 0;
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    int n = input.Read(buffer);
                    if (n == 0) break;
                    count += n;
                    if (count > entry.Length) throw new InvalidDataException("Workspace archive record grew beyond announced size.");
                    file.Write(buffer, 0, n);
                }
                if (count != entry.Length) throw new InvalidDataException("Workspace archive record size mismatch.");
            }
            if (!File.Exists(Path.Combine(staging, "scripts", "start_desktop_native.py"))
                || !File.Exists(Path.Combine(staging, "frontend", "package-lock.json"))
                || !File.Exists(Path.Combine(staging, "backend", "requirements.lock.txt"))
                || !File.Exists(Path.Combine(staging, ".env.native.example")))
                throw new InvalidDataException("Workspace archive is incomplete.");
            // Copy only the bundled placeholder example, never data or an
            // existing configuration. The user must fill their dedicated DSNs.
            File.Copy(Path.Combine(staging, ".env.native.example"), Path.Combine(staging, ".env.native"), false);
            token.ThrowIfCancellationRequested();
            Directory.Move(staging, destination); // Same parent, no replace.
            moved = true;
            return destination;
        }
        finally
        {
            // This path is freshly created by this invocation; never delete
            // existing workspace or any user-selected directory.
            if (!moved && Directory.Exists(staging)) Directory.Delete(staging, recursive: true);
        }
    }

    internal static bool SelfTest()
    {
        string[] bad = ["../oops", "NetFusion-2.0/../../oops", "NetFusion-2.0/a/../b",
            "NetFusion-2.0/C:/bad", "NetFusion-2.0/dir\\bad", "NetFusion-2.0/.git/x",
            "NetFusion-2.0/a/.env", "NetFusion-2.0/NUL.txt", "NetFusion-2.0/a. ", "NetFusion-2.0//x"];
        try
        {
            if (!ValidParts("NetFusion-2.0/scripts/start_desktop_native.py").SequenceEqual(["scripts", "start_desktop_native.py"])) return false;
            foreach (string path in bad)
            {
                try { ValidParts(path); return false; }
                catch (InvalidDataException) { }
            }
            return true;
        }
        catch { return false; }
    }
}
