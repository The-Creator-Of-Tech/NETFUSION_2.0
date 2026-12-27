// Native startup supervises only processes created by this application's Job.
// It never starts/stops the external MySQL or PostgreSQL services.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace NetFusion.Desktop;

public enum StartupProfile { LiveCapture, OfflineInvestigation }

// A new proof instance belongs to each child process. A delayed marker from a
// previous startup can never authorize a newer workspace. Only exact bounded
// wrapper stdout markers reach this type.
internal sealed class StartupProfileProof(StartupProfile profile)
{
    internal bool Offline => profile == StartupProfile.OfflineInvestigation;
    internal volatile bool ProfileAcknowledged, TsharkVerified, TsharkFailed, NpcapFailed, ProfileMismatch;
    private bool nativeStarting;
    internal bool CanOpen => !ProfileMismatch && !TsharkFailed && !NpcapFailed &&
        (!Offline || (ProfileAcknowledged && TsharkVerified));
    internal void Observe(string marker)
    {
        switch (marker)
        {
            case "NF_DESKTOP:PROFILE_OFFLINE":
                if (!Offline || nativeStarting) ProfileMismatch = true;
                else ProfileAcknowledged = true;
                break;
            case "NF_DESKTOP:TSHARK_OK":
                if (Offline && nativeStarting) ProfileMismatch = true;
                else TsharkVerified = true;
                break;
            case "NF_DESKTOP:TSHARK_REQUIRED": TsharkFailed = true; break;
            case "NF_DESKTOP:NPCAP_OK":
                if (Offline) ProfileMismatch = true;
                break;
            case "NF_DESKTOP:NPCAP_REQUIRED":
                if (Offline) ProfileMismatch = true;
                else NpcapFailed = true;
                break;
            case "NF_DESKTOP:RUN_NATIVE":
            case "NF_DESKTOP:MANAGED_DB":
                if (Offline && !CanOpen) ProfileMismatch = true;
                nativeStarting = true;
                break;
        }
    }
}

public sealed class Lifecycle : IAsyncDisposable
{
    public static readonly Uri Origin = new("http://localhost:3000");
    private static readonly int[] Ports = [3000, 4000, 8000];
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly object stateLock = new();
    private CancellationTokenSource? activeStart, monitorCancellation;
    private bool stopRequested;
    private Process? process;
    private JobHandle? job;
    private Task? outputDrain, errorDrain;
    private volatile bool ownsProcess, isRunning;
    private volatile StartupProfileProof? startupProof;
    private string? projectRoot;
    private volatile string startupPhase = "checking prerequisites";

    public event Action<string>? StatusChanged;
    public event Action? SessionLost;
    public bool OwnsProcess => ownsProcess;
    public bool IsRunning { get { try { return isRunning && process is { HasExited: false }; } catch { return false; } } }
    public string? ProjectRoot => projectRoot;

    private void Status(string value)
    {
        try { StatusChanged?.Invoke(value); } catch { /* UI observer is not the lifecycle owner. */ }
    }

    public async Task StartAsync(string root, CancellationToken token, StartupProfile profile = StartupProfile.LiveCapture)
    {
        if (!Enum.IsDefined(profile)) throw new InvalidOperationException("Unknown startup profile.");
        await gate.WaitAsync(token).ConfigureAwait(false);
        if (ownsProcess || isRunning)
        {
            gate.Release();
            throw new InvalidOperationException("A desktop-owned session is already active. Stop it first.");
        }
        CancellationTokenSource? linked = null;
        try
        {
            linked = CancellationTokenSource.CreateLinkedTokenSource(token);
            lock (stateLock)
            {
                activeStart = linked;
                if (stopRequested) linked.Cancel();
            }
            linked.Token.ThrowIfCancellationRequested();
            var proof = new StartupProfileProof(profile);
            startupProof = proof;
            startupPhase = "checking prerequisites";
            root = ValidateRoot(root);
            Status("Checking trusted workspace and local prerequisites…");
            ValidateConfig(root);
            if (Listeners().Any(x => Ports.Contains(x.Port)))
                throw new InvalidOperationException("A required local port (3000, 4000 or 8000) is already in use. Stop the other application yourself, or use its existing browser session.");
            VerifyWritable(root);
            Status("Resolving the installed Python 3.12 runtime…");
            var python = await FindPythonAsync(linked.Token).ConfigureAwait(false);
            Status("Python 3.12 runtime verified; establishing private process ownership…");
            linked.Token.ThrowIfCancellationRequested();
            if (Listeners().Any(x => Ports.Contains(x.Port)))
                throw new InvalidOperationException("A required local port became occupied. No existing service was stopped.");

            job = Native.NewJob();
            var psi = new ProcessStartInfo
            {
                FileName = python,
                WorkingDirectory = root,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardInput = true,
                StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("-I");
            psi.ArgumentList.Add("-B");
            psi.ArgumentList.Add("-u");
            psi.ArgumentList.Add(Path.Combine(root, "scripts", "start_desktop_native.py"));
            process = Process.Start(psi) ?? throw new InvalidOperationException("Python could not start.");
            outputDrain = DrainAsync(process.StandardOutput, acceptMarkers: true, proof: proof);
            errorDrain = DrainAsync(process.StandardError, acceptMarkers: false, proof: proof);
            // The isolated wrapper waits on stdin until this succeeds, so no
            // native service is ever launched outside the desktop-owned Job.
            if (!Native.AssignProcessToJobObject(job, process.Handle))
            {
                try { if (!process.HasExited) process.Kill(); } catch { }
                throw new InvalidOperationException("Windows could not establish private process ownership. Startup was refused.");
            }
            ownsProcess = true;
            projectRoot = root;
            await process.StandardInput.WriteLineAsync(proof.Offline ? "START_OFFLINE" : "START").ConfigureAwait(false);
            await process.StandardInput.FlushAsync().ConfigureAwait(false);
            Status("Private startup handshake sent; waiting for decoder and native services…");
            await WaitForOwnFrontendAsync(linked.Token, proof).ConfigureAwait(false);
            lock (stateLock)
            {
                linked.Token.ThrowIfCancellationRequested();
                if (!proof.CanOpen) throw new InvalidOperationException(ProfileRefusedMessage);
                isRunning = true;
                monitorCancellation = new CancellationTokenSource();
                _ = MonitorAsync(monitorCancellation.Token);
            }
            Status(proof.Offline
                ? "Offline investigation workspace is ready. Live capture and active scans are disabled."
                : "Local NetFusion workspace is ready.");
        }
        catch
        {
            await CleanupAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            lock (stateLock)
            {
                if (activeStart == linked) activeStart = null;
                linked?.Dispose();
            }
            gate.Release();
        }
    }

    // Existing installations do not expose any authenticated, root-bound
    // frontend identity before login. A port or title alone is insufficient.
    // Fail closed, rather than displaying an unrelated local service.
    public Task ConnectExistingAsync(string root, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        return Task.FromException(new InvalidOperationException(
            "Existing stack identity cannot be proved by this build. Use its existing browser session, or stop it manually and start a dedicated native workspace. No Docker evidence is migrated."));
    }

    public async Task StopAsync()
    {
        lock (stateLock)
        {
            stopRequested = true;
            activeStart?.Cancel();
            monitorCancellation?.Cancel();
        }
        await gate.WaitAsync().ConfigureAwait(false);
        try { await CleanupAsync().ConfigureAwait(false); }
        finally
        {
            lock (stateLock) stopRequested = false;
            gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
    }

#if DESKTOP_SMOKE
    internal static async Task<bool> HostedManagedDbSmokeAsync(string python, string script, string root,
        string mysql, string pg, string phase, CancellationToken token)
    {
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" || !OperatingSystem.IsWindows() ||
            (phase != "cold" && phase != "repeat")) return false;
        // Exact production kill-on-close Job and private START handshake. No
        // database child starts before ownership. This entry is absent from
        // the released desktop build and only used by the fixed hosted fixture.
        using var smokeJob = Native.NewJob();
        var info = new ProcessStartInfo { FileName = python, WorkingDirectory = root, UseShellExecute = false,
            CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true,
            RedirectStandardError = true, StandardInputEncoding = new UTF8Encoding(false) };
        foreach (string value in new[] { "-I", "-B", script, root, phase }) info.ArgumentList.Add(value);
        info.Environment["NF_MANAGED_MYSQL"] = mysql;
        info.Environment["NF_MANAGED_POSTGRES"] = pg;
        info.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        info.Environment["NO_PROXY"] = "localhost,127.0.0.1";
        info.Environment["PATH"] = string.Join(Path.PathSeparator, new[] { mysql, pg,
            Environment.GetFolderPath(Environment.SpecialFolder.System), Environment.GetFolderPath(Environment.SpecialFolder.Windows) });
        using var child = Process.Start(info) ?? throw new InvalidOperationException("Hosted fixture process could not start.");
        if (!Native.AssignProcessToJobObject(smokeJob, child.Handle))
        {
            if (!child.HasExited) child.Kill(); // handshake was never sent
            return false;
        }
        var stdout = child.StandardOutput.BaseStream.CopyToAsync(Stream.Null, token);
        var stderr = child.StandardError.BaseStream.CopyToAsync(Stream.Null, token);
        await child.StandardInput.WriteLineAsync("START").ConfigureAwait(false);
        await child.StandardInput.FlushAsync().ConfigureAwait(false);
        child.StandardInput.Close();
        await child.WaitForExitAsync(token).ConfigureAwait(false);
        await Task.WhenAll(stdout, stderr).WaitAsync(TimeSpan.FromSeconds(5), token).ConfigureAwait(false);
        return child.ExitCode == 0;
    }
#endif

    private async Task CleanupAsync()
    {
        isRunning = false;
        lock (stateLock)
        {
            monitorCancellation?.Cancel();
            monitorCancellation?.Dispose();
            monitorCancellation = null;
        }
        var child = process;
        var owned = ownsProcess;
        if (child is not null && owned)
        {
            Status("Stopping desktop-owned services. Databases and evidence are preserved…");
            try
            {
                if (!child.HasExited)
                {
                    await child.StandardInput.WriteLineAsync("STOP").ConfigureAwait(false);
                    await child.StandardInput.FlushAsync().ConfigureAwait(false);
                }
            }
            catch (Exception) { /* Job close below is the bounded fallback. */ }
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
                await child.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (Exception) { /* Job close below still terminates descendants. */ }
        }
        // Closing this handle terminates every process in *our* Job, including
        // orphan descendants, never any pre-existing service or database.
        job?.Dispose();
        job = null;
        if (child is not null)
        {
            try
            {
                // A child not assigned to the Job was never sent START.
                if (!owned && !child.HasExited) child.Kill();
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await child.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch { }
            child.Dispose();
        }
        process = null;
        ownsProcess = false;
        projectRoot = null;
        startupProof = null;
        outputDrain = null;
        errorDrain = null;
        if (owned) Status("Desktop session stopped. Local data preserved.");
    }

    private void Phase(string value)
    {
        startupPhase = value;
        Status("NetFusion setup: " + value + "…");
    }

    private async Task DrainAsync(StreamReader reader, bool acceptMarkers, StartupProfileProof proof)
    {
        // Existing dependency tools can emit credentials in errors. Never
        // propagate or retain their text; only fixed wrapper markers are
        // accepted from stdout. Discard overlong lines so memory stays bounded.
        try
        {
            var buffer = new char[4096];
            var line = new StringBuilder(96);
            bool overflow = false;
            int count;
            while ((count = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false)) != 0)
            {
                if (!acceptMarkers) continue;
                for (int i = 0; i < count; i++)
                {
                    var c = buffer[i];
                    if (c == '\n')
                    {
                        if (!overflow)
                        {
                            string marker = line.ToString().TrimEnd('\r');
                            proof.Observe(marker);
                            if ((startupPhase == "verifying locally prepared dependencies" || startupPhase == "recording verified prepared dependencies") &&
                                marker.StartsWith("NF_DESKTOP:HASH_PROGRESS:", StringComparison.Ordinal))
                            {
                                string[] values = marker.Split(':');
                                if (values.Length == 4 &&
                                    int.TryParse(values[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int files) &&
                                    int.TryParse(values[3], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int elapsed) &&
                                    files >= 0 && elapsed >= 0)
                                    Status($"NetFusion setup: {startupPhase} ({files:N0} files, {elapsed:N0}s) …");
                            }
                            switch (marker)
                            {
                                case "NF_DESKTOP:HANDSHAKE_OK":
                                    Status("Private startup handshake acknowledged; checking installed TShark…"); break;
                                case "NF_DESKTOP:PROFILE_OFFLINE":
                                    Status(proof.ProfileMismatch ? "Startup profile mismatch; refusing workspace." :
                                        "Offline investigation profile acknowledged. Npcap is not required."); break;
                                case "NF_DESKTOP:TSHARK_OK":
                                    Status(proof.Offline ? "TShark decoder version probe passed." :
                                        "TShark version probe passed; checking required Npcap driver and interfaces…"); break;
                                case "NF_DESKTOP:NPCAP_OK":
                                    Status(proof.Offline ? "Unexpected driver marker in offline startup; refusing workspace." :
                                        "Npcap service, API and TShark interface enumeration verified. No capture started."); break;
                                case "NF_DESKTOP:NPCAP_REQUIRED":
                                    Status(proof.Offline ? "Unexpected driver requirement in offline startup; refusing workspace." :
                                        "Npcap required: driver, service, account policy or interface verification failed."); break;
                                case "NF_DESKTOP:TSHARK_REQUIRED":
                                    Status("TShark required: installed decoder missing or version probe failed."); break;
                                case "NF_DESKTOP:MANAGED_DB":
                                    Phase("preparing dedicated local databases"); break;
                                case "NF_DESKTOP:RUN_NATIVE":
                                    Phase("preparing native dependency setup"); break;
                                case "NF_DESKTOP:PHASE_MYSQL":
                                    Phase("provisioning private MySQL"); break;
                                case "NF_DESKTOP:PHASE_POSTGRES":
                                    Phase("provisioning private PostgreSQL"); break;
                                case "NF_DESKTOP:PHASE_VERIFY_DEPS":
                                    Phase("verifying locally prepared dependencies"); break;
                                case "NF_DESKTOP:PHASE_PYTHON":
                                    Phase("installing Python packages"); break;
                                case "NF_DESKTOP:PHASE_BACKEND":
                                    Phase("installing and building backend packages"); break;
                                case "NF_DESKTOP:PHASE_FRONTEND":
                                    Phase("installing and building frontend packages"); break;
                                case "NF_DESKTOP:PHASE_PREBUILT_FRONTEND":
                                    Phase("using verified bundled standalone frontend"); break;
                                case "NF_DESKTOP:PHASE_RECEIPT":
                                    Phase("recording verified prepared dependencies"); break;
                                case "NF_DESKTOP:PHASE_SCHEMAS":
                                    Phase("initializing local database schemas"); break;
                                case "NF_DESKTOP:PHASE_SERVICES":
                                    Phase("starting private application services"); break;
                            }
                        }
                        line.Clear();
                        overflow = false;
                    }
                    else if (!overflow)
                    {
                        if (line.Length < 96) line.Append(c);
                        else { line.Clear(); overflow = true; }
                    }
                }
            }
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    internal static string ValidateRoot(string root)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root))
                throw new InvalidOperationException();
            root = Path.GetFullPath(root);
            if (root.StartsWith(@"\\", StringComparison.Ordinal))
                throw new InvalidOperationException();
            var drive = new DriveInfo(Path.GetPathRoot(root) ?? "");
            if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable))
                throw new InvalidOperationException();
            if (!Directory.Exists(root)) throw new InvalidOperationException();
            foreach (var relative in new[] { "scripts/start_desktop_native.py", "scripts/start_native.py",
                "scripts/setup.py", "frontend/package.json", "backend/package.json" })
                if (!File.Exists(Path.Combine(root, relative))) throw new InvalidOperationException();
            return root;
        }
        catch (Exception)
        {
            throw new InvalidOperationException("Select a trusted local NetFusion 2.0 source folder containing the desktop startup script.");
        }
    }

    private static void VerifyWritable(string root)
    {
        try
        {
            var probe = Path.Combine(root, ".desktop-write-check-" + Guid.NewGuid().ToString("N"));
            using var file = new FileStream(probe, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch
        {
            throw new InvalidOperationException("The selected workspace is not writable. Initialize or choose a private writable workspace; existing files were not overwritten.");
        }
    }

    private static Dictionary<string, string> ReadConfig(string path)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (new FileInfo(path).Length > 65536) throw new InvalidOperationException("Configuration exceeds the supported size.");
        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('#')) continue;
            var first = line.IndexOf('=');
            if (first <= 0 || !values.TryAdd(line[..first], line[(first + 1)..]))
                throw new InvalidOperationException("Invalid or duplicate private configuration keys.");
        }
        return values;
    }

    internal static void ValidateConfig(string root)
    {
        try
        {
            var nativePath = Path.Combine(root, ".env.native");
            if (!File.Exists(nativePath))
                throw new InvalidOperationException("Configure .env.native with fresh dedicated local databases before startup.");
            var native = ReadConfig(nativePath);
            ValidateDsn(native, "NF_NATIVE_MYSQL_URL", "mysql", "netfusion2_frontend", false);
            ValidateDsn(native, "NF_NATIVE_POSTGRES_URL", "postgresql", "netfusion2_backend", true);
            var path = Path.Combine(root, ".env");
            if (File.Exists(path))
            {
                var env = ReadConfig(path);
                var required = new List<string> { "NETFUSION_PROJECT_ID", "NETFUSION_OWNER_ID", "NETFUSION_OWNER_EMAIL",
                    "NETFUSION_OWNER_PASSWORD", "NF_AUTH_SECRET", "NETFUSION_SERVICE_TOKEN" };
                if (string.Equals(root, Environment.GetEnvironmentVariable("NF_MANAGED_WORKSPACE"), StringComparison.OrdinalIgnoreCase)
                    && File.Exists(Path.Combine(root, ".managed-workspace")))
                    required.AddRange(["NF_MYSQL_ROOT_PASSWORD", "NF_POSTGRES_PASSWORD"]);
                if (required.Any(key => !env.TryGetValue(key, out var value) || string.IsNullOrWhiteSpace(value)))
                    throw new InvalidOperationException("Private .env is incomplete. Existing configuration and data are preserved. Recover the original configuration from backup; do not generate replacement credentials for existing data.");
                if (env.TryGetValue("NETFUSION_PORT", out var port) && port != "3000")
                    throw new InvalidOperationException("Desktop mode requires NETFUSION_PORT=3000. Existing private configuration was not changed.");
            }
            else if (new[] { "private-databases", "runtime/evidence", "runtime/legacy.db", "runtime-data" }
                .Select(relative => Path.Combine(root, relative)).Any(state => Directory.Exists(state) || File.Exists(state)))
                throw new InvalidOperationException("Private .env is missing but existing local data was found. Restore the original configuration from backup; no data or credentials were changed.");
        }
        catch (IOException) { throw new InvalidOperationException("The private configuration could not be read. No changes were made."); }
        catch (UnauthorizedAccessException) { throw new InvalidOperationException("The private configuration is inaccessible. No changes were made."); }
    }

    private static void ValidateDsn(Dictionary<string, string> config, string key, string scheme, string database, bool postgres)
    {
        if (!config.TryGetValue(key, out var value) ||
            !Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            uri.Scheme != scheme || (uri.Host != "localhost" && uri.Host != "127.0.0.1") ||
            uri.AbsolutePath != "/" + database || uri.Fragment != "" ||
            (!postgres && uri.Query != "") || (postgres && uri.Query != "" && uri.Query != "?schema=public") ||
            uri.Port == 0 || uri.Port > 65535 ||
            value.Contains("YOUR_LOCAL_PASSWORD", StringComparison.Ordinal))
            throw new InvalidOperationException("Use fresh, dedicated loopback MySQL and PostgreSQL databases with the documented names. No remote or privileged database connections are allowed.");
        var pair = uri.UserInfo.Split(':', 2);
        if (pair.Length != 2 || pair.Any(string.IsNullOrEmpty) ||
            new[] { "root", "postgres", "admin", "sa", "mysql" }.Contains(Uri.UnescapeDataString(pair[0]), StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("Configure dedicated, non-administrator database credentials.");
    }

    private static IEnumerable<string> FindOnPath(string name)
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (system.Length > 0 && File.Exists(Path.Combine(system, name))) yield return Path.Combine(system, name);
        foreach (var part in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            var dir = part.Trim().Trim('"');
            if (!Path.IsPathFullyQualified(dir)) continue;
            var path = Path.Combine(dir, name);
            if (File.Exists(path)) yield return path;
        }
    }

    private static async Task<string> FindPythonAsync(CancellationToken token)
    {
        var configured = Environment.GetEnvironmentVariable("pythonLocation");
        var explicitRuntime = !string.IsNullOrWhiteSpace(configured) && Path.IsPathFullyQualified(configured)
            ? new[] { Path.Combine(configured, "python.exe") } : Array.Empty<string>();
        foreach (var candidate in explicitRuntime.Concat(FindOnPath("python.exe")).Concat(FindOnPath("py.exe")).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (!File.Exists(candidate) || candidate.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
                    candidate.StartsWith(@"\\", StringComparison.Ordinal) ||
                    new DriveInfo(Path.GetPathRoot(candidate) ?? "").DriveType is not (DriveType.Fixed or DriveType.Removable))
                    continue;
                var info = new ProcessStartInfo
                {
                    FileName = candidate,
                    WorkingDirectory = AppContext.BaseDirectory,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                if (Path.GetFileName(candidate).Equals("py.exe", StringComparison.OrdinalIgnoreCase)) info.ArgumentList.Add("-3.12");
                info.ArgumentList.Add("-I");
                info.ArgumentList.Add("-B");
                info.ArgumentList.Add("-c");
                info.ArgumentList.Add("import sys; assert sys.version_info[:2] == (3,12); print(sys.executable)");
                using var child = Process.Start(info);
                if (child is null) continue;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                var output = child.StandardOutput.ReadToEndAsync(timeout.Token);
                var error = child.StandardError.ReadToEndAsync(timeout.Token);
                try { await child.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
                catch (OperationCanceledException)
                {
                    try { if (!child.HasExited) child.Kill(); } catch { }
                    token.ThrowIfCancellationRequested();
                    continue;
                }
                await error.ConfigureAwait(false);
                var found = (await output.ConfigureAwait(false)).Trim();
                if (child.ExitCode == 0 && Path.IsPathFullyQualified(found) && File.Exists(found) &&
                    Path.GetFileName(found).Equals("python.exe", StringComparison.OrdinalIgnoreCase))
                    return found;
            }
            catch (OperationCanceledException) { token.ThrowIfCancellationRequested(); }
            catch (Exception) { /* Try the next configured interpreter. */ }
        }
        throw new InvalidOperationException("Python 3.12 was not found. Install Python 3.12 from python.org and restart the application.");
    }

    private const string ProfileRefusedMessage = "The selected workspace did not prove the requested startup profile. " +
        "Use Prepare current version to open a separate supported workspace, or return to the launcher to make an explicit choice. " +
        "There was no fallback to live capture; existing data is preserved.";

    private async Task WaitForOwnFrontendAsync(CancellationToken token, StartupProfileProof proof)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        // The initial managed dependency builds may take longer on modest
        // machines. Keep a bounded deadline and keep startup cancellable.
        bool managed = !string.IsNullOrEmpty(projectRoot) &&
            string.Equals(Path.GetFullPath(projectRoot), Environment.GetEnvironmentVariable("NF_MANAGED_WORKSPACE"), StringComparison.OrdinalIgnoreCase);
        timeout.CancelAfter(TimeSpan.FromMinutes(managed ? 45 : 20));
        using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(2) };
        try
        {
            int lastMask = -1;
            bool loginFailureReported = false;
            Stopwatch? profileMarkerDeadline = null;
            while (true)
            {
                timeout.Token.ThrowIfCancellationRequested();
                if (proof.ProfileMismatch) throw new InvalidOperationException(ProfileRefusedMessage);
                if (process is null || process.HasExited)
                {
                    // A short bounded drain ensures the fixed failure marker is
                    // visible before reporting an exited wrapper.
                    if (outputDrain is not null)
                    {
                        try { await outputDrain.WaitAsync(TimeSpan.FromSeconds(1), timeout.Token).ConfigureAwait(false); }
                        catch (TimeoutException) { }
                    }
                    if (proof.ProfileMismatch) throw new InvalidOperationException(ProfileRefusedMessage);
                    if (proof.NpcapFailed)
                        throw new InvalidOperationException("Npcap 1.90+ is required on Windows. Install or review the official licensed driver at npcap.com; its running service, API and a native TShark interface must be available to the current account. NetFusion does not elevate, change driver policy or start capture.");
                    if (proof.TsharkFailed)
                        throw new InvalidOperationException("TShark is required for offline evidence decoding. Install a supported patched stable decoder (4.6.11+ in the 4.6 series, or 5.0.1+ in the 5.0 series) from wireshark.org and configure TSHARK_PATH in .env.native.");
                    if (proof.Offline && !proof.CanOpen)
                        throw new InvalidOperationException(ProfileRefusedMessage);
                    throw new InvalidOperationException("Native startup stopped while " + startupPhase +
                        ". If setup was interrupted or the laptop slept, click Start NetFusion to retry. Keep the device awake and online for first-time packages. Existing local data is preserved. Review any available workspace runtime logs.");
                }
                var current = Listeners().Where(x => Ports.Contains(x.Port)).ToArray();
                if (current.Any(x => !x.LoopbackV4 || !Native.Owns(job!, x.Pid)))
                    throw new InvalidOperationException("A required port is listening outside this desktop process group. Startup refused; unrelated services were not stopped.");
                int mask = 0;
                for (int i = 0; i < Ports.Length; i++)
                    if (current.Any(x => x.Port == Ports[i])) mask |= 1 << i;
                if (mask != lastMask)
                {
                    lastMask = mask;
                    // Fixed port labels only; never log paths, credentials, PIDs
                    // or arbitrary child output. Helps distinguish missing listener
                    // from a failed HTTP probe without extending the test deadline.
                    Status("Desktop-owned listeners ready: " +
                        ((mask & 1) != 0 ? "frontend " : "") +
                        ((mask & 2) != 0 ? "gateway " : "") +
                        ((mask & 4) != 0 ? "collector" : "") +
                        (mask == 0 ? "none yet" : ""));
                }
                if (mask == 7 && !proof.CanOpen)
                {
                    // The profile and decoder markers must arrive before any
                    // services are exposed. Allow only a short drain grace
                    // period, never attach to an unacknowledged legacy stack.
                    profileMarkerDeadline ??= Stopwatch.StartNew();
                    if (profileMarkerDeadline.Elapsed >= TimeSpan.FromSeconds(3))
                        throw new InvalidOperationException(ProfileRefusedMessage);
                }
                else if (mask == 7)
                {
                    try
                    {
                        using var request = new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:3000/login");
                        request.Headers.Host = "localhost:3000";
                        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
                        if (response.StatusCode == HttpStatusCode.OK && proof.CanOpen && VerifyOwnedListeners())
                            return;
                        if (!loginFailureReported)
                        {
                            loginFailureReported = true;
                            Status("Owned listeners ready, but the frontend login probe did not confirm readiness.");
                        }
                    }
                    catch (HttpRequestException)
                    {
                        if (!loginFailureReported)
                        {
                            loginFailureReported = true;
                            Status("Owned listeners ready, but the frontend login probe could not connect.");
                        }
                    }
                    catch (OperationCanceledException) when (!timeout.IsCancellationRequested)
                    {
                        if (!loginFailureReported)
                        {
                            loginFailureReported = true;
                            Status("Owned listeners ready, but the frontend login probe timed out.");
                        }
                    }
                }
                await Task.Delay(500, timeout.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new InvalidOperationException("Native startup timed out while " + startupPhase + ". Desktop-owned services will stop; local data is preserved. Click Start NetFusion to retry while the laptop is awake.");
        }
    }

    private bool VerifyOwnedListeners()
    {
        try
        {
            var currentJob = job;
            if (currentJob is null || currentJob.IsClosed || process is not { HasExited: false }) return false;
            var current = Listeners().Where(x => Ports.Contains(x.Port)).ToArray();
            return current.All(x => x.LoopbackV4 && Native.Owns(currentJob, x.Pid)) &&
                Ports.All(p => current.Any(x => x.Port == p));
        }
        catch { return false; }
    }

    public bool HasTrustedFrontend() => IsRunning && startupProof is { CanOpen: true } && VerifyOwnedListeners();

    private async Task MonitorAsync(CancellationToken token)
    {
        try
        {
            while (true)
            {
                await Task.Delay(500, token).ConfigureAwait(false);
                if (HasTrustedFrontend()) continue;
                token.ThrowIfCancellationRequested();
                isRunning = false;
                try { SessionLost?.Invoke(); } catch { }
                Status("Local service identity or availability was lost. Desktop session is closing.");
                await StopAsync().ConfigureAwait(false);
                return;
            }
        }
        catch (OperationCanceledException) { }
    }

    private readonly record struct Listener(int Port, uint Pid, bool LoopbackV4);

    private static List<Listener> Listeners()
    {
        var result = new List<Listener>();
        foreach (var af in new[] { 2, 23 }) // AF_INET / AF_INET6
        {
            int size = 0;
            uint rv = Native.GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 3, 0);
            if (rv != 122 || size < 4 || size > 16 * 1024 * 1024)
                throw new InvalidOperationException("Windows listener ownership could not be verified.");
            bool complete = false;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (size < 4 || size > 16 * 1024 * 1024) break;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    rv = Native.GetExtendedTcpTable(buffer, ref size, false, af, 3, 0);
                    if (rv == 122) continue;
                    if (rv != 0) break;
                    int count = Marshal.ReadInt32(buffer);
                    int stride = af == 2 ? 24 : 56;
                    if (count < 0 || count > (size - 4) / stride) break;
                    for (int i = 0; i < count; i++)
                    {
                        int offset = 4 + i * stride;
                        int portRaw = Marshal.ReadInt32(buffer, offset + (af == 2 ? 8 : 20));
                        int port = ((portRaw & 255) << 8) | ((portRaw >> 8) & 255);
                        uint pid = unchecked((uint)Marshal.ReadInt32(buffer, offset + (af == 2 ? 20 : 52)));
                        bool loopback = af == 2 && Marshal.ReadInt32(buffer, offset + 4) == 0x0100007f;
                        result.Add(new Listener(port, pid, loopback));
                    }
                    complete = true;
                    break;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            if (!complete) throw new InvalidOperationException("Windows listener ownership could not be verified.");
        }
        return result;
    }

    private sealed class JobHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public JobHandle() : base(true) { }
        protected override bool ReleaseHandle() => Native.CloseHandle(handle);
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
            public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ExtendedLimits
        {
            public BasicLimits BasicLimitInformation;
            public IoCounters IoInfo;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }
        [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern JobHandle CreateJobObject(IntPtr attributes, string? name);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(JobHandle job, int klass, IntPtr info, uint length);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AssignProcessToJobObject(JobHandle job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessInJob(SafeProcessHandle process, JobHandle job, [MarshalAs(UnmanagedType.Bool)] out bool result);
        [DllImport("iphlpapi.dll", SetLastError = false)]
        public static extern uint GetExtendedTcpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order,
            int family, int tableClass, uint reserved);

        public static JobHandle NewJob()
        {
            var job = CreateJobObject(IntPtr.Zero, null);
            if (job.IsInvalid) { job.Dispose(); throw new InvalidOperationException("Windows Job creation failed."); }
            var info = new ExtendedLimits();
            info.BasicLimitInformation.LimitFlags = 0x00002000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            int size = Marshal.SizeOf<ExtendedLimits>();
            var ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(info, ptr, false);
                if (!SetInformationJobObject(job, 9, ptr, (uint)size))
                    throw new InvalidOperationException("Windows Job cleanup policy could not be established.");
                return job;
            }
            catch { job.Dispose(); throw; }
            finally { Marshal.FreeHGlobal(ptr); }
        }

        public static bool Owns(JobHandle job, uint pid)
        {
            if (pid == 0) return false;
            using var p = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            return !p.IsInvalid && IsProcessInJob(p, job, out var result) && result;
        }
    }
}
