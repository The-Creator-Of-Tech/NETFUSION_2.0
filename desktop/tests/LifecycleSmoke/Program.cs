using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using NetFusion.Desktop;

internal static class Program
{
    private static readonly int[] Ports = [3000, 4000, 8000];
    private const string TestNative =
        "NF_NATIVE_MYSQL_URL=mysql://fixture_user:fictional@127.0.0.1:3306/netfusion2_frontend\n" +
        "NF_NATIVE_POSTGRES_URL=postgresql://fixture_user:fictional@127.0.0.1:5432/netfusion2_backend?schema=public\n";

    private static void Check(bool value, string reason)
    {
        if (!value) throw new InvalidOperationException(reason);
    }

    private static void TestProfileMarkers()
    {
        var offline = new StartupProfileProof(StartupProfile.OfflineInvestigation);
        Check(!offline.CanOpen, "Offline startup accepted missing profile/decoder proof.");
        offline.Observe("NF_DESKTOP:PROFILE_OFFLINE");
        Check(!offline.CanOpen, "Offline startup accepted a missing decoder proof.");
        offline.Observe("NF_DESKTOP:TSHARK_OK");
        offline.Observe("NF_DESKTOP:RUN_NATIVE");
        Check(offline.CanOpen, "Offline profile and decoder proof refused.");
        offline.Observe("NF_DESKTOP:NPCAP_OK");
        Check(!offline.CanOpen && offline.ProfileMismatch, "Offline accepted an unexpected Npcap marker.");
        var missing = new StartupProfileProof(StartupProfile.OfflineInvestigation);
        missing.Observe("NF_DESKTOP:TSHARK_OK");
        missing.Observe("NF_DESKTOP:RUN_NATIVE");
        missing.Observe("NF_DESKTOP:PROFILE_OFFLINE");
        Check(!missing.CanOpen, "Late profile marker authorized a started workspace.");
        var failed = new StartupProfileProof(StartupProfile.OfflineInvestigation);
        failed.Observe("NF_DESKTOP:PROFILE_OFFLINE");
        failed.Observe("NF_DESKTOP:TSHARK_REQUIRED");
        Check(!failed.CanOpen, "Decoder failure authorized an offline workspace.");
        var live = new StartupProfileProof(StartupProfile.LiveCapture);
        Check(live.CanOpen, "Legacy live fixture marker behavior changed.");
        live.Observe("NF_DESKTOP:PROFILE_OFFLINE");
        Check(!live.CanOpen, "Live startup accepted an offline profile marker.");
        var refused = new StartupProfileProof(StartupProfile.LiveCapture);
        refused.Observe("NF_DESKTOP:NPCAP_REQUIRED");
        Check(!refused.CanOpen, "Live driver refusal authorized a workspace.");
        Console.WriteLine("PASS: exact offline profile and decoder proof; late/mismatched markers rejected; existing live gate preserved.");
    }

    private static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

    private static async Task<bool> PortIsOpen(int port)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        try {
            await client.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TimeSpan.FromSeconds(1));
            return client.Connected;
        }
        catch (SocketException) { return false; }
        catch (TimeoutException) { return false; }
    }

    private static async Task RequirePortsClosed()
    {
        for (int attempt = 0; attempt < 40; attempt++) {
            bool anyOpen = false;
            foreach (int port in Ports) anyOpen |= await PortIsOpen(port);
            if (!anyOpen) return;
            await Task.Delay(100);
        }
        throw new InvalidOperationException("Owned fixture listener survived StopAsync or unrelated port occupied.");
    }

    private static string MakeFixture(string parent, string name, string repository, string envPort = "3000", string? native = null, bool syntheticWrapper = false)
    {
        string root = Path.Combine(parent, name);
        foreach (string dir in new[] {"scripts", "frontend", "backend"})
            Directory.CreateDirectory(Path.Combine(root, dir));

        // Production wrapper is used for actual prerequisites. Process-job
        // synthetic fixtures intentionally use a separate test-only launcher;
        // hosted runners must not install an unlicensed Npcap driver for those.
        string wrapper = syntheticWrapper
            ? Path.Combine(repository, "desktop", "tests", "lifecycle-synthetic-wrapper.py")
            : Path.Combine(repository, "scripts", "start_desktop_native.py");
        File.Copy(wrapper, Path.Combine(root, "scripts", "start_desktop_native.py"));
        File.Copy(Path.Combine(repository, "desktop", "tests", "lifecycle-fixture.py"),
            Path.Combine(root, "scripts", "start_native.py"));
        File.WriteAllText(Path.Combine(root, "scripts", "setup.py"),
            "raise RuntimeError('Existing fixture configuration must be preserved')\n");
        File.WriteAllText(Path.Combine(root, "frontend", "package.json"), "{}\n");
        File.WriteAllText(Path.Combine(root, "backend", "package.json"), "{}\n");
        File.WriteAllText(Path.Combine(root, ".env"), $"NETFUSION_PORT={envPort}\nTEST_MARKER=fictional\n" +
            "NETFUSION_PROJECT_ID=11111111-1111-4111-8111-111111111111\n" +
            "NETFUSION_OWNER_ID=22222222-2222-4222-8222-222222222222\n" +
            "NETFUSION_OWNER_EMAIL=owner@example.test\nNETFUSION_OWNER_PASSWORD=fictional\n" +
            "NF_AUTH_SECRET=fictional\nNETFUSION_SERVICE_TOKEN=fictional\n");
        string installedTshark = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Wireshark", "tshark.exe");
        Check(File.Exists(installedTshark), "Install the official required TShark decoder before launching lifecycle tests (no capture driver needed).");
        File.WriteAllText(Path.Combine(root, ".env.native"), (native ?? TestNative) + "TSHARK_PATH=" + installedTshark + "\n");
        return root;
    }

    private static async Task StartWithDiagnostics(Lifecycle life, string root, CancellationToken token)
    {
        // Production status contains only fixed non-sensitive messages. This
        // tracks current listener visibility independently using Windows IP APIs.
        var statuses = new System.Collections.Concurrent.ConcurrentQueue<string>();
        life.StatusChanged += value => { if (statuses.Count < 40) statuses.Enqueue(value); };
        string snapshot = "not sampled", lastNonEmpty = "none";
        Task starting = life.StartAsync(root, token);
        while (!starting.IsCompleted) {
            try {
                var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                    .Where(x => Ports.Contains(x.Port)).Select(x => x.Port + ":" +
                        (IPAddress.IsLoopback(x.Address) ? (x.AddressFamily == AddressFamily.InterNetwork ? "IPv4-loopback" : "IPv6-loopback") : "non-loopback"));
                snapshot = string.Join(",", listeners.Order());
                if (snapshot.Length > 0) lastNonEmpty = snapshot;
            } catch (NetworkInformationException) { snapshot = "unavailable"; }
            await Task.WhenAny(starting, Task.Delay(500));
        }
        try { await starting; }
        catch {
            Console.Error.WriteLine($"Lifecycle diagnostic: statuses={string.Join(" | ", statuses)}; current listeners={snapshot}; last nonempty={lastNonEmpty}");
            foreach (string role in new[] { "parent", "child" }) {
                string trace = Path.Combine(root, role + "-trace.fixture");
                // Only these fixed synthetic stages can be emitted; no private
                // application logs, credentials, paths or process args.
                var known = new HashSet<string>(["entry", "child-spawned", "child-spawn-failed", "child-ready", "child-exited-before-ready", "login-request",
                    "bound-3000", "bound-4000", "bound-8000", "bind-failed-3000", "bind-failed-4000", "bind-failed-8000"]);
                var events = File.Exists(trace) ? string.Join(",", File.ReadLines(trace).Where(known.Contains).Distinct()) : "no marker";
                Console.Error.WriteLine($"Synthetic {role}: {events}");
            }
            throw;
        }
    }

    private static async Task ExpectRejected(string root, StartupProfile profile = StartupProfile.LiveCapture)
    {
        var before = Hash(Path.Combine(root, ".env"));
        var beforeNative = Hash(Path.Combine(root, ".env.native"));
        await using var life = new Lifecycle();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        bool rejected = false;
        try { await life.StartAsync(root, cts.Token, profile); }
        catch (Exception ex) when (ex is InvalidOperationException || ex is ArgumentException || ex is IOException) {
            rejected = true;
        }
        finally { await life.StopAsync(); }
        Check(rejected, "Unsafe or invalid fixture root was not rejected.");
        Check(!life.IsRunning && !life.OwnsProcess, "Rejected launch left process ownership.");
        Check(before == Hash(Path.Combine(root, ".env")) && beforeNative == Hash(Path.Combine(root, ".env.native")),
            "Rejected launch modified existing config.");
    }

    private static void WriteZip(string path, (string Name, string Contents, int? Attributes)[] extra)
    {
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        var files = new (string Name, string Contents, int? Attributes)[] {
            ("NetFusion-2.0/.env.native.example", "PLACEHOLDER=fictional", null),
            ("NetFusion-2.0/scripts/start_desktop_native.py", "# fictional fixture", null),
            ("NetFusion-2.0/frontend/package-lock.json", "{}", null),
            ("NetFusion-2.0/backend/requirements.lock.txt", "# fictional fixture", null)
        }.Concat(extra);
        foreach (var file in files) {
            var entry = zip.CreateEntry(file.Name);
            if (file.Attributes is int attrs) entry.ExternalAttributes = attrs;
            using var writer = new StreamWriter(entry.Open());
            writer.Write(file.Contents);
        }
    }

    private static void WriteManifest(string archive, string manifest) =>
        File.WriteAllText(manifest, Hash(archive) + "  fixture.zip\n");

    private static void ExpectArchiveFailure(string parent, string name,
        (string Name, string Contents, int? Attributes)[] extra, bool mismatch = false)
    {
        string archive = Path.Combine(parent, name + ".zip");
        string manifest = Path.Combine(parent, name + ".sha256");
        string dest = Path.Combine(parent, name + "-extracted");
        WriteZip(archive, extra);
        if (mismatch) File.WriteAllText(manifest, new string('0', 64) + " fixture.zip\n");
        else WriteManifest(archive, manifest);
        bool rejected = false;
        try { WorkspaceInitializer.InitializeFromArchive(archive, manifest, dest, CancellationToken.None); }
        catch (InvalidDataException) { rejected = true; }
        Check(rejected && !Directory.Exists(dest), "Malformed archive was not safely rejected: " + name);
        Check(!Directory.GetDirectories(parent, ".workspace-stage-*").Any(), "Failed archive left staging directory.");
    }

    private static void TestWorkspaceArchives(string parent, string repository, string? resources)
    {
        string archive = Path.Combine(parent, "valid.zip"), manifest = Path.Combine(parent, "valid.sha256");
        string destination = Path.Combine(parent, "new workspace");
        WriteZip(archive, []);
        WriteManifest(archive, manifest);
        Check(WorkspaceInitializer.InitializeFromArchive(archive, manifest, destination, CancellationToken.None) == destination,
            "Fresh workspace extraction did not return expected path.");
        Check(File.ReadAllText(Path.Combine(destination, ".env.native")) == "PLACEHOLDER=fictional",
            "Clean placeholder configuration not copied.");
        string sentinel = Path.Combine(destination, "operator-private.fixture");
        File.WriteAllText(sentinel, "preserve fictional operator file");
        bool existsRejected = false;
        try { WorkspaceInitializer.InitializeFromArchive(archive, manifest, destination, CancellationToken.None); }
        catch (InvalidOperationException) { existsRejected = true; }
        Check(existsRejected && File.ReadAllText(sentinel) == "preserve fictional operator file",
            "Existing workspace was not preserved.");
        ExpectArchiveFailure(parent, "bad-digest", [], mismatch: true);
        ExpectArchiveFailure(parent, "path-traversal", [("NetFusion-2.0/../../escaped.fixture", "bad", null)]);
        ExpectArchiveFailure(parent, "case-collision", [
            ("NetFusion-2.0/duplicate.txt", "a", null), ("NetFusion-2.0/DUPLICATE.TXT", "b", null)]);
        ExpectArchiveFailure(parent, "private-config", [("NetFusion-2.0/.env", "bad", null)]);
        ExpectArchiveFailure(parent, "symbolic-link", [("NetFusion-2.0/link", "elsewhere", unchecked((int)0xA0000000))]);
        string cancelledDest = Path.Combine(parent, "cancelled-extract");
        using (var cts = new CancellationTokenSource()) {
            cts.Cancel();
            bool cancelled = false;
            try { WorkspaceInitializer.InitializeFromArchive(archive, manifest, cancelledDest, cts.Token); }
            catch (OperationCanceledException) { cancelled = true; }
            Check(cancelled && !Directory.Exists(cancelledDest), "Cancelled extraction left an unexpected workspace.");
        }
        Check(!Directory.GetDirectories(parent, ".workspace-stage-*").Any(), "Cancelled extraction left staging.");
        Check(!File.Exists(Path.Combine(parent, "escaped.fixture")), "Traversal escaped controlled directory.");
        Console.WriteLine("PASS: real workspace extractor checksum, fresh atomic extraction, existing-data preservation, traversal, collision, private-state and symlink refusal, cancellation.");
        if (resources is not null) {
            string packagedZip = Path.Combine(resources, "NetFusion-2.0-Workspace.zip");
            string packagedManifest = Path.Combine(resources, "Workspace-SHA256.txt");
            string installed = Path.Combine(parent, "actual packaged source");
            WorkspaceInitializer.InitializeFromArchive(packagedZip, packagedManifest, installed, CancellationToken.None);
            Check(Hash(Path.Combine(installed, "scripts", "start_desktop_native.py")) ==
                  Hash(Path.Combine(repository, "scripts", "start_desktop_native.py")),
                  "Actual packaged workspace startup script does not match checked-out commit.");
            Check(Hash(Path.Combine(installed, ".env.native")) == Hash(Path.Combine(installed, ".env.native.example")),
                  "Actual packaged workspace config was not initialized from placeholder.");
            Check(!File.Exists(Path.Combine(installed, ".env")), "Actual packaged sources include generated credentials.");
            Console.WriteLine("PASS: actual packaged source archive extracted using production bootstrap and source/config verified.");
        }
    }

    public static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() || args.Length < 1 || args.Length > 2) {
            Console.Error.WriteLine("Run on disposable Windows with absolute repository and optional packaged-resource paths.");
            return 2;
        }
        var repository = Path.GetFullPath(args[0]);
        var parent = Path.Combine(Path.GetTempPath(), "nf-lifecycle-smoke-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(parent);
        try {
            TestProfileMarkers();
            TestWorkspaceArchives(parent, repository, args.Length > 1 ? Path.GetFullPath(args[1]) : null);
            await RequirePortsClosed();
            string normal = MakeFixture(parent, "ordinary synthetic fixture", repository, syntheticWrapper: true);
            string badPort = MakeFixture(parent, "invalid port", repository, "3001");
            string badDsn = MakeFixture(parent, "unapproved DB address", repository,
                native: TestNative.Replace("127.0.0.1:3306", "192.0.2.1:3306"));
            await ExpectRejected(badPort);
            await ExpectRejected(badDsn);
            string incomplete = MakeFixture(parent, "interrupted private config", repository);
            File.WriteAllText(Path.Combine(incomplete, ".env"), "NETFUSION_PORT=3000\n");
            bool incompleteRejected = false;
            try { Lifecycle.ValidateConfig(incomplete); }
            catch (InvalidOperationException ex) { incompleteRejected = ex.Message.Contains("incomplete") && ex.Message.Contains("preserved"); }
            Check(incompleteRejected, "Incomplete private config lacked safe recovery guidance.");
            await ExpectRejected(incomplete);
            string missing = MakeFixture(parent, "missing keys but retained data", repository);
            File.Delete(Path.Combine(missing, ".env")); // disposable fixture only
            string retained = Path.Combine(missing, "runtime", "evidence");
            Directory.CreateDirectory(retained);
            string kept = Path.Combine(retained, "synthetic.fixture");
            File.WriteAllText(kept, "retain fictional evidence");
            bool missingRejected = false;
            try { Lifecycle.ValidateConfig(missing); }
            catch (InvalidOperationException ex) { missingRejected = ex.Message.Contains("missing") && ex.Message.Contains("existing local data"); }
            Check(missingRejected && !File.Exists(Path.Combine(missing, ".env")) && File.ReadAllText(kept) == "retain fictional evidence",
                "Missing config with retained data was not safely refused.");
            string badTshark = MakeFixture(parent, "invalid analyzer", repository);
            string analyzerConfig = Path.Combine(badTshark, ".env.native");
            File.WriteAllText(analyzerConfig, TestNative + "TSHARK_PATH=" + Path.Combine(badTshark, "absent", "tshark.exe") + "\n");
            await ExpectRejected(badTshark);
            Check(!File.Exists(Path.Combine(badTshark, "started.fixture")), "Invalid configured analyzer unexpectedly started native services.");
            Console.WriteLine("PASS: invalid configured port, non-loopback database and missing explicit TShark rejected; configuration preserved.");

            // Exercise the ACTUAL production wrapper with real signed TShark.
            // A driver-negative outcome is expected only if the actual Npcap
            // check specifically refuses startup, before any fixture started.
            // The positive real capture + application test is a distinct
            // mandatory gate, never waived by this negative test.
            string actualRoot = MakeFixture(parent, "production prerequisite fixture", repository);
            string actualEnvHash = Hash(Path.Combine(actualRoot, ".env"));
            string actualNativeHash = Hash(Path.Combine(actualRoot, ".env.native"));
            await using (var actualLife = new Lifecycle()) {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(75));
                try {
                    await actualLife.StartAsync(actualRoot, cts.Token);
                    Check(actualLife.IsRunning && actualLife.HasTrustedFrontend(), "Production prerequisite success did not establish trusted fixture listeners.");
                    Check(File.Exists(Path.Combine(actualRoot, "started.fixture")), "Startup fixture marker missing despite production prerequisite success.");
                    Console.WriteLine("PASS: actual production prerequisite wrapper and licensed installed Npcap readiness (enumeration only, not live capture).");
                }
                catch (InvalidOperationException ex) when (ex.Message.StartsWith("Npcap 1.90+ is required on Windows.", StringComparison.Ordinal)) {
                    Check(!actualLife.OwnsProcess && !actualLife.IsRunning &&
                          !File.Exists(Path.Combine(actualRoot, "started.fixture")) &&
                          !File.Exists(Path.Combine(actualRoot, "parent-trace.fixture")),
                          "Production wrapper ran native services or retained ownership with unavailable Npcap.");
                    Console.WriteLine("PASS: actual production wrapper refused unavailable/unverified mandatory Npcap, no services started.");
                    Console.WriteLine("BLOCKED: production Npcap positive readiness/live capture requires a qualified licensed Windows host; not a positive pass.");
                }
                finally { await actualLife.StopAsync(); }
            }
            Check(actualEnvHash == Hash(Path.Combine(actualRoot, ".env")) && actualNativeHash == Hash(Path.Combine(actualRoot, ".env.native")),
                "Production prerequisite wrapper altered configuration.");
            await RequirePortsClosed();

            // The existing synthetic START-only wrapper represents an old
            // workspace. It cannot be opened under a requested offline profile.
            await ExpectRejected(normal, StartupProfile.OfflineInvestigation);
            Check(!File.Exists(Path.Combine(normal, "started.fixture")), "Old wrapper started a service for unsupported offline handshake.");
            await RequirePortsClosed();

            // Exact production wrapper, signed decoder, and fictional loopback
            // services only: no Npcap requirement, interface probe or capture.
            string offlineRoot = MakeFixture(parent, "production offline prerequisite fixture", repository);
            string offlineEnvHash = Hash(Path.Combine(offlineRoot, ".env"));
            string offlineNativeHash = Hash(Path.Combine(offlineRoot, ".env.native"));
            await using (var offlineLife = new Lifecycle()) {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(75));
                await offlineLife.StartAsync(offlineRoot, cts.Token, StartupProfile.OfflineInvestigation);
                Check(offlineLife.IsRunning && offlineLife.HasTrustedFrontend() &&
                      File.Exists(Path.Combine(offlineRoot, "started.fixture")), "Offline wrapper did not establish the trusted synthetic workspace.");
                await offlineLife.StopAsync();
                Check(!offlineLife.IsRunning && !offlineLife.OwnsProcess, "Offline stop leaked process ownership.");
            }
            Check(offlineEnvHash == Hash(Path.Combine(offlineRoot, ".env")) &&
                  offlineNativeHash == Hash(Path.Combine(offlineRoot, ".env.native")), "Offline start modified existing configuration.");
            await RequirePortsClosed();
            Console.WriteLine("PASS: old START-only wrapper rejected; actual offline wrapper, decoder and owned fixture startup/stop verified without live capture.");

            // Reserve an actual owned listener. StartAsync must refuse and not
            // kill it. A TCP connection afterward independently proves that.
            var sentinel = new TcpListener(IPAddress.Loopback, 3000);
            sentinel.Start();
            try {
                await ExpectRejected(normal);
                Check(await PortIsOpen(3000), "Existing listener was stopped by rejected startup.");
                Check(!File.Exists(Path.Combine(normal, "started.fixture")), "Preexisting port unexpectedly launched fixture.");
            } finally { sentinel.Stop(); }
            await RequirePortsClosed();
            Console.WriteLine("PASS: actual preexisting port-3000 sentinel still alive after refusal.");

            string envHash = Hash(Path.Combine(normal, ".env"));
            string nativeHash = Hash(Path.Combine(normal, ".env.native"));
            await using (var life = new Lifecycle()) {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(75));
                await StartWithDiagnostics(life, normal, cts.Token);
                Check(life.IsRunning && life.OwnsProcess, "Owned fixture not reported running.");
                foreach (int port in Ports)
                    Check(await PortIsOpen(port), $"Owned fixture missing loopback listener {port}.");
                using var http = new HttpClient(new HttpClientHandler { UseProxy = false });
                using var response = await http.GetAsync("http://127.0.0.1:3000/login", cts.Token);
                Check(response.IsSuccessStatusCode, "Fixture HTTP login not reachable.");
                string started = Path.Combine(normal, "started.fixture");
                string childFile = Path.Combine(normal, "child.fixture");
                for (int i = 0; i < 20 && (!File.Exists(started) || !File.Exists(childFile)); i++)
                    await Task.Delay(50);
                Check(File.Exists(started) && File.Exists(childFile), "Owned fixture parent or child marker absent.");
                using var descendant = Process.GetProcessById(int.Parse(File.ReadAllText(childFile)));
                Check(!descendant.HasExited, "Fixture descendant not active.");
                await life.StopAsync();
                // Process handle pins identity; port reuse or PID reuse cannot
                // make a different process count as cleanup.
                await descendant.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                Check(descendant.HasExited, "Owned descendant survived Job close.");
                await life.StopAsync();
                Check(!life.IsRunning && !life.OwnsProcess, "StopAsync failed to release ownership.");
            }
            await RequirePortsClosed();
            Check(envHash == Hash(Path.Combine(normal, ".env")) && nativeHash == Hash(Path.Combine(normal, ".env.native")),
                "Start/stop modified existing configuration.");
            Console.WriteLine("PASS: actual production C# lifecycle supervised separate synthetic Python fixture, three loopback listeners, non-parent descendant cleanup, HTTP login, idempotent stop, and config preservation.");

            var lostRoot = MakeFixture(parent, "synthetic service loss fixture", repository, syntheticWrapper: true);
            await using (var life = new Lifecycle()) {
                var loss = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                life.SessionLost += () => loss.TrySetResult(true);
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(75));
                await StartWithDiagnostics(life, lostRoot, cts.Token);
                Check(life.HasTrustedFrontend(), "Startup did not establish trusted listener ownership.");
                string childFile = Path.Combine(lostRoot, "child.fixture");
                for (int i = 0; i < 20 && !File.Exists(childFile); i++) await Task.Delay(50);
                using var lostService = Process.GetProcessById(int.Parse(File.ReadAllText(childFile)));
                lostService.Kill(); // only the test's explicitly identified child
                await lostService.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                await loss.Task.WaitAsync(TimeSpan.FromSeconds(20));
                for (int i = 0; i < 200 && life.OwnsProcess; i++) await Task.Delay(100);
                Check(!life.OwnsProcess && !life.IsRunning && !life.HasTrustedFrontend(),
                    "Service loss did not fail closed and stop owned session.");
            }
            await RequirePortsClosed();
            Console.WriteLine("PASS: actual descendant listener loss signaled, trusted frontend revoked, owned services stopped.");

            var pending = MakeFixture(parent, "synthetic cancelled fixture", repository, syntheticWrapper: true);
            File.WriteAllText(Path.Combine(pending, "delay.fixture"), "delay");
            await using (var life = new Lifecycle()) {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                bool cancelled = false;
                try { await life.StartAsync(pending, cts.Token); }
                catch (OperationCanceledException) { cancelled = true; }
                catch (InvalidOperationException) when (cts.IsCancellationRequested) { cancelled = true; }
                finally { await life.StopAsync(); }
                Check(cancelled, "Startup did not respect caller cancellation.");
                Check(!life.IsRunning && !life.OwnsProcess, "Cancelled startup left ownership.");
            }
            await RequirePortsClosed();
            Console.WriteLine("PASS: cancelled startup leaves no owned listener and releases ownership.");
            return 0;
        }
        catch (Exception ex) {
            Console.Error.WriteLine($"{ex.GetType().Name}: {ex.Message}");
            return 1;
        }
        finally {
            try { Directory.Delete(parent, true); }
            catch (IOException) { Console.Error.WriteLine("Disposable fixture directory retained for diagnosis."); }
            catch (UnauthorizedAccessException) { Console.Error.WriteLine("Disposable fixture directory retained for diagnosis."); }
        }
    }
}
