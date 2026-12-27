using System.Security.Cryptography;
using System.Text;

namespace NetFusion.Desktop;

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--self-test")
            return OriginPolicy.SelfTest() && WorkspaceInitializer.SelfTest() && ManagedSetup.SelfTest() ? 0 : 1;
#if DESKTOP_SMOKE
        if (args.Length == 3 && args[0] == "--frontend-payload-smoke" && Path.IsPathFullyQualified(args[1]) && Path.IsPathFullyQualified(args[2]))
            return ManagedSetup.PrebuiltFrontendSmokeAsync(args[1],args[2]).GetAwaiter().GetResult() ? 0 : 1;
        if (args.Length == 2 && args[0] == "--managed-db-smoke" && Path.IsPathFullyQualified(args[1]))
            return ManagedSetup.ManagedDatabaseVendorSmokeAsync(args[1]).GetAwaiter().GetResult() ? 0 : 1;
        if (args.Length == 2 && args[0] == "--postgres-profile-smoke" && Path.IsPathFullyQualified(args[1]))
            return ManagedSetup.PostgresProfileVendorSmokeAsync(args[1]).GetAwaiter().GetResult() ? 0 : 1;
        if (args.Length == 3 && (args[0] == "--native-start-smoke" || args[0] == "--native-offline-start-smoke") &&
            Path.IsPathFullyQualified(args[1]) && Path.IsPathFullyQualified(args[2]))
            return NativeStartSmokeAsync(args[1], args[2], args[0] == "--native-offline-start-smoke"
                ? StartupProfile.OfflineInvestigation : StartupProfile.LiveCapture).GetAwaiter().GetResult();
        if (args.Length == 2 && args[0] == "--desktop-smoke" &&
            Path.IsPathFullyQualified(args[1]))
        {
            ApplicationConfiguration.Initialize();
            using var smoke = new DesktopSmokeForm(args[1]);
            Application.Run(smoke);
            return smoke.ResultCode;
        }
#endif
        bool openPrerequisites = args.Length == 1 && args[0] == "--prerequisites";
        string? root = null;
        if (args.Length == 2 && args[0] == "--root" && Path.IsPathFullyQualified(args[1]))
            root = Path.GetFullPath(args[1]);
        else if (args.Length != 0 && !openPrerequisites)
            return 2;

        ApplicationConfiguration.Initialize();
        // A second session must never start a conflicting copy or take ownership
        // of an already-running installation.
        using var session = new Mutex(false, @"Local\NetFusion2Desktop");
        bool entered;
        try { entered = session.WaitOne(0); }
        catch (AbandonedMutexException) { entered = true; }
        if (!entered)
        {
            MessageBox.Show("NetFusion 2.0 Desktop is already open.", "NetFusion 2.0",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 1;
        }
        try
        {
            using var form = new MainForm(root, openPrerequisites);
            Application.Run(form);
            return 0;
        }
        finally { session.ReleaseMutex(); }
    }

#if DESKTOP_SMOKE
    private static async Task<int> NativeStartSmokeAsync(string root, string marker, StartupProfile profile)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(30));
            await using var lifecycle = new Lifecycle();
            await lifecycle.StartAsync(root, timeout.Token, profile);
            if (!lifecycle.IsRunning || !lifecycle.OwnsProcess) return 1;
            File.WriteAllText(marker, "ready");
            while (!File.Exists(marker + ".stop"))
                await Task.Delay(250, timeout.Token);
            await lifecycle.StopAsync();
            return lifecycle.OwnsProcess || lifecycle.IsRunning ? 1 : 0;
        }
        catch (Exception e)
        {
            try { File.WriteAllText(marker + ".error", e.GetType().Name); } catch { }
            return 1;
        }
    }
#endif

    internal static string ProfileDirectory(string workspace)
    {
        string normalized = Path.GetFullPath(workspace).TrimEnd(Path.DirectorySeparatorChar).ToUpperInvariant();
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..24];
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetFusion2", "DesktopProfiles", hash);
    }
}
