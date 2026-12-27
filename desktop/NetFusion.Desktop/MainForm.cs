using Microsoft.Web.WebView2.WinForms;
using System.Diagnostics;

namespace NetFusion.Desktop;

internal sealed class MainForm : Form
{
    private readonly Lifecycle lifecycle = new();
    private readonly Panel content = new() { Dock = DockStyle.Fill, BackColor = Color.FromArgb(15, 23, 42) };
    private readonly Panel landing = new() { Dock = DockStyle.Fill, BackColor = Color.FromArgb(15, 23, 42) };
    private readonly TextBox workspace = new() { ReadOnly = true, Dock = DockStyle.Fill };
    private readonly Label startupStatus = new() { AutoSize = false, Height = 54, Dock = DockStyle.Top,
        ForeColor = Color.FromArgb(191, 219, 254), TextAlign = ContentAlignment.MiddleLeft };
    private readonly ComboBox startupProfile = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill,
        AccessibleName = "Startup profile", AccessibleDescription = "Choose imported-evidence analysis or authorized live capture. Stop and restart to change." };
    private readonly Button start = new() { Text = "Start NetFusion", AutoSize = true };
    private readonly Button browse = new() { Text = "Choose workspace…", AutoSize = true };
    private readonly Button initialize = new() { Text = "Prepare current version", AutoSize = true };
    private readonly Button cancel = new() { Text = "Cancel startup", AutoSize = true, Enabled = false };
    private readonly ToolStripStatusLabel footer = new("Offline") { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    private readonly ToolStripMenuItem stopItem = new("Stop owned services") { Enabled = false };
    private readonly ToolStripMenuItem restartItem = new("Return to launcher") { Enabled = false };
    private readonly ToolStripMenuItem backItem = new("Back") { ShortcutKeys = Keys.Alt | Keys.Left, Enabled = false };
    private readonly ToolStripMenuItem forwardItem = new("Forward") { ShortcutKeys = Keys.Alt | Keys.Right, Enabled = false };
    private readonly ToolStripMenuItem refreshItem = new("Reload") { ShortcutKeys = Keys.Control | Keys.R, Enabled = false };
    private readonly ToolStripMenuItem prerequisitesItem = new("Prerequisite checklist…");
    private readonly ToolStripMenuItem workspaceItem = new("Choose workspace…") { ShortcutKeys = Keys.Control | Keys.O };
    private WebView2? browser;
    private CancellationTokenSource? startupCancellation;
    private Task? startupTask;
    private bool stopping;
    private bool allowClose;
    private bool managedMode;
    private bool setupChoicePending;
    private StartupProfile SelectedProfile => startupProfile.SelectedIndex == 1
        ? StartupProfile.LiveCapture : StartupProfile.OfflineInvestigation;

    internal MainForm(string? initialWorkspace, bool openPrerequisites = false)
    {
        Text = "NetFusion 2.0 — Desktop Investigator";
        ClientSize = new Size(1320, 840);
        MinimumSize = new Size(840, 650);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 10F);
        AutoScaleMode = AutoScaleMode.Dpi;
        Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;

        managedMode = initialWorkspace is null && WorkspaceInitializer.Available;
        workspace.Text = managedMode ? WorkspaceInitializer.Destination : (initialWorkspace ?? "");
        setupChoicePending = managedMode;
        var menu = new MenuStrip();
        var file = new ToolStripMenuItem("Workspace");
        file.DropDownItems.Add(workspaceItem);
        file.DropDownItems.Add(prerequisitesItem);
        file.DropDownItems.Add(stopItem);
        file.DropDownItems.Add(restartItem);
        file.DropDownItems.Add(new ToolStripSeparator());
        var exit = new ToolStripMenuItem("Exit") { ShortcutKeys = Keys.Alt | Keys.F4 };
        exit.Click += (_, _) => Close();
        file.DropDownItems.Add(exit);
        var view = new ToolStripMenuItem("View");
        view.DropDownItems.AddRange([backItem, forwardItem, refreshItem]);
        var help = new ToolStripMenuItem("Help");
        var about = new ToolStripMenuItem("About");
        about.Click += (_, _) => MessageBox.Show(
            "NetFusion 2.0 Desktop • Private-lab investigator\n\n" +
            "This app opens the existing authenticated local NetFusion workspace " +
            "in a dedicated native window. Evidence stays local. A human analyst validates findings.\n\n" +
            "Use only authorized data and targets.",
            "About NetFusion", MessageBoxButtons.OK, MessageBoxIcon.Information);
        var credentials = new ToolStripMenuItem("Show local sign-in credentials");
        credentials.Click += (_, _) =>
        {
            if (!managedMode || !File.Exists(Path.Combine(workspace.Text, ".env")))
            { ShowStatus("Local sign-in credentials are available after managed setup."); return; }
            var lines = File.ReadAllLines(Path.Combine(workspace.Text, ".env"));
            var owner = lines.SingleOrDefault(x => x.StartsWith("NETFUSION_OWNER_EMAIL="));
            var password = lines.SingleOrDefault(x => x.StartsWith("NETFUSION_OWNER_PASSWORD="));
            if (owner is null || password is null) { ShowStatus("Local sign-in credentials not found."); return; }
            using var dialog = new Form { Text = "Private local sign-in", Width = 530, Height = 190, StartPosition = FormStartPosition.CenterParent };
            var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(12) };
            panel.Controls.Add(new Label { Text = "Keep these credentials private. You can copy them into the sign-in page.", AutoSize = true });
            panel.Controls.Add(new TextBox { Text = owner[(owner.IndexOf('=')+1)..], ReadOnly = true, Dock = DockStyle.Top });
            panel.Controls.Add(new TextBox { Text = password[(password.IndexOf('=')+1)..], ReadOnly = true, Dock = DockStyle.Top });
            dialog.Controls.Add(panel); dialog.ShowDialog(this);
        };
        help.DropDownItems.Add(credentials);
        help.DropDownItems.Add(about);
        menu.Items.AddRange([file, view, help]);
        MainMenuStrip = menu;
        var status = new StatusStrip();
        status.Items.Add(footer);
        Controls.Add(content);
        Controls.Add(status);
        Controls.Add(menu);
        content.Controls.Add(landing);
        BuildLanding();

        start.Click += (_, _) => Start();
        browse.Click += (_, _) => PickWorkspace();
        workspaceItem.Click += (_, _) => PickWorkspace();
        prerequisitesItem.Click += (_, _) => ShowPrerequisites();
        Shown += (_, _) =>
        {
            if (openPrerequisites) ShowPrerequisites();
            // Explicit startup selection before any managed services begin.
        };
        cancel.Click += (_, _) => startupCancellation?.Cancel();
        initialize.Visible = WorkspaceInitializer.Available;
        initialize.Click += (_, _) =>
        {
            if (!WorkspaceInitializer.Available) return;
            if (ManagedSetup.ExistingWorkspaces().Any(p => !p.Equals(WorkspaceInitializer.Destination, StringComparison.OrdinalIgnoreCase)) &&
                MessageBox.Show(this, "Open the current version's separate workspace? Previous evidence and accounts remain in their old workspace; no automatic migration is performed.",
                "Open current version", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK) return;
            managedMode = true; setupChoicePending = false; workspace.Text = WorkspaceInitializer.Destination; Start();
        };
        stopItem.Click += async (_, _) => await StopAndShowLauncherAsync();
        restartItem.Click += async (_, _) => await StopAndShowLauncherAsync();
        backItem.Click += (_, _) => { if (browser?.CoreWebView2?.CanGoBack == true) browser.CoreWebView2.GoBack(); };
        forwardItem.Click += (_, _) => { if (browser?.CoreWebView2?.CanGoForward == true) browser.CoreWebView2.GoForward(); };
        refreshItem.Click += (_, _) => browser?.CoreWebView2?.Reload();
        lifecycle.StatusChanged += ShowStatus;
        lifecycle.SessionLost += SessionLost;
        FormClosing += ClosingAsync;
        ShowStatus(managedMode ? "Choose a startup profile, then Start NetFusion." : "Select a separate, configured NetFusion 2.0 workspace and startup profile.");
    }

    private static Label Label(string text, int height, float points, FontStyle style = FontStyle.Regular) => new() {
        Text = text, Padding = new Padding(0, 6, 0, 6), Height = height,
        Dock = DockStyle.Top, ForeColor = Color.FromArgb(226, 232, 240),
        Font = new Font("Segoe UI", points, style), TextAlign = ContentAlignment.MiddleLeft
    };

    private void BuildLanding()
    {
        // Native startup screen; no WebView is created until lifecycle health
        // and workspace ownership have been checked.
        var grid = new TableLayoutPanel {
            Dock = DockStyle.Fill, BackColor = landing.BackColor, Padding = new Padding(42, 35, 42, 24),
            ColumnCount = 1, RowCount = 1
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        var card = new Panel {
            Dock = DockStyle.Fill, Padding = new Padding(28),
            BackColor = Color.FromArgb(30, 41, 59), AutoScroll = true
        };
        var title = Label("NETFUSION 2.0", 58, 28, FontStyle.Bold);
        var subtitle = Label("Evidence-first network investigation", 46, 16);
        var description = Label("Start the authenticated local workspace in its dedicated native window. " +
            "The application never exposes its local services to the public internet.", 64, 11);
        var field = new TableLayoutPanel { Dock = DockStyle.Top, Height = 50, ColumnCount = 2, RowCount = 1 };
        field.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        field.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        workspace.Margin = new Padding(0, 10, 10, 0);
        browse.Margin = new Padding(0, 8, 0, 0);
        field.Controls.Add(workspace, 0, 0);
        field.Controls.Add(browse, 1, 0);
        var profileField = new TableLayoutPanel { Dock = DockStyle.Top, Height = 64, ColumnCount = 2, RowCount = 1 };
        profileField.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        profileField.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var profileLabel = Label("Startup profile", 30, 11, FontStyle.Bold);
        profileLabel.AutoSize = true;
        startupProfile.Items.AddRange(["Offline investigation (imported evidence only)", "Live capture (authorized; Npcap required)"]);
        startupProfile.SelectedIndex = 0;
        startupProfile.Margin = new Padding(12, 10, 0, 0);
        profileField.Controls.Add(profileLabel, 0, 0);
        profileField.Controls.Add(startupProfile, 1, 0);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 50, FlowDirection = FlowDirection.LeftToRight };
        start.Padding = new Padding(14, 6, 14, 6);
        cancel.Padding = new Padding(14, 6, 14, 6);
        buttons.Controls.Add(start);
        buttons.Controls.Add(initialize);
        buttons.Controls.Add(cancel);
        var note = Label("", 115, 10);
        void DescribeProfile()
        {
            note.Text = SelectedProfile == StartupProfile.OfflineInvestigation
                ? "Offline investigation uses authorized imported evidence only. No live capture or active scans. " +
                  "TShark decoding is required; Npcap is not checked or required. Initial setup may still need vendor downloads. " +
                  "Stop services and restart to change profiles. No automatic evidence migration."
                : "Live capture requires verified TShark and separately licensed Npcap. Use only authorized data and targets. " +
                  "First launch may prepare private runtimes and local databases. Stop services and restart to change profiles. " +
                  "No automatic evidence migration.";
        }
        DescribeProfile();
        startupProfile.SelectedIndexChanged += (_, _) => DescribeProfile();
        // Dock Top order is reverse addition order.
        card.Controls.Add(note);
        card.Controls.Add(startupStatus);
        card.Controls.Add(buttons);
        card.Controls.Add(profileField);
        card.Controls.Add(field);
        card.Controls.Add(description);
        card.Controls.Add(subtitle);
        card.Controls.Add(title);
        grid.Controls.Add(card, 0, 0);
        landing.Controls.Add(grid);
    }

    private void ShowStatus(string message)
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired)
        {
            try { BeginInvoke((Action)(() => ShowStatus(message))); }
            catch (InvalidOperationException) { }
            return;
        }
        footer.Text = message;
        startupStatus.Text = message;
    }

    private void SetControls(bool busy, bool online)
    {
        bool canChoose = !busy && !online && !lifecycle.OwnsProcess && !lifecycle.IsRunning;
        start.Enabled = canChoose;
        startupProfile.Enabled = canChoose;
        initialize.Enabled = canChoose && WorkspaceInitializer.Available;
        browse.Enabled = canChoose;
        workspaceItem.Enabled = canChoose;
        prerequisitesItem.Enabled = canChoose;
        cancel.Enabled = busy;
        stopItem.Enabled = online || lifecycle.OwnsProcess;
        restartItem.Enabled = online;
        refreshItem.Enabled = online;
        backItem.Enabled = online && browser?.CoreWebView2?.CanGoBack == true;
        forwardItem.Enabled = online && browser?.CoreWebView2?.CanGoForward == true;
    }

    private void ShowPrerequisites()
    {
        if (stopping || lifecycle.OwnsProcess || startupTask is { IsCompleted: false }) return;
        using var dialog = new PrerequisitesForm(workspace.Text, SelectedProfile);
        dialog.ShowDialog(this);
    }

    private void PickWorkspace()
    {
        using var picker = new FolderBrowserDialog {
            Description = "Select the extracted NetFusion 2.0 project root",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };
        if (Directory.Exists(workspace.Text)) picker.SelectedPath = workspace.Text;
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        workspace.Text = Path.GetFullPath(picker.SelectedPath);
        managedMode = WorkspaceInitializer.Available && ManagedSetup.IsManagedWorkspace(workspace.Text);
        setupChoicePending = false;
        ShowStatus("Workspace selected. Verify it is your own dedicated NetFusion 2.0 installation.");
    }

    private bool ChooseManagedStartup()
    {
        if (!setupChoicePending) return true;
        var previous = ManagedSetup.LastSelection();
        if (previous.CurrentReleaseDecision && previous.Root is not null)
        {
            workspace.Text = previous.Root;
            setupChoicePending = false;
            return true;
        }
        string current = WorkspaceInitializer.Destination;
        string[] existing = ManagedSetup.ExistingWorkspaces();
        string? old = previous.Root ?? existing.FirstOrDefault(p => !p.Equals(current, StringComparison.OrdinalIgnoreCase));
        if (Directory.Exists(current) && ManagedSetup.IsManagedWorkspace(current) && old is null)
        { workspace.Text = current; setupChoicePending = false; return true; }
        if (old is not null && !old.Equals(current, StringComparison.OrdinalIgnoreCase))
        {
            var answer = MessageBox.Show(this,
                "A previous managed NetFusion workspace contains your existing configuration and investigation data. " +
                "Yes: reopen that workspace with its earlier packaged engine. No: create a separate new workspace for this revision. " +
                "Your previous evidence is preserved but is NOT migrated automatically. Cancel returns to the launcher.",
                "Preserve or prepare a new workspace", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Warning);
            if (answer == DialogResult.Cancel) { ShowStatus("No workspace changed. Choose a workspace or click Start."); return false; }
            workspace.Text = answer == DialogResult.Yes ? old : current;
        }
        else
        {
            string legacy = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetFusion2", "Workspace");
            if (Directory.Exists(legacy) && !Directory.Exists(current) &&
                MessageBox.Show(this, "An older manually configured workspace exists. Its source, credentials and evidence will not be changed or migrated. Create a separate managed workspace now? Cancel to select the old workspace manually.",
                    "Existing workspace found", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
            { ShowStatus("Existing workspace remains untouched. Choose a workspace or click Start."); return false; }
            workspace.Text = current;
        }
        setupChoicePending = false;
        return true;
    }

    private async Task<bool> PrepareManagedAsync(StartupProfile profile, CancellationToken ct)
    {
        bool live = profile == StartupProfile.LiveCapture;
        // Before consent, downloads, configuration or local database startup.
        // Manually selected --root workflows do not enter this managed path.
        ManagedSetup.RequireOrdinaryManagedAccount();
        string consent = Path.Combine(ManagedSetup.Home, "Vendor-terms-accepted-20261226");
        if (!File.Exists(consent))
        {
            var response = MessageBox.Show(this,
                "NetFusion needs private copies of Node.js (OpenJS), portable CPython (Astral), MySQL Community Server (Oracle), " +
                "and PostgreSQL (EDB). It downloads these from their publishers to your Windows account, verifies checksums, " +
                "and creates dedicated local databases. Allow these downloads and installation under the vendor terms? " +
                (live ? "Wireshark and Npcap remain vendor-interactive installs, if needed. No subscription or purchase is made."
                      : "TShark remains a vendor-interactive setup if needed. Npcap is not required or checked in this profile. No subscription or purchase is made."),
                "Prepare NetFusion 2.0", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            if (response != DialogResult.OK) { ShowStatus("Setup cancelled. Click Start to try again."); return false; }
        }
        ShowStatus("Preparing the verified private runtime packages. First setup downloads approximately 800 MB…");
        await ManagedSetup.PrepareRuntimesAsync(new Progress<string>(ShowStatus), ct);
        if (!File.Exists(consent)) File.WriteAllText(consent, "Accepted by interactive user; local package downloads only.");
        string selectedWorkspace = workspace.Text;
        workspace.Text = await Task.Run(() => ManagedSetup.PrepareWorkspace(selectedWorkspace, ct), ct);
        ManagedSetup.SaveSelection(workspace.Text);
        var rows = await Task.Run(() => PrerequisiteInventory.Check(workspace.Text, inspectNpcap: live), ct);
        if (!MicrosoftRuntimeSetup.VcRuntimeReady())
        {
            if (MessageBox.Show(this, "Microsoft Visual C++ x64 Runtime is required by local database components. Download and open Microsoft's authenticated installer? Complete the normal vendor consent prompts.",
                "Microsoft runtime required", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
            { ShowStatus("Required Microsoft runtime setup cancelled. Click Start to resume."); return false; }
            await MicrosoftRuntimeSetup.InstallAsync(true, new Progress<string>(ShowStatus), ct);
            if (!MicrosoftRuntimeSetup.VcRuntimeReady())
            { ShowStatus("Microsoft Visual C++ runtime not yet detected. Restart Windows if requested, then retry."); return false; }
        }
        if (rows.Single(r => r.Definition.Key == "webview").State != PrerequisiteState.Ready)
        {
            if (MessageBox.Show(this, "Microsoft WebView2 Evergreen Runtime is needed for the native application view. Download and open Microsoft's authenticated installer?",
                "Microsoft runtime required", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
            { ShowStatus("Required Microsoft runtime setup cancelled. Click Start to resume."); return false; }
            await MicrosoftRuntimeSetup.InstallAsync(false, new Progress<string>(ShowStatus), ct);
            rows = await Task.Run(() => PrerequisiteInventory.Check(workspace.Text, inspectNpcap: live), ct);
            if (rows.Single(r => r.Definition.Key == "webview").State != PrerequisiteState.Ready)
            { ShowStatus("WebView2 installation is not yet detected. Restart Windows if requested, then retry."); return false; }
        }
        if (rows.Single(r => r.Definition.Key == "tshark").State != PrerequisiteState.Ready)
        {
            if (MessageBox.Show(this, "Wireshark with TShark is required. NetFusion can download and open its verified official installer. " +
                (live ? "Select TShark and follow the publisher's license and Windows prompts. Continue?"
                      : "Select TShark. If the vendor installer offers the optional Npcap driver, leave it unselected. Follow the publisher's terms. Continue?"),
                "Install the required packet decoder", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK)
            {
                ShowStatus("Packet decoder installer cancelled. Click Start to resume."); return false;
            }
            string folder = Path.Combine(ManagedSetup.Home, "Downloads", "Wireshark-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            ShowStatus("Downloading and verifying the official Wireshark installer…");
            await WiresharkDownload.DownloadAsync(folder);
            ct.ThrowIfCancellationRequested();
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(folder, WiresharkDownload.FileName)) { UseShellExecute = true });
            if (p is null) throw new InvalidOperationException("Wireshark installer could not open.");
            ShowStatus("Complete the Wireshark installer window. NetFusion will recheck automatically.");
            await p.WaitForExitAsync(ct);
            rows = await Task.Run(() => PrerequisiteInventory.Check(workspace.Text, inspectNpcap: live), ct);
            if (rows.Single(r => r.Definition.Key == "tshark").State != PrerequisiteState.Ready)
            { ShowStatus("Wireshark/TShark setup is incomplete. Click Start to retry."); return false; }
        }
        if (live && rows.Single(r => r.Definition.Key == "npcap").State != PrerequisiteState.Ready)
        {
            if (MessageBox.Show(this,
                "Npcap is required but separately licensed. Open its official download page, install the permitted driver yourself, " +
                "then return and click Start. Follow your organization's driver permissions; NetFusion never changes them.",
                "Complete required Npcap setup", MessageBoxButtons.OKCancel, MessageBoxIcon.Information) == DialogResult.OK)
                Process.Start(new ProcessStartInfo("https://npcap.com/#download") { UseShellExecute = true });
            ShowStatus("After completing the official Npcap installer, click Start to resume. Your other components are ready.");
            return false;
        }
        if (await ManagedSetup.PreparePrebuiltFrontendAsync(workspace.Text,new Progress<string>(ShowStatus),ct))
            Environment.SetEnvironmentVariable("NF_PREBUILT_FRONTEND_READY",workspace.Text);
        Environment.SetEnvironmentVariable("NF_MANAGED_WORKSPACE", workspace.Text);
        return true;
    }

    private void Start()
    {
        if (stopping || lifecycle.OwnsProcess || lifecycle.IsRunning || startupTask is { IsCompleted: false }) return;
        StartupProfile profile = SelectedProfile;
        if (managedMode && !ChooseManagedStartup()) return;
        if (!managedMode && string.IsNullOrWhiteSpace(workspace.Text)) { PickWorkspace(); if (string.IsNullOrWhiteSpace(workspace.Text)) return; }
        startupCancellation?.Dispose();
        startupCancellation = new CancellationTokenSource();
        startupTask = StartAsync(workspace.Text, profile, startupCancellation.Token);
    }

    private async Task StartAsync(string root, StartupProfile profile, CancellationToken ct)
    {
        bool live = profile == StartupProfile.LiveCapture;
        SetControls(true, false);
        ShowStatus(live ? "Checking live-capture prerequisites…" : "Checking offline-investigation prerequisites…");
        bool servicesReady = false;
        Environment.SetEnvironmentVariable("NF_PREBUILT_FRONTEND_READY",null);
        try
        {
            if (managedMode)
            {
                if (!await PrepareManagedAsync(profile, ct)) { SetControls(false, false); return; }
                root = workspace.Text;
            }
            else Environment.SetEnvironmentVariable("NF_MANAGED_WORKSPACE", null);
            var rows = await Task.Run(() => PrerequisiteInventory.Check(root, inspectNpcap: live), ct);
            ct.ThrowIfCancellationRequested();
            if (rows.Single(r => r.Definition.Key == "tshark").State != PrerequisiteState.Ready)
                throw new InvalidOperationException("Required TShark could not be verified. Open the prerequisite checklist, install Wireshark with TShark selected, or configure an absolute local TSHARK_PATH in .env.native. Recheck and retry.");
            if (live && rows.Single(r => r.Definition.Key == "npcap").State != PrerequisiteState.Ready)
                throw new InvalidOperationException("Required Npcap driver installation could not be verified. Open the prerequisite checklist, select Npcap and its official vendor page, install or repair under the applicable license, then recheck. Do not use WinPcap as a substitute.");
            await lifecycle.StartAsync(root, ct, profile);
            servicesReady = true;
            ct.ThrowIfCancellationRequested();
            ShowStatus("Local services ready. Opening the dedicated application view…");
            var localBrowser = new WebView2 { Dock = DockStyle.Fill, Visible = false };
            browser = localBrowser;
            content.Controls.Add(localBrowser);
            var policy = new SecureWebView(this, ShowStatus, lifecycle.HasTrustedFrontend);
            await policy.InitializeAsync(localBrowser, Program.ProfileDirectory(root));
            ct.ThrowIfCancellationRequested();
            if (!lifecycle.HasTrustedFrontend())
                throw new InvalidOperationException("Local service ownership was lost.");
            var core = localBrowser.CoreWebView2;
            core.HistoryChanged += (_, _) => {
                backItem.Enabled = core.CanGoBack;
                forwardItem.Enabled = core.CanGoForward;
            };
            core.NavigationCompleted += (_, e) => {
                ShowStatus(e.IsSuccess
                    ? live ? "Connected to the local NetFusion 2.0 workspace."
                           : "Offline investigation · Imported evidence only · Live capture and active scans disabled."
                    : "Local navigation failed. Reload or stop services and retry.");
            };
            core.ProcessFailed += (_, _) => ShowStatus("The desktop view stopped unexpectedly. Return to launcher and retry.");
            localBrowser.Visible = true;
            localBrowser.BringToFront();
            landing.Visible = false;
            core.Navigate(OriginPolicy.Origin);
            SetControls(false, true);
        }
        catch (OperationCanceledException)
        {
            await CleanupFailedStartAsync("Startup cancelled. No external services were stopped.");
        }
        catch (Microsoft.Web.WebView2.Core.WebView2RuntimeNotFoundException)
        {
            await CleanupFailedStartAsync("Microsoft Edge WebView2 Runtime is missing. Install the official Evergreen runtime and retry.");
        }
        catch (Exception e)
        {
            // Lifecycle guarantees its own user-facing errors contain no
            // credentials. Generic shell exceptions remain intentionally opaque.
            string message = !servicesReady && e is InvalidOperationException
                ? e.Message
                : "Startup failed. Check prerequisites and the local runtime logs, then retry.";
            await CleanupFailedStartAsync(message);
        }
    }

    private void SessionLost()
    {
        if (IsDisposed || Disposing) return;
        try
        {
            BeginInvoke((Action)(async () =>
            {
                if (IsDisposed || Disposing || stopping) return;
                // Never leave a browser pointed at an origin after the
                // owned listener disappears or is replaced.
                startupCancellation?.Cancel();
                if (!landing.Visible) RemoveBrowser();
                await StopAndShowLauncherAsync();
                ShowStatus("The owned local services stopped or changed identity. The desktop view was closed; restart safely.");
            }));
        }
        catch (InvalidOperationException) { }
    }

    private void RemoveBrowser()
    {
        if (browser is null) return;
        content.Controls.Remove(browser);
        browser.Dispose();
        browser = null;
        landing.Visible = true;
        landing.BringToFront();
    }

    private async Task CleanupFailedStartAsync(string message)
    {
        RemoveBrowser();
        try { await lifecycle.StopAsync(); }
        catch { message = "Startup stopped incompletely. Inspect the local runtime and try Exit."; }
        SetControls(false, false);
        ShowStatus(message);
    }

    private async Task StopAndShowLauncherAsync()
    {
        if (stopping) return;
        stopping = true;
        SetControls(true, false);
        ShowStatus("Stopping only services owned by this desktop session…");
        startupCancellation?.Cancel();
        try
        {
            if (startupTask is not null) await startupTask;
            RemoveBrowser();
            await lifecycle.StopAsync();
            ShowStatus("Workspace stopped. Evidence and account configuration are preserved.");
        }
        catch
        {
            ShowStatus("Unable to finish shutdown. Retry Stop or check local runtime logs.");
        }
        finally
        {
            stopping = false;
            SetControls(false, false);
        }
    }

    private async void ClosingAsync(object? sender, FormClosingEventArgs args)
    {
        if (allowClose) return;
        args.Cancel = true;
        // Stop owns only processes started by this very application; external
        // database services and evidence files are never deleted.
        if (stopping) return;
        await StopAndShowLauncherAsync();
        try { await lifecycle.DisposeAsync(); }
        catch { /* OS closes the owned process job on process exit. */ }
        startupCancellation?.Dispose();
        startupCancellation = null;
        allowClose = true;
        Close();
    }
}
