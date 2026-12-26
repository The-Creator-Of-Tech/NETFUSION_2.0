using Microsoft.Web.WebView2.WinForms;

namespace NetFusion.Desktop;

internal sealed class MainForm : Form
{
    private readonly Lifecycle lifecycle = new();
    private readonly Panel content = new() { Dock = DockStyle.Fill, BackColor = Color.FromArgb(15, 23, 42) };
    private readonly Panel landing = new() { Dock = DockStyle.Fill, BackColor = Color.FromArgb(15, 23, 42) };
    private readonly TextBox workspace = new() { ReadOnly = true, Dock = DockStyle.Fill };
    private readonly Label startupStatus = new() { AutoSize = false, Height = 54, Dock = DockStyle.Top,
        ForeColor = Color.FromArgb(191, 219, 254), TextAlign = ContentAlignment.MiddleLeft };
    private readonly Button start = new() { Text = "Start NetFusion", AutoSize = true };
    private readonly Button browse = new() { Text = "Choose workspace…", AutoSize = true };
    private readonly Button initialize = new() { Text = "Initialize clean workspace", AutoSize = true };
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

    internal MainForm(string? initialWorkspace, bool openPrerequisites = false)
    {
        Text = "NetFusion 2.0 — Desktop Investigator";
        ClientSize = new Size(1320, 840);
        MinimumSize = new Size(840, 650);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 10F);
        AutoScaleMode = AutoScaleMode.Dpi;
        Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;

        workspace.Text = initialWorkspace ?? "";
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
        Shown += async (_, _) =>
        {
            // Read-only inventory on every normal launch, and installer
            // explicitly opens the full native checklist after installation.
            start.Enabled = false;
            string selectedRoot = workspace.Text;
            var rows = await Task.Run(() => PrerequisiteInventory.Check(selectedRoot));
            if (IsDisposed || Disposing) return;
            start.Enabled = true;
            if (openPrerequisites || rows.Any(r => r.Definition.Required && r.State != PrerequisiteState.Ready))
                ShowPrerequisites();
        };
        cancel.Click += (_, _) => startupCancellation?.Cancel();
        initialize.Visible = WorkspaceInitializer.Available;
        initialize.Click += (_, _) => InitializeWorkspace();
        stopItem.Click += async (_, _) => await StopAndShowLauncherAsync();
        restartItem.Click += async (_, _) => await StopAndShowLauncherAsync();
        backItem.Click += (_, _) => { if (browser?.CoreWebView2?.CanGoBack == true) browser.CoreWebView2.GoBack(); };
        forwardItem.Click += (_, _) => { if (browser?.CoreWebView2?.CanGoForward == true) browser.CoreWebView2.GoForward(); };
        refreshItem.Click += (_, _) => browser?.CoreWebView2?.Reload();
        lifecycle.StatusChanged += ShowStatus;
        lifecycle.SessionLost += SessionLost;
        FormClosing += ClosingAsync;
        ShowStatus("Select a separate, configured NetFusion 2.0 workspace to start.");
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
            Dock = DockStyle.Top, Height = 476, Padding = new Padding(28),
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
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 50, FlowDirection = FlowDirection.LeftToRight };
        start.Padding = new Padding(14, 6, 14, 6);
        cancel.Padding = new Padding(14, 6, 14, 6);
        buttons.Controls.Add(start);
        buttons.Controls.Add(initialize);
        buttons.Controls.Add(cancel);
        var note = Label("First launch may take several minutes. Native prerequisites: Node.js 24, Python 3.12, " +
            "dedicated MySQL and PostgreSQL databases, required TShark and Npcap, and a configured .env.native. " +
            "Consult the included installation guide; credentials are not displayed here.", 82, 10);
        // Dock Top order is reverse addition order.
        card.Controls.Add(note);
        card.Controls.Add(startupStatus);
        card.Controls.Add(buttons);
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
        start.Enabled = !busy && !online;
        initialize.Enabled = !busy && !online && WorkspaceInitializer.Available;
        browse.Enabled = !busy && !online;
        workspaceItem.Enabled = !busy && !online;
        prerequisitesItem.Enabled = !busy && !online;
        cancel.Enabled = busy;
        stopItem.Enabled = online || lifecycle.OwnsProcess;
        restartItem.Enabled = online;
        refreshItem.Enabled = online;
        backItem.Enabled = online && browser?.CoreWebView2?.CanGoBack == true;
        forwardItem.Enabled = online && browser?.CoreWebView2?.CanGoForward == true;
    }

    private void ShowPrerequisites()
    {
        if (stopping || startupTask is { IsCompleted: false }) return;
        using var dialog = new PrerequisitesForm(workspace.Text);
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
        ShowStatus("Workspace selected. Verify it is your own dedicated NetFusion 2.0 installation.");
    }

    private void InitializeWorkspace()
    {
        if (stopping || startupTask is { IsCompleted: false }) return;
        if (Directory.Exists(WorkspaceInitializer.Destination) || File.Exists(WorkspaceInitializer.Destination))
        {
            ShowStatus("Clean workspace already exists. Select it using Choose workspace. Nothing was overwritten.");
            return;
        }
        startupCancellation?.Dispose();
        startupCancellation = new CancellationTokenSource();
        startupTask = InitializeWorkspaceAsync(startupCancellation.Token);
    }

    private async Task InitializeWorkspaceAsync(CancellationToken token)
    {
        SetControls(true, false);
        ShowStatus("Verifying the packaged source archive and preparing a clean workspace…");
        try
        {
            workspace.Text = await Task.Run(() => WorkspaceInitializer.Initialize(token), token);
            ShowStatus("Clean workspace ready. Configure its .env.native with dedicated local database DSNs, then click Start NetFusion.");
        }
        catch (OperationCanceledException) { ShowStatus("Workspace initialization cancelled."); }
        catch { ShowStatus("Workspace initialization refused. Check the installed archive and workspace folder; existing files remain untouched."); }
        finally { SetControls(false, false); }
    }

    private void Start()
    {
        if (stopping || startupTask is { IsCompleted: false }) return;
        if (string.IsNullOrWhiteSpace(workspace.Text)) { PickWorkspace(); if (string.IsNullOrWhiteSpace(workspace.Text)) return; }
        startupCancellation?.Dispose();
        startupCancellation = new CancellationTokenSource();
        startupTask = StartAsync(workspace.Text, startupCancellation.Token);
    }

    private async Task StartAsync(string root, CancellationToken ct)
    {
        SetControls(true, false);
        ShowStatus("Checking workspace and prerequisites…");
        bool servicesReady = false;
        try
        {
            var rows = await Task.Run(() => PrerequisiteInventory.Check(root), ct);
            ct.ThrowIfCancellationRequested();
            if (rows.Single(r => r.Definition.Key == "tshark").State != PrerequisiteState.Ready)
                throw new InvalidOperationException("Required TShark could not be verified. Open the prerequisite checklist, install Wireshark with TShark selected, or configure an absolute local TSHARK_PATH in .env.native. Recheck and retry.");
            if (rows.Single(r => r.Definition.Key == "npcap").State != PrerequisiteState.Ready)
                throw new InvalidOperationException("Required Npcap driver installation could not be verified. Open the prerequisite checklist, select Npcap and its official vendor page, install or repair under the applicable license, then recheck. Do not use WinPcap as a substitute.");
            await lifecycle.StartAsync(root, ct);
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
                    ? "Connected to the local NetFusion 2.0 workspace."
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
