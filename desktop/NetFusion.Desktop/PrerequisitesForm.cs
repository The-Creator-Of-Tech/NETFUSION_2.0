using System.Diagnostics;

namespace NetFusion.Desktop;

/// <summary>Native, explicitly user-initiated download-only prerequisite assistant.</summary>
internal sealed class PrerequisitesForm : Form
{
    private readonly string? workspace;
    private readonly bool live;
    private IReadOnlyList<PrerequisiteResult> results = [];
    private readonly ListView inventory = new() {
        Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true,
        CheckBoxes = true, MultiSelect = false, HideSelection = false
    };
    private readonly Button check = new() { Text = "Recheck", AutoSize = true };
    private readonly Button download = new() { Text = "Download selected missing installers", AutoSize = true };
    private readonly Button vendor = new() { Text = "Official vendor page", AutoSize = true };
    private readonly Button folder = new() { Text = "Open download folder", AutoSize = true, Enabled = false };
    private readonly Button close = new() { Text = "Close checklist", AutoSize = true };
    private readonly Label status = new() { Dock = DockStyle.Fill, AutoEllipsis = true };
    private readonly Label configuration = new() { Dock = DockStyle.Fill, AutoEllipsis = true };
    private bool busy, filling;
    private string? downloadDirectory;

    internal PrerequisitesForm(string? workspace, StartupProfile profile = StartupProfile.LiveCapture)
    {
        this.workspace = workspace;
        live = profile == StartupProfile.LiveCapture;
        Text = "NetFusion 2.0 — Prerequisite checklist";
        ClientSize = new Size(1120, 690);
        MinimumSize = new Size(820, 540);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 10F);
        AutoScaleMode = AutoScaleMode.Dpi;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), ColumnCount = 1, RowCount = 6 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        foreach (var row in new[] { 42F, 108F, 0F, 62F, 62F, 58F })
            layout.RowStyles.Add(row == 0 ? new RowStyle(SizeType.Percent,100) : new RowStyle(SizeType.Absolute,row));
        var title = new Label { Dock = DockStyle.Fill, Font = new Font("Segoe UI",18F,FontStyle.Bold),
            Text = "Check this Windows workstation" };
        var intro = new Label { Dock = DockStyle.Fill, Text =
            (live ? "Read-only version inventory. TShark and Npcap are required; Nmap is optional. Select TShark in the Wireshark installer and obtain Npcap separately from its official vendor page (Free/OEM license terms apply). Required downloadable missing packages are preselected. "
                 : "Offline investigation inventory. TShark is required. Npcap is not inspected or required in this profile. No capture or active scans. Select TShark and skip the optional driver if offered by the vendor installer. ") +
            "Downloads use Microsoft WinGet or a fixed checksum-verified Wireshark installer, not installation. Installers are not executed and license prompts are yours. " +
            "Verified catalog pins can lag current vendor security patches; use official vendor pages for newer releases." };
        inventory.Columns.Add("Component",280);
        inventory.Columns.Add("Required?",95);
        inventory.Columns.Add("Inventory",165);
        inventory.Columns.Add("Observed version / evidence",510);
        inventory.ShowItemToolTips = true;
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = true, FlowDirection = FlowDirection.LeftToRight };
        buttons.Controls.AddRange([check,download,vendor,folder,close]);
        layout.Controls.Add(title,0,0);
        layout.Controls.Add(intro,0,1);
        layout.Controls.Add(inventory,0,2);
        layout.Controls.Add(configuration,0,3);
        layout.Controls.Add(buttons,0,4);
        layout.Controls.Add(status,0,5);
        Controls.Add(layout);
        AcceptButton = close;
        close.Click += (_,_) => Close();
        check.Click += async (_,_) => await RefreshAsync();
        download.Click += async (_,_) => await DownloadAsync();
        vendor.Click += (_,_) => OpenVendor();
        folder.Click += (_,_) => OpenFolder();
        inventory.ItemCheck += (_, e) => {
            if (filling) return;
            if (busy || e.Index >= results.Count || results[e.Index].State != PrerequisiteState.Missing
                || !PrerequisiteCatalog.CanDownload(results[e.Index].Definition))
                e.NewValue = e.CurrentValue;
        };
        FormClosing += (_,e) => { if (busy) e.Cancel = true; };
        Shown += async (_,_) => await RefreshAsync();
    }

    private void SetBusy(bool value)
    {
        busy = value;
        check.Enabled = !value;
        download.Enabled = !value;
        vendor.Enabled = !value;
        close.Enabled = !value;
        folder.Enabled = !value && downloadDirectory is not null;
    }

    private string ConfigStatus()
    {
        if (string.IsNullOrWhiteSpace(workspace))
            return "Database setup: choose or initialize your dedicated workspace. Installing servers does not configure databases.";
        try
        {
            Lifecycle.ValidateConfig(Lifecycle.ValidateRoot(workspace));
            return "Database setup: local configuration syntax validated. Server availability, credentials and schemas will be verified during native startup.";
        }
        catch
        {
            return "Database setup: private .env.native is missing or not valid for dedicated loopback databases. Consult the installation guide.";
        }
    }

    private async Task RefreshAsync()
    {
        if (busy) return;
        SetBusy(true);
        status.Text = "Reading installed program metadata; no software is executed by the inventory.";
        try
        {
            results = await Task.Run(() => PrerequisiteInventory.Check(workspace, inspectNpcap: live));
            filling = true;
            inventory.BeginUpdate();
            try
            {
                inventory.Items.Clear();
                foreach (var result in results)
                {
                    var d = result.Definition;
                    var row = new ListViewItem(d.Name) {
                        ToolTipText = result.Details + (!PrerequisiteCatalog.CanDownload(d) ? " Vendor page only." : "")
                    };
                    row.SubItems.Add(d.Required ? "Required" : "Optional");
                    row.SubItems.Add(result.State switch {
                        PrerequisiteState.Ready => "Version detected",
                        PrerequisiteState.Missing => "Not detected",
                        PrerequisiteState.Incompatible => "Version mismatch",
                        _ => "Needs verification"
                    });
                    row.SubItems.Add(result.Details);
                    row.Checked = d.Required && PrerequisiteCatalog.CanDownload(d) && result.State == PrerequisiteState.Missing;
                    if (result.State == PrerequisiteState.Incompatible) row.ForeColor = Color.DarkRed;
                    inventory.Items.Add(row);
                    if (d.Key == "npcap" && result.State != PrerequisiteState.Ready)
                        row.Selected = true;
                }
            }
            finally { inventory.EndUpdate(); filling = false; }
            configuration.Text = ConfigStatus();
            status.Text = "Inventory complete. Versions are not architecture, service, configuration or patch-security guarantees. Restart the app after PATH changes.";
        }
        catch { status.Text = "Inventory could not be completed. Use official vendor pages and retry."; }
        finally { SetBusy(false); }
    }

    private void OpenVendor()
    {
        if (busy || inventory.SelectedIndices.Count != 1) { status.Text = "Select one component to open its official vendor page."; return; }
        var def = results[inventory.SelectedIndices[0]].Definition;
        if (!PrerequisiteCatalog.Definitions.Contains(def)) return;
        try
        {
            // Only fixed trusted catalog URLs; never navigate external sites
            // inside the authenticated NetFusion WebView session.
            Process.Start(new ProcessStartInfo(def.VendorUrl) { UseShellExecute = true });
        }
        catch { status.Text = "Unable to open the vendor page: " + def.VendorUrl; }
    }

    private void OpenFolder()
    {
        if (downloadDirectory is null || !Directory.Exists(downloadDirectory)) return;
        try { Process.Start(new ProcessStartInfo(downloadDirectory) { UseShellExecute = true }); }
        catch { status.Text = "Download folder: " + downloadDirectory; }
    }

    private async Task DownloadAsync()
    {
        if (busy) return;
        var selected = inventory.CheckedIndices.Cast<int>().Where(i=>i<results.Count)
            .Select(i=>results[i].Definition.Key).ToArray();
        if (selected.Length == 0) { status.Text = "Select an eligible missing package first."; return; }
        SetBusy(true);
        try
        {
            // Recheck before side effects; never download an installed,
            // incompatible or ambiguous item from stale checklist results.
            var latest = await Task.Run(() => PrerequisiteInventory.Check(workspace, inspectNpcap: live));
            var plan = PrerequisiteCatalog.PlanDownloads(latest, selected);
            if (plan.Count == 0) { status.Text = "No selected item remains eligible. Recheck the inventory."; return; }
            string? winget = null;
            bool needsWinGet = plan.Any(item => item.WingetId is not null);
            if (needsWinGet)
            {
                winget = TrustedWinGet.Resolve();
                status.Text = "Verifying Microsoft's default WinGet source…";
                if (winget is not null && !await VerifySourceAsync(winget)) winget = null;
            }

            string baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"NetFusion2");
            Directory.CreateDirectory(baseDir);
            if ((File.GetAttributes(baseDir) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Download folder is a reparse point.");
            string parent = Path.Combine(baseDir,"PrerequisiteDownloads");
            Directory.CreateDirectory(parent);
            if ((File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Download folder is a reparse point.");
            downloadDirectory = Path.Combine(parent, DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(downloadDirectory);
            var outcomes = new List<string>();
            foreach (var item in plan.OrderByDescending(item => item.Key == "tshark"))
            {
                string itemFolder = Path.Combine(downloadDirectory,item.Key);
                Directory.CreateDirectory(itemFolder);
                if (item.Key == "tshark")
                {
                    status.Text = "Downloading official Wireshark 4.6.11 x64; verifying SHA256 and size (up to five minutes).";
                    try
                    {
                        await WiresharkDownload.DownloadAsync(itemFolder);
                        outcomes.Add(item.Name + ": downloaded; exact size and SHA256 verified");
                    }
                    catch { outcomes.Add(item.Name + ": download or verification failed; use official vendor page"); }
                    continue;
                }
                if (winget is null)
                {
                    outcomes.Add(item.Name + ": official WinGet source unavailable; use official vendor page");
                    continue;
                }
                var info = new ProcessStartInfo(winget) {
                    UseShellExecute = true, WorkingDirectory = itemFolder,
                    WindowStyle = ProcessWindowStyle.Normal
                };
                foreach (var arg in PrerequisiteCatalog.BuildDownloadArguments(item,itemFolder)) info.ArgumentList.Add(arg);
                status.Text = $"Downloading {item.Name}. Follow WinGet's visible console prompts; Ctrl+C / close console to cancel. No license is accepted by NetFusion.";
                try
                {
                    using var child = Process.Start(info);
                    if (child is null) { outcomes.Add(item.Name + ": could not launch"); break; }
                    // The visible official console owns any interactive user
                    // prompts. No hidden input or automatic agreement is sent.
                    await child.WaitForExitAsync();
                    bool files = Directory.EnumerateFiles(itemFolder,"*",SearchOption.TopDirectoryOnly).Any(path =>
                    {
                        var ext = Path.GetExtension(path);
                        var file = new FileInfo(path);
                        return new[] {".exe",".msi",".msix",".msixbundle",".appx",".appxbundle",".zip"}.Contains(ext,StringComparer.OrdinalIgnoreCase)
                            && file.Length > 0 && (file.Attributes & FileAttributes.ReparsePoint) == 0;
                    });
                    bool ok = child.ExitCode == 0 && files;
                    outcomes.Add(item.Name + (ok ? ": downloaded" : $": not confirmed (exit {child.ExitCode}); stopped remaining downloads"));
                    if (!ok) break;
                }
                catch { outcomes.Add(item.Name + ": unable to download; stopped remaining downloads"); break; }
            }
            status.Text = string.Join("; ", outcomes) + ". Downloads only; run chosen vendor installers manually, then restart/recheck.";
            MessageBox.Show(this,string.Join(Environment.NewLine,outcomes) + "\n\nSaved to:\n" + downloadDirectory
                + "\n\nNo installer was executed. Review publishers, license terms, versions and signatures before installing.",
                "Prerequisite download results",MessageBoxButtons.OK,MessageBoxIcon.Information);
        }
        catch { status.Text = "Download setup failed; no installer was executed. Use the vendor pages or retry."; }
        finally { SetBusy(false); }
    }

    private static async Task<bool> VerifySourceAsync(string winget)
    {
        try
        {
            var info = new ProcessStartInfo(winget) {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var arg in new[] {"source","export","--name","winget","--disable-interactivity"})
                info.ArgumentList.Add(arg);
            using var child = Process.Start(info);
            if (child is null) return false;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var stdout = child.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = child.StandardError.ReadToEndAsync(timeout.Token);
            try { await child.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { if (!child.HasExited) child.Kill(); } catch { }
                return false;
            }
            string text = await stdout;
            await stderr;
            return child.ExitCode == 0 && TrustedWinGet.IsOfficialSourceExport(text);
        }
        catch { return false; }
    }
}
