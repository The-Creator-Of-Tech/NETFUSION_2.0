#if DESKTOP_SMOKE
using System.Text.Json;
using Microsoft.Web.WebView2.WinForms;

namespace NetFusion.Desktop;

// Compiled into a dedicated CI acceptance executable only. Normal release
// binaries have no fixture mode; security configuration is identical to the
// real production SecureWebView class.
internal sealed class DesktopSmokeForm : Form
{
    private readonly string resultPath;
    internal int ResultCode { get; private set; } = 1;
    internal DesktopSmokeForm(string resultPath)
    {
        this.resultPath = resultPath;
        Text = "NetFusion Desktop CI — synthetic fixture";
        ClientSize = new Size(900, 650);
        Shown += async (_, _) => await RunAsync();
    }

    private async Task RunAsync()
    {
        var errors = new List<string>();
        bool navigationSuccess = false, pageMarker = false;
        bool hostObjectsAllowed = true, webMessagesEnabled = true, devToolsEnabled = true, externalDropAllowed = true;
        var policy = new SecureWebView(this, _ => {});
        var view = new WebView2 { Dock = DockStyle.Fill };
        Controls.Add(view);
        string profile = Path.Combine(Path.GetDirectoryName(resultPath)!, "WebView2-" + Guid.NewGuid().ToString("N"));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            await policy.InitializeAsync(view, profile).WaitAsync(timeout.Token);
            var core = view.CoreWebView2;
            core.NavigationCompleted += (_, e) => navigationSuccess |= e.IsSuccess;
            core.ProcessFailed += (_, _) => errors.Add("WebView2 process failed");
            hostObjectsAllowed = core.Settings.AreHostObjectsAllowed;
            webMessagesEnabled = core.Settings.IsWebMessageEnabled;
            devToolsEnabled = core.Settings.AreDevToolsEnabled;
            externalDropAllowed = view.AllowExternalDrop;
            core.Navigate(OriginPolicy.Origin);
            while (!timeout.IsCancellationRequested)
            {
                if (navigationSuccess && OriginPolicy.IsOrigin(view.Source?.AbsoluteUri))
                {
                    try
                    {
                        string result = await core.ExecuteScriptAsync("window.__netfusionDesktopSmokeDone === true")
                            .WaitAsync(timeout.Token);
                        pageMarker = result == "true";
                    }
                    catch (InvalidOperationException) { /* Navigation still pending. */ }
                }
                if (pageMarker && policy.BlockedNavigations > 0 && policy.BlockedResources > 0 && policy.BlockedPopups > 0)
                    break;
                await Task.Delay(100, timeout.Token);
            }
        }
        catch (OperationCanceledException) { errors.Add("Timed out waiting for desktop fixture"); }
        catch (Exception e) { errors.Add(e.GetType().Name); }
        bool passed = navigationSuccess && pageMarker && policy.BlockedNavigations > 0
            && policy.BlockedResources > 0 && policy.BlockedPopups > 0
            && !hostObjectsAllowed && !webMessagesEnabled && !devToolsEnabled && !externalDropAllowed
            && errors.Count == 0 && OriginPolicy.IsOrigin(view.Source?.AbsoluteUri);
        // Store only synthetic counters and booleans, never credentials, full
        // URIs, payloads or WebView profile contents.
        try
        {
            File.WriteAllText(resultPath, JsonSerializer.Serialize(new {
                passed, navigationSuccess, pageMarker,
                blockedNavigations = policy.BlockedNavigations,
                blockedResources = policy.BlockedResources,
                blockedPopups = policy.BlockedPopups,
                hostObjectsAllowed, webMessagesEnabled, devToolsEnabled, externalDropAllowed,
                errors
            }, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { passed = false; }
        ResultCode = passed ? 0 : 1;
        view.Dispose();
        Close();
    }
}
#endif
