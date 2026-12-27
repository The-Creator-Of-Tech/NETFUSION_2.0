using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace NetFusion.Desktop;

/// <summary>Shared origin-pinned WebView setup for production and the CI-only test harness.</summary>
internal sealed class SecureWebView
{
    internal int BlockedNavigations { get; private set; }
    internal int BlockedResources { get; private set; }
    internal int BlockedPopups { get; private set; }
    private readonly Form owner;
    private readonly Action<string> status;
    private readonly Func<bool> sessionTrusted;

    internal SecureWebView(Form owner, Action<string> status, Func<bool>? sessionTrusted = null)
    {
        this.owner = owner;
        this.status = status;
        this.sessionTrusted = sessionTrusted ?? (() => true);
    }

    private bool Trusted()
    {
        try { return sessionTrusted(); }
        catch { return false; }
    }
    internal async Task InitializeAsync(WebView2 view, string profile)
    {
        // Do not use the user's general browser profile. The WebView contains
        // only a single NetFusion workspace and its local first-party session.
        // Do not let a process-level override redirect the private profile,
        // run a different browser executable or enable remote debug flags.
        foreach (string key in new[] {
            "WEBVIEW2_USER_DATA_FOLDER", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER"
        })
            if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(key)))
                throw new InvalidOperationException("WebView2 environment override refused.");
        var options = new CoreWebView2EnvironmentOptions { AdditionalBrowserArguments = "--no-proxy-server" };
        var env = await CoreWebView2Environment.CreateAsync(null, profile, options);
        await view.EnsureCoreWebView2Async(env);
        var c = view.CoreWebView2;
        var s = c.Settings;
        s.AreHostObjectsAllowed = false;
        s.IsWebMessageEnabled = false;
        s.AreDevToolsEnabled = false;
        s.AreDefaultContextMenusEnabled = false;
        s.AreBrowserAcceleratorKeysEnabled = false;
        s.IsGeneralAutofillEnabled = false;
        s.IsPasswordAutosaveEnabled = false;
        s.IsStatusBarEnabled = false;
        s.IsBuiltInErrorPageEnabled = false;
        // Retain ordinary script dialogs because existing review workflows use
        // confirm() to prevent accidental loss of unsaved local evidence.
        view.AllowExternalDrop = false;
        c.NavigationStarting += (_, e) => {
            if (!Trusted() || !OriginPolicy.IsOrigin(e.Uri)) {
                e.Cancel = true; BlockedNavigations++;
                status("Blocked navigation outside the local NetFusion workspace.");
            }
        };
        c.FrameNavigationStarting += (_, e) => {
            if (!Trusted() || !OriginPolicy.IsOrigin(e.Uri)) {
                e.Cancel = true; BlockedNavigations++;
            }
        };
        c.NewWindowRequested += (_, e) => {
            // A single application window; even same-origin popups must not
            // create uncontrolled WebViews. Ordinary links may use navigation.
            e.Handled = true;
            BlockedPopups++;
            status("Blocked a popup. Open the relevant local panel in this window.");
        };
        c.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
        c.BasicAuthenticationRequested += (_, e) => e.Cancel = true;
        c.LaunchingExternalUriScheme += (_, e) => e.Cancel = true;
        c.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All,
            CoreWebView2WebResourceRequestSourceKinds.All);
        c.WebResourceRequested += (_, e) => {
            string uri = e.Request.Uri;
            bool embeddedImageOrFont = uri.StartsWith("data:", StringComparison.OrdinalIgnoreCase)
                && (e.ResourceContext == CoreWebView2WebResourceContext.Image
                    || e.ResourceContext == CoreWebView2WebResourceContext.Font
                    || e.ResourceContext == CoreWebView2WebResourceContext.Media);
            if (!Trusted() || (!OriginPolicy.IsOrigin(uri) && !OriginPolicy.IsOwnedBlob(uri) && !embeddedImageOrFont))
            {
                BlockedResources++;
                e.Response = c.Environment.CreateWebResourceResponse(null, 403, "Blocked by desktop policy",
                    "Content-Type: text/plain\r\nCache-Control: no-store");
            }
        };
        c.DownloadStarting += (_, e) => HandleDownload(view, e);
    }

    private void HandleDownload(WebView2 view, CoreWebView2DownloadStartingEventArgs e)
    {
        e.Handled = true;
        // Never download from another origin or from an untrusted current
        // document. Native save dialog explicitly authorizes each path.
        if (!Trusted() || !OriginPolicy.IsOrigin(view.Source?.AbsoluteUri) || !OriginPolicy.IsDownload(e.DownloadOperation.Uri))
        {
            e.Cancel = true;
            status("Blocked download outside the local workspace.");
            return;
        }

        var deferral = e.GetDeferral();
        // WebView2 events cannot safely open modal dialogs synchronously.
        // Post to the UI queue and complete the event deferral after selection.
        try
        {
            owner.BeginInvoke((Action)(() =>
            {
                try
                {
                    string suggested = Path.GetFileName(e.ResultFilePath);
                    foreach (char ch in Path.GetInvalidFileNameChars())
                        suggested = suggested.Replace(ch, '_');
                    if (string.IsNullOrWhiteSpace(suggested)) suggested = "netfusion-export";
                    bool pdf = string.Equals(e.DownloadOperation.MimeType, "application/pdf", StringComparison.OrdinalIgnoreCase);
                    if (pdf && !suggested.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase)) suggested += ".pdf";
                    string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                    using var dialog = new SaveFileDialog {
                        Title = "Save local NetFusion export", FileName = suggested,
                        OverwritePrompt = true, CheckPathExists = true,
                        AddExtension = pdf, DefaultExt=pdf ? "pdf" : "", ValidateNames = true, InitialDirectory=Directory.Exists(downloads)?downloads:Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), Filter=pdf?"PDF report (*.pdf)|*.pdf":"All files (*.*)|*.*"
                    };
                    if (owner.IsDisposed || !Trusted() || dialog.ShowDialog(owner) != DialogResult.OK || !Trusted())
                        e.Cancel = true;
                    else
                        e.ResultFilePath = dialog.FileName;
                }
                catch { e.Cancel = true; }
                finally { deferral.Complete(); }
            }));
        }
        catch
        {
            e.Cancel = true;
            deferral.Complete();
        }
    }
}
