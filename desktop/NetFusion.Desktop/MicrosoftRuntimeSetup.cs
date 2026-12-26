using System.Diagnostics;
using System.Net.Http;
using Microsoft.Win32;

namespace NetFusion.Desktop;

// Rolling Microsoft prerequisites are authenticated by Windows Authenticode,
// trusted Microsoft publisher, instead of a stale fixed bootstrapper hash.
internal static class MicrosoftRuntimeSetup
{
    internal static bool VcRuntimeReady()
    {
        try
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.OpenSubKey(@"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64");
            string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
            return key?.GetValue("Installed") is int n && n == 1
                && File.Exists(Path.Combine(system, "vcruntime140.dll"))
                && File.Exists(Path.Combine(system, "msvcp140.dll"));
        }
        catch { return false; }
    }

    private static bool Approved(Uri uri)
    {
        string host = uri.IdnHost;
        return uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0 &&
            (host is "go.microsoft.com" or "aka.ms" or "download.microsoft.com" or "download.visualstudio.microsoft.com"
             || host.EndsWith(".download.visualstudio.microsoft.com", StringComparison.OrdinalIgnoreCase)
             || host.EndsWith(".delivery.mp.microsoft.com", StringComparison.OrdinalIgnoreCase));
    }

    internal static async Task InstallAsync(bool vc, IProgress<string> status, CancellationToken ct)
    {
        string title = vc ? "Microsoft Visual C++ x64 Runtime" : "Microsoft WebView2 Evergreen Runtime";
        Uri origin = new(vc ? "https://aka.ms/vs/17/release/vc_redist.x64.exe" : "https://go.microsoft.com/fwlink/p/?LinkId=2124703");
        string folder = Path.Combine(ManagedSetup.Home, "Downloads", "Microsoft-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        string file = Path.Combine(folder, vc ? "vc_redist.x64.exe" : "MicrosoftEdgeWebview2Setup.exe");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(10));
        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        Uri uri = origin;
        bool downloaded = false;
        status.Report("Downloading " + title + " from Microsoft…");
        for (int n = 0; n < 6; n++)
        {
            if (!Approved(uri)) throw new InvalidOperationException("Microsoft runtime download redirected to an unapproved host.");
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var location = response.Headers.Location ?? throw new InvalidOperationException("Microsoft runtime redirect missing.");
                uri = location.IsAbsoluteUri ? location : new Uri(uri, location);
                continue;
            }
            response.EnsureSuccessStatusCode();
            const long max = 128 * 1024 * 1024;
            long? size = response.Content.Headers.ContentLength;
            if (size is <= 0 or > max) throw new InvalidOperationException("Microsoft runtime download exceeds size limit.");
            await using (var output = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true))
            await using (var stream = await response.Content.ReadAsStreamAsync(timeout.Token))
            {
                byte[] buffer = new byte[65536]; long total = 0;
                while (true)
                {
                    int count = await stream.ReadAsync(buffer, timeout.Token);
                    if (count == 0) break;
                    total += count;
                    if (total > max || size.HasValue && total > size) throw new InvalidOperationException("Microsoft runtime too large.");
                    await output.WriteAsync(buffer.AsMemory(0,count), timeout.Token);
                }
                if (total == 0 || size.HasValue && total != size) throw new InvalidOperationException("Microsoft runtime download incomplete.");
            }
            downloaded = true; break;
        }
        if (!downloaded) throw new InvalidOperationException("Microsoft runtime redirects exceeded limit.");
        status.Report("Authenticating Microsoft's signed installer…");
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"WindowsPowerShell\v1.0\powershell.exe"),
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        psi.ArgumentList.Add("-NoProfile"); psi.ArgumentList.Add("-NonInteractive"); psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add("$s=Get-AuthenticodeSignature -LiteralPath $env:NF_VERIFY_INSTALLER; " +
            "if($s.Status -eq 'Valid' -and $s.SignerCertificate -and $s.SignerCertificate.Subject -match '(^|,\\s*)CN=Microsoft Corporation(,|$)'){exit 0}else{exit 9}");
        psi.Environment["NF_VERIFY_INSTALLER"] = file;
        using (var verify = Process.Start(psi) ?? throw new InvalidOperationException("Windows signature verification could not start."))
        {
            var stdout = verify.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = verify.StandardError.ReadToEndAsync(timeout.Token);
            await verify.WaitForExitAsync(timeout.Token);
            await stdout; await stderr;
            if (verify.ExitCode != 0) throw new InvalidOperationException("Microsoft Authenticode signature could not be verified. Installer was not launched.");
        }
        await File.WriteAllTextAsync(file + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=" + origin.AbsoluteUri + "\r\n", ct);
        ct.ThrowIfCancellationRequested();
        using var process = Process.Start(new ProcessStartInfo(file) { UseShellExecute = true })
            ?? throw new InvalidOperationException("Microsoft installer could not open.");
        status.Report("Complete the " + title + " vendor installer and any Windows confirmation prompts.");
        await process.WaitForExitAsync(ct);
        if (process.ExitCode == 3010) throw new InvalidOperationException("Microsoft installation requires a Windows restart. Restart and reopen NetFusion.");
        if (process.ExitCode != 0) throw new InvalidOperationException("Microsoft runtime installation did not complete. Reopen NetFusion to retry.");
    }
}
