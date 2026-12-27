# NetFusion 2.0 Desktop for Windows

This is the dedicated Windows x64 desktop application for the **NetFusion 2.0** private investigation workspace. It uses a native WinForms window and the Microsoft WebView2 Evergreen runtime to display the existing local investigation interface. The desktop shell does not replace the collector, databases, authentication, evidence verification or analysis tools. It does not host a public website or create a cloud service.

## Download and install

1. Download the exact current [Windows Setup (.exe)](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/NetFusion-2.0-Desktop-Setup-x64.exe) and [SHA-256 checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/SHA256SUMS.txt) from [the source-bootstrap pilot release](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.2-windows-continuous-capture-pilot). The earlier pilot uses the advanced/manual setup below. The current public prerelease is unsigned and is not production-certified.
2. Verify the distributed executable against `SHA256SUMS.txt`:

   ```powershell
   Get-FileHash .\NetFusion-2.0-Desktop-Setup-x64.exe -Algorithm SHA256
   ```

   Compare its full 64-character hash with the corresponding line. This verifies the file against the CI artifact's recorded digest, not an independent publisher signature.
3. Close any previous NetFusion desktop window, then run `NetFusion-2.0-Desktop-Setup-x64.exe`. The prerequisite preview displays read-only PATH/registration hints, not definitive version or service checks. It is a per-user installer, creating a Start menu shortcut and optionally a desktop shortcut; administrator privileges are not requested. The build is **unsigned**. Windows may display an unknown-publisher warning. Do not disable SmartScreen or run an untrusted copy.
4. Let Setup launch **NetFusion 2.0 Desktop**, or open it from Start. The managed wizard asks for approval before obtaining app-private runtimes and detects mandatory external prerequisites. Complete official vendor license, installer, elevation and restart prompts where applicable. WebView2 (and Visual C++ Redistributable if missing), Wireshark/TShark and separately licensed Npcap are required; Nmap is optional. Npcap is never bundled or silently installed. Keep the PC awake and connected through first launch. See [Managed Windows installation](MANAGED_WINDOWS_INSTALL.md) for publisher pins, private setup and operating limits.

Alternative: extract `NetFusion-2.0-Desktop-Portable-x64.zip` into a new folder and start `NetFusion.Desktop.exe`. Keep all DLLs and resources beside it; this is not a single-file executable.

## Choose a workspace and service setup

**No Docker is required** for native mode. Only one private authorized workspace is supported at a time. The setup executable installs the desktop program and a clean source archive; after your approval, the managed desktop prepares its own private runtimes and databases on first launch. It does not silently migrate or modify unrelated databases.

### Managed workspace (recommended for the new source-bootstrap pilot)

1. Launch the desktop app and follow guided setup. Approve app-private runtime downloads and complete official vendor prerequisite handoffs (WebView2, TShark, separately licensed Npcap, and VC++ Redistributable if required). Do not change global PATH or create global database services for managed mode.
2. Use the current-version managed workspace. If upgrading, preserve prior workspaces, evidence and databases. Do not extract or copy the source archive over existing data.
3. The source-bootstrap profile obtains pinned application dependencies and builds its compact local production runtime. First preparation requires internet access, free disk space and patience; interrupted setup can be retried without deleting evidence. No prebuilt third-party npm frontend is shipped, and no specific initial time is guaranteed.
4. When login appears, use **Help → Show local sign-in credentials** and keep generated credentials private. Native services bind only to loopback. Closing the app stops its owned services and preserves data.
5. On a normal unchanged restart, content validation reuses prepared dependencies without repeating pip/npm installation, Prisma generation or production builds. Tampered or changed components require verified repair. No packet capture starts automatically.

See [Managed Windows installation](MANAGED_WINDOWS_INSTALL.md) for storage, recovery and precise operating limits.

### Advanced manually configured native workspace

1. The install directory is for the program only; default `%LOCALAPPDATA%\Programs\NetFusion 2.0 Desktop`. It contains `resources\NetFusion-2.0-Workspace.zip`, a clean archive of tracked source at `resources\Source-Revision.txt`. Start menu also includes **NetFusion 2.0 clean workspace archive**. Check its hash against `resources\Workspace-SHA256.txt`.
2. In the desktop application, use **Initialize clean workspace** to create a new writable workspace from the bundled archive and verify its recorded checksum. Alternatively, manually extract into a **new** writable folder, for example `%USERPROFILE%\Documents\NetFusion-2.0-pilot`. The archive has a single outer `NetFusion-2.0` folder. Select the nested folder containing `frontend`, `backend`, and `scripts`. Do not extract over your existing project or inside the program install folder.
3. Install Node.js 24, Python 3.12 (install the Python launcher or add the interpreter to PATH), MySQL 8.4, PostgreSQL 16, Wireshark with its TShark command-line decoder, and the separately installed Npcap driver using their official sources or supported download handoffs in the prerequisite wizard. **Python compatibility caveat:** [Python 3.12.10](https://www.python.org/downloads/release/python-31210/) was the last official Windows binary installer in the 3.12 series; newer [3.12 security releases](https://www.python.org/downloads/release/python-31216/) are source-only. A 3.12.10 installer does not include those later security fixes. Use an organization-approved, appropriately patched Python 3.12 build where required; do not treat the pilot as production-certified. The wizard will not downgrade or automatically substitute another Python series. Start both databases on loopback. Create separate fresh databases, `netfusion2_frontend` and `netfusion2_backend`, and give dedicated non-administrator application accounts the permissions needed for their own schema. Do not reuse existing NetFusion databases.
4. Copy `.env.native.example` to `.env.native` within the chosen workspace. Fill the two local connection URLs, URL-encoding special characters in credentials. Keep `.env.native` and the generated `.env` private; never paste or commit them. TShark is required for offline packet evidence. Install the TShark component from the [official Wireshark download](https://www.wireshark.org/download.html), verify its local version is a supported patched release (4.6.11 or 5.0.1 minimum in their respective stable branches), and set the optional `TSHARK_PATH` field to the actual `tshark.exe` absolute path if it is not discoverable in a supported location (normally `C:\Program Files\Wireshark\tshark.exe`). Npcap is separately required by the desktop pilot startup policy, although offline TShark file decoding itself does not require live capture. Install Npcap independently as described below. Nmap remains optional ([official download](https://nmap.org/download.html)). The desktop setup does not silently install any driver or scanner.
5. Use the desktop window to start the configured workspace. Startup prepares/builds the existing Node and Python services, so allow time and internet access for package installation or checks, especially on a fresh workspace. Once services are running, retained-evidence analysis needs no external AI provider; optional cloud providers are not part of the desktop pilot. On success the app opens the local login inside its own window. For generated owner credentials open the local ignored `.env` yourself; do not share them.

### Required Npcap driver: licensed user installation

1. In the desktop prerequisite wizard, open the official Npcap vendor link for missing/unready Npcap, or visit [Npcap downloads](https://npcap.com/#download). Download the appropriate official Windows installer yourself, review the [Npcap end-user license](https://npcap.com/license.html), and run its interactive installer. Review any elevation prompt and driver settings yourself; do not weaken Windows protections. Follow the [vendor users’ guide](https://npcap.com/guide/npcap-users-guide.html) if installation requires restart or repair.
2. Npcap's standard license generally limits installations to five systems, subject to the vendor's stated exceptions. The [OEM redistribution license](https://npcap.com/oem/redist) and [internal-use licensing](https://npcap.com/oem/internal) provide different rights. Automated silent deployment is an OEM feature. NetFusion neither claims an OEM license nor redistributes Npcap's driver, DLLs, or installer. Larger or redistributed deployments need separate license review/appropriate permission from the vendor.
3. After installation, rerun the detailed prerequisites check. The installer preview's service-registration hint alone does not establish that the driver is ready. Capture never starts automatically; each session requires explicit authorization, and dedicated network sensor mode requires an operator-authorized interface and monitored CIDRs. Merely installing the driver does not authorize the collection.
4. On a **licensed, expressly approved Windows test host**, an independent read-only functional readiness check is available in the workspace:

   ```powershell
   pwsh -File .\desktop\tests\verify-npcap-host.ps1 -ConfirmLicensedHost
   ```

   This confirms the installed running driver/API files and enumerates TShark interfaces including the Npcap loopback adapter, without capturing any packet data. Add `-TSharkPath 'C:\Program Files\Wireshark\tshark.exe'` if using a different trusted installation. No driver service is created, started, or changed by this test. A separate approved loopback-only capture test is required to establish actual capture capability; interface enumeration alone does not establish that.

   Hosted Windows desktop CI performs only driver inventory and explicitly records if the licensed-host functional check is not run. There is no free silent Npcap installation in CI. A missing/unready driver blocks the full actual native desktop startup/capture gate, and must not be reported as a passed production prerequisite. A setup executable or source ZIP can be built/tested separately from its real driver-backed host readiness.

### Existing configured workspace

Select a trusted, writable NetFusion 2.0 desktop-compatible source checkout containing the same desktop startup script and its private `.env.native`. Update an existing checkout only after backing up its local environment, evidence and databases. Never copy the program archive over an existing checkout.

The desktop app deliberately does **not adopt or attach to any already-running loopback service**: it cannot independently prove that the listener is the intended workspace. If a port collision is reported, identify and stop your own existing NetFusion service through its usual launcher first, or continue using it separately in the existing browser. The desktop application never intentionally stops someone else's database, Docker stack or unrelated process.

## Data, safety and removal

- Local authentication remains required. Findings and source references are still evidence-backed observations, not proof of compromise. Use only your authorized captures and telemetry.
- The dedicated window restricts navigation to the configured loopback application origin. The required offline packet decoder is TShark, and the desktop also requires a ready Npcap driver. Native startup refuses missing/unusable TShark or an unready required driver. Nmap remains optional. Capture never starts automatically and each session requires explicit authorization. Host capture is passive and verified against local addresses; dedicated network sensor mode requires an operator-authorized interface and monitored CIDRs; a driver installation alone does not authorize collection. Network scanning/capture prerequisites and the existing project's operational limitations remain.
- Closing the desktop window stops only services started and owned by that desktop instance; it does not delete databases, captures or evidence. A separate already-running stack must be managed with its own launcher.
- Uninstall **NetFusion 2.0 Desktop** using Windows Settings → Apps. The installer tracks and removes only its own installed program files and shortcuts. Your selected workspace, `.env`, database services/data, evidence, and per-user WebView2 profile are not intentionally deleted. Do not store case data in the app install folder. Back up the workspace before updates.
- Do not expose local services publicly, disable browser/Windows protections, scan unauthorized targets, or supply production database credentials. Native Windows deployment remains a private pilot, not an enterprise SOC or Windows ACL/compliance certification.

## Rebuild the installer from source

A clean committed checkout on Windows x64 with the exact .NET SDK 10.0.405 (pinned by `desktop/global.json`), PowerShell 7, Git, and [Inno Setup 6](https://jrsoftware.org/isinfo.php) is required. Run:

```powershell
pwsh -File .\desktop\build-release.ps1 -OutputFolder .\desktop\dist
```

The output folder must be empty or nonexistent; the script deliberately never erases existing output. For a portable ZIP without Inno Setup, add `-NoInstaller`. The public source-bootstrap installer and portable ZIP contain the self-contained desktop app, clean tracked workspace archive, source revision, setup guide and checksum. No prebuilt third-party npm frontend, Node/Python/database runtime or TShark/Nmap/Npcap installer or driver is bundled in this public profile; managed setup obtains approved packages locally. The optional `-PrebuiltFrontend` profile is reserved for isolated internal acceptance and is not the public release artifact.

The Windows CI verifies a real WebView2 window against a fictional loopback fixture, production self-test, prerequisite inventory/classification and download-plan safety (without installing packages), silent per-user installation and uninstallation, and digest checks; the test-only smoke executable is never distributed. The distinct Windows native-stack integration workflow verifies the real local NetFusion services. A successful suite is measured evidence for those controlled scenarios, not actual customer adoption, field detection efficacy, or a guarantee for every Windows machine.

Reference documentation: [Microsoft WebView2 distribution](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution), [.NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core), [Windows Server 2022 runner tools](https://github.com/actions/runner-images/blob/main/images/windows/Windows2022-Readme.md), and [Inno Setup least-privilege mode](https://jrsoftware.org/inno-setup/documentation/topic_setup_privilegesrequired.htm).
