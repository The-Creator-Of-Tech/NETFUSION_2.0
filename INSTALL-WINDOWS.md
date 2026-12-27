# Install NetFusion 2.0 on Windows

## Managed continuous-capture pilot (v2.0.2)

**[Download current Windows x64 Setup (.exe)](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/NetFusion-2.0-Desktop-Setup-x64.exe)**

[Portable ZIP](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/NetFusion-2.0-Desktop-Portable-x64.zip) · [SHA-256 checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/SHA256SUMS.txt) · [Verified release notes](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.2-windows-continuous-capture-pilot)

Use this exact public prerelease, not the earlier installers or **Code → Download ZIP**, which is only source. [Previous v2.0.1 source-bootstrap release](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.1-windows-source-bootstrap-pilot) remains available for the existing managed workspace. Upgrading keeps the original workspace and engine selectable; use a separate current-version workspace for the new capture functionality. No automatic history migration occurs.

### Guided installation for the new source-bootstrap pilot

1. Download the Setup EXE and checksum file from the same new release. In PowerShell in your download folder, run `Get-FileHash .\NetFusion-2.0-Desktop-Setup-x64.exe -Algorithm SHA256` and compare the full hash with its line in `SHA256SUMS.txt`. The installer is unsigned; do not disable SmartScreen or other Windows protections.
2. Run Setup as a normal Windows x64 user. Leave **Launch NetFusion** selected or open **NetFusion 2.0 Desktop** from Start.
3. Follow the guided setup. Approve app-private runtime downloads and review official vendor prompts and license terms. WebView2 (and Visual C++ Redistributable if missing), Wireshark/TShark, and separately licensed Npcap are required; Nmap is optional. Npcap is never bundled or silently installed. Follow official elevation and restart prompts; do not elevate NetFusion itself.
4. Use the current-version managed workspace. NetFusion prepares private Node.js, Python, MySQL and PostgreSQL runtimes and dedicated local databases. No Docker, manual database configuration or global PATH changes are required in managed mode. First setup downloads and verifies dependencies and locally builds the production application. Keep the PC awake and connected until login appears. No prebuilt third-party npm frontend is shipped, and no fixed initial setup time is guaranteed.
5. Open **Help → Show local sign-in credentials** and sign in. Keep generated credentials private.
6. Closing the desktop stops its owned services and preserves data. A normal unchanged restart validates complete prepared contents and avoids repeating downloads and builds; a damaged or changed runtime may need verified repair. Keep prior workspaces and evidence intact. Upgrades do not silently migrate databases or overwrite evidence.

See the [guided managed Windows guide](docs/MANAGED_WINDOWS_INSTALL.md), [desktop guide](docs/DESKTOP.md) for advanced/manual mode, and [Desktop security boundaries](docs/DESKTOP_SECURITY.md). The new source-bootstrap profile is a controlled single-owner local investigation pilot, not an enterprise SOC or formal production/security certification. Use only authorized network evidence. No capture starts automatically.

## Previous verified pilot (different installation workflow)

**[Download previous Windows x64 installer (.exe)](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/NetFusion-2.0-Desktop-Setup-x64.exe)**

[Previous release assets](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.0-windows-pilot) · [Previous portable ZIP](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/NetFusion-2.0-Desktop-Portable-x64.zip) · [Previous SHA-256 checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/SHA256SUMS.txt)

This is the earlier verified pilot from source `9dcff75a746b8de91c8f8b299bdd1d440eb31a0b`, not the managed source-bootstrap release. Local Windows capture/evidence/restart QA passed; hosted CI passed 6 of 7 gates, with the native Npcap gate blocked on the hosted runner. Follow the [advanced manually configured native workspace instructions](docs/DESKTOP.md#advanced-manually-configured-native-workspace) for that installer. Do not expect the newer managed setup or restored workflows from the earlier build.
