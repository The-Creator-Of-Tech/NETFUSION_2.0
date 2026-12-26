# Install NetFusion 2.0 on Windows

**[Download the Windows x64 installer (.exe)](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/NetFusion-2.0-Desktop-Setup-x64.exe)**

[All release assets](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.0-windows-pilot) · [Portable ZIP](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/NetFusion-2.0-Desktop-Portable-x64.zip) · [SHA-256 checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/SHA256SUMS.txt)

This link is the **previous verified Windows desktop pilot**, not the newer managed installer/restored-capability source candidate. The new candidate has not been published as a replacement yet. The repository's **Code → Download ZIP** is source code, not the installer. Download the EXE from Releases instead.

1. Download the installer and the checksum file. From PowerShell in the download folder, run `Get-FileHash .\NetFusion-2.0-Desktop-Setup-x64.exe -Algorithm SHA256` and compare the complete digest with the checksum.
2. Run the installer only after verifying its origin and hash. It is unsigned; do not disable Windows protections.
3. Launch NetFusion 2.0 Desktop from the Start menu and initialize a fresh workspace.
4. Follow the [desktop installation and database configuration guide](docs/DESKTOP.md). Node.js 24, Python 3.12, dedicated local MySQL/PostgreSQL, WebView2, TShark and separately installed Npcap are required. Nmap is optional. No Docker is required in native mode.
5. Start the configured workspace. Do not reuse or overwrite existing evidence or databases.

Exact tested binary source: `9dcff75a746b8de91c8f8b299bdd1d440eb31a0b`. Local Windows capture/evidence/restart QA passed; hosted CI passed 6 of 7 gates, with the native Npcap gate blocked on the hosted runner. Controlled pilot only; not enterprise certification. No Npcap installer or third-party driver is bundled.
