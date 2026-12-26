# NetFusion 2.0 desktop verification log

## Candidate 1 (26 December 2026)

Exact candidate: `b4ead2e4cfe0160fb3bd31716e46825d1c195bf1`. The original investigation frontend/backend were unchanged.

- Official .NET SDK 10.0.405 verified by published SHA-512; isolated Windows-target production and smoke builds both compiled with zero errors. One WindowsBase/WPF reference warning from the WebView2 assembly; the shell is WinForms and does not use that assembly. Pure origin policy and workspace validation self-tests passed.
- Independent Python control-pipe fixture passed the startup handshake, output-suppression and shutdown checks. Independent source review completed for origin restrictions, archive extraction, listener ownership and lifecycle.
- [Existing release gate](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51892316902): **4/4 passed** (frontend, backend, local-stack, native-stack).
- [Windows packaging gate](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51892317067): production publish compiled, then packaging failed resolving a NuGet virtual component's license cache path. Installer runtime tests did not run.
- [Windows native gate](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51892316956): detected MySQL 8.4.13 and PostgreSQL 17.12; fixture stopped before startup because Windows resolved multiple python.exe paths. Real native stack remained unverified.

Candidate 1 was **not merged**. Candidate 2 fixes the two gate issues and adds a requested first-launch prerequisite inventory and official WinGet download flow. All six remote jobs must pass on the exact new revision. End-user installation, optional driver setup and workplace efficacy are separate validations; do not present CI as a customer or enterprise certification.

## Candidate 3 (26 December 2026)

Exact source: `8dbffeca40ae0a0abcb12eeaf84503e3533f192f`. The prerequisite assistant and zero-version marker regression compiled successfully. Independent pure planning/source checks passed; no actual user-machine downloads or installs occurred.

[Windows desktop run 51894309015](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51894309015) compiled and built installer files and passed the actual WebView2 fixture (same-origin DOM, blocked navigation/resources/popups, no foreign HTTP canary requests), packaged archive extraction, invalid configuration rejection and preservation of a preexisting listener. The subsequent positive native lifecycle fixture reached its timeout; the release gate failed and the build was not promoted. The next candidate must prove lifecycle readiness and cleanup, not simply skip the failing case.

The requested desktop prerequisite policy now treats **TShark** as required for all desktop starts. Nmap and Npcap remain optional; existing evidence must not be touched, and no live collection is enabled. Microsoft WinGet package retrieval is explicitly selected; CI uses an official, checksum- and signature-verified Wireshark installer for disposable offline packet-decoder tests. See the [Wireshark Windows installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html) (silent installation does not install Npcap) and [TShark offline read option](https://www.wireshark.org/docs/man-pages/tshark.html). No customer device installation or live capture claimed.
