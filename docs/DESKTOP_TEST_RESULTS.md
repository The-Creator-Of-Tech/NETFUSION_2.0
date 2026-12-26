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

## Candidate 4 and Npcap follow-up (26 December 2026)

Candidate 4: `08cac129875c88e531f2b99920bda109102a60c9`. [Core checks](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51895424853) passed 4/4; [desktop packaging](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51895424861) passed including actual Windows installer/uninstaller, WebView2 isolation, TShark and lifecycle fixture. [Full Windows native test](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51895424868) was pending when the additional requirement was requested. Candidate 4 is superseded, not promoted.

The new Windows desktop policy requires **both Npcap and TShark**. Nmap is optional. The Npcap license requires separate review and installation; there is no redistribution or unattended free-driver installation. Positive actual capture requires a qualified, licensed Windows host. Hosted CI cannot establish licensing or driver availability just by passing synthetic tests. The packaging gate exercises installation and negative prerequisites independently and reports actual driver limitations. The native gate is fail-closed, does not skip the required driver test, and uses only test-owned loopback traffic.

### Independent E2E release checklist

- Fresh disposable Windows x64 standard-user installation; checksum validation; prerequisite detection (present, missing, outdated or partially installed); official download/installation with explicit vendor terms and OS prompts.
- Actual running Npcap, valid native driver and libraries, compatible TShark, available authorized interface. On a separately authorized disposable host, test stopped service, missing driver, incompatible DLL, restricted capture permissions and recovery, without modifying a user's working machine.
- Actual bounded loopback capture with fixture-owned sockets and exact randomized marker; import the same retained evidence into the authenticated app; verify source hashes, packet counts, comparison, human review and report. Restart the app and verify retained evidence and report again.
- Verify installed graphical workflow interactively as a standard user: log in, select a case, import known evidence, inspect result, create review, export report; test malformed/empty input, wrong password, no network, occupied port, failed database connection, cancellation, recovery, uninstall and evidence preservation. Do not treat a synthetic WebView fixture or an API smoke as proof of this GUI path.
- Check no unauthorized remote traffic, no auto-start of packet capture, no secret logging, no public listener, and no deletion of existing data on uninstall. Review actual measured outcomes, mark unavailable/failed tests explicitly, and repeat for the exact release revision. No claim of enterprise production readiness, customer adoption, or guaranteed detection without additional field evidence.

### Candidate 5 results and follow-up

Exact candidate `e55218f66b2af9397c1a99571b70cd9761435a64`: [core CI](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51897673487) 4/4 pass; [Windows packaging](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51897673501) actual WebView2 passed, but prerequisite inventory failed because verified TShark was installed later in the workflow. [Native Windows](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51897673496) signed TShark passed; Npcap required gate correctly blocked because runner had no usable driver. No live traffic was captured. Neither failure was ignored. The earlier candidate 4 native run also failed after the 20-minute desktop readiness deadline although both database servers started; cause not yet established.

Candidate 6 corrects signed TShark provisioning order and adds a **separate** Windows service-only integration job to diagnose the existing CLI entrypoint, database start, authenticated evidence replay and pivot. This job does not use or bypass the mandatory desktop prerequisite policy, and its result cannot establish actual desktop or Npcap acceptance. The distinct live desktop gate remains mandatory.

### Candidate 6 results

Exact candidate `e339dd3904186d36f2633846fd4dd8a7a012c736`. [Core](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51899300163) passed 4/4; [desktop packaging](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51899300158) passed actual Windows WebView2 and installer/uninstaller, checklist inventory, mandatory Npcap refusal on actual missing-driver host, independent synthetic process lifecycle and checksum checks. It explicitly did not prove positive actual Npcap. [Native workflow](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51899300262) service-only job reached actual database-backed login, authorization denial and uploaded-byte evidence comparison, then failed printing a non-CP1252 arrow; the remaining assertions did not run. Candidate 7 corrects the log to ASCII and enables explicit Python UTF-8 on Windows jobs without relaxing any test. Live native job still correctly blocked by absent Npcap. No candidate promoted.
