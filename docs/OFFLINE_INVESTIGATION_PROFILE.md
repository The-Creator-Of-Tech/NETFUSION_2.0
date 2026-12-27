# Offline investigation launch profile — development candidate

For responders who receive authorized already-exported evidence, requiring a licensed capture driver before opening an investigation is needless operational friction. This candidate introduces a separate explicit desktop launch choice.

- **Offline investigation:** supports retained PCAP decoding, authorized telemetry/Windows archive analysis, evidence cases, selected handoffs and independent local reference verification. A supported TShark decoder remains required. Npcap is not a prerequisite for this profile. Initial pinned vendor/runtime downloads may require internet access and informed operator approval; this is not an air-gap claim.
- **Live capture:** previously supported separately authorized profile. Its existing supported TShark, licensed Npcap, driver/API/interface readiness checks and capture authorization remain mandatory. No active capability is expanded. Changing from one profile to the other requires an explicit stop/restart.
- The private launcher handshake sets the runtime profile once. An offline process cannot silently fall back to a legacy live handshake, and a prior workspace that does not support the new profile must refuse readiness. Preserve older workspaces and data; do not silently upgrade an active workspace.
- The server enforces a reviewed method/path allowlist for offline-only investigation. Active capture, interface discovery, scanning, external lookup and model requests are denied before dispatch; stale inherited enable flags and scopes are overridden. UI removes active controls without replacing backend authorization.
- The mode describes allowed product operations, not a firewall or proof of OS-wide offline isolation. Authenticated project boundaries and local listener/DB isolation remain in place. No source authenticity, compromise, completeness or custody claim follows from opening the workspace.

## Candidate tests and release requirements

- Local Python prerequisites: supported decoder still required, live Npcap gate preserved, strict offline marker and private mode selection, override conflicting inherited active flags. Local synthetic in-process route tests prove closed method/template policy, authenticated scope and denied dispatch without network/capture.
- Windows lifecycle acceptance: separate hosted test job exercises the production C# lifecycle and Python wrapper with explicit offline choice, dedicated disposable local databases, authenticated real retained-evidence APIs, golden PCAP, case handoff and restart persistence. It does not install or use Npcap, does not replace the existing real licensed native capture job, and is not a substitute for exact installer/MainForm end-to-end validation on a supported physical Windows machine.
- Profile-aware UI tests ensure no interface/start/scan calls on offline UI, and preserve retained data views. A unit test/mocked source is not a full field test.
- Maintain separate exact-candidate installer/legacy workspace, verify backup and restore before any actual upgrade, and keep unsupported or incomplete gates explicitly unverified.

See [product decision and measurable validation protocol](PRODUCT_DECISION.md), [case handoff](CASE_HANDOFF.md), and [prior Windows deployment requirements](DESKTOP.md). The candidate is not production certified.
