# Desktop security boundaries and release gates

The dedicated Windows client preserves the validated local NetFusion 2.0 investigation UI, APIs, evidence storage and operator authorization. It embeds a restricted WebView2 viewport in a Windows application instead of relying on a regular external browser. It is not a reimplementation of the investigation engine, a cloud service, or a capability expansion.

## Threat model

- No remote listeners added by desktop packaging. The existing configured native services must remain loopback-only; incoming evidence remains untrusted.
- The local Windows operator must trust the selected source workspace, the published installer and installed prerequisites. Do not run the desktop window or native NetFusion launcher as administrator. A compromised Windows session, administrator, browser runtime or dependency can defeat local controls.
- The application must not silently use an unknown process already listening on a local port. Launch an owned, verified service root and distinguish existing services from its own child processes. Shutdown must preserve data, stop only owned children, and never remove Docker volumes, unrelated processes or database services.
- Use a dedicated persistent WebView2 user-data directory and standard OS protection. Do not pass application credentials or database secrets through WebView host objects, command line, URLs, logs, or exported CI receipts. The existing login and authorization flow continues to apply.
- Scope WebView navigation, frame navigation, network subresources and popups to the validated loopback application origin, avoid exposing privileged native host objects or web message commands, disable developer tools, and prompt for downloads through a native save mechanism. Do not use a general-purpose browser or arbitrary URL field. This WebView policy is not an OS firewall and does not prove all browser-runtime telemetry, DNS, WebSocket or WebRTC egress is blocked; use organization-managed network policy for such guarantees.
- Protect evidence, sessions, configuration, databases and exports with an appropriately secured workstation, backups and OS access controls. The desktop packaging does not add multi-tenant RBAC, TLS, formal forensic custody, code-signing or enterprise compliance certification.
- Native and Docker installations use separate data stores. A fresh native workspace must not be mistaken for the old Docker data or silently migrated; retain both and explicitly use the existing supported deployment until a validated migration is available.

## Verification required

1. Exact desktop source commit passes existing frontend, backend, full local-stack and native-stack CI. No regressions are accepted in the already-tested evidence workflows.
2. Compile/publish Windows x64 self-contained desktop binary with supported .NET LTS runtime; test actual packaged executable, WebView2 navigation restrictions and identity/ownership checks on Windows; install and uninstall in disposable per-user locations. Verify source workspace and evidence preservation. Provide hash of installer artifact.
3. Independently verify the native backend starts with dedicated temporary database services on Windows and exercise authenticated investigation flows; report the actual platform, database versions and limits, distinguish a loopback fixture test from a real NetFusion stack.
4. Validate Windows 11 user-device installation only when access is available. No public claims of adoption, code signing, universal compatibility or enterprise readiness. Do not ask the user to disable security tools or accept an unidentified installer without checking provenance.

## Primary references

- [Microsoft: Develop secure WebView2 apps](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security).
- [Microsoft: WebView2 Evergreen distribution](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution).
- [Microsoft: desktop publishing](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/publish-first-app).
- [Microsoft: current .NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy): .NET 10 is the supported LTS release in December 2026; self-contained runtimes require new releases for security patches.
- [GitHub Windows runner image inventory](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md): confirm tool versions from actual runner, not assumed image metadata.
