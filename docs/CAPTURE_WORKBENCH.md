# Immutable single capture, bounded local capture and traffic
Three evidence-first capabilities use a new scoped API instead of the paused global legacy collector. Existing legacy 410/403 guards and workflow/AI restrictions remain intact.

## Local operator setup

- Offline PCAP/PCAPNG intake is enabled for the private configured project. Only authorized records may be uploaded. Original files are retained under the runtime data directory (not the executable/bundled source), addressed and deduplicated by SHA-256. Signed manifests include project, actor, decoder version, coverage and frame references. Reads reverify stored artifacts. The application shows observed responders, DNS and flow counts without risk scores, vulnerabilities, service identities, or compromise claims.
- The separate **NETFUSION_ENABLE_BOUNDED_CAPTURE=1** runtime flag permits the operator to use the new bounded collector. It is off by default for unmanaged deployments; managed distribution may enable the local capability without launching collection. Keep the old **NETFUSION_ENABLE_LIVE_CAPTURE=0** legacy flag disabled. On Windows a supported patched installed TShark and matching dumpcap, running licensed Npcap and operator-configured permitted capture access are required. NetFusion does not install, elevate, start or modify the capture driver.
- With the bounded flag on and no other config, only the actual native loopback interface (Windows NPF_Loopback or Linux lo) is eligible, restricted to source **and** destination 127.0.0.1 and the explicitly selected TCP/UDP port. No capture starts automatically.
- To permit an authorized physical interface, a local operator explicitly sets **NETFUSION_CAPTURE_INTERFACES** to exact semicolon-delimited native interface names and **NETFUSION_CAPTURE_CIDRS** to at most four comma-delimited RFC1918 IPv4 CIDRs, each /24 or narrower. Both endpoint addresses must lie in these networks and the packet must match the selected port. Devices must actually be enumerated by dumpcap. No wildcard, promiscuous mode, custom user BPF, external target scan, or packet injection is supported.
- At every start the analyst must confirm authority for the displayed interface, exact address scope, selected port and duration. Viewer access is read-only. No capture if local prerequisites, scope, or authorization fail.

A capture runs in its own bounded child process with maximum 30s duration, 1000 frames, 2048-byte snapshot length and 4MiB file-size threshold. Independent frame decoding checks every retained frame against the authorized IPv4 scope and port. A malformed, truncated or out-of-scope live frame rejects the capture. Zero matching packets gets a distinct no-packets state, not success. Cancellation stops the owned process and discards partial bytes. A collector restart without a completed session reports interrupted, never fabricated completion; the capture utility's duration/count/size bounds also apply independently. Immutable completed captures and signed session records survive normal restart. Limitations are coverage-specific; a capture is not proof of a vulnerability or compromise.

## API

Authenticated same-origin Next.js routes: `/api/projects/{id}/captures/{suffix}`, forwarded only to `/capture-workbench/{suffix}`.

- `POST import`: multipart field `file`, field `authorized=true`, optional `projectId`; 24MiB maximum.
- `GET captures?offset=0&limit=25`; `GET captures/{capture_id}` (capture_id = SHA-256).
- `GET captures/{capture_id}/frames?offset=0&limit=50`; `GET .../traffic`; `GET .../download` (original verified bytes as attachment).
- `GET interfaces` reports honest availability and only authorized interfaces.
- `POST live/start`: JSON `{interface_id, duration_seconds, port, authorization_confirmed:true}`; `GET live`; `GET live/{session_id}`; `POST live/{session_id}/cancel`. Completed records include capture_id and verified packet_count.

Storage is scoped under the existing runtime data directory, capture_workbench/<project>; a 512MiB artifact quota, 1000 capture records, metadata/staging/session quotas and concurrency bounds are enforced. The receipt/HMAC model protects ordinary corruption and cross-project substitution; the operator's same-OS-account environment is not a cryptographic security boundary against a privileged attacker.

## Verification

`python -m pytest -q backend/tests/test_capture_workbench_api.py` (use the project dependencies and backend import path); includes real deterministic PCAP bytes, frame and flow references, scope/authorization, malformed uploads, forged length, persistent reopen, tamper failure, and bounded worker tests using subprocess doubles only for the driver. `NF_TEST_LIVE_LOOPBACK=1` explicitly enables the additional actual local driver acceptance, using only a synthetic localhost ephemeral listener and locally created connections on its port. It requires a disposable authorized host with installed driver; default skip is deliberate, not proof of a native capture.

Frontend gateway tests: `npm test -- src/api/__tests__/capture-workbench-gateway.test.ts`, plus normal TypeScript checks. Browser pages use project membership, actual API data, and explicit authority confirmation.

### Decoder version 4: consistent packet-length checks

New analysis uses the v4 decoder for both supported link types. It shares one packet-length and transport validator with the frame table. Malformed declared IP lengths, impossible TCP data offsets, invalid TCP SYN/FIN combinations, ambiguous UDP lengths (including surplus bytes outside the declared UDP datagram), and unreviewed MPLS encapsulations cannot generate observed responder, DNS or flow evidence. Original malformed frames are retained with explicit coverage, not fabricated observations. PCAPNG sections, interfaces and blocks have explicit metadata budgets; the reviewed frame size excludes jumbo/offload representations, and the distinct-observation limit is enforced before early exits from unsupported DNS and TCP paths.

Previously signed v2/v3 comparisons and single-capture analyses remain byte-for-byte intact and are shown as historical, not newly validated. Re-importing the same comparison pair derives a separate v4 engine-bound comparison ID. An explicit re-upload of the same single-capture bytes retains the original SHA-256 capture ID and prior signed manifest, writes a separate v4 analysis linked to its prior signature, and exposes both through `GET captures/{capture_id}/history`. No historical record is rewritten or silently re-signed.
