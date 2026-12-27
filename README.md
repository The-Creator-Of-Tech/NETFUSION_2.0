# NetFusion 2.0

> **Windows continuous-capture pilot now available:** [`v2.0.2-windows-continuous-capture-pilot`](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.2-windows-continuous-capture-pilot) uses guided managed installation. It is an unsigned, controlled local investigation prerelease, not enterprise certification.

## Download for Windows

**[⬇ Download current Windows Desktop Setup (.exe)](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/NetFusion-2.0-Desktop-Setup-x64.exe)**

[Portable ZIP](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/NetFusion-2.0-Desktop-Portable-x64.zip) · [SHA-256 checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/SHA256SUMS.txt) · [Release notes](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.2-windows-continuous-capture-pilot) · [Quick installation instructions](INSTALL-WINDOWS.md)

The exact source-bootstrap installer and portable package passed package and service acceptance in hosted Windows. The current release source is `27fb447e82bc69b0249377ad8269c8694c9e9664`. First setup needs an internet connection and time to prepare private dependencies locally; a normal unchanged restart validates and reuses them. The exact capture engine was tested separately on a physical Windows host; final full installer timing on the target PC remains to be verified.

### Previous verified Windows pilots

[Previous v2.0.1 source-bootstrap pilot and checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.1-windows-source-bootstrap-pilot) (retained for the prior managed workspace).

**[⬇ Download previous Windows Desktop Pilot Installer (.exe)](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.0-windows-pilot/NetFusion-2.0-Desktop-Setup-x64.exe)**

[Portable ZIP and checksums](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.0-windows-pilot) · [Quick installation instructions](INSTALL-WINDOWS.md)

The Windows x64 installer is a separate GitHub Release asset. **Code → Download ZIP** is source code only. Verify the SHA-256 against the checksum file from the same release. The builds are unsigned; do not disable Windows protections. Follow the instructions matching the release version. NetFusion is a controlled local pilot, not enterprise-certified.

Evidence-first network investigation workspace. This is a separate, security-remediated **private-lab candidate** derived from NetFusion's original public frontend and backend. It is not a certified enterprise SOC platform, a production monitoring service, or an EDR.

The original repositories remain unchanged. This repository is a clean source snapshot without old Git history, credentials, database files, customer captures or stored sessions.

## Product direction: portable investigation handoff candidate

This development branch prioritizes a source-reference handoff for incident responders working with authorized offline exports. Structured evidence attachments and a standalone recipient verifier are the narrow hypothesis under test. Established SIEMs and network-analysis tools remain complementary; competitive superiority and production readiness are not established. The public installer linked above is the older pilot, not this candidate. See [product decision and measurable pilot gates](docs/PRODUCT_DECISION.md) and [selected evidence handoff](docs/CASE_HANDOFF.md).

The offline-investigation desktop profile is under separate development/acceptance. It is intended to allow retained evidence work without a live-capture driver while explicitly blocking active capture, discovery and scans. The existing capture-enabled profile preserves its full driver prerequisites. See [offline profile scope and gates](docs/OFFLINE_INVESTIGATION_PROFILE.md). The older public release above is unchanged.

## Dedicated Windows desktop application

NetFusion 2.0 now includes a Windows x64 desktop client that embeds the existing investigation workspace in a dedicated, origin-restricted WebView2 window. The optional per-user installer and portable package are built by the Windows desktop CI workflow. See [Desktop installation and operating instructions](docs/DESKTOP.md) and [Desktop security boundaries](docs/DESKTOP_SECURITY.md).

The managed source-bootstrap desktop needs neither a regular browser tab nor Docker. After your approval, it obtains verified publisher runtime packages and locally prepares private Node.js 24, Python 3.12, MySQL 8.4 and PostgreSQL 17 runtimes and dedicated databases, without requiring global database services, manual .env.native configuration or global PATH changes. The installer does not contain a prebuilt third-party npm frontend; it prepares locked dependencies and the compact production build locally on the first launch. Keep Windows awake and connected and allow time for initial preparation. Ordinary unchanged restarts verify prepared contents and can restart offline without repeating package installation or production builds.

WebView2, a compatible TShark decoder and a working, separately licensed **Npcap** driver are required. Complete official vendor installers, license terms and any elevation or restart prompts yourself. Nmap is optional. Capture never starts automatically: each session requires explicit authorization. Active host adapters support passive local-IP capture; dedicated network sensors require explicitly configured authorized interfaces and monitored CIDRs. Preserve older workspaces and evidence when selecting the current-version workspace; do not overwrite or silently migrate prior data. See [Guided managed installation](docs/MANAGED_WINDOWS_INSTALL.md). The advanced manual native and Docker workflows below remain available.

## Local first run — choose either method

### Native installation (no Docker required)
Install Node.js 24, Python 3.12, MySQL 8.4 and PostgreSQL 16. Start both local database servers. Create two fresh databases, `netfusion2_frontend` and `netfusion2_backend`, with dedicated application users; don't use a root/admin connection or point at an existing NetFusion database. Copy `.env.native.example` to `.env.native` and set the two database connection URLs. Optional TShark/Nmap executable paths go there too.

Windows: double-click `START-NATIVE-WINDOWS.cmd`. Other platforms: `python3.12 scripts/start_native.py`. The launcher generates local owner credentials, installs project dependencies, initializes the fresh dedicated schemas and provisions the owner, then starts the three loopback-only services. First launch takes time. Keep the console open and press Ctrl+C to stop without deleting data. See `runtime/*.log` locally for service startup failures. Native databases are not automatically installed or modified beyond the dedicated application schemas. Backend pilot provisioning uses Prisma db push for a fresh dedicated PostgreSQL schema without destructive flags; the older backend migration history is not certified. Never point it at existing NetFusion databases.

### Optional Docker installation (fewer manual dependencies)
1. Install and open Docker Desktop (Windows WSL2 backend) or Docker Engine with Compose. Wait for the engine.
2. Clone this repository or download its ZIP and extract into a fresh folder.
3. Windows: double-click `START-WINDOWS.cmd`. macOS/Linux: run `./start.sh`.
4. Wait for service startup. Use `docker compose ps` and locally inspect `docker compose logs frontend gateway backend`. Use `STOP-WINDOWS.cmd` or `docker compose stop` to stop without deleting data.

The manual native and Compose methods generate unique local owner credentials, a service token and (on fresh installs) a separate evidence integrity key in an ignored `.env`; keep it private. Login at **http://localhost:3000** with those generated credentials. No example incidents are inserted. Do not use `docker compose down -v` unless you intentionally want to erase this installation's data. The app is loopback-only; raw API/persistence ports are not public. No third-party API key is required for the local pilot. Do not expose to the internet, scan unauthorized targets, or rely on unverified observations.

## Scope

- One configured, authorized investigation project for collector-backed operations; this is not multi-tenant production.
- Empty workspaces display empty evidence; no simulated attacks, alerts or confidence values presented as measurements.
- User and project authorization must be verified at UI/API and service boundaries.
- The original deployment contained separate storage models; this candidate retains isolated local MySQL, PostgreSQL and a legacy SQLite volume to avoid unsafe migration of existing data.
- Imported artifacts and local lab workflows are the intended first use. Live capture depends on explicit authorization and proper sensor deployment, and container network visibility is limited.
- Any optional external intelligence/AI provider must be configured independently with consent, privacy controls and a real provider key. It is not included.

## Evidence Workbench — real analyst workflow

Inside the provisioned project, choose **Evidence Workbench**. Compare two authorized captures to surface newly observed TCP connections, DNS resolutions/failures and unanswered connection attempts. Each observation cites SHA-256 artifact identity and exact packet frames, not model-generated suspicion scores. Record a disposition separately from immutable evidence and export a server-generated report. Coverage limits remain visible, and the system never infers compromise from a DNS result or a port number.

The redesigned console prioritizes a compact investigation workspace, evidence queue and inspector, with expandable advanced tools. See [Design and usability rationale](docs/UX_DESIGN.md).

See [Analyst validation](docs/ANALYST_VALIDATION.md) for reproducible golden/loopback capture and browser acceptance gates. This workflow analyzes actual input bytes locally; it is not a general-purpose IDS, continuously staffed SOC or a proof of compromise.

## Telemetry triage — one defensible analyst case

Choose **Telemetry triage** to import authorized Zeek connection/DNS and Suricata EVE JSON Lines exports. Retain source bytes, show data coverage, correlate observed alert/connection records using site, sensor, identity, tuple and time constraints, inspect exact source lines, save human dispositions and export a signed investigation bundle. Missing and ambiguous evidence remain unknown; no unsupported active-threat claims or automated remediation. [Workflow, boundaries and operating limits](docs/TELEMETRY.md).

## Restored source-backed investigation capabilities (current pilot)

The current pilot replaces the previously paused surfaces with authenticated, scoped workflows; it does not unlock unverified legacy APIs.

- **Capture & traffic:** import and inspect one immutable PCAP/PCAPNG, download original verified bytes, inspect deterministic flows/DNS/transport observations, or start/stop a continuous authorized host or configured network sensor IP capture with optional filters, live packet pages and signed evidence segments. Native collection requires a supported local driver; dedicated network sensor visibility depends on actual SPAN/TAP/router hardware and authorized scope. See [Capture workbench](docs/CAPTURE_WORKBENCH.md).
- **Threat intelligence:** review and import preserved, versioned official NVD / MITRE ATT&CK / ThreatFox export bytes, then use CVE and IOC explorers, actors/campaigns, techniques, sourced relationship graph and typed search. An empty or stale archive never establishes absence of a threat. See [Reviewed catalog](docs/REVIEWED_CATALOG.md).
- **Reviewed workflows:** save and approve an exact playbook revision, preview deterministic evidence-based rules, configure idempotent internal review tasks, and track human task completion and audit events. No automatic external action execution. See [Reviewed workflows](docs/REVIEW_WORKFLOW.md).

These capabilities are in the current source-bootstrap pilot, not promised by the earlier installer. Exact hosted backend/frontend, authenticated browser workflows, normal and long-path Windows restart, and managed MySQL/PostgreSQL lifecycle passed. The hosted live Npcap check remains blocked by the missing separately licensed driver; a separate physical test of the exact continuous-capture source verified 171 synthetic localhost packets, active host adapter discovery, live packet paging, explicit Stop, original SHA and session persistence. Final acceptance on each target PC still requires its own supported driver and local verification. No production detection accuracy, enterprise readiness or universal Windows compatibility is claimed.

Unsupported legacy AI, correlation, mutable packet inspection and inferred-intelligence workflows are intentionally unavailable rather than displaying invented findings. Existing unsigned v1 comparisons are preserved but must be re-imported from original captures for v2 verification. See [Evidence integrity](docs/EVIDENCE_INTEGRITY.md).

## Verification

Run `python scripts/smoke.py` after startup to test local sign-in, unauthorized access rejection and the provisioned project. See the release verification notes for measured unit/build tests and limitations. Do not mistake a successful frontend build or mocked unit suite for a completed real-network investigation.

## Directory layout

- `frontend/` — application UI and authenticated Next.js gateway, own relational metadata.
- `backend/` — Python API/collection engines, Node persistence gateway and database schemas.
- `compose.yaml`, `deploy/`, `scripts/` — isolated local pilot setup.
- `VERIFICATION.md` — observed tests, unresolved issues and production gates.

## Licensing

The original backend includes its MIT license. Frontend licensing must be established by its owner; no blanket new license is granted here. The public source-bootstrap profile contains project source, its own source-bound local packages, and desktop runtime components with their included notices. It does not distribute the optional prebuilt npm frontend, Npcap driver/installer, or compiled scanner binaries. Pinned third-party dependencies and private runtimes are obtained on the user's machine. Nmap, Npcap and Wireshark/TShark have separate distribution conditions. Docker builds install distribution packages. Review applicable licenses and terms before commercial deployment or redistribution.
