# Evidence-first alert triage

NetFusion's alert workspace is designed for a lean defensive team receiving existing authorized log exports. It is not a sensor, threat classifier, SIEM or automated response engine.

## Workflow

1. Create or use the configured private investigation project. Open **Telemetry triage**.
2. Upload JSON Lines exports from Zeek connection/DNS or Suricata EVE logs. Supply the real site and sensor IDs. Keep IDs consistent across imports, and use distinct site IDs for different networks. Do not use logs without authorization.
3. Inspect per-file accepted/duplicate/malformed/unsupported counts, event time range, and exact source hashes. Never interpret incomplete coverage as no suspicious activity.
4. Use **Retrospective evidence pivot** to find an exact IP address or DNS name across retained supported logs at one site during a bounded UTC window. From an alert, pivot either observed endpoint into a 30-minute window. Inspect the matching field and original source references, select a relevant import, then build the correlation case. Results are observed matches, not indicators of compromise. Select up to four imports and correlate. A reported sensor alert is not a confirmed incident; corroboration links a unique, bounded-time compatible observed event using source assertions. Ambiguous or unmatched alerts remain unresolved.
5. Open an exact source line, check the source SHA and line SHA-256, record a human disposition and rationale. Review revision conflicts require loading the case again. Case reports contain structured correlation, source refs, and ordered review history.
6. Export a concise human-readable Markdown brief and the full traceable JSON bundle if an authorized colleague needs evidence context. It contains network metadata and analyst notes; handle as sensitive evidence. Raw source text is shown only via an authenticated per-line viewer and may contain personal information or credentials. Never execute text from source files.

Use `python scripts/generate_telemetry_fixture.py ./fictional-logs` to exercise the full workflow without accessing a real network. The logs are synthetic and must not be interpreted as live incidents.

## Retrospective pivot: analyst workflow

The pivot searches signed retained source observations for a canonical exact address
or DNS name (case-insensitive and trailing-dot normalized), distinguishing source IP,
destination IP, reported DNS answer and DNS query. It never performs a DNS lookup,
network action or threat-verdict inference. Site and explicit start/end UTC (up to
seven days) are mandatory. Repeated addresses in another site or outside the window
are excluded. A hit identifies its source import and exact byte/line references.
A zero result is not proof of absence: missing sensor exports, unsupported records,
clock drift, encryption and the limited imported data still constrain coverage.

Search covers all retained imports for the selected site, not merely the four chosen
for a correlation case. A page shows up to 100 observations, and an explicit offset
bound requires refining very broad windows. No automatically truncated result is
represented as a complete case. More than four matching imports must be reviewed and
selected in separate cases or narrowed according to the existing case limits. Archive
changes can alter offsets; repeat the search after intake. Signed manifest, raw and
normalized data integrity must pass before in-scope results are returned. The
bounded archive is searched on read, rather than trusting an unsigned index.

The real full-stack replay `python scripts/analyst_pivot_smoke.py --disposable-pilot`
compares a raw-log independent oracle with exact source-backed HTTP results on six
fictional files across two sites. It must not be run on a customer's actual project.

## Integrity and operating limits

The SQLite archive retains the raw bytes, normalized projection and a signed manifest in the same transaction. It verifies record and normalization digests again before opening a case or exporting a report. Reviews use a linked HMAC revision chain, atomic head checkpoint, and compare-and-swap expected revision. Duplicate import identity is keyed to digest + source + site + sensor within the authorized project. SHA-256 identifies exact content; HMAC is keyed by the configured protected environment secret. New installs generate a dedicated `NETFUSION_EVIDENCE_KEY`; existing installs retain the prior service-token fallback for compatibility. Do not set a different key after signed records exist; preserve the key and project configuration separately in a protected backup. See [Evidence integrity](EVIDENCE_INTEGRITY.md).

An admin who controls both the storage and signing key can forge or roll back data. Deletion of an entire archive or of both the signed head and all revisions for one case, rollback to an earlier valid signed database, original sensor fabrication and compromised collection are not detected by local HMAC alone. Independent tamper-resistant storage/checkpoints and customer-approved retention policies remain mandatory before forensic or regulated use.

Limits: each file 8 MiB and at most 25,000 lines (64 KiB per line), normalized import 16 MiB, 100 imports and 128 MiB of retained content/project (SQLite overhead is additional); one case accepts up to four distinct imports and 25,000 normalized events; output is bounded, pages show up to 100 events; two analysis and two import workers per collector process. Intake admission occurs after authentication but before multipart parsing; both declared and actual streamed multipart byte counts are capped at 8 MiB + 64 KiB framing overhead. Review rows and their signed checkpoint share one read transaction, so a concurrent valid review does not create a spurious integrity error. Storage quota stops new intake instead of evicting evidence. Deploy one collector worker as shipped. Full storage/admin failure, restore, representative concurrent work and HA are not certified by these bounds. Keep capacity monitoring and offline encrypted backups; never delete evidence to recover without agreed retention and preservation.

The source data is stored locally and is not sent to external providers. The shipped configuration is a single-owner/single-project private deployment, not public multi-tenant production. Scope, action authorization, and network isolation must be independently validated before expanding it.

## Verify report content

A downloaded JSON bundle contains `report`, `sha256` and `server_mac`. To recompute the public content digest, use Python JSON sorted keys and UTF-8 canonical compact separators, escaping non-ASCII only as Python's `ensure_ascii=False` does. Matching the content digest alone proves equality to that reported digest, not authenticity. The server MAC also binds the project and report domain to a service-side secret; do not distribute the secret to report recipients. The trusted server or custodian must verify the MAC or a separately anchored reference. The release gate independently verifies the MAC on disposable results.

See [Pilot validation](TELEMETRY_IMPORT_AND_PILOT.md) and [Release gates](RELEASE_GATE.md) for measured evidence and remaining requirements.
