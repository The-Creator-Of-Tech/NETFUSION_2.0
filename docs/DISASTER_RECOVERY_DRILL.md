# Cold recovery drill (disposable pilot only)

This is a **test of recovery**, not a live backup service or a certification of disaster recovery. It stops an isolated pilot briefly, backs up four named volumes and configuration, restarts the original, restores into a new project, checks original synthetic data without re-import, then removes only the generated restore stack. The source project and its volumes are retained.

## Preconditions

- Linux Docker Engine + Compose v2 with the repository's five running containers, local images, and synthetic/test data only. Use a dedicated test host with sufficient free disk space (several GiB per copy) and no active analyst work. Docker root access is privileged; use only an authorized disposable test daemon. Never give the utility a production project.
- Start a separate local Compose project with name `nf-release-qa-<unique>`; CI's ordinary `netfusion2` is accepted only within GitHub Actions. Its `.env` in the checkout must identify the actual running owner/project and match the source stack. No external providers, external lookups, live capture or allowed target CIDRs.
- Run the unit tests and inspect the resulting status. Do not upload the temporary secret-bearing archive or use a real `.env` as an artifact.

```sh
python3 scripts/test_disaster_recovery_drill.py
python3 scripts/disaster_recovery_drill.py --disposable-pilot --compose-project nf-release-qa-unique
```

The drill creates a unique synthetic PCAP and unique-site Zeek/Suricata intake with human dispositions before backing up. It checks the protected owner session and actual readiness. It verifies source Compose labels and all volume mounts, stops all five services, confirms no running container uses the source volumes, then copies MySQL, PostgreSQL, the gateway's SQLite/legacy data and the evidence volume (PCAP files, signed journals, SQLite telemetry) to separate mode-0600 tar files and a private temporary directory. The exact original configuration is retained with restrictive permissions because it contains auth/database and evidence keys. No credentials are printed. The original project is restarted in a finally block even if archive creation fails.

Each tar is checked for deterministic SHA-256, size and member count; links, absolute/traversal paths, duplicate paths, devices and privileged modes are rejected. The restore project has an already-proven unused generated name, unique volumes, a free loopback-only frontend port and the same immutable source container image IDs, with registry pulls disabled. No existing restore data may be overwritten. Only after volume and image identity checks does extraction into empty destination volumes occur. A fresh login and read-only requests verify the exact PCAP findings and dispositions, telemetry review, complete original correlated telemetry report (excluding generated time), and report hash. The original source is rechecked. Only the generated restore stack is removed. The private temporary directory is deleted at process exit; deletion does not guarantee physical erasure on copy-on-write filesystems or SSDs.

## Failure and operator response

If preflight fails, do not bypass it. If a copy or restore fails, the source is kept and restarted, and no recovery pass is reported. For interrupted processes (e.g. terminal kill, host crash), verify source service status and restart the exact original Compose project; do not delete its named volumes. Inspect the unique restore project's labels before cleaning up any orphan. Reproduce only in a new disposable stack.

For real operations, use encrypted, access-controlled backup storage separate from the host, a vetted secret manager or separately encrypted key escrow, versioned source and image digest records, retention policy, independent immutable checksums/signatures, routine restore drills, documented RPO/RTO, and an incident escalation owner. Do not use this testing utility as the sole retention or live recovery mechanism. A local administrator with signing secrets can alter/re-sign or roll back evidence; independent anchoring is still required for strong tamper evidence. This drill does not validate cross-machine or cross-version migration, database engine version change, encrypted storage, network interruption during remote upload, or actual organizational continuity.

## Verification status

Offline validation tests run locally: 4 test methods (including 7 unsafe archive cases, missing/corrupted manifests, guarded project names, config rebind and strict file permissions): all passed. The current cloud test host has no Docker daemon/CLI, so actual five-service cold backup, volume extraction and fresh restore boot have **not yet run**. Run the displayed command on an authorized Linux Compose CI runner before counting that outcome as a completed release gate. A complete successful run proves recovery only for this exact stack, version and generated fixture.
