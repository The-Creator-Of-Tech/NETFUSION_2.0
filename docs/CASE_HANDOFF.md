# Selected evidence handoff (candidate)

This workflow complements existing SOC and DFIR tools. It is a selected-reference handoff for authorized offline telemetry and Windows XML exports, not a complete investigation or forensic custody product.

## Sender

1. In the configured project, retain authorized Zeek/Suricata JSONL or Windows Event XML JSONL archives. Open an observation from the SOC inbox. Use a single-archive source for the first handoff implementation; the older multi-archive notes path remains editable, unverified narrative.
2. Create a case from the source-linked draft. The server re-resolves the archived observation under the authenticated project scope. It stores its immutable structured reference snapshot, not merely the text in the description. The case description remains analyst judgment. If source verification fails, the evidence-linked creation must not silently become a prose-only case.
3. Open the case evidence panel. Review the selected observations, scope, times, original artifact hashes and source line hashes. Unavailable verification is an error, not zero evidence.
4. Select only the evidence you intend to disclose, and decide explicitly whether to include editable title/description (off by default). Export the JSON handoff. Even metadata-only exports may reveal device/site identifiers, sensor signatures, timestamps and hashes; review it before sharing. No raw source bytes or internal signing keys are included. The original data must be separately supplied through a separately authorized process. Download does not send to anyone.
5. For checking against an external trust anchor, provide the expected manifest SHA-256 separately via a trusted channel. A digest copied from the same export alone adds no external trust. Do not call this source authentication or proof of an incident.

## Offline recipient

With Python 3.10+ and the included standard-library verifier, use only locally supplied, authorized originals. No account, collector, internet, or NetFusion installation is required to verify reference bytes.

```sh
python scripts/verify_case_handoff.py handoff.json --source original.jsonl
python scripts/verify_case_handoff.py handoff.json --source original.jsonl --expected-digest <independently-obtained-sha256>
```

Additional original archives can be supplied with repeated `--source` arguments. Files are matched by exact content SHA-256, not filename/manifest path. Exit 0 means manifest and selected line bytes are consistent; exit 1 means mismatch, 2 invalid/unavailable inputs, 3 missing original(s). This does NOT establish the accuracy of the observation labels, editable narrative, authorship, origin, completeness, acquisition authenticity or legal chain of custody. Human review remains necessary. A recomputed self-hash cannot detect a changed narrative unless compared with a trusted independently supplied digest.

The selected manifest does not include full archive coverage, excluded sources, review history or complete case completeness; do not mistake it for a comprehensive evidential record. The database and retained sources are scoped to the local, configured project. A privileged custodian can alter/delete the local store, and deletion or complete valid rollback is not independently detectable. No immutability against a database administrator is claimed.

## Operational limits

- 25 attachments per case; 12 source refs per observation; 100 total refs per handoff. Over-limit observations or selections fail explicitly.
- 4 MiB maximum source-verification response and 1 MiB maximum handoff envelope. A bounded 30-second route budget can fail on large selected sets or unavailable source service; select a smaller set and retry after the service is restored.
- Source archive bounds continue to apply as documented in [TELEMETRY.md](TELEMETRY.md) and [SOC_TRANSFORMATION.md](SOC_TRANSFORMATION.md). No additional collection, network scanning, or automated actions are introduced.
- Read/export rechecks source and snapshot; a changed or unavailable reference fails closed. No update/delete endpoint for attachments; local project deletion still removes case-linked attachments via DB FK, so this is retention within a managed workspace, not immutable forensic storage.
- The additional Prisma migration is additive. Use dedicated new/test databases first, preserve original storage and make a verified backup before any future upgrade. The previous public Windows pilot is unchanged. Current candidate installation, migration and genuine browser/database acceptance must be separately tested against the exact source.
- See [PRODUCT_DECISION.md](PRODUCT_DECISION.md) for the benchmark and market validation gates; technical success is not evidence of analyst productivity or market fit.

## Measured initial machine-only benchmark

See [raw timings, cases and environment](CASE_HANDOFF_MACHINE_BENCHMARK.json), reproducible with `python scripts/benchmark_case_handoff.py --help`. The independently written straightforward SHA/file/line checker and hardened verifier used the same 20 fictional envelopes and supplied files, three warm-up passes and ten alternating timed passes. All 520 oracle evaluations (including warm-ups) matched expected states; 400 timed measurements were recorded.

| Workload | Straightforward SHA baseline median | NetFusion verifier median |
| --- | ---: | ---: |
| 20-case suite, total machine time | 47.622 ms | 97.281 ms |
| 25,000 telemetry lines (4.24 MB) | 6.402 ms | 13.340 ms |
| 25,000 Windows-format lines (3.25 MB) | 6.347 ms | 15.556 ms |
| Four archives, 30 refs | 14.636 ms | 31.084 ms |

The hardened verifier was about 2.04× slower by suite median, not faster, in this execution. It checks schema, file admission bounds, ambiguity and explicit input states beyond the trusted-fixture baseline. No memory measurement or real analyst/commercial competitor trial was conducted. Sender packaging time, professional productivity, semantic correctness and field reliability remain unmeasured. The prospective 30% human time reduction goal remains untested.
