# Analyst task outcome benchmark

Release tested: `ef628d274e9120378fcbdc9de010b446007be1f3`.

**Task:** Given three authorized offline sensor JSONL exports, identify exact corroborating evidence for an observed alert, refuse ambiguous and missing matches, link available DNS evidence, record a human decision, then hand off the evidence with original line references.

## Reproduce

Install the project's test dependencies, then run this from the checkout:

```sh
python scripts/analyst_outcome_benchmark.py --noise 2000 --repeat 3 --output /tmp/netfusion-outcome-result.json
```

This standalone script creates its own temporary SQLite stores and synthetic logs, blocks outgoing network/processes, and uses the actual retained telemetry router with the pilot scope middleware through FastAPI TestClient. It is **not** the full deployed browser, SSO, database gateway or external sensor installation. No customer information or real attack data is involved. It does not alter a live stack or existing project.

The independent raw baseline uses standard Python JSON Lines reading, exact raw-record deduplication, source-supplied identifiers, direction-independent tuple comparison, a 300-second window, exact line SHA-256 references and manually chosen investigation status. It does not call the NetFusion normalizer or correlator. An independent fixture specification also asserts the expected one corroboration, one ambiguous candidate set, one no-match and one DNS UID link. The raw comparison exports a handoff but has no authenticated review store or service signature.

## Observed results (3/3 runs matched)

| Analyst task | Independent direct raw review | NetFusion |
|---|---|---|
| Three input files | 4,011 physical rows | 3,010 unique normalized events, 3 alerts visible |
| Exact alert | 1 unique matching connection, 2 duplicate source-line references | Corroborated, both references retained |
| Ambiguous alert | 2 distinct valid candidate connections | Ambiguous, no manufactured single match |
| Unmatched alert | Same source-supplied identifier outside allowed time window | Unmatched, no guess |
| DNS | One UID/tuple/window match; unrelated NXDOMAIN has no match | Same exact source and related line hashes in report |
| Source evidence | SHA-256 of original files and raw lines | Matching original hashes; five visible alert/connection line refs independently resolved and checked |
| Human review | One `needs_investigation` judgment; two left unreviewed | Same decision stored and reopened from a fresh API client |
| Handoff | Local raw-reference JSON | Independently verified SHA-256/HMAC JSON and 4,054-byte concise Markdown |
| Compromise | Unknown | Unknown |

The full canonical report was 2,440,853 bytes; it retained every normalized event and exact references. The operational alert queue surfaces three alerts and one corroborating connection, rather than requiring the analyst to start from a 4,011-row unfiltered export. The raw source is retained for inspection; this is **not** a measured 99.9% reduction in analyst effort.

One usability gap: the DNS source link is included in the complete JSON report, but the current correlate API/alert workbench exposes only alert-to-connection/flow links. Explicit related DNS and ambiguity candidate metadata would reduce the need to inspect a separate export, without converting uncertainty to a claim.

### Machine-time measurements (median, seconds)

| Step | Median seconds |
|---|---:|
| Direct raw script and reference handoff | 0.153 |
| NetFusion intake and persistence | 0.150 |
| NetFusion correlation | 0.141 |
| NetFusion human disposition and exact source lines | 0.189 |
| Signed report + Markdown + fresh-client reopen | 0.493 |
| NetFusion complete workflow | 0.936 |

These are local in-process machine timings on three runs; individually computed stage medians need not sum to the total median. The plain direct script was faster because it did less: no authenticated archive, API, durable review, signed full export, or reopen verification. No human timing is inferred and no baseline scripts were deliberately slowed. Different cloud workloads or installed package versions will yield different timings.

## Product evidence, not a market claim

The tested product reduces the initial evidence-selection burden and makes an analyst's decisions reproducible under these fixture conditions. It does not prove correctness for real sensor deployments, ingestion completeness, SOC time savings, purchase intent, cross-tenant operation, broader attack detection, external chain of custody, or production certification. The independent next validation is a randomized crossover with real authorized analysts, mixed known-truth cases, equivalent outputs, timed from case receipt to handoff, and blinded correctness assessment. Do not claim analyst minutes saved until those humans have actually done both workflows.
