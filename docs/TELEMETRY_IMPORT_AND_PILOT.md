# NetFusion telemetry evidence import and professional pilot

## What is implemented

A defensive, offline JSON Lines adapter, independent of live capture, for existing,
authorized Zeek `conn.log` / `dns.log` JSON and selected Suricata EVE
`alert` / `flow` records. It does not issue commands, contact endpoints, resolve
domains, authenticate source claims, decide an incident occurred, or replace an IDS.
The caller needs project-scoped access to source files and must assign the correct
site and sensor identities. No multi-tenant authorization is implemented by this pure module.

Primary format sources: [Zeek conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html),
[Zeek dns.log](https://docs.zeek.org/en/current/reference/logs/dns.html),
[Suricata EVE JSON](https://docs.suricata.io/en/suricata-8.0.0/output/eve/eve-json-output.html),
[Community ID v1](https://github.com/corelight/community-id-spec).
Community ID is syntax-validated and source-asserted; it is not recomputed by
the importer (sensor seed may vary). Correlation also requires matching transport,
canonical endpoints, site and bounded times; local Zeek UID and Suricata flow IDs
are sensor-scoped. Zeek DNS-to-connection links require the same UID.
If same-class candidates conflict or are not unique, no candidate is guessed.

- Each projected event has a deterministic SHA-256 ID. Each reference records file
  SHA-256, exact line SHA-256 including original newline, one-based line number,
  zero-based offset, byte length, source, site and sensor. This is evidence identity,
  not proof of original collection authenticity. Source rows can be retrieved and
  independently rehashed by authorized storage code; that storage is outside this module.
- Raw payloads, HTTP headers, credential fields and opaque DNS answers are not passed
  through to normalized outputs. Display strings remain untrusted and must be escaped
  by the UI/exporter. Log and filename metadata can still be sensitive.
- Input byte, row, line and batch limits are enforced; malformed, blank and unsupported
  records are counted and partial coverage clearly marked. Full visibility is always
  unknown. Support is deliberately limited: JSON Lines only (not TSV, gzip or ZIP),
  selected Zeek/Suricata fields and TCP/UDP/SCTP/ICMP transport projection; no inferred
  application protocol, device identity or vulnerability; no ICMP cross-source links.
- Identity deduplication preserves distinct source records and never crosses site/sensor.
  Correlation indexes and bisects timestamp windows instead of constructing Cartesian
  products. Time bounds are event observations, not proof of clock synchronization.

## Repeatable controlled acceptance

Generate deterministic fictional source files with:
`python scripts/generate_telemetry_fixture.py /path/to/empty-test-folder`.

The generated manifest defines five unique events, one Suricata alert, one exact
cross-source corroboration, one matching UID DNS source link, one duplicate conn row
and one unsupported EVE stats row. No live activity or customer data is involved.
Use these files in the authorized import UI to review exact record references,
unmatched DNS observations, and evidence-only disposition. Test invalid files and
cross-site separation using disposable projects.

Run `cd backend && python -m unittest discover -s tests -p test_telemetry_evidence.py -v`.
Tests cover byte-level provenance (CRLF and no final newline), realistic metadata,
duplicates, malformed rows, unsupported types, sensitive-content omission, exact large
flow IDs, scope/time/tuple constraints, multiple-candidate ambiguity, limits and a
6,000-event controlled dense correlation replay. This is not an accuracy test on real attacks.

## What to measure with actual professionals

The evidence integration problem is supported by
[SANS 2026 SOC survey](https://www.sans.org/white-papers/2026-sans-soc-survey-insights-decade-evolution-cyber-defense)
and the resource constraints by
[ISC2 2026 workforce study](https://www.isc2.org/insights/2026/12/5-takeaways-from-the-2026-isc2-cybersecurity-workforce-study).
Neither establishes demand for NetFusion. The potential buyer is a small managed
service/security provider or lean IT team already collecting approved sensor exports.
Benchmark against their actual workflow (e.g. Zeek/Suricata/Arkime/Malcolm plus notes)
rather than a deliberately inefficient manual baseline.

Before deploying to a customer: obtain agreement on data purpose and scope, source
rights, local retention/deletion, access boundaries, auditability, backup/restore,
concurrency and vulnerability gates. Do not expose the single-project local pilot to
untrusted networks or promise legal/reporting compliance. Confirm the real
organization's log retention and notice obligations independently.

1. Interview 10 analysts/MSP owners about the last real triage/change investigation:
   which sources were available, minutes spent finding corroboration, false leads,
   report handoff, access friction and frequency. No real interviews are claimed.
2. Recruit at least three consenting analysts and use 20 authorized replay cases
   with ground-truth observations independently established; include benign,
   incomplete, conflicting identifiers, out-of-order, duplication and clock skew.
   Randomize tool order per analyst to reduce learning effects. Do not expose private
   captures or unredacted payloads to external AI.
3. Measure median and p95 time from receipt to defensible analyst disposition,
   decision correctness (against ground truth), evidence-reference resolvability,
   duplicate/noise volume, setup time and report rework. Proposed gate: at least
   30% median time reduction without lower correctness, 100% resolvable references
   for tested evidence, zero false cross-site/contradictory joins. These are targets,
   not current measured outcomes.
4. After technical release gates, three paid 30-day single-site pilots could test
   recurring utility and willingness to pay. Price experiments are hypotheses,
   not market validation; clearly exclude 24/7 monitoring or autonomous response.
   Continue only if workload savings persist and at least two pilots renew.
5. Prioritize source ingestion and case evidence before optional AI, full SIEM,
   autonomous containment, or broad active scanning. If users lack repeated
   authorized sensor data, investigate the lower-friction weekly network change
   review instead.

Reference practical incident-response outcomes:
[NIST SP800-61 Rev3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
