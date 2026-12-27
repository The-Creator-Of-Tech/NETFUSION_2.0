# NetFusion 2.0 — product decision & pilot protocol

Decision date: 2026-12-27. Baseline: draft PR #11, source commit `fd0e0c32b1705705c36210076fbb31781ccd2ab3`.
The six independent AI reviewer groups covered cybersecurity/SOC/DFIR, architecture/backend, frontend/UX, AI/reliability, market strategy, and independent audit. They are role-based reviews, not interviews with actual professionals. The hypothesis is evidence-supported, not validated commercial demand.

## Decision and target user

Complement, not replace, SIEM/EDR/NDR and specialist packet/timeline tools. Target small DFIR consultancies/MSPs or incident responders receiving authorized exported evidence from heterogeneous systems, tasked with answering an investigation question and handing a defensible review to someone without access to the originating infrastructure. This is a narrow evidence-first retrospective handoff workbench, not always-on monitoring or a forensic certification.

Problem evidence: [NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) emphasizes preserving investigation records and evidence provenance; [SOUPS 2023](https://www.usenix.org/conference/soups2023/presentation/kersten) found structured threat analysis improved accuracy in an experiment with ten employed analysts (not a NetFusion result); [NDSS field study](https://www.ndss-symposium.org/ndss-paper/auto-draft-595/) reports investigation-support tools can reduce information-gathering actions. The [USENIX alarm study](https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi) supports explainability and transferability. This establishes a real workflow requirement, not willingness to buy.

## Competitive substitution

- [Wireshark](https://www.wireshark.org/docs/wsug_html/) and [Zeek](https://docs.zeek.org/en/current/) are mature specialist analysis tools. Do not compete on packet parsing.
- [Wazuh](https://documentation.wazuh.com/current/getting-started/use-cases/threat-hunting.html) handles monitoring/endpoint telemetry and hunting.
- [Security Onion cases](https://docs.securityonion.net/en/3/main/cases/) already connect alerts, observables, evidence and case management. Its [Import setup](https://docs.securityonion.net/en/3/main/use-cases/) provides offline PCAP/EVTX analysis; comparing only heavyweight standalone deployments is misleading.
- [Malcolm](https://malcolm.fyi/docs/capabilities-and-limitations.html), [Zui](https://zui.brimdata.io/docs/features/Packet-Captures), [Timesketch](https://timesketch.org/), and [TheHive](https://docs.strangebee.com/thehive/user-guides/analyst-corner/cases/case-reports/save-download-a-case-report/) already solve large portions of the problem.
- [Elastic case exports](https://www.elastic.co/guide/en/security/8.19/cases-open-manage.html) have documented limitations when original source documents/attachments are unavailable. That suggests a useful cross-tool handoff workflow, not exclusivity.
- [CASE/UCO](https://caseontology.org/ontology/intro.html) standardizes provenance; do not claim its invention.
- A signed ZIP, README, exact citations and original files is a cheap, serious alternative. If it wins on total workflow cost, reject our bet.

## First implementation bet

Automatically persist structured, source-reverified attachments when drafting a case from an existing alert. Preserve editable analyst narrative separately and label it as human judgment. A case can create a bounded portable manifest of explicitly selected attachments (no raw source bytes by default), permitting a recipient with authorized original exports to verify manifest and byte-exact line references offline. No claims of source authenticity or semantic truth; a self-hash establishes only internal consistency and trusted independent anchoring requires separately obtained digest or signature. No live collection, AI verdicts, secrets sharing, or automated external action in this increment.

Existing baseline flaw: `CaseFlowClient` modal passes only title/description/priority while case draft provenance is editable prose; export and verification require manual citations. Existing telemetry signed report is scoped to its archive, not persistent cross-source case evidence. Preserve all earlier validated workflows and do not silently delete data.

## Pre-registered acceptance protocol

Freeze baseline/updated source SHA, dataset hash, scope, rubric and hardware. Use only controlled, authorized, synthetic or appropriately licensed sanitized artifacts. Use held-out equivalent offline scenarios containing benign findings, legitimate alert observations, conflicting labels, absent coverage, duplicate/reordered records and altered/missing data. No offensive exercises. Objective oracle computes original file and exact-line hashes independently of product code.

1. Strict technical gate: 100% selected references match original file bytes and exact source line; no forged, missing or inconsistent reference labeled verified; origin/semantic truth remain unknown; no cross-case access, leaks, or misleading unknown-to-confirmed transition. Test malformed inputs, wrong digest, same logical JSON changed bytes, line endings, truncation, unavailable archive, duplicate selections and unauthorized operations. Test save/reopen/export/independent recipient verification and restart durability.
2. Benchmark existing manual workflow (normal Wireshark/Zeek and case notes, or signed ZIP + README) and new workflow with identical evidence and starting state. Use the best available configured Zui/Security Onion Import or analyst's normal tool if possible. Include sender packaging and recipient verification, separately track setup. Automated timing is machine latency and scripted interactions only, not analyst time. Warmup 3, at least 10 timing repetitions, publish all failures plus median/p95 and actual resource use; report inability to run comparator instead of fabricating results.
3. Human-value gate (UNTESTED): at least five consenting target analysts, >=12 paired equivalent task runs, counterbalanced order, frozen rubric and independent blind grader; target >=30% lower median active investigation/handoff time and >=25% fewer manual actions, no accuracy loss, zero critical unsupported conclusions, >=90% task completion. If signed ZIP or existing tools perform as well at lower overall cost, rethink. No analyst contacts or pilots arranged.
4. Demand gate (UNTESTED): seek at least three willing independent target teams; test frequency, urgency, procurement/confidentiality constraints, and paid-pilot intent. No claims of market fit without this evidence.
5. Production gate (UNTESTED for new changes): exact release installation/update, supported runtime, bounded resource/recovery, project separation, privacy/security, no critical independent review findings, actual representative datasets and real operational validation. Prior hosted 4/5 CI candidate also passed repeated install/browser/bundled service checks; physical Windows Npcap gate remains unverified. Old results do not transfer to new source. Do not call this a complete SOC.

A professional should choose NetFusion only if this workflow is demonstrably faster and easier with equal or greater factual reliability; today that advantage remains a falsifiable hypothesis.
