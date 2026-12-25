# Analyst validation: evidence comparison

## Intended job
A small IT/security team has an authorized known-good packet capture and a capture collected after a change or incident. Answer: **what is newly observed, what is still uncertain, and which frames justify each observation?**

1. Open the provisioned project → Evidence Workbench.
2. Compare baseline and current PCAP/PCAPNG captured within the permitted scope.
3. Review newly observed completed TCP connections, DNS resolutions/failures, and unanswered SYN observations. Distinguish a response from an attempt, and a protocol/port from a verified application.
4. Inspect the original capture SHA-256 and exact referenced frame numbers; use the original capture in your approved packet analyzer to inspect context.
5. Record a human disposition and note. Reopen the immutable comparison and export the evidence report with coverage limits and analyst decision.

No live scans, external model calls or external intelligence lookups are needed. A capture is partial evidence: encryption, asymmetric capture, packet loss and unsupported frame types limit interpretation. A handshake indicates transport acceptance, not application identity or vulnerability. A DNS response does not prove a host connection or malicious activity. No unsupported "network safe" or "compromised" claim is made.

## Verification gates
| Test | Required result |
|---|---|
| Deterministic golden capture | Baseline 5 frames, current 13; newly completed TCP :8443 frames 6–8; newly resolved updates.example.test frames 9–10; unanswered :9443 SYN frame 11; NXDOMAIN missing.example.test frames 12–13. Stable source hashes and no additional findings. |
| Invalid input | Empty/structurally truncated PCAP explicitly rejected; oversized input limited; no invented output. |
| Authorization | Anonymous uploads denied; unrelated project access denied; viewer cannot mutate review. |
| Immutable provenance | Reopening returns original comparison; identical baseline/current pair deduplicated; analyst review changes only separate disposition. |
| Real OS traffic | CI captures two private loopback TCP listeners on deliberately scoped ports; the second completed endpoint appears as a new observation. No traffic sent outside localhost. |
| Browser | Real sign-in against a provisioned database; file upload; evidence queue; actual frame/SHA display; disposition; server-generated Markdown report download. |
| Persistence | Stop/restart collector; original comparison, frame references and analyst decision remain without re-import. |
| Full regression | Real installed TShark for legacy capture tests; no skipped regression cases. CI fails on actual test failure. |

Fixtures are generated from scratch; no private traffic or historical raw packet artifacts are committed. The golden fixture uses artificial traffic with valid layer-3/4 checksums, and the loopback test uses actual OS-generated TCP packets only within the disposable runner.

## Professional utility assessment (not yet a customer study)
The workbench is designed to compress the manual workflow of exporting connection/DNS observations from Wireshark or TShark, comparing spreadsheets, finding packet references, and writing an investigation note. [TShark official manual](https://www.wireshark.org/docs/man-pages/tshark.html) documents offline capture dissection. [NIST CSF 2.0 small-business guide](https://csrc.nist.gov/pubs/sp/1300/final) supports practical evidence-led identification, detection and response.

Measure on the same authorized captures: at least three analysts, randomized order, independent ground truth; compare manual TShark/Wireshark + notes against the workbench. Record correct observations, unsupported claims, time to disposition and evidence export. Proposed gate ≥30% investigation-time reduction without lower correctness, zero false confirmed connections from SYN-only controls, and 100% valid evidence references on the controlled corpus. Do not claim measured professional time savings, customer adoption, intrusion-detection accuracy, or enterprise production certification until actual independent evaluations establish them.
