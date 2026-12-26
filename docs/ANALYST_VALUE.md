# NetFusion's practical analyst job

## Target and boundary

**For a lean defensive team or MSP that already receives authorized Zeek and
Suricata sensor exports**, answer an alert investigation question: what observations
match this exact endpoint or DNS name at this site and time, what original rows
support the result, and how can a colleague reproduce the analyst's decision?
This is not a claim that NetFusion replaces a SIEM, EDR, network sensor, full packet
analyzer, or an incident responder. Established tools already solve many of these
problems; the value proposition is a smaller, offline, traceable workflow.

## Why the problem is real

- [NIST SP 800-61r3, DE.AE-02 and DE.AE-03](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf#page=33)
  recommends filtering high-volume events for human analysis and correlating sources.
- [CISA incident response playbook](https://www.cisa.gov/sites/default/files/2023-01/federal_government_cybersecurity_incident_and_vulnerability_response_playbooks_508c_5.pdf#page=28)
  calls for event correlation, timelines with UTC and source evidence, and refined scope.
- [Zeek connection and DNS docs](https://docs.zeek.org/en/current/reference/logs/dns.html)
  illustrate using connection identifiers and DNS evidence for investigation.
- [Malcolm query examples](https://malcolm.fyi/docs/queries-cheat-sheet.html) and
  [Elastic Security Timeline](https://www.elastic.co/docs/solutions/security/investigate)
  demonstrate this is established functionality, not an invented or unique market category.

## Demonstrated outcome and remaining friction

The baseline release `ef628d2` was benchmarked on 4,011 fictional rows, with
independent raw-file outcome checks. Three repeated runs matched the expected
corroborated/ambiguous/unmatched observations, exact source hashes and retained
review; see [benchmark methodology and measurements](ANALYST_OUTCOME_BENCHMARK.md).
The baseline required selecting up to four log imports before each correlation;
searching across the retained archive for a known indicator meant manual file
selection. This release adds one site/time-scoped exact pivot that can identify
matches across more than four retained files and link each match to the original
line. The analyst selects relevant evidence rather than accepting an automatic
compromise judgment. It does not remove the need for correct site/sensor labels.

## Reproduction and acceptance

`python scripts/analyst_pivot_smoke.py --disposable-pilot` runs the full HTTP replay
on a disposable local stack: 6 fictional files including a decoy site, more than
2,500 in-site raw lines, exact IP/DNS matches plus out-of-window decoys and a
lookalike domain. A standalone independent raw JSON reader supplies expected
artifact/line hashes and fields. Every search must match that oracle exactly, with
no cross-site/outside-window false hits. The browser acceptance checks that an
unmatched alert can pivot its endpoint, open a source line, add the pertinent
import, and then correlate the unique observed connection. CI fails on divergence.

The same replay was run locally against the actual `main.app` with service
authentication and isolated temporary SQLite storage (`--in-process`). It matched
**5/5 IP references and 2/2 domain references**, with no extras, across five in-site
files and 2,512 raw lines; the sixth file was a different-site decoy. All returned
line SHA-256 references were independently checked. One local run took approximately
97 ms for the IP service request and 102 ms for the domain request, excluding one-time
intake and subsequent line drilldown; the plain raw oracle took approximately 10 ms.
The independent reviewer also passed 39/39 scoped pivot checks, including pagination,
site/time separation, malformed input, and corrupt archive rejection. These are local
measurements, not deployed performance or measured analyst time.

A raw script can scan this small dataset faster than an authenticated archive and
verified UI; machine timings are not productivity measurements. The primary
benefit is integrated navigation, preservation and accountable handoff. No product
claim of human time saved, commercial adoption, or real incident detection follows
from synthetic verification alone.

## Pilot gate (not yet measured)

Recruit three consenting independent SOC/MSP analysts, with authorization for the
selected data. Use a minimum of 20 representative authorized, known-outcome cases
and a randomized paired design against each analyst's current tools. Time from
case receipt to complete handoff (include ingestion for both workflows, or isolate
and disclose it). Have a reviewer blind to tool choice score correctness, complete
source references, false attribution, scope violations and explicit uncertainty.
Target a 30% reduction in median investigation/handoff time with no decrease in
correctness and no unauthorized or false correlations. Interview operators about
whether it fits their environment, integration requirements, and willingness to
adopt. A failed target requires reducing the friction identified by real users;
not adding detection claims or further speculative features.
