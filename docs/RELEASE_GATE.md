# Independent release gates

The local QA gate validates one isolated, authorized NetFusion 2.0 project. This
is not an external penetration test or production certification. It is
deliberately stricter than a successful build or mock test. It uses only
deterministic synthetic captures and localhost; it never calls active scanning,
live capture, automated remediation, or an external intelligence/AI provider.

## Run on a fresh disposable stack

Run the normal backend/frontend lint, type, unit, offline suite and build first.
The existing analyst smoke and browser workflow remain independent gates, not
replaced by this script. **Never run the release gate on an installed business
workspace.** Create a separate clean checkout, generate an ignored private
`.env`, and assign a unique local port if another application is running. The
explicit Compose project must start with `nf-release-qa-`. The release gate
accepts the stock project name only in a GitHub Actions runner.

```bash
python scripts/setup.py
docker compose --project-name nf-release-qa-isolated up -d --build
python scripts/smoke.py
python scripts/analyst_smoke.py --disposable-pilot
python scripts/release_gate.py --disposable-pilot --compose-project nf-release-qa-isolated
docker compose --project-name nf-release-qa-isolated stop
```

Do not use production credentials or database mounts. The gate verifies the
actual five container labels, checkout directory and configured project owner,
and requires external services and live capture disabled before writing a
fixture. Docker must be available to the runner. The script never deletes
volumes: it modifies only its own new comparison/review/artifact files, restores
original bytes in `finally`, and stops/starts only that stack's backend for
failure simulation.

## Mandatory evidence from each candidate

| Gate | Expected result |
| --- | --- |
| Authentication | Anonymous protected routes return 401; known owner can sign in through real frontend and database. |
| Scope | Different project IDs, invalid service token/actor/role, nested scope substitution and foreign Origin are denied; read-only viewer cannot write. This checks one configured scope, not a multi-tenant deployment. |
| Legacy reasoning | No-evidence attack/recommendation/correlation endpoints explicitly unavailable; no invented positive detections. |
| Evidence correctness | New synthetic capture pair reports the four predetermined observations with exact packet references, input SHA-256 and compromise unknown. |
| Human decision | Two real review revisions persist; source hashes and human note appear in the generated Markdown report. |
| Evidence custody | Mutation of verified comparison finding title, disposition line and trailing review revision, plus raw capture bytes, produce integrity conflict (HTTP 409), including downstream report/list checks. Restoration must preserve the exact original fixture bytes. |
| Bounded work | 4,096 offline frames compared; 20 authenticated concurrent reads return identical immutable observations. Actual duration p50/p95/max measured on runner. Not a model accuracy, throughput SLO or large-volume certification. |
| Failure/recovery | Stopped collector returns unavailable evidence rather than simulated observations/zero-success state. Reported backend/repository health must not be green; frontend database remains healthy. Collector restarts and original review/observations remain. |
| Browser | Existing acceptance script must still perform the real scoped review/report workflow and verify approved desktop/mobile UI geometry. |

The command exits nonzero on the first failed independent criterion. Record the
exact commit SHA, runner environment, command, exit status, verified gate count
and relevant sanitized diagnostic. A gate that cannot run is **not passed**.
Do not report test count or latency from a different candidate.

## Not established by these gates

- Restoring individual fault-injected fixture bytes is **not** a complete
  disaster-recovery drill. Backup snapshots across MySQL, PostgreSQL, legacy
  SQLite and evidence volumes must be taken while writes are quiesced, encrypted
  and hashed outside the deployment; separately test restoring all of them into
  a new isolated project with the same signing-key scope and verify the evidence
  manifests, revisions, authentication, counts and audit history. Measure RPO and
  RTO. Never test restore by deleting live volumes. Store keys separately, with
  authenticated access, retention and tamper-resistant checkpoints.
- A signing key stored with the application does not resist an administrator that
  controls both data and signing key; rollback of all data and checkpoints is
  also not detected without an independently protected monotonic anchor.
  External custody/checkpoint policy is required for serious forensic use.
- The candidate is single owner/project; cross-organization tenancy, worker
  queue admission, concurrent writers, crash consistency across all stores,
  operational monitoring, encryption at rest, high availability, privacy and
  data retention need their own verified gates before any external customer
  deployment. Never expose the private pilot directly to the internet.
- Real workload benchmark and triage effectiveness must be evaluated with
  consent and an approved corpus (benign network changes and representative
  confirmed incidents). Report exact evidence precision/coverage and false
  confirmations, not generic IDS accuracy. At least three independent analysts
  should replay 20 scenarios across current workflow and NetFusion, randomized
  crossover, measuring median task time, accuracy and traceability. Test a
  target of at least 30% median time saved, no worse decision accuracy, all
  conclusions linked to evidence, zero cross-project exposure and zero false
  *confirmed* conclusions; no claim before observations exist. Include failure
  and incomplete coverage in the report.

A candidate may be a useful controlled analyst pilot while these are unresolved.
It must be labelled accordingly until release gates and real analyst evaluation
have passed. Preserve evidence provenance and human decisions rather than
maximize automated detection claims.
