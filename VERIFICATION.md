# Release verification

**Status:** Security-remediation candidate for a single authorized local pilot. Not production-certified. Original repositories untouched. The following is a record of actual measurements and limits, not an accuracy, uptime or customer-readiness claim.

## Frontend measurements
- Remediated frontend snapshot: 6d87baf3e4a548570811d85ef09d1ace66f519b4 (private work commit, source snapshot included). Next 15 production build passed with 11 static pages and all dynamic routes compiled; warnings include JOSE Edge-runtime compression support and deprecated Prisma package configuration.
- Dependency upgrade to Next.js 15.5.31, NextAuth beta.32, Tiptap 3.35.3 and Prisma 6.19.3. Fresh frozen install completed (678 packages); TypeScript and lint checks passed during the build.
- Full regression suite: **929 tests passed in eight files, 23.90 seconds**, including eight new security checks.
- Production dependency audit on regenerated lock: **0 critical, 4 high** package entries (previous audit: 3 critical, 33 high); remaining Prisma-related advisories still require resolution, no claim of a vulnerability-free build.
- Project evidence fallbacks removed, nested project access guards and read-only role behavior added, collector results obtained through scoped server gateway, reports use actual records. Compiled localhost smoke: startup 398 ms, /, /login, /register and Auth.js session 200; /dashboard redirected to login, unauthenticated projects/health/agent/workflow denied 401, anonymous registration denied 403. Genuine authenticated MySQL/real collector operation still requires local-stack verification.

## Backend measurements
- Remediated backend snapshot: 6648fa3715a147ff184b9afba43de3a61c5f5bb4 (private work commit, source snapshot included).

- Fresh canonical FastAPI entry point imports successfully without real provider credentials; 552 routes registered at the tested snapshot.
- 8/8 isolated FastAPI checks passed: liveness, missing token rejection, authorized local scope, wrong-project rejection, disabled AI, evidence-only report, body-scope rejection and unauthorized scan rejection.
- Node locked installation/generation/build passed; local SQLite HTTP checks 6/6 passed: liveness, missing auth, incorrect scope and unapproved repository/method rejection, scoped empty capture session.
- Expanded backend offline regression: 72 passed in 3.85s; 420 warnings (largely legacy Pydantic deprecation). Included 9 new boundary/evidence tests, workflow, AI/platform security, Nmap XML and mocked TShark parsing.
- Synthetic PCAP upload test used a mocked parser; artifact retained and stored counts read back. It does not establish real packet capture or detection accuracy. PostgreSQL and full deployment integration were not verified in that test environment.

- Final full backend suite: **209 passed, 2 skipped, zero failed** (1122 warnings, 8.88s). Skips require the real TShark binary, absent here. Outbound sockets blocked; only harmless Python sleep children allowed for timeout tests. Linux capture paths and true workflow report artifact/timeline behavior corrected; tests no longer rely on private PCAPs.

## Deployment and security defaults

A single configured owner/project is the conservative scope for collector-backed features; no production multi-tenant claim. Gateway and backend are private on loopback or unexposed Compose network. External lookups and AI are opt-in. Active collection is denied unless specifically configured for authorized environments. Workflows that cannot yet demonstrate scope/approval are disabled rather than simulated. Credentials and project UUIDs are generated locally; no historical evidence or raw packet data is included.

## Remaining release gates

- Real database onboarding/migration and actual authorized PCAP parser/collection end-to-end; full-stack deployment validation.
- Independent role matrix, adversarial file validation, resource and concurrency measurements, backup/restore, dependency and license review.
- Complete safe workflow execution and verified intelligence provider integration.
- No measured production detection precision, recall, scale, latency, or customer adoption.

Do not expose beyond the local authorized pilot or sell as proven production security monitoring until those gates are passed.

## Evidence Workbench and deployment validation increment

This increment addresses the two observed full-stack CI failures caused by a write to the read-only application directory. Runtime state uses the configured writable state root; backend container code is read-only, with no ambient capabilities and a bounded temporary volume. Independent local read-only filesystem Uvicorn/FastAPI boot and liveness checks passed. A real database-backed full-stack CI run is still required and will not be called green until it completes.

- Backend full regression using actual signed Debian TShark 4.4.19: **217 passed, zero failed, zero skipped** (12.54 s; legacy deprecation warnings remain).
- Actual offline decoder verified on independently generated baseline/current captures: 5/13 frames, all four expected observations, exact artifact SHA-256 and frame numbers, no fabricated compromise conclusion.
- Independent root FastAPI contract test passed against the exact staged source; invalid capture, duplicate idempotence, scoped comparison and separate persisted disposition validated by backend tests.
- Frontend full regression **944 passed** (15 new evidence-workbench tests), production npm audit reported **0 known vulnerabilities** for the revised lock. This does not certify application security; remaining Python/dependency review and actual stack validation are distinct.
- CI now explicitly exercises the full backend suite and fails on skipped regression cases, golden HTTP workflow, real local-loopback capture, browser report download and durable evidence across collector restart.
- Real user acceptance, customer network performance, multi-tenant isolation, live IDS effectiveness, disaster recovery and independent security assurance remain unverified. Local file evidence is immutable relative to the API; a storage administrator could alter underlying files. Treat this as a single-owner, controlled analyst product candidate.


### Subsequent dependency and evidence-integrity hardening
- Updated HTTP framework and upload dependencies to compatible audited versions; isolated pip check passed.
- Backend full suite now **220 passed, 0 skipped, 0 failed**, 14.87 s with genuine TShark 4.4.19. Added tamper detection on read, storage limits, DNS owner-chain validation, no-resolution offline decoding, and report text escaping. Remaining image-library advisory requires upstream resolution; application reports do not perform untrusted image arithmetic.
- Native Python/Node application launch now has its own real-database CI job in addition to the optional container stack. CI service containers are a disposable database test harness, not a Docker requirement for the native application launcher.

- Independent resolved Python audit: 36 packages, one unresolved CVE-2026-137940 (Pillow 13.0.0, integer ImageMath divide/modulo exception). The source does not invoke ImageMath or accept untrusted images in report rendering; the identified path is not exercised. Track an explicit local-pilot advisory exception; block new advisories and revisit when a fixed version ships. This is not a formal security certification or assertion of zero vulnerabilities. All 36 resolved package versions matched the backend test environment and are constrained in requirements.lock.txt.

## 2026-12-25 audit-driven evidence triage increment (current candidate)
- The earlier legacy AI and inferred intelligence paths are retired; no-evidence risk is unknown, and hypotheses/automatic confirms are not emitted. Signed PCAP v2 provenance detects raw, metadata and review tampering and binds exact scoped source observations. Unsigned v1 records are preserved but excluded.
- Added bounded Zeek/Suricata import, exact source line resolution, deterministic scoped correlation, transactional retained evidence and optimistic human review revisions. No compromise inference, automated response or external intelligence. Fresh setups generate a separate protected evidence key.
- Independent backend work: 223 passed, two TShark-dependent tests skipped in cloud (executable unavailable); final integrated offline suite including telemetry: **244 passed, 2 skipped**, 16.30 s. All test inputs were controlled and offline; no monitored customer data.
- Pure telemetry parser: **18/18** tests passed; 6,000-event dense synthetic correlation replay completed in 0.386 s without speculative links. Independent actual HTTP router + auth middleware + disposable SQLite checks passed on source hashes, duplicate intake, scope, exact lines, report SHA/MAC, stale review revision, raw corruption and missing review chain detection.
- A stricter dedicated Compose gate and native/Compose/CI checks are required for the exact integrated remote commit. See [Release gate](docs/RELEASE_GATE.md) for remaining checks and [Telemetry pilot protocol](docs/TELEMETRY_IMPORT_AND_PILOT.md) for proposed analyst time-savings validation.
- **Status remains controlled single-project private release candidate** until all measured gates pass. No real incident detection accuracy, production throughput, customer data protection compliance, multi-tenant deployment, independent external custody anchor, disaster recovery or customer time savings are claimed. Historical measurements above describe prior releases, not the current build.
- Independent frontend track: **959/959 tests**, 10 files, final TypeScript and lint clean; controlled Chromium checks confirmed bounded 50-row queues, honest unavailable states, notebook failures, draft behavior and mobile focus/keyboard handling. Root integrated typecheck, lint and 958-test run passed before the final independent regression was added. Frontend production dependency audit returned zero known advisories; this is not a zero-vulnerability security claim.
- Independent storage re-test after integration: tampered comparison read/list/deduplication, review edits/truncation, and raw artifact edits all rejected with HTTP 409, exact byte restoration recovered read access. Telemetry case HTTP lifecycle and review MAC verified independently; real full-stack/Playwright gates are run by CI, not inferred from these focused results.

### Remote integrated verification, run 51810230246 (candidate c034c18)
- Actual GitHub Actions: **248 backend tests passed, zero skipped** (real TShark/Nmap installed; 10.72 s; legacy warnings remain). **962 frontend tests passed**, typecheck, lint and production build passed. Native deployment with dedicated MySQL/Postgres and golden HTTP flow passed.
- Actual optional Compose deployment passed the golden fixture and real OS-generated loopback workflow, desktop/mobile PCAP and telemetry browser workflow, raw/source line and signed export checks, human review and restart persistence. Independent gate rejected modified comparison metadata, raw bytes, altered/truncated review histories, unauthorized scope and false intelligence; collector outage produced unavailable states instead of fabricated zeros.
- Controlled 4,096-frame input (311,320 bytes) import: 0.055 s; 20 parallel authenticated reads p50 24.73 ms, p95 204.072 ms, max 206.774 ms. These are machine timings on the synthetic CI workload, not a production capacity or analyst time-savings claim.
- Browser verified three actual uploaded synthetic logs, five unique events, one sensor alert and exact corroboration, saved rationale, report digest, reloading persisted results, no horizontal overflow at desktop/mobile sizes. Cold restore drill passed archive helper offline tests but a special-file archive member failed strict validation. The repair must pass a fresh CI drill before claiming cold recovery.
