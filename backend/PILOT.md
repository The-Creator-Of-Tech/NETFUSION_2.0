# Backend pilot contract and validation

This is an isolated, single-owner, single-project local pilot. It cannot be used for multi-tenant SaaS. The authenticated Next.js gateway provides user identity and project membership; neither the service token nor direct API URLs belong in browser code.

## Configuration
Use environment variables listed in .env.example, with a unique random 32+ character SERVER token, stable UUID owner and project shared by frontend/backend, and a new dedicated PostgreSQL database. Never point the backend to any existing production database. Set NETFUSION_SQLITE_URL to an absolute file: URL under a protected persistent runtime data directory. Use separate persistent volumes for uploaded captures and metadata. Use only one FastAPI worker. PostgreSQL and SQLite should be accessible only to backend services. Node binds 127.0.0.1 by default; 0.0.0.0 is permitted ONLY on a private nonpublished container network. No direct internet exposure.

Generate clients with:
```sh
npm ci
npx prisma generate --schema prisma/schema.prisma
npx prisma generate --schema schema.sqlite.backup.prisma
# New dedicated databases only:
npx prisma db push --schema prisma/schema.prisma --skip-generate
npx prisma db push --schema schema.sqlite.backup.prisma --skip-generate
npm run build
node dist/pilot-provision.js
npm start
```
Use db push only with a brand-new dedicated pilot database; no --accept-data-loss or --force-reset. Legacy migration history has not been certified for upgrades. Provision explicitly creates only an inactive external-auth identity and the configured project, never fake investigations or evidence. It rejects conflicting existing owners/projects. Configure both services' owner/project/token identically.

Python canonical route server:
```sh
python -m pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1 --no-access-log
```
Health: /health/liveness only is public and merely process status. /health/readiness requires service authorization and checks collector binary availability + persistence status. The v2 historical health route returns degraded instead of unconditional healthy.

## Security and intentional limitations

- All protected requests require Authorization Bearer token plus X-NetFusion-User, X-NetFusion-Project, X-NetFusion-Role. Wrong scope 403. Viewer writes denied.
- Persistence bridge uses a private operation allowlist; core identity mutations and unscoped bulk deletes are blocked. Only a fresh dedicated DB is supported, not general multi-tenant object-level authorization.
- Local captures are scoped, capped at 32 MiB per upload, 512 MiB retained files, with one active capture, 60-second duration and 32 MiB live limit. Live collector requires explicit local opt-in NETFUSION_ENABLE_LIVE_CAPTURE=1 and selected actual interface. Native capture privileges must be independently configured by an authorized operator. No real capture was executed during repair.
- Scans disabled unless a specific approved range is configured in NETFUSION_ALLOWED_CIDRS. Literal IP only; quick/service profiles; bounded timeout. No real target scan performed during repair.
- External AI and lookups default OFF. AI requires explicit operator permission and key. Full provider privacy, prompt-injection and evidence-verification work remains; avoid sending confidential network evidence to external services. Legacy AI has no reliable conversational memory contract.
- Workflow designs, case lifecycle and local unit tests remain; privileged automated execution and native file-opener route intentionally disabled pending action-level authorization. Report output is a deterministic submitted-evidence summary, not a verified verdict or accuracy score.
- Uploaded evidence is retained instead of deleted after parsing. SQLite archival is explicit about failure. Existing complex Postgres repositories and data-model consistency require broader integration/transaction checks; no actual Postgres connection or migration was executed in the repair environment.
- Nmap/TShark/Sysmon adapters, feed intelligence and graph modules retain substantial original code, with many untested cases. No production-scale load, external service integration, real traffic detection accuracy or audit certification claims. Dependency manifests are reproducible, not a security audit; blocking security CI may fail. Two real-parser integration tests skipped and Python/Pydantic deprecations remain.

## Measured validation, Dec 25 2026
- Fresh Python app import with external sockets/process launches blocked: 552 routes.
- Actual FastAPI TestClient smoke: 8/8 auth, scope, AI-disabled, unknown-evidence report and scan-disabled cases.
- Targeted regression suite: 72 passed in 3.85s (includes mock parser upload retention and case workflow), 420 warnings.
- Final complete legacy root tests suite: **209 passed, 2 skipped, 1122 warnings in 8.88s**. Outbound network and subprocess launches blocked except exact harmless child Python sleep tests. Two real TShark integration tests skip because the executable is unavailable; those tests now generate synthetic ARP PCAP evidence locally rather than requiring the author's private capture. Linux workflow paths, report artifact labels, and evidence-only timeline/missing risk were corrected. Mocked tests are not evidence of live detection accuracy. The Python tests/ root suite does not include every standalone smoke script.
- Node npm ci, both generated Prisma clients and TypeScript production build passed. Actual Node/SQLite private loopback HTTP test: 6/6 passed, no authenticated PostgreSQL writes verified.
- No original repository changed; raw captures, sessions, SQLite database files, generated binaries and suspect diagnostic files removed from the source candidate. Existing public git history may still contain prior material; verify/rotate any previously committed credential outside this candidate. Do not publish git history or local runtime data.
