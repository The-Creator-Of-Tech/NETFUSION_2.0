# NetFusion 2.0 — private pilot frontend

This is a single-collector evidence investigation workspace, not a validated SIEM or EDR.
It intentionally returns unavailable states instead of simulating alerts, packet counts, threat relationships or AI confidence.
Only authorized project members can access records; analysts/owners can mutate; the configured collector is scoped to one project.
Open ports are recorded observations, not vulnerability proof. AI responses are latest-question-only and require operator opt-in on the collector.
Reports are deterministic persisted-record reports, with analyst verification required.

## Local pilot setup

- Node.js 24 LTS, npm 11, MySQL 8
- Configure server-only environment variables from `.env.example`; never use NEXT_PUBLIC for collector credentials.
- `NETFUSION_PROJECT_ID` and `NETFUSION_SERVICE_TOKEN` must match the backend, and use a randomly generated service token.
- Set `AUTH_URL` to the actual trusted local origin, and generate `AUTH_SECRET`.
- Supply first owner email, stable owner ID and random password (12–72 bytes); use env securely.

Run `npm ci`, `npx prisma generate`, `npx prisma migrate deploy`, `npm run db:bootstrap`, then `npm run build` and `npm start`. The bootstrap is non-destructive, idempotent, and creates no fake assets or findings. Public registration is disabled by default; the owner can invite via private links. SMTP delivery is disabled. Existing project credentials and evidence are preserved. The backend must be reachable over a private service address and never exposed unauthenticated.

## Quality commands

`npm run check:ts`, `npm run lint`, `npm run test`, `npm run build`.

## Limits

The collector is a single-project pilot. Additional project records are supported, but only the configured project can use network collection.
No distributed load, detection accuracy, commercial production readiness or real SOC adoption claimed.
Dependency support must be monitored; Next.js 15 maintenance support ends January 31, 2027 and a tested Next.js 16 migration is needed.
No source licensing assertion is added here; verify repository licensing before redistributing.

See the combined project deployment guide and remediation validation report for release gates.

## Evidence Workbench
Use the **Evidence Workbench** navigation item inside the configured pilot project. Compare a baseline and current PCAP/PCAPNG (24 MiB per file), inspect observed changes by SHA-256 and frame references, record separate analyst dispositions, and export a Markdown report generated from the immutable collector record and persisted reviews. The comparison has offline coverage only; an unanswered SYN is never a confirmed service.

## Prisma CLI dependency advisories
The narrow npm override for `@prisma/config@6.19.3` pins `deepmerge-ts@8.0.3` and `effect@3.22.6` to address [GHSA-ggr8-5vv4-36mx](https://github.com/advisories/GHSA-ggr8-5vv4-36mx) and [GHSA-7589-6fvf-x4pw](https://github.com/advisories/GHSA-7589-6fvf-x4pw). Deepmerge 8 changes some major-version behaviors; Prisma's configuration merge uses the unchanged `deepmerge` export on developer configuration data, not packet payloads. This narrowly scoped override needs review when Prisma changes version. Validate/generate/migration SQL commands and project regression suite are the application release checks; audit zero means no advisories reported by this registry at check time, not an assurance of zero vulnerabilities.
