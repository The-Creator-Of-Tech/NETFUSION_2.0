# Application security assurance — private pilot

## Scope and verification

Security review of the NetFusion 2.0 release, based on the OWASP
[Application Security Verification Standard](https://asvs.owasp.org/) and
[Web Security Testing Guide](https://wstg.owasp.org/). This is scoped engineering
assurance, not third-party certification or proof of universal absence of vulnerabilities.
All active checks are restricted to an isolated local application and synthetic records.
No scan targets, external enrichments, real customer data, or external AI providers are used.

- Authentication, project/actor scope and role checks: unit/integration regressions,
  and anonymous HTTP denial coverage generated from the actual project API route inventory.
- Browser boundaries: mutation origin verification for every API route, anti-framing,
  referrer/no-sniff and private response caching. Auth.js retains its own CSRF checks.
- Request parsing: strict bounded JSON for direct database writes; evidence imports have
  their own bounded file format, concurrency and size limits.
- Evidence handling: fail-closed corrupt or invalid stored data; integrity and stale review
  regressions using disposable SQLite fixtures. Signed local records are not proof of
  independently anchored chain of custody.
- Dependency advisory checks, compile/lint, production build, and existing integration
  acceptance gates run on the exact candidate via CI. The HTTP regression can also run
  against an isolated local console with `python scripts/security_http.py`.

## Deployment and residual risks

- The supported deployment is a single configured collector owner/project, bound to
  loopback. Do not expose it on the public internet. Enterprise identity, MFA, durable
  session revocation, distributed throttling, TLS termination and tenant isolation need
  separate design and validation before expanding that boundary.
- The application uses an anti-framing and object/base/form CSP, not a complete strict
  script policy. Browser content handling and dependency drift need continued review.
- A local privileged operator can still delete or roll back evidence storage and key
  material. Independent off-host verification, encrypted backups and recovery controls
  must be supplied by the operator. See `EVIDENCE_INTEGRITY.md`.
- Resource controls are designed for the single-process pilot. Full sustained stress,
  distributed load and resource exhaustion resistance are not established.
- Advisory scanners only detect known advisories included in their feeds. They do not
  establish exploitability or vulnerability absence. Actual managed-host configuration,
  parser sandboxing, container/image CVEs, native Windows deployment, and independent
  penetration testing are release-environment-specific and must be validated separately.
