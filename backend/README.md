# NetFusion 2.0 — backend pilot

NetFusion is an evidence-oriented network investigation and case management application. This is a **private single-owner, single-project pilot**, not a certified production SOC service. This branch retains existing collection, investigation and intelligence code while repairing startup, adding a private service boundary and removing unverified report fallbacks. Read [PILOT.md](PILOT.md) for the exact setup and validation record.

## Quick start

Use the combined package's launcher to provision a dedicated project, owner and databases. Python 3.12, Node, Prisma, SQLite and PostgreSQL are required. Nmap and TShark are optional until a real authorized collection is performed. Never bind either backend directly to the internet.

- Python API: `uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1`.
- Persistence API: `npm ci`, regenerate both Prisma clients and provision fresh databases as documented, then `npm run build` and `npm start`.
- Configure all private server secrets in environment variables only. No external AI or network collection is enabled by default.

Security claims are deliberately limited. See the test record and remaining limitations before deployment. Source retains the original MIT license. Review third-party scanner and capture-tool licensing before any commercial redistribution.
