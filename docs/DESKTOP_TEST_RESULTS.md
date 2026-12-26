# NetFusion 2.0 desktop verification log

## Candidate 1 (26 December 2026)

Exact candidate: `b4ead2e4cfe0160fb3bd31716e46825d1c195bf1`. The original investigation frontend/backend were unchanged.

- Official .NET SDK 10.0.405 verified by published SHA-512; isolated Windows-target production and smoke builds both compiled with zero errors. One WindowsBase/WPF reference warning from the WebView2 assembly; the shell is WinForms and does not use that assembly. Pure origin policy and workspace validation self-tests passed.
- Independent Python control-pipe fixture passed the startup handshake, output-suppression and shutdown checks. Independent source review completed for origin restrictions, archive extraction, listener ownership and lifecycle.
- [Existing release gate](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51892316902): **4/4 passed** (frontend, backend, local-stack, native-stack).
- [Windows packaging gate](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51892317067): production publish compiled, then packaging failed resolving a NuGet virtual component's license cache path. Installer runtime tests did not run.
- [Windows native gate](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/actions/runs/51892316956): detected MySQL 8.4.13 and PostgreSQL 17.12; fixture stopped before startup because Windows resolved multiple python.exe paths. Real native stack remained unverified.

Candidate 1 was **not merged**. Candidate 2 fixes the two gate issues and adds a requested first-launch prerequisite inventory and official WinGet download flow. All six remote jobs must pass on the exact new revision. End-user installation, optional driver setup and workplace efficacy are separate validations; do not present CI as a customer or enterprise certification.
