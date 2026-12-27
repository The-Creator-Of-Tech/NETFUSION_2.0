# Guided Windows installer (continuous-capture source-bootstrap pilot; not production-certified)

Download and verify the [current Windows installer](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/NetFusion-2.0-Desktop-Setup-x64.exe) against [its SHA-256 checksum](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/download/v2.0.2-windows-continuous-capture-pilot/SHA256SUMS.txt) from the exact [source-bootstrap prerelease](https://github.com/The-Creator-Of-Tech/NETFUSION_2.0/releases/tag/v2.0.2-windows-continuous-capture-pilot), rather than "Download ZIP" on the source page or the earlier manually configured pilot. Run Setup as a normal user and leave
"Launch NetFusion" selected. NetFusion opens its own desktop window and
automatically prepares a private runtime and two dedicated local databases.
It does not require Docker, a database administrator, Python/Node global PATH
changes or manual editing of .env.native. First start must download approximately
800 MB plus application package dependencies, and needs several GB of free disk.
A normal non-administrator Windows x64 account is the supported mode.

## Vendor consent and mandatory capture drivers

Click Continue to approve the application-private downloads under the publishers'
terms. WebView2 is Microsoft's Evergreen runtime, often already installed.
If unavailable, setup downloads and checks Microsoft's Authenticode signature on
its official rolling WebView2 bootstrapper and opens it interactively. On stock
Windows it also detects a missing Visual C++ x64 Redistributable and opens the
authenticated vendor installer (official download: https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist).

If Wireshark/TShark is missing, NetFusion downloads and verifies the pinned
official Wireshark installer; you complete its normal EULA and Windows prompts
with TShark selected. Npcap **is mandatory**: it is a separately licensed
kernel driver and NetFusion cannot bundle it, accept its terms on your behalf,
perform an unattended Free-license install, or change an organization's
driver-access policy. If missing, install it interactively from the vendor's
official download page under your applicable Free/OEM terms, then click Start.
A valid registration alone is insufficient: startup checks the running driver,
actual capture library, and TShark native interface enumeration. Capture does
not start merely because you open NetFusion. Nmap remains optional.

If Windows prompts for elevation or restart for a vendor installer, follow the
vendor's supported process; do not elevate NetFusion itself. Setup cancellation
does not enable capture or expose a listener.

The first successful startup generates private local sign-in credentials. Reveal
them only when needed under Help > Show local sign-in credentials and copy them
into the sign-in form. Keep them private.

## Runtime supply chain

All four private runtime packages are downloaded from publishers, not distributed
by NetFusion. Managed package identifiers and SHA256 pins are compiled into the
application. The download client accepts only HTTPS publisher or GitHub asset
hosts, enforces time and size bounds, verifies bytes before atomic promotion,
and extracts without traversing parent directories, reparse points, device
names, alternate streams, collisions or symbolic links.

| Component | Version and evidence |
|---|---|
| Node.js | 24.22.3 win-x64 ZIP; SHA256 e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f, official [release checksums](https://nodejs.org/dist/v24.22.3/SHASUMS256.txt). |
| CPython | 3.12.16 Astral standalone Windows x64 install-only 20261215; SHA256 b5bd28026facbca690b9bd546d98e638a1fa9351298de0896f0d31073c4e7a81; official [release](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215), extracted layout independently inspected. This is Astral's portable build, not the older Python.org 3.12.10 binary or the unsupported embeddable pip package. |
| MySQL Community Server | 8.4.9 Windows ZIP; SHA256 5795ba250e89290f7507ed3bcc6a655be373616abb58b877acdea71e1b8f4e8c measured from [official archive](https://cdn.mysql.com/archives/mysql-8.4/mysql-8.4.9-winx64.zip). Detached signature verified with refreshed official [Oracle release key](https://repo.mysql.com/RPM-GPG-KEY-mysql-2025), fingerprint BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C (expires October 2027), independently checked against [vendor documentation](https://dev.mysql.com/doc/refman/8.4/en/checking-gpg-signature.html). |
| PostgreSQL | EDB 17.12-4 Windows x64 binaries ZIP; SHA256 a8cc32b7b87f849fe02f53a07a08f5f3fea1941bd607d347f1454e0502806a08 from official [checksum](https://get.enterprisedb.com/postgresql/postgresql-17.12-4-windows-x64-binaries.zip.sha256). |
| Wireshark | 4.6.11 x64 official installer; existing pinned release SHA256 d86fc02ed255ef0b6bd337711da04d8c9195cdefa4e288704cc7c8e39b69a6fb. See [vendor installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html). |

Other vendor references: [Npcap guide](https://npcap.com/guide/index.html),
[Npcap OEM terms](https://npcap.com/oem/), [Node license](https://nodejs.org/en/about),
[Astral standalone distributions](https://github.com/astral-sh/python-build-standalone/blob/main/docs/distributions.rst),
[MySQL Windows ZIP installation](https://dev.mysql.com/doc/refman/8.4/en/windows-installation.html),
[MySQL data initialization](https://dev.mysql.com/doc/refman/8.4/en/data-directory-initialization.html),
[PostgreSQL Windows downloads](https://www.postgresql.org/download/windows/).
Publisher pins must be reviewed against security advisories and bumped by a
new release. This candidate does not independently attest each downstream npm
or pip artifact beyond the existing application dependency locks.

## Storage, privacy and cleanup

The managed root resides in per-user local application data, under
NetFusion2/Managed; its ACL grants current Windows account, SYSTEM, and local
administrators access. Runtimes and download caches are private; downloaded
archives are reverified, and extracted file-tree digests are rechecked on each
start. Same-account intentional modification is not prevented by ACLs. Only
the desktop process and its children receive the private PATH. MySQL and
PostgreSQL run under the existing Windows Job at 127.0.0.1:33307 and
127.0.0.1:35433; no global services, no public listener, and no privileged
DSN used by the web app. Generated credentials are randomly created in the
ACL-restricted workspace .env files; changing them manually is unsupported.
A port already used by another process is refused, never stopped.

Each workspace uses a prefix of the bundled archive SHA256 plus a full marker. On a new software revision, NetFusion explicitly offers the previous managed workspace (earlier packaged engine) or a separate current-version workspace. The selected workspace is remembered across restarts; the chooser also opens earlier managed workspaces and their private databases. Prepare current version can open the newer source separately. No evidence or credentials are silently migrated. Older manually configured workspaces are preserved; new workspaces require confirmation. Migration across versions remains a reviewed backup/restore operation.

A successful managed build writes an atomic receipt tied to the workspace, runtime versions, source/lock inputs, and full content hashes of installed/generated artifacts. A verified receipt permits offline restart without repeating pip/npm install, Prisma generation or production builds. Missing or tampered contents invalidate the receipt. Build and dependency subprocesses receive an allowlisted environment with synthetic compile-only credentials, not actual NetFusion DB or service secrets. This is not an OS sandbox against same-account software. Local schema and bootstrap operations invoke prepared local CLIs directly with real credentials only after the build.

On exit private database shutdown authenticates or targets only owned processes;
the Job is the final cleanup fallback, preserving data. Uninstall removes the
application, not shared drivers, managed caches, previous workspaces, evidence,
or unrelated applications. To intentionally reset data, back it up and remove
only the specific managed workspace after stopping the application; never
delete a shared driver or unrelated database.

## Verification gate

This is a candidate source implementation. Required before publishing a stable
installer: Windows clean-account install from built EXE, no existing runtime
PATH, actual vendor prerequisites, initialization and native login, reopen and
data preservation, cancel/retry and tamper verification, unrelated-port
collision, app shutdown with no lingering owned listeners, uninstall and
reinstall preservation, and isolated authorized Npcap capture/analysis regression.
Cross-target compilation and unit tests do not prove that all Windows vendors'
runtime dependencies, database initialization or GUI behavior work end to end.

### Interrupted first launch and runtime integrity repair

Keep the laptop awake and connected for the initial package preparation and
application build. Downloaded vendor archives are verified on every launch. If
an app-private extracted runtime tree changed, NetFusion verifies the cached
archive, stages a complete newly verified extraction, and quarantines the old
tree before using the replacement. This is a full repair, not an exception to
integrity checking; a redirected directory or unsafe archive is refused.
Workspace configuration, databases and evidence are never part of runtime
quarantine. A correct cached archive is not downloaded again. Older managed
workspaces run their original bundled engine: if that engine writes bytecode
into the private runtime, a later start may need to repair the runtime again.
Select **No** at the upgrade choice to start the new engine in its own separate
workspace; the previous workspace remains preserved and is not migrated.

The startup status shows the current fixed stage (database preparation, Python
packages, backend/frontend package builds, receipt, schemas or services).
If the first launch is interrupted, click **Start NetFusion** to retry. The
managed startup deadline is 45 minutes; you can cancel at any time. No raw
installer output, secrets or connection strings are copied into status messages.

### Full-content verification performance candidate

On every launch, the managed application verifies each official cached runtime
archive, then reads and hashes each extracted file in the immutable runtime
trees and all prepared application dependency files. No timestamp, file length,
antivirus exclusion, or assumed prior launch replaces the full-content hashes.
The receipt's deterministic ordered directory/file digest format is unchanged.
A performance candidate uses one reusable streaming buffer per traversal and
Windows directory enumeration metadata only to recognize file type. It displays
per-runtime and prepared-file counts and elapsed seconds during verification.
Parallel verification is benchmark-only pending evidence of a real Windows
speedup. The Windows packaging workflow includes a synthetic, complete-content
digest-equivalence benchmark; its measurements do not establish the laptop's
actual restart duration.

### PostgreSQL server and command-line profile

This candidate uses the same complete pinned, SHA-256 verified EDB PostgreSQL
17.12 upstream archive and keeps the full download (including documentation and
original notices) locally. The extracted app-private directory has a distinct,
versioned `postgres-server-cli-v1` identity and records the profile plus the
upstream archive SHA-256 in its integrity-checked tree. It retains all files in
`bin`, `lib` and `share`, backup/restore tools and vendor root notices, and
does not extract the separate optional `pgAdmin 4`, `StackBuilder`, `doc` or
`include` trees. Every archive record still passes path, type, size and
collision validation, and every retained file is hashed on every start.
Unexpected retained-tree files invalidate integrity; repair stages from the
verified original archive. Existing full runtime directories, workspaces and
database data remain untouched.

EDB documents PostgreSQL Server, pgAdmin, Stack Builder and Command Line Tools
as separately selectable components:
https://www.enterprisedb.com/docs/supported-open-source/postgresql/installing/windows/
This is a private extraction profile of the user-downloaded vendor archive, not
a redistributable repackaged PostgreSQL installer. Actual Windows private
initialization, owner authentication, backup/restore, shutdown/restart and
evidence workflow checks remain mandatory before approval.

### Prepared deployment and Next route cache

The exact locked Next.js 15.5.31 implementation accepts
`experimental.isrFlushToDisk: false`; its server passes that option to the
filesystem incremental cache, and both generated response writes and immutable
seed promotion honor it. The managed desktop uses bounded in-memory response
caching instead of creating mutable response files beneath the verified
`.next/server` tree. The integrity receipt still hashes that complete tree,
including any unexpected files; it never exempts HTML, RSC or response-cache
payloads. The Windows service-only CI fixture now exercises real public landing,
login, favicon and authenticated/unauthenticated health/evidence routes before
and after restart, validates the complete actual prepared receipt after each
stop, confirms the cache-hit startup marker, detects any replacement venv and
checks unchanged receipt/evidence. This is separate from the mandatory licensed
Npcap native desktop integration gate.

### Managed frontend standalone deployment candidate

Only the managed Windows first-build path enables Next's production
`output: standalone` setting. The build copies its official traced deployment,
static/public files and generated native Prisma client, adds the exact locked
bcrypt dependency used by the compiled owner bootstrap, and creates a separate
migration CLI closure from the already installed package-lock graph (including
required and platform-present optional/peer dependencies). It never performs a
separate unpinned installation for migration tools. All schema operations use
the locally copied CLI, and the compiled bootstrap refuses ownership conflicts
as before. The full generated frontend development build is retained outside
runtime module lookup paths; both standalone and migration trees, their native
engines, bootstrap and all protected files are included in the v2 prepared
receipt, without a route-cache exclusion. Ordinary CLI and Docker builds remain
unchanged. The frontend binds only to 127.0.0.1.

The prepared receipt binds frontend source and Prisma inputs, dependency lock,
verified notices, Next/PostCSS/Tailwind/ESLint/TypeScript configuration and the
currently tracked root TypeScript build-check utilities. Optional `frontend/public`
is explicitly represented as absent or hashed as a complete directory (including
an empty directory). Source coverage is deliberately explicit, not a hash of
all development files: generated `next-env.d.ts`, `.next` and TypeScript build
metadata are excluded as mutable build outputs; the browser acceptance Python
test suite is not a Next build input. Update the input list when tracked root
TypeScript build sources change. The full prepared-artifact digest is unchanged.
On first launch the post-extraction tree hash and file inventory check run on a
worker thread with progress and cancellation; the desktop never skips them.

Local Linux experimental measurements of the exact locked Next build reduced
frontend production server assets to approximately 2,600 files and 83 MiB,
plus about 4,474 migration-closure files and 158 MiB, versus more than 32,000
development dependency files. These sizes are not a Windows release benchmark.
The real Windows service-only acceptance must verify migrations, authenticated
login/evidence and complete identical receipt after stop/restart before
promotion; no claim of a faster physical laptop startup is made until measured.


Managed Python setup uses pip's `--no-compile` option; the application already
starts Python with bytecode writes disabled. Source, installed native libraries
and package metadata remain intact and fully verified. The managed Node backend
is compiled before staging the exact package-lock closure of its declared
runtime dependencies and the local Prisma schema CLI. Both generated Prisma
clients are preserved: the PostgreSQL client in `node_modules/.prisma/client`
and the custom SQLite client under `src/generated/sqlite-client`. Compiler-only
packages are retained outside Node's module lookup in a separate build-cache
folder, never executed in the managed service. Full-byte hashing still covers
every file in the actual runtime dependency and compiled trees; no additional
receipt exclusion or metadata shortcut is introduced. Ordinary CLI/Docker
builds are unchanged.

The managed Prisma migration CLI runs with its jiti filesystem cache disabled;
no mutable jiti directories are allowed in the signed prepared-tree receipt.
The redistribution archive retains the original package metadata and available
notice files, plus exact source-version license records where verified. The
notice inventory flags packages without a conventional upstream notice; a
candidate used for private testing is not a claim of complete redistribution
clearance. Resolve remaining notice review before public redistribution of the optional prebuilt npm frontend; the public source-bootstrap profile obtains those packages locally instead.


### Source-bootstrap distribution profile

The standard public installer profile packages the exact source and the desktop
host, not the optional prebuilt npm frontend archive. On first preparation it
installs the user-local locked npm/Python dependencies and prepares the same
compact frontend and immutable receipt. Subsequent launches must verify and
reuse that receipt without reinstalling or rebuilding. The first preparation
requires network access for pinned packages and vendor prerequisites; its time
must be measured independently from normal restart. The optional prebuilt
artifact is a separate controlled QA profile, not automatically cleared for
public redistribution. Its notice inventory retains known upstream material
and explicitly identifies any missing conventional notices. Windows CI packages and verifies the public source-bootstrap independently.
The optional prebuilt frontend is built and tested only on an ephemeral runner
without upload or public release. The actual source-only service gate verifies
a real managed restart and persisted data.
