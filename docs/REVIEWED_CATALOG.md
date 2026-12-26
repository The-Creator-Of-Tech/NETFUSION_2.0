# Reviewed local intelligence catalog

These seven project pages use a signed, persistent local archive: CVE Explorer,
MITRE ATT&CK, Threat actors, Campaigns, IOC Explorer, Intelligence graph and
Knowledge search. They do not make external intelligence requests, submit
private project data to providers, infer vulnerability matches from packet data,
or confirm a compromise. The original unverified legacy knowledge APIs remain
retired.

## Import a reviewed source

Use an authorized project writer (owner or analyst). Review the provider's
published data and terms before downloading. Store only material you are
authorized to retain; never supply API keys, private telemetry or customer data
to this import workflow. Use these fixed source profiles from an offline file:

| Profile | Supported source format | Example starting point |
| --- | --- | --- |
| NIST NVD | NVD CVE API or JSON feed 2.0, uncompressed UTF-8 JSON | [NVD API documentation](https://nvd.nist.gov/developers/vulnerabilities). For a small historical demonstration, save the public [CVE-1999-0001 response](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-1999-0001); it is one record, not the whole NVD. |
| MITRE Enterprise ATT&CK | Released Enterprise ATT&CK STIX bundle, uncompressed UTF-8 JSON | [MITRE official data and tools](https://attack.mitre.org/resources/attack-data-and-tools/). Choose a versioned Enterprise bundle and enter its exact numeric release. Full Enterprise 19.1 was tested with the official versioned JSON (53,277,393 bytes at test time). |
| ThreatFox | Successful public-feed get_iocs API JSON, not a private IOC lookup | [ThreatFox API documentation](https://threatfox.abuse.ch/api/). If an Auth-Key or terms acceptance is required, retrieve the export separately using your own authorized account. NetFusion never receives that key or calls the service. |

1. Record the original file's SHA-256. Use an independently reviewed publisher
   checksum when one is available; otherwise record the digest of the retained
   official-source file. On Windows: `Get-FileHash -Algorithm SHA256 -LiteralPath
   'C:\path\to\reviewed-file.json'`. On Linux: `sha256sum reviewed-file.json`.
   The import form can calculate the local file hash for comparison; a matching
   hash alone does not independently authenticate the publisher.
2. Open a catalog page and expand **Dataset inventory & reviewed import**.
3. Select the source profile and its original JSON file, supply the reviewed
   lowercase SHA-256 and UTC acquisition time, and set the release version for
   MITRE. Confirm you reviewed and authorize the local import.
4. Import the reviewed snapshot. The catalog validates the original bytes,
   profile, data shape and source version before committing. A successful result
   lists counts, coverage, acquisition time, source/version and exact SHA-256.
   A duplicate active snapshot with identical bytes and version is idempotent.
5. Search the relevant category or filter Knowledge search by record type.
   Expand a record or explicit graph edge to read the source JSON pointer and
   citation; use **Download verified original source JSON** to recover the
   exact bytes and independently check the hash.

## Coverage, versions and integrity

The archive begins empty; there is no simulated seed data. Each source has
one active snapshot. A newer version supersedes it while previously imported
versions remain archived and downloadable. Older or conflicting versions are
refused instead of silently reactivating them. NVD uses the publisher snapshot
timestamp; MITRE uses its numeric release, checked against collection metadata
when supplied by the bundle; ThreatFox uses the reviewed acquisition timestamp
because its API response does not have a release number. No import claims to be
the complete or currently synchronized provider catalog.

The archive uses a separate project-scoped SQLite database under
`NETFUSION_DATA_DIR/knowledge/<project-id>/catalog.sqlite3`, not a mutable code
or package directory. A signed local checkpoint binds manifest history;
each immutable snapshot binds both original bytes and the normalized record
projection. Active query data is integrity-verified before use. An altered
digest, source or normalized record causes failure; archives cannot be treated
as available after known corruption. This protects against accidental changes
and tampering without the local key, not a same-account attacker possessing the
key or destructive whole-database rollback. Keep data backups and the configured
integrity key stable.

The cap is 64 MiB per original file, 64 MiB per projection, 24 snapshots and
384 MiB archive data. No older data is automatically deleted. Smaller reviewed
NVD pages can be useful; the source UI expressly distinguishes a subset from the
full catalog. Extremely large, malformed or unusually complex JSON structures are
rejected before decoding. The limits permit the verified full Enterprise 19.1
bundle but may require smaller public-source subsets for unusually large inputs.

Age warnings reflect acquisition age only: 30 days NVD, 180 days MITRE, 7 days
ThreatFox. An imported record may be historically accurate without being fresh.
Read publisher states such as revoked, deprecated or rejected. No result means
no match in the available local snapshot, not absence of a threat. The graph
shows explicit source STIX relationship objects and the references listed in
NVD records. Edges with a retired or rejected endpoint are labeled historical
context, not current assertion. It never manufactures an IOC-to-actor or IOC-to-CVE edge from shared
names or malware labels. IOC values and publisher references are rendered as
text rather than followed automatically.

Only the fixed new same-origin project gateway can access these private
routes. Viewers may browse verified local records and downloads, not import.
Legacy routes are unchanged and no new external sync, lookup, arbitrary
destination URL, shell action or scanning capability is added.
