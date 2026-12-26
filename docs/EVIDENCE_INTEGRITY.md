# Evidence trust boundary (offline engines v2 and v3)

Signed manifests cover entire canonical comparison metadata, source hashes,
engine version, creator, time, and findings, and bind to configured project
and comparison ID. Every raw artifact is hashed again on full comparison
read. Review rows are HMAC-chained, ordered and bound to the comparison;
a separately signed checkpoint records the exact final signature and count.
Missing, changed or truncated review records/checkpoint and modified metadata
return HTTP 409 rather than presenting them as accepted proof.

Set a stable random `NETFUSION_EVIDENCE_KEY` (32 characters minimum) in the
collector's protected environment; existing private installs fall back to a
domain-derived key from their stable service token. Never place it in the
evidence volume or export it. Remember the key in encrypted operator backup.
The key must stay unchanged across restart. Rotating the fallback token without
preserving the prior evidence key causes verification failure. A future key
rotation protocol must explicitly retain verification keys by key ID; do not
silently re-sign unauthenticated old records. These MACs detect changes made by
someone who can write evidence files but cannot access the signing key. They
are not public signatures, cannot prove capture authenticity at collection,
and cannot defend against malicious administrators holding the key, deleting
entire cases, or restoring an earlier complete, valid signed snapshot.
An independently protected append-only/remote checkpoint and tested backups
are needed for rollback resistance and forensic custody.

Unsigned v1 comparisons are not retroactively signed: the list reports a
count of excluded v1 comparisons, and direct access returns 409. Preserve old
files and notes independently; re-import the original baseline/current capture
bytes to obtain signed v2 Ethernet or v3 Npcap loopback comparison identities. Do not automatically transfer
unverified dispositions. New revisions remain compatible with prior UI fields
and add integrity/checkpoint metadata. A crash between review append and
checkpoint replacement fails closed (restore a coordinated verified snapshot;
do not automatically repair an unverified log).

Classic PCAP and PCAPNG support Ethernet and the reviewed Npcap DLT_NULL
format. Windows Npcap loopback uses a four-byte host-order address family:
2 for IPv4 and 24 for IPv6 ([Npcap developer guide](https://npcap.com/guide/npcap-devguide.html)).
The original file is never rewritten; SHA-256 and absolute frame numbers refer
to the exact uploaded capture. Unsupported address families are counted, and
malformed headers/lengths are not interpreted as observations. Ethernet-only
results retain their existing v2 identity and signed provenance. Comparisons
with NULL packet records use v3 and separate link type in observation scope.
PCAPNG matching uses capture-local section/interface, link type and VLAN identity.
TCP requires ordered sequence/ACK and timestamps inside 120 seconds; DNS
requires ordered timestamps inside 30 seconds and reversed transport tuple,
transaction ID, normalized question name/type/class/opcode. A/AAAA response
records must match question type/class and linked CNAME owner. Simple packets
without timestamps cannot establish a handshake or pair. Interface identifiers
are local to a capture, not physical identity; compare equivalent capture
points/windows. No observed responder or DNS result establishes compromise.

The unsupported legacy ATRE APIs, provenance-free correlation, and mutable
latest-capture detail endpoints return 410. The in-process ATRE orchestrator
also abstains when directly called: risk unknown, no hypotheses,
recommendations, threat chain or synthetic analyst confirmations. Re-enable
only after authenticated source provenance and independent inference validation.
