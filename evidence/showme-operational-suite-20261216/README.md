# Showme operational NSD/Unbound suite — 2026-12-16

`tests/operational-suite.py` signed the full showme record set with
algorithms 13+18+19, converted non-structural RRsets to RFC 3597 generic
presentation for NSD 4.10.1, served it with patched NSD, and queried every
supported type through patched Unbound and stock Unbound.

Result: PASS 129 checks.

Observed:

- Patched NSD served all 41 queried RR types and patched Unbound validated
  every type with AD and RRSIG.
- Stock Unbound validated all 41 types through the algorithm-13 path.
- Exact wire bytes matched hand-built expectations for the new records.
- NSD 4.10.1 re-encoded APL presentation; RFC 3597 generic presentation kept
  signed wire RDATA unchanged. This is why `mint/to-nsd-generic.py` keeps only
  structural/DNSSEC RRsets in native presentation.
- OPENPGPKEY RRsets produced 19,157-byte TCP answers; UDP 512 and UDP 4096
  responses returned TC and required TCP fallback.
- NXDOMAIN returned AD with an NSEC authority proof.
- A corrupted LOC RRSIG produced SERVFAIL for LOC while healthy A remained AD.

Files: `stdout.txt`, `report.txt`, `SHA256SUMS`.
