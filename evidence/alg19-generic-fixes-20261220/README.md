# Generic record and canonical folding corrective actions — 2026-12-20

Fixes for external review findings reproduced against toolkit 0.4.0.

## Findings and changes

- Generic DNSKEY crash in Assay: generic DNSKEY/CDNSKEY records are validated
  and decoded from wire (`>HBB` flags, protocol, algorithm; remaining bytes as
  key) before DNSKEY semantic checks. Generic NSEC, NSEC3, NSEC3PARAM and
  RRSIG records are also decoded from wire; Mint and ZonedUp decode generic
  SOA, ZONEMD and RRSIG fields where semantic access is required.
- Generic canonicalisation: `Zone-Codecs.canonical_rdata_wire` applies RFC 4034
  section 6.2 and RFC 6840 section 5.1 lowercasing to embedded names for NS,
  CNAME, PTR, DNAME, SOA, MX, RP, NAPTR, SRV and RRSIG in native and generic
  RDATA. NSEC next names are not folded; newer types whose specifications do
  not require folding are preserved.
- SSHFP lengths: fingerprint type 1 requires 20 octets and type 2 requires 32
  octets in native and generic presentation. TLSA/SMIMEA usage (0-3), selector
  (0-1), matching type (0-2), exact nonempty data and SHA-256/SHA-512 length
  requirements (32/64 octets) are enforced. The explicit
  `rdata_wire(..., validate=False)` mutation-testing path remains available.
- Regression test: `tests/test-generic-canonical.py`, 111 checks covering
  canonical folding, NSEC/newer-type preservation, SSHFP/TLSA/SMIMEA lengths,
  generic DNSKEY/NSEC/RRSIG Assay verification on the algorithm-19 vector,
  generic NSEC3/NSEC3PARAM/SOA/ZONEMD Assay and ZonedUp verification, and Mint
  signing with a generic SOA. Output: `test-output.txt`.

The earlier numerical type predicate checks (OPT/TKEY/TSIG/IXFR/AXFR/ANY/
TYPE65535 rejected, TYPE65280 accepted, malformed generic A rejected) continue
to pass in `tests/test-new-records.py`.
