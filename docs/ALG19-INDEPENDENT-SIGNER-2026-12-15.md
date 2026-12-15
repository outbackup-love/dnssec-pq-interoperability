# Independent DNSSEC signer

`mint/sign-mtl19.py` signs simple zones without Verisign MTL, ldns, NSD or
Unbound code.

- Algorithms: 8 (RSA/SHA-256), 13 (ECDSA P-256), 18 (ML-DSA-44) and
  19 (MTL-ML-DSA-44, full `0x01` signatures from draft-05 §4–5).
- Algorithm 19 uses Python cSHAKE128 (`MTLLEAF`/`MTLINT`), per-key Merkle
  trees with 32-byte SID and 16-byte leaf randomizers, signed ladders and
  OpenSSL ML-DSA-44.
- Generates DNSKEY, NSEC/NSEC3, RRSIG, DS and optional ZONEMD; accepts
  `DS`, `CDS` and `CDNSKEY`; supports KSK+ZSK, CSK, mixed algorithms and
  rollover keys.

Lab checks (R710, OpenSSL 3.5.3; patched NSD 4.10.1 / Unbound 1.21.0):
- `nineteen.polkadot` algorithm-19 zone: Assay PASS for all 8 RRSIGs and
  DS; patched Unbound returns `ad` and logs
  `MTL signature (19) - Full Signature Verification SUCCESS!`; single-CSK
  mode also passes.
- Authority/denial types (`AAAA`, `TXT`, `MX`, `CNAME`, NXDOMAIN) validate
  through patched Unbound; algorithm-18 zone validates as well.
- Evidence: `evidence/alg19-independent-signer-20261215/` and
  `evidence/alg19-independent-wire-20261215/`.

Usage, inputs and limits: `mint/README.md`. Deterministic vectors and
symmetric failure fixtures are in `mint/vectors/` and `mint/fixtures/`.
