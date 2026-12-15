# Independent DNSSEC signer — algorithms 18 and 19 — 2026-12-15

Lab implementation and test evidence. No public deployment, no external
contact, no change to the Kenzie zones.

## Files

- Signer: `valkyrie/alg19-independent/sign-mtl19.py`
- Notes: `valkyrie/alg19-independent/README.md`
- Evidence: `evidence/alg19-independent-signer-20261215/`
- Public-key test material only; private test keys stay in
  `/home/drives/agents/scratch/alg19/indep-test/`.

## What was built

`sign-mtl19.py` signs simple master-format zones without Verisign MTL,
ldns, NSD or Unbound code.

- **Algorithm 19** — full MTL signature (`MTL-Type 0x01`) per
  `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` sections 4 and 5:
  - Python cSHAKE128 per SP 800-185 with `MTLLEAF` and `MTLINT`
    customisation strings;
  - one Merkle node set per signing key with random 32-byte SID and
    16-byte per-leaf randomizers;
  - binary rung strategy with signed ladder (`flags | SID | rung_count |
    rungs`) signed with OpenSSL 3.5.3 ML-DSA-44;
  - condensed authentication path, signed ladder, signature length and
    2,420-byte ML-DSA-44 signature;
  - full `0x01` signatures only, no condensed `0x02` or SigTag path.
- **Algorithm 18** — plain ML-DSA-44 signature over the RFC 4034
  canonical RRset; same key handling and DNSKEY/DS code.
- Generates DNSKEY, NSEC chain, RRSIG and DS records; supports KSK + ZSK or
  a single CSK; supports explicit inception/expiration and validity days.
- Input types: `A`, `AAAA`, `NS`, `SOA`, `CNAME`, `PTR`, `MX`, `TXT`, `SRV`,
  `CAA`.

## Verification

Run 2026-12-15 on the R710 with OpenSSL 3.5.3 and the local patched
MTL/NSD/Unbound builds. The independent signer uses Python cSHAKE128 and
OpenSSL ML-DSA-44; patched Unbound 1.21.0 verifies with the patched
MTL/libmtlslib and liboqs paths.

### Algorithm 19 — `nineteen.polkadot` test zone

- KSK tag `45513`, ZSK tag `7355`; DS
  `45513 19 2 1C5B7694EDFC8CA539DAC04E2FB3128AE3E81FC73C182A566250FC2B5D7A4567`.
- `verify-mtl19.py`: all 8 RRSIGs pass path and ML-DSA checks; DS matches;
  `PASS`.
- Patched NSD 4.10.1 serves the zone; patched Unbound 1.21.0 returns `ad`
  for `www.nineteen.polkadot A` and logs
  `MTL signature (19) - Full Signature Verification SUCCESS!`.
- Single-CSK mode (`--ksk` only) also returns `PASS`.

### Algorithm 19 — authority and denial types

Zone `indep.example` with `A`, `AAAA`, `TXT`, `MX`, `CNAME`, `NS`, `SOA`:
patched Unbound returns `ad` and `validation success` for `AAAA`, `TXT`,
`MX`, `CNAME` and NXDOMAIN with NSEC proof.

### Algorithm 18

Signed `nineteen.polkadot` with `--algorithm 18`; patched Unbound returns
`ad` and `validation success` for `www.nineteen.polkadot A`.

## Limits

- Lab signer for test zones and interoperability work.
- No NSEC3, wildcards, DNAME, zone transfers, rollover state, HSM support
  or production hardening.
- Algorithm 19 remains an Internet-Draft; format follows draft-05.
- Published test vectors and the public zone set are next steps.

## Next additions

- Deterministic known-answer vectors for algorithm 19 leaf/internal hash,
  auth path, signed ladder, full signature and DS.
- Symmetric algorithm 18 and 19 failure fixtures in the public test suite.
- Add a second offline ML-DSA verification backend to the verifier script.
