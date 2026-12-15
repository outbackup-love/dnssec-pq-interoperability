# Mint — independent DNSSEC signer, vectors and fixtures

`sign-mtl19.py` signs simple master-format zones without Verisign MTL,
ldns, NSD or Unbound code.

- Algorithms: 8 (RSA/SHA-256, RFC 5702/RFC 3110), 13 (ECDSA P-256, RFC 6605),
  18 (ML-DSA-44) and 19 (MTL-ML-DSA-44, full `0x01` signatures per
  `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` §4–5).
- Uses OpenSSL for RSA/ECDSA/ML-DSA-44; cSHAKE128 is implemented in Python
  from SP 800-185.
- Emits DNSKEY, NSEC/NSEC3, RRSIG and DS records; accepts `DS` (43),
  `CDS` (59) and `CDNSKEY` (60) input records; includes them in NSEC/NSEC3
  bitmaps and signatures.
- Supports KSK+ZSK or CSK, repeatable `--alg-key ALG:KSK[:ZSK]`,
  `--extra-ksk`, `--extra-zsk`, `--zonemd sha384|sha512`, deterministic test
  signing (`--deterministic`, `--seed-hex`) and repeatable `--fault`
  injection (`expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`,
  `bad-a`, `bad-dnskey`, `omit-a`, `omit-dnskey`, `bad-www-a`,
  `omit-www-a`, optional `:ALG` suffix).

## Usage

```sh
openssl genpkey -algorithm ML-DSA-44 -out ksk.pem
openssl genpkey -algorithm ML-DSA-44 -out zsk.pem
python3 sign-mtl19.py unsigned.zone \
  --algorithm 19 --ksk ksk.pem --zsk zsk.pem \
  --out signed.zone --ds-out signed.ds
```

`--algorithm` defaults to `19`; values are `8`, `13`, `18`, `19`.
`--inception`, `--expiration`, `--validity-days`, `--now`, `--work-dir` and
`--quiet` control time and output.

Multi-algorithm example:

```sh
python3 sign-mtl19.py unsigned.zone \
  --alg-key 8:rsa.pem --alg-key 13:ec.pem \
  --alg-key 18:ksk18.pem:zsk18.pem --alg-key 19:ksk19.pem:zsk19.pem \
  --out signed.zone --ds-out signed.ds
```

Input zone: `$ORIGIN`, `$TTL`, `@`/relative/absolute owners and types `A`,
`AAAA`, `NS`, `SOA`, `CNAME`, `PTR`, `MX`, `TXT`, `SRV`, `CAA`, `DS`,
`CDS`, `CDNSKEY`. Existing `DNSKEY`, `RRSIG` and `NSEC` lines are skipped;
NSEC/NSEC3 covers all owners.

## Vectors and fixtures

- `vectors/` — deterministic KAT vectors: 87 checks for algorithms 18/19
  (cSHAKE128, leaf/internal hashes, Merkle paths, ladders, signatures,
  DNSKEY/DS), 39 for algorithm 8 and 35 for algorithm 13.
- `fixtures/` — 10 symmetric failure scenarios per algorithm (40 zones
  total), validated with patched NSD/Unbound.
- `policy-fixtures/` — 11 mixed-algorithm downgrade/upgrade scenarios,
  validated with `harden-algo-downgrade` on and off.
- `rollover-lab/` — six staged KSK rollover fixtures with validator and
  report.
- `rollover/` — loopback and live rollover controllers:
  `run_lab.py`, `validate_stages.py`, `run_live_polkadot.py`,
  `run_public_rollover19.py` and `probe_cached_recovery.py`. The live
  controllers use captured lab paths and external lab credentials/keys;
  they are not standalone portable tools.
- `ldns-ladder-cache-tests/` — four-test reproduction of the patched
  `ldns-verify-zone` ladder-cache observation.

## Lab verification

- Algorithm 19 test zone: Assay verifies every RRSIG and DS (`PASS`); stock
  NSD serves it; patched Unbound 1.21.0 returns `ad` and logs
  `MTL signature (19) - Full Signature Verification SUCCESS!`.
- Algorithm 18 zone validates through patched Unbound; single-CSK mode
  passes Assay.
- Authority/denial types (`AAAA`, `TXT`, `MX`, `CNAME`, NXDOMAIN) validate
  through patched Unbound.
- Evidence: `evidence/alg19-independent-signer-20261215/`,
  `evidence/alg19-independent-wire-20261215/`,
  `evidence/alg19-rollover-lab-20261215/`.

## Limits

Lab signer for interoperability and test zones; no DNAME, zone transfers,
HSM support or production hardening. Algorithm 19 follows draft-05.
Remaining roadmap algorithms: 7, 10, 14, 15, 16, 23, then 17 last; see
`../docs/ALGORITHMS.md`.
