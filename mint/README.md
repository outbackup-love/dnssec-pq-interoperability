# Mint — independent DNSSEC signer, vectors and fixtures

`sign-mtl19.py` signs simple master-format zones without Verisign MTL,
ldns, NSD or Unbound code.

- Algorithms: 7 (RSA/SHA-1 NSEC3, test-only signing per RFC 9904), 8
  (RSA/SHA-256, RFC 5702/RFC 3110), 10 (RSA/SHA-512, RFC 5702), 13
  (ECDSA P-256, RFC 6605), 14 (ECDSA P-384, RFC 6605), 15 (Ed25519,
  RFC 8080), 16 (Ed448, RFC 8080), 18 (ML-DSA-44) and 19 (MTL-ML-DSA-44,
  full `0x01` signatures per `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` §4–5).
- Uses OpenSSL for RSA/ECDSA/EdDSA/ML-DSA-44; cSHAKE128 is implemented in
  Python from SP 800-185.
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

`--algorithm` defaults to `19`; values are `7`, `8`, `10`, `13`, `14`,
`15`, `16`, `18`, `19`.
`--inception`, `--expiration`, `--validity-days`, `--now`, `--work-dir` and
`--quiet` control time and output.

Multi-algorithm example:

```sh
python3 sign-mtl19.py unsigned.zone \
  --alg-key 8:rsa.pem --alg-key 13:ec.pem \
  --alg-key 18:ksk18.pem:zsk18.pem --alg-key 19:ksk19.pem:zsk19.pem \
  --out signed.zone --ds-out signed.ds
```

Input zone: `$ORIGIN`, `$TTL`, `@`/relative/absolute owners and types
`A`, `NS`, `CNAME`, `SOA`, `HINFO`, `PTR`, `MX`, `TXT`, `RP`, `AAAA`,
`SRV`, `NAPTR`, `CERT`, `DNAME`, `DS`, `SSHFP`, `TLSA`, `SMIMEA`, `CDS`,
`CDNSKEY`, `OPENPGPKEY`, `SVCB`, `HTTPS`, `URI`, `CAA`. Existing `DNSKEY`,
`RRSIG` and `NSEC` lines are skipped; NSEC/NSEC3 covers all owners.
Canonical wire encoding is shared with Assay through `../dns_rdata.py`.

## Vectors and fixtures

- `vectors/` — KAT vectors: 87 checks for algorithms 18/19 (cSHAKE128,
  leaf/internal hashes, Merkle paths, ladders, signatures, DNSKEY/DS), 39
  for 8, 35 for 13, 34 for 7, 37 for 10, 35 for 14 and 38 each for 15/16.
- `fixtures/` — 10 symmetric failure scenarios per algorithm (90 zones
  total), validated with patched NSD/Unbound: 90/90.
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
Remaining roadmap algorithms: 23, then 17 last; see `../docs/ALGORITHMS.md`.
