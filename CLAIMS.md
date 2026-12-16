# Capabilities and evidence

Scope is limited to this repository and its archived lab captures. No priority, production-readiness or third-party audit claim is made.

## Demonstrated capabilities

- **Mint** (`mint/sign-mtl19.py`) signs algorithms 7 (test-only), 8, 10, 13, 14, 15, 16, 18 and 19 without Verisign MTL, ldns, NSD or Unbound code. It supports KSK/ZSK or CSK, mixed algorithms, NSEC/NSEC3, `DS`/`CDS`/`CDNSKEY`, ZONEMD and rollover DNSKEY states.
- **Assay** (`assay/verify-mtl19.py`) independently verifies every RRSIG, the expected DS digest when supplied, NSEC/NSEC3 denial chain and type bitmap, DNSKEY protocol/flags/revocation, RRSIG signer/labels/covered type and validity window, with strict canonical input and structured `--json` output. `assay/verify-chain.py` verifies the chain from algorithm-8 root anchors to a child zone, binds DS matches to exact DNSKEY RDATA and consumes child JSON. `assay/verify-zonemd.py` implements RFC 8976 SIMPLE SHA-384/SHA-512 and tracks the SOA apex across `$ORIGIN` changes.
- **Vectors and fixtures:** vector checks pass for all supported algorithms (`alg7` 34, `alg8` 39, `alg10` 37, `alg13` 35, `alg14` 35, `alg15` 38, `alg16` 38, `alg18/19` 87); 90 symmetric fixture scenarios pass with patched NSD/Unbound; 11 mixed policy scenarios pass with harden on/off; `assay/test-verifier.py` passes 35 checks; `tests/test-service-auth.py` passes 30 checks with BIND and patched ldns; `tests/test-new-records.py` passes 46 checks; `tests/test-openpgp-rfc9980.py` passes 6 checks.
- **Record coverage:** shared `dns_rdata.py` covers 45 record types: DNSSEC, service-authentication, RFC 9824 `NXNAME`, CSYNC/DSYNC, experimental DELEG/DELEGPARAM, LOC, APL, IPSECKEY, HIP, DHCID, EUI48/EUI64, RESINFO and AMTRELAY.
- **Differential verification:** `tests/differential.py` passes 21 checks against Python cryptography, liboqs, BIND 9.21.28 and patched ldns.
- **Modern standards:** RFC 9824 compact-denial NSEC/NSEC3 fixtures and Assay verification; CSYNC/DSYNC delegation synchronisation records; `draft-ietf-deleg-12` DELEG/DELEGPARAM offline codec; RFC 9980 OpenPGP v6/PQC key structure and algorithm-19 signed `OPENPGPKEY` fixture. Details: `docs/NEW-STANDARDS.md`.
- **Patched stack:** `patches/alg19-mtl-cshake.patch` implements SP 800-185 cSHAKE128/256; upstream `mtltest` passes 91 checks. Other patches map algorithm 19, remove condensed signing/serving, add validator support and fix OpenSSL 4 builds.
- **Rollover and test zones:** lab rollover fixtures and live drills cover ZSK/KSK phases, double-DS, removal, rollback, restore and cached-validator recovery. 25 public `sk8scott.love` zones (10 valid, 15 failure/policy) publish ZONEMD SHA-384/SHA-512; the six baseline zones carry the full showme record suite, including `thirteen.sk8scott.love` (13), `eighteen` (18), `nineteen` (19), `3teen-9teen` (13+19), `quanta-classic` (13+18+19) and `quantum-jewels` (18+19). `rollover19` was retired on 2026-12-16. `intimate-showme.polkadot` carries the suite in the Namingo lab. Resolver matrix spans seven resolvers. Live suite check: 276 checks PASS on patched Unbound and public resolvers; lab check: 43 checks PASS. CDS/CDNSKEY and DS operations run through the Namingo stack.

## Evidence

- Vectors and fixtures: `mint/vectors/`, `mint/fixtures/`, `mint/policy-fixtures/`, `mint/rollover-lab/`.
- Test evidence: `evidence/algorithm-support-20261216/`, `evidence/differential-20261216/`, `evidence/denial-proofs-20261216/`, `evidence/new-record-standards-20261216/`, `evidence/verifier-fixes-20261215/`, `evidence/verifier-trust-hardening-20261215/`.
- Public zones and resolver behavior: `evidence/alg19-testzones-*`, `evidence/alg19-public-fixtures-*`, `evidence/alg19-resolver-matrix-*`, `evidence/alg19-zonemd-*`.
- Rollover and CDS/CDNSKEY: `evidence/alg19-rollover-*`, `evidence/alg19-polkadot-rollover-20261215/`, `evidence/alg19-cached-unbound-recovery-20261215/`, `evidence/cds-cdnskey-20261215/`.

## Not claimed

- No independent recursive resolver or production signer.
- No production readiness, third-party audit or priority claim.
- DELEG/DELEGPARAM use temporary IANA code points from `draft-ietf-deleg-12` and remain experimental.
- RFC 9824 support covers offline signed response fixtures; online authoritative generation and EDNS Compact Answers OK signalling are not claimed.
- RFC 9980 packet checking validates OpenPGP key structure and DNSSEC; it does not verify OpenPGP cryptographic self-signatures.
- Algorithms 18 and 19 are Internet-Draft code points; algorithm 19 is not an RFC or WG-adopted standard.
- Algorithm 7 signing is for test fixtures only.
- Public resolvers without algorithm 19 do not validate algorithm-19-only zones; patched Unbound is the lab validator.
- Application-layer checks such as certificate matching, SSH key matching and OpenPGP packet parsing are outside DNSSEC signature validation.
- Public zone snapshots are not a global DNSSEC deployment census.
- No claim is made that evidence directory names or captured lab paths reflect current infrastructure.
