# Testing and evidence

The repository is built around repeatable tests and archived evidence bundles. Commands below run from the repository root and write only to the supplied `--work-dir`. Task-oriented recipes are in `docs/WORKFLOWS.md`.

## Test suites

| Suite | Command | Checks | Notes |
|---|---|---|---|
| Vector verification | `for alg in 7 8 10 13 14 15 16 19; do python3 mint/verify-vectors.py "mint/vectors/alg${alg}-vectors.json" --work-dir ./work; done` | 34 / 39 / 37 / 35 / 35 / 38 / 38 / 87 | Recomputes keys, DNSKEY/DS, cSHAKE/Merkle paths and all signatures. |
| Assay regression | `python3 assay/test-verifier.py --work-dir ./work/assay-tests` | 35 | Key-id binding, strict parser rejection, DNSKEY/RRSIG semantics, coverage, CDS/CDNSKEY round trip, algorithm vectors, ZONEMD apex handling, NSEC/NSEC3 denial chains and RFC 9824 compact-denial checks with tamper/wrong-QNAME rejection. |
| Service-auth records | `python3 tests/test-service-auth.py --work-dir ./work/service-auth` | 28 base; 29 with `--bind-bin`; 30 with `--bind-bin` and `--ldns-verify` | Signs every supported service-auth record type; checks exact wire bytes and rejects 13 malformed presentations. |
| New and operational records | `python3 tests/test-new-records.py --work-dir ./work/new-records` | 46 | LOC, APL, IPSECKEY, HIP, DHCID, CSYNC, DSYNC, DELEG/DELEGPARAM, RESINFO, AMTRELAY, EUI48/EUI64 and RFC 9824 compact denial; exact wire bytes and malformed rejection. |
| RFC 9980 OpenPGPKEY | `python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980` | 6 | OpenPGP v6 packet versions, RFC 9980 algorithm IDs, key lengths, fingerprints and issuer fingerprints; algorithm-19 signed `OPENPGPKEY` fixture and negative packet checks. |
| Symmetric fixtures | `python3 mint/validate-fixtures.py --nsd <patched-nsd> --unbound <patched-unbound> --work-dir ./work/fixtures --report ./fixtures-report.json` | 90 scenarios, 0 failed | 10 scenarios for each of 7/8/10/13/14/15/16/18/19. |
| Policy fixtures | `python3 mint/validate-policy-fixtures.py --nsd <patched-nsd> --unbound <patched-unbound> --work-dir ./work/policy --report ./policy-report.json` | 11 scenarios, 0 failed | Mixed algorithms with `harden-algo-downgrade` on and off. |
| Rollover fixtures | `python3 mint/rollover-lab/validate-rollover-stages.py --nsd <stock-nsd> --unbound <patched-unbound> --work-dir ./work/rollover --report ./rollover-report.json` | 6 stages, 0 failed | KSK rollover stages `s0` to `s5`. |
| Differential checks | `python3 tests/differential.py --work-dir ./work/diff --bind-bin <bind-root> --liboqs <liboqs.so> --ldns-verify <ldns-verify-zone>` | 21 when all optional tools are supplied | cryptography, liboqs, BIND and patched ldns comparisons. |
| Operational suite | `python3 tests/operational-suite.py --work-dir <work> --nsd <patched-nsd> --unbound <patched-unbound> --stock-unbound <stock-unbound>` | 129 local checks with 13+18+19 | Real NSD + validating Unbound: every supported type over TCP with AD and RRSIG, independent DNS wire client and hand-built wire bytes, stock Unbound alg13 path, UDP truncation/TCP fallback, NSEC NXDOMAIN and per-type corrupt RRSIG. |
| CI | `.github/workflows/ci.yml` | — | Builds pinned OpenSSL 3.5.3, runs vectors, regression checks, service-auth tests, new-record tests, RFC 9980 fixture checks and mixed-algorithm signing/verification. |
| Live application checks | `python3 tests/live-application-checks.py --work-dir ./work/live-app --report ./live-app.txt` | 122 | Queries live suite zones through patched Unbound (AD+RRSIG), checks HTTPS/SMTP/IMAPS DANE and certificate SPKI, MX/CAA/HTTPS, SSHFP vs ssh-keyscan, SMIMEA vs S/MIME cert, OPENPGPKEY with `sq`, GnuPG DANE lookup, OpenSSH VerifyHostKeyDNS. |
| Live compact denial | `python3 tests/live-nxname-checks.py --report ./nxname.txt` | 13 | Authoritative and validating-resolver checks on `nxname.thirteen.sk8scott.love`: compact NSEC NXNAME bitmap, dynamic NODATA for missing names, positive records, FORMERR for explicit NXNAME, public resolver observations (Cloudflare AD; Google/Quad9 SERVFAIL). |

## Vector workflow

`mint/vectors/` holds JSON known-answer vectors and signed zones `vector.test.alg*.signed` with matching `.ds` files. Generation uses fixed test keys in `mint/test_rsa_keys.py` and `mint/test_ec_keys.py` and fixed inception/expiration timestamps.

```sh
python3 mint/gen-vectors.py --out-dir ./vectors-new --work-dir ./work
python3 mint/verify-vectors.py ./vectors-new/alg19-vectors.json --work-dir ./work
```

Algorithm 7/8/10/15/16 and 18/19 outputs regenerate byte-identically; ECDSA 13/14 signatures are randomised and are verified rather than compared. `verify-vectors.py` refuses to run under Python `-O`.

## Symmetric fixtures

`mint/gen-test-zones.py` emits ten scenarios per algorithm:

| Scenario | Fault / setup | Expected at patched Unbound |
|---|---|---|
| `valid` | NSEC chain | `www` secure; NXDOMAIN secure |
| `expired-a` | apex A RRSIG expired | `www` secure; apex A bogus |
| `future-a` | apex A RRSIG inception +7 days | `www` secure; apex A bogus |
| `expired-dnskey` | DNSKEY RRSIG expired | all bogus |
| `future-dnskey` | DNSKEY RRSIG inception +7 days | all bogus |
| `bad-a` | apex A RRSIG last byte flipped | `www` secure; apex A bogus |
| `bad-dnskey` | DNSKEY RRSIG last byte flipped | all bogus |
| `badds` | published DS digest replaced | all bogus |
| `nsec3` | NSEC3 salt `-`, iterations 0 | `www` secure; NXDOMAIN secure with NSEC3 |
| `wildcard` | signed `*` A record | `www` and `anything.<apex>` secure |

```sh
python3 mint/gen-test-zones.py --work-dir ./work
python3 mint/validate-fixtures.py \
  --nsd <patched-nsd> --unbound <patched-unbound> \
  --work-dir ./work/fixtures --report ./fixtures-report.json
```

Zone names use `.suite.sk8scott.love.` so Unbound does not answer them from its built-in `.test.` local zone before the configured forward-zone.

## Mixed policy fixtures

`mint/policy-fixtures/` contains 11 scenarios across `13+18`, `13+19`, `18+19` and `13+18+19`, covering valid sets, corrupted algorithm signatures and omitted signatures. `validate-policy-fixtures.py` checks patched Unbound in both `harden-algo-downgrade: yes` and `no` modes. With harden on, every supported algorithm in the DS set must validate; with harden off, one valid path is accepted.

## Service-auth tests

`tests/test-service-auth.py` builds a zone with TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP, HTTPS and SVCB records plus CAA/MX/SRV. It checks:

- Mint signs the zone with Ed25519 and optional dual ZONEMD.
- Assay verifies every RRSIG, denial chain and DS digest and returns JSON `ok: true`.
- `verify-zonemd.py --require-all` reports both digests valid.
- Hand-built expected wire bytes match `dns_rdata.rdata_wire` for every added type.
- 13 malformed presentations are rejected by Mint.
- Optional BIND `dnssec-verify` and patched `ldns-verify-zone -ZZ` accept the signed zone.

## Differential tests

`tests/differential.py` checks Mint and Assay against independent code paths:

- RSA 7/8/10: Python cryptography verifies every RRSIG and reproduces exact deterministic Mint signatures.
- ECDSA 13/14: cryptography verifies every RRSIG; cryptography-generated signatures injected into signed zone copies pass Assay.
- Ed25519/Ed448 15/16: cryptography verifies every RRSIG and reproduces exact deterministic signatures.
- ML-DSA-44 18: cryptography and liboqs verify every RRSIG; a cryptography-generated signature injected into the signed zone passes Assay.
- MTL 19: cryptography and liboqs verify every inner ML-DSA-44 signature over the signed ladder; patched ldns verifies the Mint zone.
- BIND 9.21.28 `dnssec-verify` accepts Mint vector zones for 7, 8, 10, 13, 14, 15, 16 and 18 (BIND does not support 19).
- Patched `ldns-verify-zone` verifies the alg-19 vector zone.

`tests/differential.py` requires Python cryptography. BIND, liboqs and patched ldns checks run when `--bind-bin`, `--liboqs` and `--ldns-verify` are supplied; the lab evidence records tool versions and hashes.

## Compact denial and RFC 9980 fixtures

`mint/compact-fixtures/` holds committed RFC 9824 NSEC and NSEC3 compact-denial response fixtures for `nothere.compact.test.`. Verify them with `assay/verify-mtl19.py --compact-denial nothere.compact.test.`.

`mint/openpgp-rfc9980/` holds the RFC 9980 Appendix A.3.2 ML-DSA-65+Ed25519 public key and an algorithm-19 signed `OPENPGPKEY` fixture. `tests/test-openpgp-rfc9980.py` checks the OpenPGP packet structure and DNSSEC signature.

## Operational showme suite

`mint/gen-showme-zone.py` emits the full 38-input-type showme zone; `mint/to-nsd-generic.py` converts non-structural RRsets to RFC 3597 generic presentation for NSD 4.10.1 so the signed wire RDATA is served unchanged (NSD 4.10.1 re-encodes APL presentation). `tests/operational-suite.py` signs it with 13+18+19, starts real patched NSD and validating Unbound plus stock Unbound, queries every type over TCP with an independent DNS wire client, checks AD and RRSIG presence, exact wire bytes for new types, UDP/512 and UDP/4096 truncation with TCP fallback for the large OPENPGPKEY RRset, NSEC NXDOMAIN AD, and a per-type corrupt LOC RRSIG negative control.

## Evidence layout

`evidence/` holds archived capture bundles. Most bundles contain a `README.md`, and many include `SHA256SUMS`; signed zones, unsigned inputs, DS files, queries, logs and reports are retained as captured. Directory names include capture dates and are archival labels.

| Evidence group | Contents |
|---|---|
| `evidence/alg19-audit-20261214/`, `alg19-cshake-review-20261215/` | Patch audit, cSHAKE review and primitive checks. |
| `evidence/alg19-independent-signer-20261215/`, `alg19-independent-wire-20261215/` | Independent signer vectors and stock-NSD wire validation. |
| `evidence/alg19-rollover-lab-20261215/`, `alg19-polkadot-rollover-20261215/`, `alg19-cached-unbound-recovery-20261215/` | Lab and live rollover results and cached-validator behavior. |
| `evidence/alg19-testzones-*`, `alg19-public-fixtures-*`, `alg19-cccp-cutover-20261215/` | Public test-zone captures, fixture manifests and resolver checks. |
| `evidence/alg19-resolver-matrix-20261215/`, `alg19-resolver-matrix-20261215-refresh/` | Resolver behavior matrices across public zones and seven resolvers. |
| `evidence/alg19-rollover19-public-20261215/`, `alg19-rollover19-cycle-20261215/` | Public rollover baseline and S1–S5 capture. |
| `evidence/alg19-zonemd-20261215/`, `alg19-public-fixtures-zonemd-20261215/` | RFC 8976 ZONEMD checks and signed fixture snapshots. |
| `evidence/algorithm-support-20261216/`, `cds-cdnskey-20261215/` | Algorithm vectors/fixtures and CDS/CDNSKEY offline/lab checks. |
| `evidence/differential-20261216/`, `denial-proofs-20261216/` | Differential suite, service-auth tests and NSEC/NSEC3 denial verification. |
| `evidence/new-record-standards-20261216/` | New-record wire/signing checks, compact-denial tests and RFC 9980 `OPENPGPKEY` fixture checks. |
| `evidence/showme-operational-suite-20261216/`, `showme-existing-suite-20261216/` | Local 129-check NSD/Unbound operational suite; live 276-check suite on existing `sk8scott.love` zones with patched Unbound and public resolver classes. |
| `evidence/showme-applications-20261216/` | Live application endpoints: certificate issuance, 122-check application report, S/MIME/OpenPGP material, compact-denial child checks and console proof. |
| `evidence/verifier-fixes-20261215/`, `verifier-trust-hardening-20261215/`, `ldns-ladder-cache-20261215/` | Assay hardening and ldns ladder-cache reproduction. |
