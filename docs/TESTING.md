# Testing and evidence

Commands run from the repository root and write only to the supplied `--work-dir`. Task recipes are in `docs/WORKFLOWS.md`. Fixture scenario details live with the fixtures.

## Test suites

| Suite | Command | Result | Scope |
|---|---|---|---|
| Vectors | `python3 tools/verify-vectors.py fixtures/vectors/alg<N>-vectors.json --work-dir ./work` | Per-algorithm counts in `docs/ALGORITHMS.md` | Keys, DNSKEY/DS, cSHAKE, Merkle paths, SM2/SM3, GOST, RFC vectors and every RRSIG; separate draft 07 algorithm-19 vectors. |
| Assay regression | `python3 tests/test-assay.py --work-dir ./work/assay-tests` | 114 checks | Strict parser rejection, DNSKEY/RRSIG semantics, ML-DSA-44 DNSKEY length (1312), coverage, key-id binding, profiles and exact DS-to-DNSKEY binding including auto-selected authenticated verification, incompatible profile rejection and ANY signer binding, empty non-terminal NSEC3 and delegation boundaries across all algorithms, algorithm 17/23 vector checks, off-curve SM2 DNSKEY rejection, CDS/CDNSKEY round trip, duplicate-RR canonicalization, draft 05 and draft 07 MTL framing round trip, order-independent draft 07 condensed-ladder reuse, malformed trailing-octet, second-ladder, inner-length, ladder-Flags, SID, descending/overlapping/duplicate rung and draft 05 prefix rejection, algorithm-19 ZONEMD separate node-set SID and Assay/ZonedUp round trip, ZONEMD apex handling, NSEC/NSEC3 denial chains, RFC 9824 compact denial. |
| Chain-ganger regression | `python3 tests/test-chain-ganger.py --work-dir ./work/chain-ganger` | 9 checks | Offline private root/TLD chains through a fake `dig`: multi-label delegation discovery, all-alg18, all-alg19, draft 07 all-alg19, mixed 13/18/19 intermediates, a corrupted intermediate DS, a valid DS beside a signed non-matching DS, two child KSK DS records with one DNSKEY signer, and a draft 07 chain rejected under draft 05 framing. |
| ML-DSA-44/MTL direct checks | `python3 tests/test-mldsa44.py --work-dir ./work/mldsa44` | 78 checks | cSHAKE128 boundary and customization known answers, single-leaf 2568-byte shape, canonical rung decomposition for N=1..19 and 63/64/65, unaligned `(1,2)` rungs, 4,196-byte/130-rung ladders, duplicate-SID ladder retention, exact-tail reuse and altered-tail rejection, cross-key cache isolation, condensed expansion, 64-sibling bounds, malformed condensed/ladder framing, and 33 retained ladders. |
| Operator-Report regression | `python3 tests/test-operator-report.py --work-dir ./work/operator-report` | 27 checks | Offline fixture through a fake `dig`: DS-to-DNSKEY exact match, Assay crypto validity, RRSIG expiry inventory, NS/SOA consistency, ZONEMD absent handling, zone-file and `--inventory` record comparison, missing inventory record failing with 0/N served, explicit missing owner failing, explicit TLSA/SMIMEA/SSHFP owner served by two nameservers reporting 2/2, RFC 8162 SMIMEA email owner hash, missing explicit SMIMEA owner failing, IPv6 resolver endpoint parsing, resolver class capture, live-only fallback and a deliberately wrong DS digest failing with exit 1. |
| DHCID helper | `python3 tests/test-dhcid.py --work-dir ./work/dhcid` | 12 checks | RFC 4701 Examples 1, 2 and 3; flow-lab IPv4 and IPv6 lease values; dnsmasq lease parsing by family. |
| SM2 external validation | `python3 tests/test-sm2-external.py --work-dir ./work/sm2-external --gmssl-libs ./work/gmssl-libs` | 30 checks with gmssl 3.2.2 | SM3 vectors, RFC 9563 signature/DS, all 7 alg17 RRSIGs, fixed-nonce signing agreement, OpenSSL SM2 key parsing, Mint/Assay interoperability, NSEC3 restriction. |
| Service-auth records | `python3 tests/test-service-auth.py --work-dir ./work/service-auth` | 28 base; 29 with `--bind-bin`; 30 with `--bind-bin` and `--ldns-verify` | TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR, URI, HINFO, RP, HTTPS, SVCB; exact wire bytes and malformed input rejection. |
| New and operational records | `python3 tests/test-new-records.py --work-dir ./work/new-records` | 46 checks | LOC, APL, IPSECKEY, HIP, DHCID, CSYNC, DSYNC, DELEG/DELEGPARAM, RESINFO, AMTRELAY, EUI48/EUI64 and compact denial. |
| RFC 9980 OpenPGPKEY | `python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980` | 6 checks | OpenPGP v6 packet versions, RFC 9980 algorithm IDs, key lengths, fingerprints, issuer fingerprints and signed fixture. |
| Algorithm fixtures | `python3 tools/validate-fixtures.py --nsd <patched-nsd> --unbound <patched-unbound> --work-dir ./work/fixtures --report ./fixtures-report.json` | 110 scenarios, 0 failed | Ten failure scenarios for each of 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23. |
| Policy fixtures | `python3 tools/validate-policy-fixtures.py --nsd <patched-nsd> --unbound <patched-unbound> --work-dir ./work/policy --report ./policy-report.json` | 11 scenarios, 0 failed | Mixed algorithms with `harden-algo-downgrade` on and off. |
| Draft 07 public zone monitor | `python3 tools/monitor-draft07-zone.py --resolver 127.0.0.1 --resolver-port 15492` | RESULT PASS | `draft07.postquantum.love`: NS-Global and primary serial parity, algorithm-19 RRSIG lifetime, parent DS, and draft 07 validator AD. |
| Draft 07 ldns check | `python3 tests/test-draft07-ldns.py --ldns-verify <draft07-ldns-verify-zone> --work-dir ./work/draft07-ldns --evidence-dir ./evidence/alg19-draft07-ldns-20261217` | PASS, 7 checks | Draft 07 ldns verify validates the draft 07 vector, minted dedup zone and negative-response fixture, and rejects draft 05, trailing-octet, nonzero-Flags and truncated-signature controls; output and build capture. |
| Draft 07 server check | `python3 tests/test-draft07-server.py --nsd <stock-nsd> --unbound <draft07-unbound> --work-dir ./work/draft07-server --evidence-dir ./evidence/alg19-draft07-server-strict-20261217` | PASS, 6 checks | Stock NSD serves valid draft 07, draft 05, deduplicated negative response, trailing-octet, nonzero-Flags and truncated-signature zones on loopback; draft 07 patched Unbound returns AD for the valid full signature and dedup response and SERVFAIL for the four controls; output, per-case logs and rollback capture. |
| Rollover fixtures | `python3 tools/rollover-lab/validate-rollover-stages.py --nsd <stock-nsd> --unbound <patched-unbound> --work-dir ./work/rollover --report ./rollover-report.json` | 6 stages, 0 failed | KSK rollover stages `s0` to `s5`. |
| Differential checks | `python3 tests/differential.py --work-dir ./work/diff --bind-bin <bind-root> --liboqs <liboqs.so> --ldns-verify <ldns-verify-zone>` | 21 checks with all optional tools | Python cryptography, liboqs, stock BIND and patched ldns comparisons. |
| BIND draft 07 cross-check (optional) | `python3 tests/test-bind-crosscheck.py --bind-bin <patched-bind-build> --work-dir ./work/bind-crosscheck` | 5 checks | Mint draft 07 full and `--mtl-dedup` multi-leaf zones pass patched BIND `dnssec-verify`; Mint draft 05 control is rejected; Assay verifies the draft 07 dedup zone. Not in default CI because stock BIND has no algorithm 19. |
| Operational suite | `python3 tests/operational-suite.py --work-dir ./work/operational --nsd <patched-nsd> --unbound <patched-unbound> --stock-unbound <stock-unbound>` | 129 local checks | Real NSD and validating Unbound with algorithms 13+18+19: every type over TCP with AD and RRSIG, wire bytes, stock Unbound algorithm-13 path, UDP truncation and TCP fallback, NSEC NXDOMAIN, corrupt LOC RRSIG negative control. |
| Live application checks | `python3 tests/live-application-checks.py --work-dir ./work/live-app --validator 127.0.0.1 --validator-port 5357 --report ./live-app.txt` | 122 checks | Live suite zones through the configured validator (patched Unbound in the recorded run): AD and RRSIG, HTTPS/SMTP/IMAPS DANE and certificate SPKI, MX/CAA/HTTPS, SSHFP against ssh-keyscan, SMIMEA against S/MIME certificate, OPENPGPKEY with `sq`, GnuPG DANE lookup, OpenSSH VerifyHostKeyDNS. |
| Live compact denial | `python3 tests/live-nxname-checks.py --auth ns-mtl.sk8scott.love --validator 127.0.0.1 --validator-port 5357 --report ./nxname.txt` | 13 checks | `nxname.thirteen.sk8scott.love`: authoritative compact NSEC NXNAME response, resolver AD for parent DS, DNSKEY, SOA, positive A and compact NODATA, explicit NXNAME FORMERR, public resolver observations captured in the report. |
| CI | `.github/workflows/ci.yml` | Offline jobs | Builds pinned OpenSSL 3.5.3, installs gmssl 3.2.2 for external SM2 validation, runs vectors for all supported algorithms including algorithms 17 and 23, regression checks including ML-DSA-44/MTL direct checks, Operator-Report and DHCID, service-auth, new-record, RFC 9980 and mixed-algorithm checks. |
| BIND draft 07 upstream evidence | local frozen BIND tree and MR `!1` | 124/124 Meson, 53/53 system, 124/124 ASan+UBSan, 9,785 fuzz executions | Native BIND 9.21.30-dev draft 07 implementation; local-only results, not ISC CI. Details: `docs/BIND-ALG19.md` and `evidence/alg19-bind-upstream-20261220/`. |

## Fixtures

- `fixtures/vectors/`: known-answer vectors and signed vector zones, including separate algorithm-19 draft 05 and draft 07 sets. See `fixtures/vectors/README.md`.
- `fixtures/algorithms/`: ten per-algorithm failure scenarios across algorithms 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23. See `fixtures/algorithms/README.md`.
- `fixtures/policy/`: 11 mixed-algorithm policy scenarios. See `fixtures/policy/README.md`.
- `fixtures/rollover-lab/`: six KSK rollover stages and validation report. See `tools/rollover-lab/README.md`.
- `fixtures/compact-denial/`: RFC 9824 NSEC and NSEC3 response fixtures. See `fixtures/compact-denial/README.md`.
- `fixtures/openpgp-rfc9980/`: RFC 9980 key and signed `OPENPGPKEY` zone. See `fixtures/openpgp-rfc9980/README.md`.

Zone names use `.suite.sk8scott.love.` so Unbound does not answer from its built-in `.test.` local zone before the configured forward zone.

## Evidence layout

`evidence/` holds archived capture bundles. Most contain a `README.md`; some include `SHA256SUMS`. Directory names carry capture dates as archival labels. The complete directory index is in [`evidence/README.md`](../evidence/README.md). Lab host paths and credentials in historical captures are normalized to placeholders.

| Evidence group | Contents |
|---|---|
| `evidence/alg19-audit-20261214/`, `alg19-cshake-review-20261215/` | Patch audit, cSHAKE review and primitive checks. |
| `evidence/alg19-independent-signer-20261215/`, `alg19-independent-wire-20261215/` | Independent signer vectors and stock NSD wire validation. |
| `evidence/alg19-rollover-lab-20261215/`, `alg19-polkadot-rollover-20261215/`, `alg19-cached-unbound-recovery-20261215/` | Rollover results and cached-validator recovery. |
| `evidence/alg19-testzones-*`, `alg19-public-fixtures-*`, `alg19-cccp-cutover-20261215/` | Public zone captures, fixture manifests and resolver checks. |
| `evidence/alg19-resolver-matrix-20261215/`, `alg19-resolver-matrix-20261215-refresh/` | Resolver matrices. |
| `evidence/alg19-rollover19-public-20261215/`, `alg19-rollover19-cycle-20261215/` | Retired rollover19 baseline and S1 to S5 capture. |
| `evidence/alg19-zonemd-20261215/`, `alg19-public-fixtures-zonemd-20261215/` | ZONEMD checks and signed fixture snapshots. |
| `evidence/alg17-rfc9563-20261216/` | Algorithm 17 RFC vectors, OpenSSL CLI and gmssl validation, patched Unbound 110-scenario validation and build notes. |
| `evidence/alg23-rfc9558-20261216/` | Algorithm 23 RFC vectors, OpenSSL `gostprov` cross-check, patched Unbound validation and fixture count. |
| `evidence/algorithm-support-20261216/`, `cds-cdnskey-20261215/` | Algorithm vectors and fixtures; CDS/CDNSKEY offline and lab checks. |
| `evidence/differential-20261216/`, `denial-proofs-20261216/` | Differential suite, service-auth tests and denial verification. |
| `evidence/new-record-standards-20261216/` | New-record checks, compact-denial tests and RFC 9980 fixture checks. |
| `evidence/showme-operational-suite-20261216/`, `showme-existing-suite-20261216/` | Local operational suite and live 276-check suite on `sk8scott.love` zones. |
| `evidence/showme-applications-20261216/` | Live application endpoints: certificate, 122-check report, S/MIME, OpenPGP, compact-denial child checks and console proof. |
| `evidence/verifier-fixes-20261215/`, `verifier-trust-hardening-20261215/`, `ldns-ladder-cache-20261215/` | Assay hardening and ldns ladder-cache reproduction. |
| `evidence/alg19-bind-upstream-20261220/`, `evidence/alg19-bind-live-20261220/` | Public BIND draft 07 implementation summary and cross-check; sanitized `9teen-bind.outbackup.love` serial `2026122004` zone, Assay, ZonedUp, BIND verify/checkzone and propagation summary. |
| `evidence/alg19-cshake-review-20261215/`, `evidence/alg19-independent-signer-20261215/`, `evidence/alg19-independent-wire-20261215/`, `evidence/alg19-draft07-cutover-20261217/`, `evidence/alg19-draft07-server-20261217/`, `evidence/alg19-draft07-zone-20261217/`, `evidence/alg19-draft07-ldns-20261217/`, `evidence/alg19-draft07-server-strict-20261217/` | Primitive review, independent signer/wire checks, draft 07 zone, server and ldns captures (see `evidence/README.md`). |
