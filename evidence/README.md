# Evidence index

Archived public capture bundles. Lab host paths and credentials in historical captures are normalized to `<workdir>`, `<workspace>`, `<remote-home>`, `<credentials>`, `<lab-host>` and `<lab-validator>`. Directory names carry capture dates. Entries with `SHA256SUMS` or `MANIFEST.sha256` can be checked from the directory, or from the repository root for manifests using `evidence/...` paths.

| Directory | Contents |
|---|---|
| `evidence/alg17-rfc9563-20261216/` | Algorithm 17 (RFC 9563) evidence — 2026-12-16 |
| `evidence/alg18-19-bind-verify-20261220/` | Native BIND `dnssec-verify` algorithm 18/19 draft 07 timing — 2026-12-20 |
| `evidence/alg18-19-cshake-c-20261220/` | cSHAKE128 C helper local diagnostic for algorithm 19 — 2026-12-20 |
| `evidence/alg18-19-cshake-c-v2-20261220/` | Thread-safe prefix-cached cSHAKE128 C diagnostic v2, concurrency proof and timings — 2026-12-20 |
| `evidence/alg18-19-live-wire-20261220/` | Live DNS wire and RRSIG observations, algorithms 18/19 — 2026-12-20 |
| `evidence/alg18-19-milan-testing-20261221/` | Extra EPYC-Milan host testing: regression, cSHAKE v2 concurrency/differential and Assay/measure timings on Onesies — 2026-12-21 |
| `evidence/alg18-19-mtl-instrumentation-20261220/` | Instrumented algorithm 18/19 MTL toolkit counters and timers — 2026-12-20 |
| `evidence/alg18-19-mtl-measurements-20261220/` | First-run local algorithm 18/19 MTL toolkit measurements — 2026-12-20 |
| `evidence/alg18-19-mtl-sweeps-20261220/` | Five independent instrumented algorithm 18/19 MTL sweeps, combined statistics and raw records — 2026-12-20 |
| `evidence/alg18-19-parse-perf-20261221/` | Assay parsing profile, wire/name/ladder/parser prototypes and integrated 0.4.2 native-backend benchmark — 2026-12-21 |
| `evidence/alg19-20261214/` | Algorithm-19 public test-zone snapshot — 2026-12-14 |
| `evidence/alg19-audit-20261214/` | Algorithm-13/18/19 audit and chain evidence — 2026-12-14 |
| `evidence/alg19-bind-live-20261220/` | Live `9teen-bind.outbackup.love` trial — serial `2026122004` |
| `evidence/alg19-bind-upstream-20261220/` | BIND algorithm 19 draft 07 public evidence — 2026-12-20 |
| `evidence/alg19-cached-unbound-recovery-20261215/` | Cached Unbound bogus recovery probe — 2026-12-15 |
| `evidence/alg19-cccp-cutover-20261215/` | Legacy `cccp` retirement and `cccp19` cutover — 2026-12-15 |
| `evidence/alg19-cshake-review-20261215/` | cSHAKE patch review evidence — 2026-12-15 |
| `evidence/alg19-draft07-cutover-20261217/` | nineteen.postquantum.love draft 07 cutover — 2026-12-17 |
| `evidence/alg19-draft07-ldns-20261217/` | Algorithm 19 draft 07 ldns verification check — 2026-12-17 |
| `evidence/alg19-draft07-server-20261217/` | Algorithm 19 draft 07 isolated server check — 2026-12-17 |
| `evidence/alg19-draft07-server-strict-20261217/` | Algorithm 19 draft 07 strict server check — 2026-12-17 |
| `evidence/alg19-draft07-zone-20261217/` | draft07.postquantum.love public lab zone — 2026-12-17 |
| `evidence/alg19-generic-fixes-20261220/` | Generic DNSKEY/NSEC/NSEC3/NSEC3PARAM/RRSIG decoding, canonical folding, SSHFP/TLSA/SMIMEA length checks and regression output — 2026-12-20 |
| `evidence/alg19-independent-signer-20261215/` | Independent algorithm-19 signer evidence — 2026-12-15 |
| `evidence/alg19-independent-wire-20261215/` | Independent signer on the wire with stock NSD — 2026-12-15 |
| `evidence/alg19-native-generic-fixes-20261221/` | 0.4.2 lossless native/generic names, ZonedUp shared codec, UnsupportedRdataError and test output — 2026-12-21 |
| `evidence/alg19-polkadot-rollover-20261215/` | Live `.polkadot` algorithm-19 KSK rollover — 2026-12-15 |
| `evidence/alg19-public-fixtures-zonemd-20261215/` | Public algorithm 18/19 fixtures with ZONEMD — 2026-12-15 |
| `evidence/alg19-resolver-matrix-20261215/` | Public resolver behaviour matrix — snapshot 2026-12-15T01:47Z |
| `evidence/alg19-resolver-matrix-20261215-refresh/` | Public resolver behaviour matrix refresh — 2026-12-15 |
| `evidence/alg19-rollover-lab-20261215/` | Algorithm 19 ZSK/KSK rollover — R710 loopback lab — 2026-12-15 |
| `evidence/alg19-rollover19-cycle-20261215/` | Public `rollover19.sk8scott.love` KSK rollover S1–S5 — 2026-12-15 |
| `evidence/alg19-rollover19-public-20261215/` | Public `rollover19.sk8scott.love` baseline snapshot — 2026-12-15 |
| `evidence/alg19-testzones-20261214/` | Algorithm-19 test-zone snapshot — 2026-12-14 |
| `evidence/alg19-validator-audit-20261221/` | Patched MTL and draft 05/draft 07 Unbound validator audit: unit tests, 9-check server run, 88-check draft 05 operational run and patch apply checks — 2026-12-21 |
| `evidence/alg19-validator-upgrade-20261221/` | MTL 1.3.3 and Unbound 1.26.3 (`c2ba247`) base upgrade: in-tree cSHAKE and counters, draft 07 12-check server run with reuse and `deduprev`, draft 05 88-check operational run, upstream and unit tests, patch apply checks — 2026-12-21 |
| `evidence/alg19-testzones-20261215-baseline/` | Algorithm 18/19 baseline zones — 2026-12-15 |
| `evidence/alg19-zonemd-20261215/` | ZONEMD SHA-384 and SHA-512 on public test zones — 2026-12-15 |
| `evidence/alg23-rfc9558-20261216/` | Algorithm 23 (RFC 9558) evidence — 2026-12-16 |
| `evidence/algorithm-support-20261216/` | Algorithms 7, 10, 14, 15 and 16 — 2026-12-16 |
| `evidence/cds-cdnskey-20261215/` | CDS/CDNSKEY support in Mint and Assay — 2026-12-15 |
| `evidence/denial-proofs-20261216/` | Denial-proof verification — 2026-12-16 |
| `evidence/differential-20261216/` | Differential testing and service-authentication record coverage — 2026-12-16 |
| `evidence/ldns-ladder-cache-20261215/` | `ldns-verify-zone` ladder-cache four-test reproduction — 2026-12-15 |
| `evidence/new-record-standards-20261216/` | New record standards evidence — 2026-12-16 |
| `evidence/postquantum-love-20261216/` | postquantum.love public validation parent — 2026-12-16 |
| `evidence/quantum-pentagon-20261216/` | Quantum Pentagon — 2026-12-16 |
| `evidence/queensland-ods-alg18-20261216/` | Queensland OpenDNSSEC/libhsm algorithm 18 signing — 2026-12-16 |
| `evidence/queensland-ods-mldsa-20261216/` | Queensland OpenDNSSEC/libhsm ML-DSA algorithms 18 and 19 — 2026-12-16/17 |
| `evidence/reduced-response-e2e-20261226/` | End-to-end reduced-response validation through the selective proxy: patched Unbound 1.26.4 and stock Unbound 1.21.0, reduced UDP path and TC/TCP retry — 2026-12-26 |
| `evidence/selective-rrsig-20261226/` | Selective RRSIG omission experiment and loopback UDP/TCP capture — 2026-12-26 |
| `evidence/stream-transport-20261226/` | DoT and DoH front on the public validator (dnsdist, certificate, off-host probe) — 2026-12-26 |
| `evidence/showme-applications-20261216/` | Showme live application and compact-denial checks — 2026-12-16 |
| `evidence/showme-existing-suite-20261216/` | Showme suite on existing sk8scott.love zones — 2026-12-16 |
| `evidence/showme-operational-suite-20261216/` | Showme operational NSD/Unbound suite — 2026-12-16 |
| `evidence/unbound-rebuild-20261225/` | Unbound rebuild on `e1a99ed4`, docs footprint, live deploy and hard test — 2026-12-25 |
| `evidence/verifier-fixes-20261215/` | Independent verifier review fixes — 2026-12-15 |
| `evidence/verifier-trust-hardening-20261215/` | Verifier trust-binding and input-hardening evidence — 2026-12-15 |

Ladder Longing research tables, signed fixtures and regression harness: [`experiments/ladder-longing/README.md`](../experiments/ladder-longing/README.md) and [`experiments/ladder-longing/data/README.md`](../experiments/ladder-longing/data/README.md).

Complete test-suite and evidence documentation: `docs/TESTING.md`.
