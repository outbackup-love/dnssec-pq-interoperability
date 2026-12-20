# DNSSEC toolkit 0.4.2

Independent DNSSEC signing, offline verification, chain verification, ZONEMD verification and record codecs for classical, post-quantum, SM2 and GOST algorithms. Mint, Assay, Chain-ganger and ZonedUp use Python with OpenSSL for RSA, ECDSA, EdDSA and ML-DSA-44; algorithm 17 uses the pure-Python `sm2.py` module and algorithm 23 uses the pure-Python `gost12.py` module. Mint, Assay, Chain-ganger, ZonedUp and Zone-Codecs contain no Verisign MTL, ldns, NSD or Unbound code.

Current release: `v0.4.2` (`VERSION` `0.4.2`). Each version has a Git tag and a GitHub Release; see `docs/RELEASING.md`. Assay and Chain-ganger accept `--hash-backend python|native|auto` for the optional native cSHAKE128 helper built from `csrc/mtlcshake.c`; Python remains the default reference.

No production keys, credentials or customer data are in this repository. Test keys and seeds in `fixtures/` and `tools/test_*_keys.py` are public test material.

## Tools

| Tool | Entry point | Role |
|---|---|---|
| **Mint** | `Mint` | Sign zones for algorithms 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23 with KSK/ZSK or CSK, mixed algorithms, NSEC or NSEC3, DS/CDS/CDNSKEY, ZONEMD, rollover key states and injected faults. |
| **Assay** | `Assay` | Verify signatures for algorithms 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23, expected DS authentication from a digest or complete DS file (`--ds-file`) using shared DS digest types 1/2/4/5/6 and exact DNSKEY identity, DNSKEY and RRSIG fields, canonical input, RFC 3597 opaque records, NSEC/NSEC3 denial chains and RFC 9824 compact-denial fixtures. Profiles: `crypto`, `complete` (default without an expected DS: coverage plus denial) and `authenticated` (complete plus exact DS-bound DNSKEY signer). Supplying an expected DS selects `authenticated`; an explicit `crypto` or `complete` profile with a DS is rejected. Draft 07 pre-authenticates full ladder signatures, retains multiple ladders per SID/key and accepts RRSIGs in any file order. Optional selectable cSHAKE128 backend (`--hash-backend python|native|auto`). |
| **Chain-ganger** | `Chain-ganger` | Walk live DNS from root trust anchors through parent zones to a child zone, bind DS records to exact DNSKEY identity through shared DS digest helpers and verify the child with Assay. |
| **ZonedUp** | `ZonedUp` | Recompute RFC 8976 SIMPLE SHA-384 and SHA-512 ZONEMD digests, including RFC 3597 opaque records, and validate apex ZONEMD records. |
| **Zone-Codecs** | `Zone-Codecs` | Canonical DNS wire codec for 45 native record types plus RFC 3597 opaque `TYPE<code>` records, shared by the tools and tests. |
| **Operator-Report** | `Operator-Report` | Read-only operator diagnostic report: parent DS to exact DNSKEY identity matching, DNSKEY inventory, Assay crypto validity, signature expiry, NS and SOA consistency, ZONEMD, full record inventory with served-by counts across every delegated nameserver, TLSA/SMIMEA/SSHFP checks across every nameserver, IPv4/IPv6 resolver endpoints, explicit resolver expectations and resolver observations; JSON and Markdown. |

All six entry points run directly (`./Mint --help`) or through Python (`python3 Mint --help`). `sm2.py` is the shared pure-Python SM3 and SM2 module used for algorithm 17; `gost12.py` is the shared pure-Python GOST R 34.11-2012 and GOST R 34.10-2012 module used for algorithm 23.

## Quick start

```sh
openssl genpkey -algorithm ML-DSA-44 -out ksk.pem
openssl genpkey -algorithm ML-DSA-44 -out zsk.pem
python3 Mint example.zone --algorithm 19 --ksk ksk.pem --zsk zsk.pem \
  --zonemd sha384 --zonemd sha512 \
  --out example.signed --ds-out example.ds
python3 Assay example.signed "$(awk '$5==19 {print $7}' example.ds)" \
  --require-algorithms 19 --json
python3 ZonedUp --require-all example.signed
```

With an expected DS digest, `Assay` selects the `authenticated` profile. An explicit `--profile crypto` or `--profile complete` alongside a DS is rejected with exit status 2; a DS that does not match a served KSK, or matches a KSK that did not sign the DNSKEY RRset, exits 1. Without a DS, `complete` remains the default.

Sign and verify a mixed-algorithm zone:

```sh
python3 Mint example.zone \
  --alg-key 13:p256.pem --alg-key 18:ksk18.pem:zsk18.pem \
  --alg-key 19:ksk19.pem:zsk19.pem \
  --nsec3 --out example.signed --ds-out example.ds
python3 Assay example.signed --require-algorithms 13,18,19
```

Verify a live parent chain:

```sh
python3 Chain-ganger child.signed --json
```

`Chain-ganger` reads `root-anchors.txt` at the repository root by default. See `docs/WORKFLOWS.md` for test recipes and `docs/TOOLS.md` for every option.

One-zone operator report:

```sh
python3 Operator-Report example.love --zone-file example.signed \
  --out-json report.json --out-md report.md
```

`Operator-Report` v0.3 is read-only. With `--zone-file` it runs Assay and ZonedUp, matches parent DS records against exact zone DNSKEY identity (tag, algorithm, digest type, digest and key ID), inventories RRSIG expiry, and compares every non-RRSIG zone record against every delegated nameserver. `--inventory JSON` supplies an expected record list without a zone file. Each inventory record reports served-by and missing-from counts. `--tlsa-owner`, `--smimea-owner`/`--smimea-email` and `--sshfp-owner` query every delegated nameserver and fail when a requested record is missing. Resolver and parent endpoints accept IPv4, bracketed IPv6 with a port, or raw IPv6. Without a zone file it reports live DS, DNSKEY, NS, SOA, resolver observations and live RRSIG expiry; offline checks are listed under `Not checked`. Use `--expect-resolver NAME=STATUS[,ad|no-ad]` (or `all=...`) to turn observations into PASS/FAIL assessments; agreed failure is not success. Root-to-child chain verification remains in `Chain-ganger`, and TLSA/SMIMEA/SSHFP target certificate or SSH host-key matching is not checked in v0.3.

## Supported algorithms

Algorithms **7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23** are implemented. Details and references are in `docs/ALGORITHMS.md`.

## Status

- **Mint and Assay:** algorithms 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23; `DS` (43), `CDS` (59) and `CDNSKEY` (60) RRsets; NSEC/NSEC3; ZONEMD SHA-384/SHA-512; mixed algorithm zones; rollover states.
- **NSEC3 empty non-terminals:** Mint represents every empty non-terminal between an owner and the apex with an NSEC3 record with an empty type bitmap (RFC 5155 section 7.2.1); Assay accepts five-field NSEC3 records and independently derives the same owner set.
- **Delegation boundaries:** Mint distinguishes authoritative data, delegation NS and glue: delegation NS RRsets and glue A/AAAA are left unsigned, DS at a delegation is signed, and glue-only names are excluded from the NSEC/NSEC3 chain. Assay treats every non-apex NS as a zone cut regardless of DS presence and rejects signatures covering delegation NS or glue.
- **Chain-ganger boundaries and PQ intermediates:** zone boundaries are discovered from DS records at each parent, so a delegation may skip several DNS labels; intermediate DNSKEY and DS RRsets are verified with algorithms 7/8/10/13/14/15/16/17/18/19/23, including ML-DSA-44 (18) and MTL (19).
- **Assay profiles:** `crypto` verifies supplied signatures; `complete` (default without an expected DS) requires every usable DNSKEY algorithm to cover every authoritative RRset and requires valid NSEC/NSEC3 denial; `authenticated` adds an expected DS digest bound to the exact DNSKEY KSK that signed the DNSKEY RRset. Supplying an expected DS selects `authenticated` automatically; `--profile crypto` or `--profile complete` with a DS exits 2, and a failed expected DS binding exits 1.
- **Operator-Report v0.3:** read-only per-zone diagnostic report with JSON and Markdown output. Matches live parent DS records to exact DNSKEY identity by key tag, algorithm, digest type, digest and key ID (types 1, 2, 4, 5 and 6); lists DNSKEY algorithms and roles; runs Assay and ZonedUp when a signed zone file is supplied; reports earliest RRSIG expiry and counts; compares NS sets and SOA serials across delegated servers; lists ZONEMD tuples; compares every non-RRSIG record in a zone file or `--inventory` JSON against every delegated nameserver with served-by and missing-from counts; queries every nameserver for TLSA, SMIMEA and SSHFP owners and fails missing explicit owners; computes RFC 8162 SMIMEA email owners; accepts IPv4, bracketed IPv6 and raw IPv6 resolver endpoints; evaluates explicit resolver expectations with `--expect-resolver`; and records per-resolver status, AD, RRSIG algorithms and EDE. v0.3 leaves root-chain verification to Chain-ganger and reports TLSA/SMIMEA/SSHFP target matching as not checked.
- **DHCID helper:** `tools/dhcid.py` computes RFC 4701 DHCID RDATA for option, DUID and chaddr identifiers and reads dnsmasq IPv4/IPv6 lease files. RFC 4701 Examples 1-3 and the dual-stack flow-lab lease values pass in `tests/test-dhcid.py`.
- **Draft 07 migration:** 0.3.7 added `--mtl-draft 05|07` to Mint and Assay; 0.3.8 added the selector to Chain-ganger; 0.3.9 added separate draft 07 known-answer vectors and a signed fixture; 0.3.10 added draft 07 condensed-signature verification with signed-ladder reuse in Assay and `--mtl-dedup` output in Mint; 0.3.11 added separate draft 07 patch copies in `patches/draft07/`; 0.3.12 added the isolated draft 07 server check; 0.3.13 created the public `draft07.postquantum.love` lab zone with NS-Global pass-through and monitor capture; 0.3.14 cut over `nineteen.postquantum.love` to draft 07 with the draft 05 snapshot and keys retained for rollback; 0.3.15 added the Assay authenticated profile guard; 0.3.16 tightened draft 07 Unbound validation for condensed Flags `0x0000`, ladder Flags `0x0000`, ladder SID and rung fields, exact single-ladder length and the 2420-byte inner signature, and added dedup and malformed-signature server checks; 0.3.18 completed draft 07 ldns verification with matching Flags, ladder and length checks and added ldns draft 07 vector, dedup and malformed-signature checks; 0.3.19 added Assay checks for ladder rung index order and the 2420-byte algorithm-19 inner signature length; 0.3.23 added BIND-parity draft 07 verification: rung proof offsets relative to `rung_left` (unaligned perfect-binary rungs accepted), strict ascending non-overlapping rungs, caches keyed by SID and public key that retain every authenticated signed ladder and exact-tail reuse, key-bound condensed expansion, order-independent RRSIG verification, duplicate-RR canonical RRset handling, 1312-byte ML-DSA-44 DNSKEY checks, draft 07 ZONEMD node-set metadata, and any-signer DS binding. Draft 05 remains the tool default and the baseline for the other zones; draft 07 framing is served by `draft07.postquantum.love`, `nineteen.postquantum.love` and `9teen-bind.outbackup.love`. Draft 07 migration steps through 0.3.25 increment the version by 0.0.1; 0.4.0 is the measurement and instrumentation release. The plan and zone/server steps are in `docs/MTL-DRAFT-07.md`.
- **Algorithm 17:** SM2 with SM3 per RFC 9563, in the shared pure-Python `sm2.py` module with GM/T default distinguishing ID `1234567812345678`. Mint emits DS digest type 6 (SM3) for algorithm 17 KSKs; Assay accepts SM3 type 6 through the shared DS helper. Vectors cover SM3, RFC 9563 key/tag/DS/DNSKEY signature, ZA, digest and deterministic test nonces (78 checks); gmssl 3.2.2 and OpenSSL CLI external validation passes 30 checks.
- **Algorithm 23:** GOST R 34.10-2012 256-bit signatures with TC26 2012 parameter set A and Streebog-256 per RFC 9558, in the shared pure-Python `gost12.py` module. Mint emits DS digest type 5 for algorithm 23 KSKs; Assay checks digest types 2 and 5. Vectors cover RFC 6986, RFC 7091, RFC 9558 and deterministic test nonces (67 checks).
- **Shared DS and 0.3.24 consolidation:** `dsdigest.py` centralizes DS digest types 1/2/4/5/6 and exact-key matching for Assay, Chain-ganger and Operator-Report, using Zone-Codecs canonical escaped-name encoding. Assay accepts complete DS records with `--ds-file` alongside the digest-only argument. Operator-Report marks DS matches by exact DNSKEY identity (including same-tag keys), compares live DNSKEY sets by exact identity and evaluates explicit resolver expectations with `--expect-resolver`; consistency remains informational. Zone-Codecs, Mint, Assay, ZonedUp and Operator-Report support RFC 3597 opaque `TYPE<code> \# <len> <hex>` records including zero-length RDATA. `mldsa44.py` uses per-call temporary OpenSSL workspaces and computes a condensed proof once before compatible-ladder lookup. Comparative measurements: `docs/MTL-MEASUREMENTS.md`.
- **0.3.25 codec correctness:** three type predicates separate syntactic type names, ordinary zone RR types and type-bitmap members; query/pseudo-RR/reserved codes (OPT/TKEY/TSIG/IXFR/AXFR/MAILB/MAILA/ANY and reserved 0/65535) are rejected as zone RRs and bitmap members while private-use and unknown zone types remain supported. Known-type RFC 3597 generic wire is decoded and validated for its native structure by default (A, names, TXT, DNSSEC, NSEC/NSEC3 bitmaps, SVCB, LOC, APL, IPSECKEY, DHCID, CSYNC, DSYNC, DELEG, RESINFO, AMTRELAY, EUI and others); `rdata_wire(..., validate=False)` is the explicit codec-level mutation-testing path.
- **0.4.0 measurement and instrumentation:** `mtl_counters.py` adds optional measured counters and component timers to Mint, Assay, ZonedUp and `mldsa44.py` when `MTL_COUNTERS_OUT` is set, with no counter file and byte-identical deterministic output when unset. `tools/measure-mtl.py` now supports `--warmup`, `--repeats`, `--repeats-512`, `--seed`, shuffled variant order, measured counters and median/min/max/mean/stdev summaries. Five independent instrumented sweeps cover 1, 16, 64, 256 and 512 RRsets. A local C cSHAKE128 diagnostic matched 1,286 primitive cases and 3,104 signed-zone proof roots (32,840 cSHAKE128 calls) with zero mismatches and identical Assay JSON; at 256 RRsets Assay verification median is 1.0018 s full and 0.4880 s dedup with the C helper in place of the Python cSHAKE128 path; the v2 helper adds per-call counters/atomics, precomputed MTL prefix states (saving 5,138 of 10,294 permutations at 256 RRsets) and a 137,600-call concurrency check with zero errors. Patched BIND 9.21.30-dev `dnssec-verify` medians at 256 RRsets are 0.2016 s alg 18, 0.2484 s alg 19 full and 0.1564 s alg 19 dedup, with the dedup zone accepted as `MTLMLDSA44`. Live DNS wire observations on 2026-12-20 cover six public zones. Details: `docs/MTL-MEASUREMENTS.md` and the `evidence/alg18-19-*` directories. No live zone or server changes.
- **0.4.1 generic record correctness:** Assay now decodes generic DNSKEY, CDNSKEY, NSEC, NSEC3, NSEC3PARAM and RRSIG records from wire for semantic checks, fixing the generic DNSKEY crash and applying denial checks to generic NSEC/NSEC3/NSEC3PARAM. Zone-Codecs applies RFC 4034 section 6.2 and RFC 6840 section 5.1 canonical name folding to generic RDATA for the listed name-bearing types (NSEC next names and newer types are not folded) so native and generic presentation produce the same canonical signing input. SSHFP fingerprint types 1 and 2 require 20 and 32 octets; TLSA/SMIMEA usage, selector, matching type and SHA-256/SHA-512 lengths are checked, for native and generic input. Mint and ZonedUp decode generic SOA/ZONEMD/RRSIG semantics where required. `tests/test-generic-canonical.py` adds 111 checks. C cSHAKE128 diagnostic v2 uses per-call counters/atomics with a compile-out option, precomputed MTL prefix states (5,138 of 10,294 permutations saved at 256 RRsets; 11,282 of 22,582 at 512), 0 mismatches over 1,286 primitive + 140 prefix-matrix + 3,104 proof-root cases, and 137,600 concurrent direct calls with 0 errors. No live zone or server changes.
- **0.4.2 native/generic lossless names and ZonedUp shared codec:** Zone-Codecs adds case-preserving name resolve/encode helpers (`abs_name_preserve`, `wire_name_preserve`) used by native SVCB, HTTPS, IPSECKEY, HIP, DSYNC, AMTRELAY, DELEG/DELEGPARAM and NSEC encoders; Mint resolves those embedded names without lowercasing; RFC 4034/6840 canonical folding remains limited to the listed older name-bearing types. ZonedUp drops its private name encoder and uses Zone-Codecs `wire_name`, `canonical_owner_key` and `abs_name`, tokenizes with the shared Zone-Codecs tokenizer, and compares zone membership by canonical label keys, fixing escaped-name ZONEMD verification. Operator-Report and Chain-ganger use the shared Zone-Codecs name encoder. `tests/test-generic-canonical.py` expands to 127 checks including mixed-case native/generic equivalence for every name-bearing type, end-to-end generic/native SVCB signature verification, escaped-name ZONEMD and TLSA/SMIMEA error-class checks. TLSA/SMIMEA unknown parameter values raise `UnsupportedRdataError` separately from structural errors. Extra host testing on Onesies (OVHcloud SYD1 AMD EPYC-Milan, 2 vCPU KVM guest, Ubuntu 24.04.5, Python 3.12.3, OpenSSL 3.5.10) on toolkit 0.4.1: 17 regression suites (1,025 checks) pass; cSHAKE v2 differential, concurrency and permutation counts match R710; 512-RRset dedup verify medians 8.8777 s Python, 0.3183 s C generic and 0.2939 s C prefix-cached; evidence: `evidence/alg18-19-milan-testing-20261221/`. **Performance and selectable backend:** Assay caches canonical RDATA wire and simple names/type predicates, skips signed-ladder decode on an already authenticated tail, uses an escape-free tokenizer fast path and a 14-digit timestamp constructor with fallback, and supports `--hash-backend python|native|auto` with optional `csrc/mtlcshake.c`; local 512-RRset Assay medians with native prefix caching are 0.5391 s dedup and 0.6208 s full (baseline 0.8497/1.8888 s). `tests/test-generic-canonical.py` is 127 checks, `tests/test-mldsa44.py` 85 (including native build/differential) and `tests/test-mtl-counters.py` 25; a 0.4.2 follow-up on Onesies passed 12 offline suites (639 checks) and measured native 512-RRset verify medians 0.1965 s dedup and 0.2237 s full; evidence: `evidence/alg18-19-parse-perf-20261221/`, `evidence/alg19-native-generic-fixes-20261221/` and `evidence/alg18-19-milan-testing-20261221/v042/`. No live zone or server changes.
- **Tests:** 78 vector checks for algorithm 17, 67 for algorithm 23, 87 for algorithms 18/19 plus 87 for algorithm 19 draft 07, 39 for algorithm 8 and 35 for algorithm 13; 110 symmetric fixture scenarios (10 per algorithm for 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23); 11 mixed policy scenarios. Offline regression counts: `tests/test-assay.py` 126, `tests/test-mldsa44.py` 85, `tests/test-mtl-counters.py` 25, `tests/test-generic-canonical.py` 127, `tests/test-dsdigest.py` 13, `tests/test-chain-ganger.py` 9, `tests/test-operator-report.py` 38, `tests/test-dhcid.py` 12, `tests/test-sm2-external.py` 30 with gmssl 3.2.2, `tests/test-service-auth.py` 28 base (29 with BIND, 30 with patched ldns), `tests/test-new-records.py` 83 and `tests/test-openpgp-rfc9980.py` 6. Optional patched-BIND draft 07 cross-check: `tests/test-bind-crosscheck.py` 5 checks. Full commands and scope are in `docs/TESTING.md`.
- **Wire validation:** Mint zones are served by NSD 4.10.1 and validated by patched Unbound 1.21.0 with `MTL signature (19) - Full Signature Verification SUCCESS!` for algorithm 19, the OpenSSL `gostprov` provider for algorithm 23 and the OpenSSL default provider with SM2/SM3 for algorithm 17. All 110 algorithm fixture scenarios pass. The six-zone draft 07 server check validates a full signature and a deduplicated negative response, and rejects draft 05, trailing-octet, nonzero-Flags and truncated-signature controls; evidence: `evidence/alg19-draft07-server-strict-20261217/`. The seven-case draft 07 ldns check validates the vector and dedup fixtures and rejects draft 05, trailing-octet, nonzero-Flags and truncated signatures; evidence: `evidence/alg19-draft07-ldns-20261217/`.
- **Rollover:** 16/16 loopback lab stages, 8/8 live `.polkadot` stages with rollback/restore, 9/9 cached-Unbound recovery checks, and public `rollover19.sk8scott.love` cycle S0–S5 (5/5 stages PASS). Final public tags: K2 `22027`, Z1 `33421`; DS2 `22027`; K1 `12597` retired and retained for rollback.
- **Public zones:** 25 `sk8scott.love` test zones (10 valid, 15 failure/policy) with RFC 8976 ZONEMD SHA-384/SHA-512; `cccp19` is the corrupted-RRSIG control. Resolver matrix covers seven resolvers. Details: `docs/TEST-ZONES.md` and `evidence/alg19-resolver-matrix-20261215-refresh/`.
- **Public validation parent:** `postquantum.love` at Porkbun (algorithm 13) delegates twelve Mint-signed children covering algorithms 13, 14, 15, 16, 17, 18, 19, 23, mixed combinations and the draft 07 child `draft07` to a public lab nameserver. `quantum-pentagon.postquantum.love` is signed with algorithms 13, 17, 18, 19 and 23, publishes five DS records in the parent and carries dual SHA-384 and SHA-512 ZONEMD. Signed snapshots, DS files and the public resolver AD matrices are in `evidence/postquantum-love-20261216/` and `evidence/quantum-pentagon-20261216/`.
- **BIND algorithm 19 and live `9teen-bind` trial:** native BIND 9.21.30-dev draft 07 signing/validation is published for upstream review at GitLab.com `isc-projects/bind9!1` with branch `alg19-conformance` at `50ded4e4`; public package and scope are recorded in `docs/BIND-ALG19.md` and `evidence/alg19-bind-upstream-20261220/`. The public `9teen-bind.outbackup.love` trial zone at serial `2026122004` is Mint-signed with algorithms 13 and 19 draft 07, dual SHA-384/SHA-512 ZONEMD, SIP NAPTR/SRV discovery and a web redirect. The parent publishes DS13 only; public resolvers validate the chain through algorithm 13 while algorithm 19 signatures travel in-zone; Assay, ZonedUp, BIND `dnssec-verify` and `named-checkzone` pass. Details: `docs/TEST-ZONES.md`, `evidence/alg19-bind-live-20261220/`.
- **OpenDNSSEC/SoftHSM algorithms 18 and 19:** `patches/opendnssec-mldsa.patch` patches OpenDNSSEC 2.1.14 to generate ML-DSA-44 keys through SoftHSM `main` and sign algorithm-18 and algorithm-19 zones. Algorithm-19 signatures are full `0x01` MTL signatures with cSHAKE128 `MTLLEAF` leaves, fresh per-signature SID and randomizer, a single-leaf rung and an inner ML-DSA-44 ladder signature. Both `eighteen` and `nineteen` test zones on Queensland pass Assay with all nine RRSIGs of their algorithm; evidence and signed snapshots are in `evidence/queensland-ods-mldsa-20261216/`.
- **CDS/CDNSKEY:** public offline evidence in `evidence/cds-cdnskey-20261215/`.

## Supported records

Zone-Codecs covers **45 native record types**: 38 accepted as zone input, six DNSSEC records generated and verified by the tools, and `NXNAME` as a bitmap-only meta-type for RFC 9824 compact denial. It also preserves any valid RFC 3597 opaque `TYPE<code>` record with generic `\# <len> <hex>` RDATA, including zero-length RDATA, through Mint, Assay, ZonedUp and Operator-Report. Query/pseudo-RR and reserved codes are excluded as ordinary zone records and bitmap members; known-type generic wire is validated for its native structure, canonical name folding is applied to listed types, and SSHFP/TLSA/SMIMEA lengths are enforced. The full list and validation scope are in `docs/RECORD-COVERAGE.md`. Modern extensions are described in `docs/NEW-STANDARDS.md`.

## Repository layout

| Path | Contents |
|---|---|
| `Mint`, `Assay`, `Chain-ganger`, `ZonedUp`, `Zone-Codecs`, `Operator-Report` | Main tools. |
| `mldsa44.py`, `csrc/mtlcshake.c` | Shared ML-DSA-44 and MTL draft 05/07 verification, ladder cache, condensed expansion and optional native cSHAKE128 helper. |
| `mtl_counters.py` | Optional `MTL_COUNTERS_OUT` counters and timers used by Mint, Assay, ZonedUp and mldsa44.py. |
| `dsdigest.py` | Shared DS digest types 1/2/4/5/6 and exact DNSKEY/DS matching helper. |
| `sm2.py` | Shared pure-Python SM3 and SM2 module (algorithm 17). |
| `gost12.py` | Shared pure-Python GOST R 34.11-2012 and GOST R 34.10-2012 module. |
| `root-anchors.txt` | Root trust anchors for Chain-ganger. |
| `fixtures/` | Vectors, algorithm failure fixtures, policy fixtures, compact-denial fixtures, RFC 9980 OpenPGP key, showme profile and rollover stages. |
| `tools/` | Generators, validators, showme helpers, resolver matrix, rollover controllers and test key modules. |
| `tests/` | Offline regression, differential, operational and live checks. |
| `docs/` | Tool reference, workflows, algorithms, records, standards, testing, zones, rollover, ZONEMD, patches, measurements and instrumentation. |
| `patches/` | Verisign MTL, ldns, NSD and Unbound fork patches and the algorithm-17 and algorithm-23 Unbound patches for the lab stack; `patches/draft07/` holds the separate draft 07 copies. |
| `evidence/` | Archived captures, signed zones, queries, logs, reports and SHA-256 manifests. |
| `LICENSE`, `LICENSES/` | BSD 3-Clause licence plus upstream notices. |

## Documentation

- `docs/TOOLS.md`: command reference for the six tools and helpers.
- `docs/WORKFLOWS.md`: signing, verification, fixtures, rollover, CDS/CDNSKEY, compact denial, operator reports and measurement/counter recipes.
- `docs/ALGORITHMS.md`: algorithm formats, vectors and limits.
- `docs/RELEASING.md`: version, tag and GitHub Release convention and checklist.
- `docs/MTL-DRAFT-07.md`: draft 07 migration plan, release steps and zone/server rules.
- `docs/RECORD-COVERAGE.md`: record types, wire details and validation scope.
- `docs/NEW-STANDARDS.md`: RFC 9824, CSYNC/DSYNC, DELEG/DELEGPARAM and RFC 9980.
- `docs/TESTING.md`: test suites, CI and evidence layout.
- `docs/TEST-ZONES.md`: public `sk8scott.love` zones, application endpoints and resolver classes.
- `docs/ROLLOVER.md`: rollover scenarios, cache behaviour and retired public zone.
- `docs/ZONEMD.md`: RFC 8976 support and commands.
- `docs/PATCHES.md`: MTL, ldns, NSD, Unbound and algorithm-17/23 patch details and verification notes.
- `docs/BIND-ALG19.md`: BIND algorithm-19 draft 07 implementation, upstream MR/package, limits and cross-implementation evidence.
- `docs/MTL-MEASUREMENTS.md`: algorithm 18/19 signing, verification, size, memory, measured counters, repeated sweeps, cSHAKE128 diagnostic, BIND verification and live wire measurements, with the theoretical payload model.
- `BUILD.md`: build and validation instructions, including offline vectors, ML-DSA-44/MTL, Assay, Chain-ganger, Operator-Report, DHCID, MTL counters, service-auth, new-records, RFC 9980, SM2 external, differential and optional BIND cross-check commands.
- `docs/README.md`: documentation index.
- `evidence/README.md`: evidence directory index.
- `CLAIMS.md`: capabilities and explicit non-claims.

## Limits

- Algorithms 18 and 19 are Internet-Draft code points; algorithm 19 follows `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` by default, with draft 07 `--mtl-draft 07` framing in Mint, Assay and Chain-ganger. Draft 05 vectors and evidence remain frozen; draft 07 is served by `draft07.postquantum.love`, `nineteen.postquantum.love` and `9teen-bind.outbackup.love`; see `docs/MTL-DRAFT-07.md`.
- Algorithm 17 is RFC 9563. RFC 9563 does not state the SM2 distinguishing ID; the tools use the GM/T default ID `1234567812345678` that verifies the RFC example. OpenSSL CLI SM2 operations must set the same `distid` option. The optional Unbound algorithm-17 patch requires an OpenSSL build with SM2 and SM3 enabled.
- Algorithm 23 is RFC 9558 (Informational). The IETF has not assessed the cryptographic algorithm's suitability; the IANA registry fields are MAY. Algorithm 23 uses the RFC 9558 profile only.
- Algorithm 7 signing is for test fixtures only.
- Mint is a lab signer without HSM or production hardening; the patched Verisign forks are proof-of-concept code for public lab zones.
- The optional Unbound algorithm-23 patch requires the OpenSSL `gostprov` provider module. It loads `default` and `gostprov` programmatically in a dedicated `OSSL_LIB_CTX`; `OPENSSL_CONF` is not required. Mint and Assay do not require the OpenSSL provider.
- Assay checks DNS and DNSSEC correctness offline. Certificate matching, SSH key matching and OpenPGP packet checks are separate application-layer checks.
- No third-party audit or priority claim is made.
- Evidence directories use normalized placeholders for lab host paths and credentials; portable commands live in the repository root, `tools/` and `tests/`.
- RFC 3597 opaque records are preserved and signed as wire bytes; unknown types have no native RDATA semantic validator or NSEC bitmap name mapping beyond `TYPE<code>`.
- Algorithm 18/19 measurements include local toolkit single and repeated runs, measured counters, the optional native cSHAKE128 helper (`csrc/mtlcshake.c`; Python remains the default path), offline patched BIND `dnssec-verify` timings on Love and live DNS wire observations; they are not resolver throughput benchmarks. The compiled shared library is platform-specific and is not archived; build it from source with a C11 compiler.
- `DELEG` and `DELEGPARAM` use temporary IANA code points from `draft-ietf-deleg-12` and are experimental.
- RFC 9824 compact denial covers signed fixtures and the dynamic NSEC responder in `tools/compact-auth-server.py`; the EDNS Compact Answers OK flag is not implemented.
- The RFC 9980 checker validates OpenPGP key packet structure and DNSSEC; OpenPGP self-signature verification remains application-layer.
