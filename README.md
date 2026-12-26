# DNSSEC toolkit 0.4.14

Independent DNSSEC signing, offline verification, chain verification, ZONEMD verification and record codecs for classical, post-quantum, SM2 and GOST algorithms.

Seven Python tools form the core toolkit: **Mint**, **Assay**, **Chain-ganger**, **ZonedUp**, **Zone-Codecs**, **Operator-Report** and **GoJoe**. Mint, Assay, Chain-ganger and ZonedUp use Python with OpenSSL for RSA, ECDSA, EdDSA and ML-DSA-44; algorithm 17 uses the pure-Python `sm2.py` module and algorithm 23 uses the pure-Python `gost12.py` module. The core Python tools contain no Verisign MTL, ldns, NSD or Unbound code.

Current release: `v0.4.14` (`VERSION` `0.4.14`). Each version has a Git tag and a GitHub Release; see `docs/RELEASING.md`. Version 0.4.14 adds end-to-end reduced-response validation evidence (`evidence/reduced-response-e2e-20261226/`): patched Unbound 1.26.4 validates the selective proxy's reduced UDP `zone-zealot.net` response (`ad`, RRSIG 13 only) and its `algorithm-apostle.com` response after UDP TC/TCP retry (`ad`, MTL signature 19); stock Unbound 1.21.0 validates the reduced response; `docs/PQ-TRANSITION.md` records the measured result and the dnsdist HTTP/2 requirement for DoH. Version 0.4.13 fixes the selective-RRSIG proxy for real authoritative responses: compressed owner and RDATA names (NS, SOA, MX, SRV, NAPTR, RRSIG signer, NSEC, SVCB/HTTPS) are expanded on unpack and re-emitted without compression pointers; TC is set for any response that exceeds the client-advertised payload whether or not RRSIGs were omitted; real-zone capture added (`evidence/selective-rrsig-20261226/real-zone-capture.txt`); tests 20 checks. Version 0.4.12 adds Operator-Report EDE decoding and the UDP/TCP stream-transport probe, the selective-RRSIG omission experiment (`tools/selective-rrsig-proxy.py`, `docs/SELECTIVE-RRSIG.md`), the post-quantum transition position (`docs/PQ-TRANSITION.md`) and encrypted stream-transport evidence (`evidence/stream-transport-20261226/`); no live zone, resolver or key changed. Version 0.4.11 makes `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07` framing the default for algorithm 19 in Mint, Assay, Chain-ganger, Operator-Report and `mldsa44.py`; `--mtl-draft 05` keeps draft 05 framing selectable for the frozen vectors and fixtures. Version 0.4.10 published the Ladder Longing Phase 11–13 results and review in `experiments/ladder-longing/PHASE-11-13.md` with derived publication tables in `experiments/ladder-longing/data/phase12-13/`; toolkit behavior and defaults were unchanged from 0.4.9. Version 0.4.9 adds GoJoe `signing`, `validation` and `cds` policy profiles, NSEC3, ZONEMD and DNSKEY gates, Mint locks for RFC 9905/9276 retired output parameters, and the private algorithm 253/254 findings document. Version 0.4.8 consolidated the Ladder Longing draft-07 research overlay, fixtures, regression harness and offline CI checks; the A5 r2 MTL research core and operation-owned verifier paths; the explicit `--no-rss` measurement fallback; Phase 11 Mint planning and opt-in native packed rung construction; Phase 13 trustworthy reference controls and decimal-escape tokenizer fast path; and the shared-main Assay callable integration with scoped Operation lifecycle. Release history is in `docs/RELEASES.md`.

No production keys, credentials or customer data are in this repository. Test keys and seeds in `fixtures/` and `tools/test_*_keys.py` are public test material.

## Tools

| Tool | Entry point | Role |
|---|---|---|
| **Mint** | `Mint` | Sign zones for algorithms 5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23 with KSK/ZSK or CSK, mixed algorithms, NSEC or NSEC3, DS/CDS/CDNSKEY, ZONEMD, rollover key states and injected faults. |
| **Assay** | `Assay` | Verify signatures for algorithms 5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23; expected DS authentication from a digest or complete DS file (`--ds-file`) using shared DS digest types 1/2/4/5/6 and exact DNSKEY identity; canonical input, DNSKEY and RRSIG fields, RFC 3597 opaque records, NSEC/NSEC3 denial chains and RFC 9824 compact-denial fixtures. Profiles: `crypto`, `complete` and `authenticated`. Draft 07 pre-authenticates full ladders, retains every authenticated ladder per SID/key and accepts condensed RRSIGs in any file order. |
| **Chain-ganger** | `Chain-ganger` | Walk live DNS from root trust anchors through parent zones to a child zone, bind DS records to exact DNSKEY identity and verify the child with Assay. |
| **ZonedUp** | `ZonedUp` | Recompute RFC 8976 SIMPLE SHA-384 and SHA-512 ZONEMD digests, including RFC 3597 opaque records, and validate apex ZONEMD records. |
| **Zone-Codecs** | `Zone-Codecs` | Canonical DNS wire codec for 45 native record types plus RFC 3597 opaque `TYPE<code>` records, shared by the tools and tests. |
| **Operator-Report** | `Operator-Report` | Read-only operator diagnostic report: parent DS to exact DNSKEY identity matching, DNSKEY inventory, Assay validity, signature expiry, NS/SOA consistency, ZONEMD, record inventory with served-by counts across every delegated nameserver, TLSA/SMIMEA/SSHFP owner checks, resolver expectations and observations; JSON and Markdown. |
| **GoJoe** | `GoJoe` | Draft-jabley-regext-allowable-dnssec-parameters-03 and modern DNSSEC policy helper: computes IANA-derived `epp`, `signing`, `validation` and `cds` profiles, checks algorithm and DS digest values, validates RFC 4034 Appendix A private-algorithm prefixes for 253/254, checks NSEC3, ZONEMD and DNSKEY parameters, and derives profile-gated DS records. |

All seven entry points run directly (`./Mint --help`) or through Python (`python3 Mint --help`). `mldsa44.py` holds the shared ML-DSA-44 and algorithm-19 MTL implementation; `dsdigest.py` holds shared DS digest and exact-key helpers; `sm2.py` and `gost12.py` hold the shared pure-Python modules for algorithms 17 and 23.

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

With an expected DS digest or DS file, `Assay` selects the `authenticated` profile. An explicit `--profile crypto` or `--profile complete` with a DS is rejected with exit status 2; a DS that matches no served KSK, or matches a KSK that did not sign the DNSKEY RRset, exits 1. Without a DS, `complete` is the default.

Sign and verify a mixed-algorithm zone:

```sh
python3 Mint example.zone \
  --alg-key 13:p256.pem --alg-key 18:ksk18.pem:zsk18.pem \
  --alg-key 19:ksk19.pem:zsk19.pem \
  --nsec3 --out example.signed --ds-out example.ds
python3 Assay example.signed --require-algorithms 13,18,19
```

Verify a live parent chain and generate a one-zone operator report:

```sh
python3 Chain-ganger child.signed --json
python3 Operator-Report example.love --zone-file example.signed \
  --out-json report.json --out-md report.md
```

`Chain-ganger` reads `root-anchors.txt` at the repository root by default. See `docs/WORKFLOWS.md` for recipes and `docs/TOOLS.md` for every option.

**algorithm-apostle.com and zone-zealot.net — the world's only algorithm 19 roots — run live on this patch.** Both are Verisign root DS experiment zones signed with Mint on 2026-12-22 (alg 18+19 draft 07). `algorithm-apostle.com` carries algorithms 18 and 19 in its apex DNSKEY and RRSIG sets; `zone-zealot.net` carries 13, 18 and 19. Both answer `ad` through the patched Unbound validator and from 1.1.1.1:

```sh
dig +tcp @148.113.58.240 -p 5357 algorithm-apostle.com SOA +dnssec    # ad
dig +tcp @148.113.58.240 -p 5357 zone-zealot.net SOA +dnssec          # ad (13, 18 and 19 RRSIGs)
dig +dnssec zone-zealot.net A @1.1.1.1                                 # algorithm 19 RRSIGs on the wire
```

**Algorithm 19 validation, running live since 2026-12-21.** The public algorithm-19 zones are signed by Mint and validated live by the patched Unbound draft-07 validator from [PR #1590](https://github.com/NLnetLabs/unbound/pull/1590) (offered as a draft under the NLnet Labs LLM policy), on a public resolver at TCP port 5357. Anyone can check today:

```sh
dig +dnssec draft07.postquantum.love @1.1.1.1          # algorithm 19 RRSIGs on the wire
dig +tcp @148.113.58.240 -p 5357 draft07.postquantum.love A +dnssec      # ad
dig +tcp @148.113.58.240 -p 5357 nineteen.postquantum.love A +dnssec     # ad
```

With humble respect we offer this work. The validator binary running the live deployment was rebuilt on NLnetLabs/unbound `e1a99ed4` with the authors' documentation footprint and passes their `make test` suite; build, deploy and hard-test records are in [`evidence/unbound-rebuild-20261225/`](evidence/unbound-rebuild-20261225/README.md).

## Public test zones and live proof

The public estate comprises 40 delegated zones (25 under `sk8scott.love`, 12 under `postquantum.love`, `9teen-bind.outbackup.love`, and the algorithm 19 roots `algorithm-apostle.com` and `zone-zealot.net`) plus the compact-denial child `nxname.thirteen.sk8scott.love`. Mint signs the 12 `postquantum.love` children, the 19 static `sk8scott.love` fixtures and `9teen-bind.outbackup.love`; the six `sk8scott.love` baseline suite zones were signed with `ldns-signzone` from RFC 3597 generic inputs (`evidence/showme-existing-suite-20261216/`); the `sk8scott.love` and `postquantum.love` parents are signed by Porkbun with algorithm 13. The estate is served by public authoritative servers and exercised through Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, Assay, ZonedUp, Chain-ganger, Operator-Report and optional patched-stack consumers. Details: `docs/TEST-ZONES.md` and `evidence/README.md`.

- **Algorithm 19 roots:** `algorithm-apostle.com` and `zone-zealot.net` — Verisign root DS experiment zones signed by Mint on 2026-12-22 (alg 18+19 draft 07). `algorithm-apostle.com` signs algorithms 18 and 19; `zone-zealot.net` signs 13, 18 and 19. Both answer `ad` through the patched Unbound validator and from 1.1.1.1.
- **`sk8scott.love` family:** 25 public test zones (10 valid, 15 failure or policy), each publishing RFC 8976 ZONEMD SHA-384 and SHA-512. Six baseline zones (`thirteen`, `quanta-classic`, `quantum-jewels`, `nineteen`, `eighteen`, `3teen-9teen`) carry the showme record suite and application profile; four feature zones cover NSEC3 and wildcards; 15 failure and policy zones cover wrong DS, corrupted DNSKEY or answer RRSIGs, expired and future signatures, and downgrade/upgrade controls. `cccp19` is the corrupted-RRSIG control. `rollover19.sk8scott.love` was retired on 2026-12-16. Evidence: `evidence/showme-existing-suite-20261216/`, `evidence/alg19-public-fixtures-zonemd-20261215/`, `evidence/alg19-zonemd-20261215/`, `evidence/alg19-rollover19-cycle-20261215/`.
- **`postquantum.love` validation parent:** Porkbun-signed algorithm-13 parent delegates 12 Mint-signed children to `ns.postquantum.love.` and `ns-global.kjsl.com.`: `thirteen` (13), `fourteen` (14), `fifteen` (15), `sixteen` (16), `eighteen` (18), `nineteen` (19 draft 07), `draft07` (19 draft 07), `3teen-8teen` (13+18), `3teen-9teen` (13+19), `8teen-9teen` (18+19), `quanta-classic` (13+18+19) and `quantum-pentagon` (13+17+18+19+23). `quantum-pentagon` publishes five live parent DS records (SHA-256 type 2) and dual SHA-384/SHA-512 ZONEMD. Signed snapshots, DS files and resolver AD matrices: `evidence/postquantum-love-20261216/`, `evidence/quantum-pentagon-20261216/`, `evidence/alg19-draft07-zone-20261217/`, `evidence/alg19-draft07-cutover-20261217/`.
- **`9teen-bind.outbackup.love` public BIND trial:** Mint-signed algorithms 13 and 19 draft 07 at serial `2026122004`; patched BIND 9.21.30-dev primary `eminem.outbackup.love` with NS-Global secondary `ns-global.kjsl.com`; multi-leaf node sets, 35 algorithm-13 and 35 algorithm-19 RRSIGs, dual SHA-384/SHA-512 ZONEMD, SIP NAPTR/SRV discovery and an HTTP 308 redirect. The parent publishes DS13 only; Cloudflare, Google and Quad9 validate through algorithm 13 while algorithm 19 signatures travel in-zone. Assay with DS13 or DS19, ZonedUp, BIND `dnssec-verify` and `named-checkzone` pass. Evidence: `evidence/alg19-bind-live-20261220/`.
- **Live applications and compact denial:** 122 application checks across the six baseline zones cover app HTTPS/TLSA SPKI, apex MX and SMTP STARTTLS/TLS TLSA, SSHFP host keys, SMIMEA and OPENPGPKEY; archived checks include GnuPG DANE retrieval and OpenSSH `VerifyHostKeyDNS`. `nxname.thirteen.sk8scott.love` is a delegated RFC 9824 compact-denial child (13 checks); observed 2026-12-21, Cloudflare and Quad9 return AD for compact NODATA and Google returns SERVFAIL (the 2026-12-16 archive captured Cloudflare AD and Google/Quad9 SERVFAIL). Evidence: `evidence/showme-applications-20261216/`.
- **Resolver and live wire evidence:** archived 2026-12-15 25-zone resolver matrix across the lab authoritative server, patched Unbound 1.21.0 with `harden-algo-downgrade`, Cloudflare, Google, Quad9, stock BIND 9.21.28 and stock Unbound 1.21.0 (`evidence/alg19-resolver-matrix-20261215-refresh/`). The 2026-12-20 live wire capture covers six public zones with serials, wire sizes, RRSIG payload bytes and resolver AD/EDE observations (`evidence/alg18-19-live-wire-20261220/`). Current patched-stack validation runs on Unbound 1.26.4 / MTL 1.3.3 (`evidence/alg19-validator-upgrade-20261221/`). Interoperability evidence also spans 110 algorithm failure scenarios, 11 mixed policy scenarios, differential checks, draft 07 ldns verification, OpenDNSSEC/SoftHSM algorithms 18/19, and the public `rollover19.sk8scott.love` S0-S5 cycle; native BIND algorithm-19 draft 07 work is at GitLab.com `isc-projects/bind9!1` (`docs/BIND-ALG19.md`).

## Draft 07 and algorithm 19 MTL

Mint, Assay and Chain-ganger implement MTL-ML-DSA-44 independently in Python (`mldsa44.py`, with an optional native cSHAKE128 helper in `csrc/mtlcshake.c`; Python remains the default reference).

- `--mtl-draft 05|07` selects the framing. Draft 07 is the tool default: it omits the type octet and starts with the condensed Flags field `0x0000`; full signatures carry an optional single signed ladder with strictly ascending, non-overlapping rungs, relative-offset rung proofs, a 2420-octet inner ML-DSA-44 signature and a 1312-octet DNSKEY key. Draft 05, with the leading `0x01` MTL-Type octet, stays selectable with `--mtl-draft 05` and is the frozen vector baseline.
- Separate draft 05 and draft 07 known-answer vectors and signed fixtures are in `fixtures/vectors/`. `Mint --mtl-dedup` emits a verifier fixture with one full signature followed by condensed signatures for a node set.
- Assay and Chain-ganger pre-authenticate full signed ladders, key caches by SID and public key, retain every authenticated exact tail, reuse exact tails, re-verify altered tails and verify condensed signatures independently of file order. `mldsa44.mtl_expand` expands condensed signatures with the authenticated ladder.
- Live draft 07 zones: `draft07.postquantum.love`, `nineteen.postquantum.love` and `9teen-bind.outbackup.love`. The plan, wire boundary and zone rules are in `docs/MTL-DRAFT-07.md`.

Transition context: `draft-jabley-dnsop-pq-dnssec-transition` splits the work into registry, authoritative and resolver workstreams plus retirement of traditional algorithms. The estate covers each: the parent publishes algorithm 19 DS records for `algorithm-apostle.com` (18, 19, SHA-256) and `zone-zealot.net` (13, 18, 19, SHA-256); the roots and draft 07 zones are dual signed; the patched validator requires draft 07 algorithm 19 and answers over stream transport after UDP TC. `draft-jabley-dnsop-selective-rrsig` (UDP RRSIG omission keeping a Validation-Mandatory algorithm from the Reference Algorithm Set) is implemented as the local experiment `tools/selective-rrsig-proxy.py` (`docs/SELECTIVE-RRSIG.md`), not deployed on public authorities; `draft-jabley-dnsop-local-signing-algorithm-policy` EDE emission is not implemented. Our authoritative servers return every RRSIG and the resolver returns TC at the 1,232-octet UDP buffer. Dual signing provides no post-quantum protection while validators accept any valid path. Details: `docs/PQ-TRANSITION.md`, `docs/POLICY-GATES.md`.

## Optional lab-stack patches

`patches/` and `patches/draft07/` hold optional consumer patches for Verisign MTL, ldns, NSD and Unbound forks, OpenDNSSEC/SoftHSM and Unbound algorithm 17/23 support. They are not required by Mint, Assay, Chain-ganger, ZonedUp, Zone-Codecs or Operator-Report. Patch targets, verification notes and limits are in `docs/PATCHES.md`.

`tests/test-draft07-server.py` is the optional draft 07 server harness: 18 checks against stock NSD with a draft 07 validator, covering full signatures, deduplicated negative responses, tampered cached-proof rejection, reused-ladder queries, evicted-full and evicted-condensed responses, unrelated-ladder retention, condensed-before-carrier responses, cached-candidate inspection, multi-signer CNAME stage pre-scan, suspended validation, cold DNSKEY validation budget and rejected malformed-input controls. Recorded evidence and commands are indexed in `docs/TESTING.md` and `docs/PATCHES.md`.

## Supported algorithms

Algorithms **5** (RSA/SHA-1, test-only signing with `--allow-legacy`), **7** (RSA/SHA-1 NSEC3, test-only signing with `--allow-legacy`), **8** (RSA/SHA-256), **10** (RSA/SHA-512), **13** (ECDSA P-256/SHA-256), **14** (ECDSA P-384/SHA-384), **15** (Ed25519), **16** (Ed448), **17** (SM2 with SM3, RFC 9563), **18** (ML-DSA-44), **19** (MTL-ML-DSA-44) and **23** (GOST R 34.10-2012 with Streebog-256, RFC 9558) are implemented. Private algorithms **253** (`PRIVATEDNS`) and **254** (`PRIVATEOID`) are supported by `GoJoe` for policy, RFC 4034 Appendix A framing and DS derivation; they have no defined private signing algorithm in this toolkit. Formats, vectors and algorithm-specific profiles are in `docs/ALGORITHMS.md`; modern policy gates are in `docs/POLICY-GATES.md` and private algorithm findings are in `docs/PRIVATE-ALGORITHMS-253-254.md`.

## Supported records

Zone-Codecs covers **45 native record types**: 38 accepted as zone input, six DNSSEC records generated and verified by the tools, and `NXNAME` as a bitmap-only meta-type for RFC 9824 compact denial. Any valid RFC 3597 opaque `TYPE<code>` record with generic `\# <len> <hex>` RDATA, including zero-length RDATA, is preserved through Mint, Assay, ZonedUp and Operator-Report. Query/pseudo-RR and reserved codes are excluded as ordinary zone records and bitmap members; known-type generic wire is validated for its native structure, canonical name folding applies to the listed types, and SSHFP/TLSA/SMIMEA lengths are enforced. Details: `docs/RECORD-COVERAGE.md` and `docs/NEW-STANDARDS.md`.

## Testing and evidence

- `docs/TESTING.md`: suite commands, check counts, fixture scope and evidence layout.
- `BUILD.md`: requirements, offline checks and optional native cSHAKE128 build.
- `evidence/README.md`: index of archived captures, signed zones, queries, logs, reports and SHA-256 manifests.
- `docs/TEST-ZONES.md`: public zone inventory, application endpoints, compact denial and resolver classes.
- `docs/MTL-MEASUREMENTS.md`: toolkit timings, signature payloads, memory, measured counters, BIND `dnssec-verify` timings and live wire observations.
- CI (`.github/workflows/ci.yml`) runs the offline vectors and regression suites. Patched-stack checks and the draft 07 server harness are optional and separate from the core Python tools.

## Limits

- Algorithms 18 and 19 are Internet-Draft code points. Algorithm 19 defaults to `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07`; `--mtl-draft 05` selects draft 05 framing. Draft 05 vectors and evidence remain frozen.
- Algorithm 17 is RFC 9563. RFC 9563 does not state the SM2 distinguishing ID; the tools use the GM/T default ID `1234567812345678` that verifies the RFC example.
- Algorithm 23 is RFC 9558 (Informational). The IETF has not assessed the cryptographic algorithm's suitability; the IANA registry fields are MAY.
- Algorithm 7 signing is for test fixtures only.
- Mint is a lab signer without HSM or production hardening. There is no independent recursive resolver or production signer, and no production-readiness, priority or third-party audit claim is made.
- Assay checks DNS and DNSSEC correctness offline. Certificate matching, SSH key matching and OpenPGP self-signature verification are separate application-layer checks. RFC 9980 packet checking covers key structure and DNSSEC only.
- RFC 3597 opaque records are preserved and signed as wire bytes; unknown types have no native RDATA semantic validator or NSEC bitmap name mapping beyond `TYPE<code>`.
- `DELEG` and `DELEGPARAM` use temporary IANA code points from `draft-ietf-deleg-12` and are experimental. RFC 9824 compact denial covers signed fixtures and the dynamic NSEC responder in `tools/compact-auth-server.py`; the EDNS Compact Answers OK flag is not implemented.
- Optional lab-stack patches are proof-of-concept consumer code for public lab zones. The optional native cSHAKE128 shared library is platform-specific; build it from source and keep Python as the reference path.
- Algorithm 18/19 measurements are local toolkit timings, measured counters and offline patched BIND `dnssec-verify` wall times, not resolver throughput benchmarks.
- Evidence directories use normalized placeholders for lab host paths and credentials; portable commands live in the repository root, `tools/` and `tests/`.

## Repository layout

| Path | Contents |
|---|---|
| `Mint`, `Assay`, `Chain-ganger`, `ZonedUp`, `Zone-Codecs`, `Operator-Report` | Core Python tools. |
| `mldsa44.py`, `csrc/mtlcshake.c` | Shared ML-DSA-44 and MTL draft 05/07 implementation, ladder cache, condensed expansion and optional native cSHAKE128 helper. |
| `mtl_counters.py` | Optional `MTL_COUNTERS_OUT` counters and timers used by Mint, Assay, ZonedUp and mldsa44.py. |
| `dsdigest.py`, `sm2.py`, `gost12.py`, `GoJoe` | Shared DS digest helpers, pure-Python SM2/SM3 (algorithm 17) and GOST (algorithm 23) modules, and the DNSSEC policy helper. |
| `root-anchors.txt` | Root trust anchors for Chain-ganger. |
| `fixtures/` | Vectors, algorithm failure fixtures, policy fixtures, compact-denial fixtures, RFC 9980 OpenPGP key, showme profile, rollover stages and IANA XML snapshots for `GoJoe`. |
| `tools/` | Generators, validators, showme helpers, resolver matrix, rollover controllers, measurement harness and test key modules. |
| `tests/` | Offline regression, differential, operational, live and optional draft 07 server checks. |
| `docs/` | Tool reference, workflows, algorithms, records, standards, testing, zones, rollover, ZONEMD, release history, patches, measurements and BIND/MTL notes. |
| `patches/` | Optional MTL, ldns, NSD, Unbound and OpenDNSSEC/SoftHSM patches; `patches/draft07/` holds separate draft 07 copies. |
| `evidence/` | Archived captures, signed zones, queries, logs, reports and SHA-256 manifests. |
| `LICENSE`, `LICENSES/` | BSD 3-Clause licence plus upstream notices. |

## Documentation

- `docs/TOOLS.md`: command reference for the seven tools and helpers.
- `docs/WORKFLOWS.md`: signing, verification, fixtures, rollover, CDS/CDNSKEY, compact denial, operator reports and measurement recipes.
- `docs/ALGORITHMS.md`: algorithm formats, vectors, profiles and limits.
- `docs/POLICY-GATES.md`: IANA-derived policy profiles, modern DNSSEC gates and consumer-software controls.
- `docs/PQ-TRANSITION.md`: position and measurements against the post-quantum DNSSEC transition, selective RRSIG, local resolver policy and allowable DS parameter drafts.
- `docs/SELECTIVE-RRSIG.md`: selective RRSIG omission rule, proxy tool and local experiment.
- `docs/PRIVATE-ALGORITHMS-253-254.md`: private-use algorithm 253/254 findings and handling.
- `docs/RELEASES.md`: release history and highlights for each version.
- `docs/RELEASING.md`: version, tag and GitHub Release convention and checklist.
- `docs/MTL-DRAFT-07.md`: draft 07 migration plan, wire boundary, release steps and zone rules.
- `docs/RECORD-COVERAGE.md`: record types, wire details and validation scope.
- `docs/NEW-STANDARDS.md`: RFC 9824, CSYNC/DSYNC, DELEG/DELEGPARAM and RFC 9980.
- `docs/TESTING.md`: test suites, CI and evidence layout.
- `docs/TEST-ZONES.md`: public `sk8scott.love` and `postquantum.love` zones, applications and resolver classes.
- `docs/ROLLOVER.md`: rollover scenarios, cache behaviour and retired public zone.
- `docs/ZONEMD.md`: RFC 8976 support and commands.
- `docs/PATCHES.md`: optional MTL, ldns, NSD, Unbound and algorithm-17/23 patch details and verification notes.
- `docs/BIND-ALG19.md`: native BIND algorithm-19 draft 07 implementation, upstream review, package, limits and cross-implementation evidence.
- `docs/MTL-MEASUREMENTS.md`: algorithm 18/19 measurements, counters, cSHAKE128 diagnostic, BIND verification and live wire observations.
- `BUILD.md`: build and validation instructions, offline commands and optional patched-stack build notes.
- `docs/README.md`: documentation index.
- `evidence/README.md`: evidence directory index.
- `CLAIMS.md`: capabilities and explicit non-claims.
