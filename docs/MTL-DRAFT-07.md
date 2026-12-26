# MTL-ML-DSA draft 07 migration plan

Status: 2026-12-26 at toolkit 0.4.14. Draft 07 is the tool default for
algorithm 19; 0.4.11 is the cutover row. Draft 05 remains selectable with
`--mtl-draft 05` and is the frozen vector/evidence baseline. Draft 07 is the
live framing for `draft07.postquantum.love`, `nineteen.postquantum.love` and
`9teen-bind.outbackup.love`. Draft 07 migration rows through 0.3.25 increment the version
by 0.0.1 and keep the draft 05 vectors and evidence frozen; 0.4.0 is the
measurement and instrumentation release.

## References

- `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05`, 19 November 2026: the baseline
  implemented by the current tools, patches and live algorithm-19 zones.
- `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07`, 16 December 2026: removes the
  one-octet MTL-Type from the RRSIG signature field, makes deduplication of
  repeated signed ladders a server MAY, and adds explicit AXFR/IXFR notes.
- Algorithm number 19 and the cSHAKE128 `MTLLEAF`/`MTLINT` Merkle construction
  are unchanged between draft 05 and draft 07.

## Wire boundary

- Draft 05 signature field: `MTL-Type (0x01) || condensed signature || signed ladder`.
- Draft 07 signature field: `condensed signature`, optionally followed by
  exactly one `signed ladder`. The signature starts with the two-octet
  condensed Flags field, which MUST be `0x0000`; the signed ladder Flags MUST
  also be `0x0000`, its SID matches the condensed SID, rung_count is positive,
  rung indexes are strictly ascending, non-overlapping and unique, and the
  inner ML-DSA-44 signature is 2420 octets. Any octets after the condensed
  signature that do not form exactly one signed ladder make the RRSIG
  malformed. An algorithm-19 DNSKEY carries a 1312-octet ML-DSA-44 public key.
- Rung proofs use offsets relative to `rung_left`; a perfect-binary rung such
  as `(1,2)` is accepted in addition to power-of-two aligned rungs. A sibling
  count of 64 covers the full `(0, UINT64_MAX)` index space.
- Assay and Chain-ganger pre-authenticate full signed ladders and cache them
  per SID and public key by exact tail hash, retaining every authenticated
  ladder for a duplicate SID. Repeated full signatures reuse an exact
  authenticated tail; altered tails are re-verified and rejected. Condensed
  signatures can appear before their carrier in a zone file, resolve against
  any compatible retained ladder, and expand to exact full signatures through
  `mldsa44.mtl_expand`. The cache is scoped to one verifier invocation or
  chain traversal.
- Patched Unbound (draft 05 and draft 07) keys its ladder cache by SID,
  canonical lowercase signer name, SHA-256 DNSKEY public bytes and SHA-256
  full signed ladder, retains every authenticated tail, and returns a copy
  from lookup. Condensed verification tries every matching cached ladder; a
  matching cached candidate that fails the proof returns bogus. Full message
  ladders are pre-authenticated into a query-local list before RRset
  validation, so condensed signatures verify in any order and across global
  cache eviction. Response encoding appends the authenticated cached ladder
  to each RRSIG for normal clients and falls back to the original full RRSIG
  bytes when no ladder is available; internal SigTags are not synthesized.
  Destructive `rrsig_apply_cache_strategy` cache compaction is removed.
  Draft 05 accepts full `0x01` signatures only.
- Mint and Assay exclude duplicate RRs from the RFC 4034 canonical RRset.
  Draft 07 deterministic test seeds bind SID and randomizer derivation to the
  public key so colliding key tags cannot share a SID; draft 05 deterministic
  output stays frozen. Algorithm 19 ZONEMD is signed in a second node set with
  a distinct SID. Condensed proof roots are computed once per signature before
  compatible-ladder lookup; ML-DSA verification uses per-call temporary
  workspaces so concurrent callers can share a working directory.
- Draft 07 responses and transfers may deduplicate a shared signed ladder.
  Servers that do not deduplicate still send full signatures. A secondary
  without deduplication support must not receive a deduplicated transfer.
  Deduplication is per response or transfer; `Mint --mtl-dedup` output is a
  verifier fixture and is not a serving format. No toolkit AXFR/IXFR receiver
  implements deduplicated-transfer processing; the patched BIND draft 07
  implementation does not implement outgoing deduplication, deduplicated
  transfer processing or persistent ladder storage; see `docs/BIND-ALG19.md`.

## Release steps

Draft 07 migration rows through 0.3.25 are one small change and one 0.0.1
version increment; 0.4.0 groups the measurement and instrumentation work.
0.4.11 is the cutover row: draft 07 is the default and draft 05 stays selectable with `--mtl-draft 05`.

| Version | Change | Status |
| --- | --- | --- |
| 0.3.7 | Mint and Assay gain `--mtl-draft 05/07`; draft 07 omits the MTL-Type octet and emits/verifies full signatures starting with Flags `0x0000`; default stays 05; draft 05 fixtures stay unchanged; regression round trip added. | Done in 0.3.7 |
| 0.3.8 | Chain-ganger gains `--mtl-draft 05/07`; intermediate DNSKEY/DS and child verification use the selected full-signature framing; draft 07 chain round trip added. | Done in 0.3.8 |
| 0.3.9 | Separate draft 07 known-answer vectors and signed fixture are added; draft 05 `alg19-vectors.json` and vector zone stay frozen. | Done in 0.3.9 |
| 0.3.10 | Assay verifies draft 07 condensed signatures by reusing a verified signed ladder from an earlier RRSIG with the same SID and key; Mint `--mtl-dedup` emits the first full RRSIG and later condensed RRSIGs for a node set; missing-ladder, malformed trailing-octet and draft 05 rejection tests are added. | Done in 0.3.10 |
| 0.3.11 | Draft 07 copies of the Verisign MTL, ldns, NSD and Unbound patches and the OpenDNSSEC patch are added under `patches/draft07/`; the draft 05 patch files keep their names and behaviour. | Done in 0.3.11 |
| 0.3.12 | Isolated server step: a Mint draft 07 test zone is served without deduplication by stock NSD and validated by a draft 07 patched Unbound; the draft 05 control is rejected; resolver output, binaries and rollback are captured. No live zone changes. | Done in 0.3.12 |
| 0.3.13 | Lab zone step: `draft07.postquantum.love` is created beside the eleven draft 05 children, served by a public lab BIND server without deduplication, delegated through NS-Global and Porkbun, and checked by the draft 07 monitor, expiry, serial parity and resolver matrix; existing draft 05 zones stay live. | Done in 0.3.13 |
| 0.3.14 | Live cutover step: `nineteen.postquantum.love` re-signed to draft 07 with serial `2026121703`, same keys and DS; draft 05 snapshot and keys retained; NS-Global pass-through parity confirmed; draft 07 Unbound returns `ad`, draft 05 Unbound rejects; monitor passes and evidence is captured. | Done in 0.3.14 |
| 0.3.15 | Assay profile guard: expected DS selects `authenticated`; explicit `crypto`/`complete` with a DS exits 2; wrong DS exits 1; regression covers correct and incorrect DS. | Done in 0.3.15 |
| 0.3.16 | Draft 07 Unbound strict validation: condensed Flags `0x0000`, ladder Flags `0x0000`, ladder SID and rung fields, exact single-ladder length and 2420-byte inner signature; server check adds dedup positive and trailing-octet, nonzero-Flags and truncated-signature controls. No live zone changes. | Done in 0.3.16 |
| 0.3.17 | Operator-Report v0.1: read-only per-zone JSON and Markdown diagnostic report reusing Assay, ZonedUp and live DNS checks; DS-to-DNSKEY exact matching, expiry inventory, NS/SOA consistency, ZONEMD, TLSA/SSHFP records and resolver observations; offline regression added. | Done in 0.3.17 |
| 0.3.18 | Draft 07 ldns verification: verification path consumes the condensed Flags field without the draft 05 type octet, enforces draft 07 Flags, ladder SID, rung, single-ladder length and 2420-byte inner signature rules, and reads full and dedup signatures; `tests/test-draft07-ldns.py` checks the draft 07 vector, dedup fixtures and malformed controls. No live zone changes. | Done in 0.3.18 |
| 0.3.19 | Assay draft 07 ladder strictness: signed-ladder rung indexes must be ordered and the algorithm-19 inner signature length must be 2420 octets; regression adds nonzero ladder-Flags and reversed rung-index rejection. No live zone changes. | Done in 0.3.19 |
| 0.3.20 | Release documentation: adds `docs/RELEASING.md`, documents the version, tag and GitHub Release convention, and aligns the GitHub Release objects for tags `v0.3.3` through `v0.3.19`. No tool code or live zone changes. | Done in 0.3.20 |
| 0.3.21 | Operator-Report v0.2: full non-RRSIG record inventory from zone file or `--inventory` JSON against every delegated nameserver with served-by/missing-from/unanswered counts; all-nameserver TLSA/SSHFP owner queries that fail missing explicit owners; retry on silent queries; regression suite extended to 21 checks. No live zone or server changes. | Done in 0.3.21 |
| 0.3.22 | Operator-Report v0.3: SMIMEA service-auth checks with RFC 8162 email owner hash, TLSA/SMIMEA/SSHFP all-nameserver checks, IPv6 resolver endpoint parsing; `tools/dhcid.py` RFC 4701 helper and `tests/test-dhcid.py` RFC examples plus dual-stack lease values; Operator-Report regression extended to 27 checks. No live zone or server changes. | Done in 0.3.22 |
| 0.3.23 | Draft 07 BIND-parity hardening: relative rung proof offsets (unaligned perfect-binary rungs), strict ascending non-overlapping ladder rungs, per-SID/key exact-tail cache retaining every authenticated ladder, key-bound condensed expansion, order-independent Assay/Chain-ganger verification, duplicate-RR canonicalization, 1312-byte ML-DSA-44 DNSKEY check, draft 07 deterministic SID key binding, ZONEMD node-set summary metadata, any-DS-signer binding and multi-DS skip of nonmatching records. Adds `tests/test-mldsa44.py`, optional `tests/test-bind-crosscheck.py`, BIND algorithm-19 docs/evidence, and the Mint-signed `9teen-bind.outbackup.love` trial record (serial `2026122004`, ZONEMD, SIP discovery, web redirect). No toolkit live zone cutover or server redeploy in this release. | Done in 0.3.23 |
| 0.3.24 | Review follow-through: condensed proof computed once per signature; concurrent-safe per-call ML-DSA OpenSSL workspaces; shared `dsdigest.py` DS digest types 1/2/4/5/6 and exact-key matching; Assay `--ds-file` complete DS authentication; Operator-Report exact key identity and `--expect-resolver` explicit assessments; RFC 3597 opaque `TYPE<code>` records in Zone-Codecs, Mint, Assay, ZonedUp and Operator-Report; algorithm 18/19 local measurements and theoretical payload model; BIND trial-zone wording narrowed. No live zone or server changes. | Done in 0.3.24 |
| 0.3.25 | Codec correctness review: split `is_type_name`, `is_zone_rr_type` and `is_bitmap_type`; reject query/pseudo-RR and reserved codes (OPT/TKEY/TSIG/IXFR/AXFR/MAILB/MAILA/ANY, 0/65535) as zone records and bitmap members while preserving unknown/private-use zone types; validate known-type RFC 3597 generic wire against native wire structure with explicit `validate=False` mutation-only escape; make `dsdigest.py` use Zone-Codecs canonical escaped-name encoding; broaden tests. No live zone or server changes. | Done in 0.3.25 |
| 0.4.0 | Measurement and instrumentation release: optional `mtl_counters.py` counters and timers in Mint, Assay, ZonedUp and `mldsa44.py`; `tools/measure-mtl.py` warm-up, repeated shuffled rounds, 512-RRset runs, measured counters and summary statistics; five independent sweeps combined; cSHAKE128 C-helper diagnostic proof; native patched BIND `dnssec-verify` benchmark; live DNS wire observations; documentation and evidence tidy-up. No live zone or server changes. | Done in 0.4.0 |
| 0.4.1 | Review corrective actions: generic DNSKEY/CDNSKEY/NSEC/NSEC3/NSEC3PARAM/RRSIG decoded from wire in Assay; generic SOA/ZONEMD/RRSIG decoded where needed in Mint and ZonedUp; RFC 4034/6840 canonical name folding for generic RDATA with NSEC/newer types excluded; SSHFP fingerprint length and TLSA/SMIMEA usage/selector/matching/length checks in native and generic paths; thread-safe prefix-cached C cSHAKE128 diagnostic v2; 111-check generic-record regression suite. No live zone or server changes. | Done in 0.4.1 |
| 0.4.2 | Second review corrective actions: case-preserving native/generic encoding for SVCB/HTTPS/IPSECKEY/HIP/DSYNC/AMTRELAY/DELEG/NSEC and Mint parser resolution; ZonedUp uses shared Zone-Codecs tokenizer/name encoder/label-aware zone membership fixing escaped-name ZONEMD; shared name encoder in Chain-ganger and Operator-Report; TLSA/SMIMEA unsupported parameter subclass; 127-check mixed-case/escaped-name and error-class regression suite. Performance: Assay RDATA/name/type caches and one-pass canonicalisation, ladder decode skipped on cached tail, regex tokenizer fast path and timestamp constructor fast path; optional native prefix-cached cSHAKE128 backend with `--hash-backend python|native|auto` and `csrc/mtlcshake.c`; 512-RRset dedup/full Assay medians 0.5391/0.6208 s with native backend (0.8497/1.8888 s baseline). No live zone or server changes. | Done in 0.4.2 |
| 0.4.3 | Patched-stack validator audit: MTL auth-path/ladder flags, 64-sibling bound, rung width/containment/order and exact inner/tail length validation with relative-offset proofs; draft 05 and draft 07 Unbound strict framing, key/signer/tail-bound ladder cache retaining every authenticated tail, all-candidate condensed verification and cached-candidate proof failure bogus, extended-response bounds/frees and bounded ladder restarts; regenerated unit vectors, 9-check draft 07 server run and 88-check draft 05 operational run. No live zone or server changes. | Done in 0.4.3 |
| 0.4.4 | Base upgrade and audit integration on MTL `50ad053` (`MTLLIB_1_3_3`) and `mtl-mode-unbound` `c2ba247` (Unbound 1.26.3; NLnetLabs `master` `590098ff` is 1.26.4-dev and four commits ahead of fork main): MTL gains in-tree cSHAKE128/256, four lazy atomic prefix states, cSHAKE/keccak/prefix counters and `-DMTL_DISABLE_COUNTERS`; Unbound adds query-local ladder pre-authentication, cache-eviction independence, condensed-before-carrier verification, downstream cached-ladder append with full-signature fallback, no synthesized internal SigTags, removal of destructive cache compaction, SID-filtered bounded message pre-scan and detailed `mtl.*` counters. MTL `mtltest` passes 95 checks, draft 07 Unbound `unittest` 1,306,847 checks, draft 05 Unbound `unittest` 1,306,492 checks, upstream `make test` passes on both, draft 07 server check passes 12 checks including repeated-query reuse (10 full checks, 1 inner, 9 cache hits) and condensed-before-carrier `deduprev`, and the draft 05 operational suite passes 88 checks. No live zone or server changes. | Done in 0.4.4 |
| 0.4.5 | Repository presentation and public-zone release: README leads with the independent Mint, Assay, Chain-ganger, ZonedUp, Zone-Codecs and Operator-Report toolkit and the live public zone estate (25 `sk8scott.love` zones, 12 `postquantum.love` children, `9teen-bind.outbackup.love`, application endpoints and compact denial), moves optional lab-stack patches to a short section, records version history in `docs/RELEASES.md`, and adds six checks to `tests/test-draft07-server.py` (18 total: evicted-condensed, unrelated-ladder retention, cached-candidate inspection, multi-signer CNAME stage pre-scan, validation suspension and cold DNSKEY restricted budget). No live zone, resolver or server changes. | Done in 0.4.5 |
| 0.4.6 | Public-zone documentation corrections: exact signer provenance, NS-Global secondary and primary details for `postquantum.love` and `9teen-bind.outbackup.love`, compact-denial observation date versus archived capture, postquantum snapshot/live serial mapping, resolver-matrix snapshot caveats, and current evidence/doc pointers. No code, tool, patch, fixture or live zone changes. | Done in 0.4.6 |
| 0.4.7 | Algorithm 5 test-only RSA/SHA-1 support, `GoJoe` draft-jabley policy helper, RFC 4034 Appendix A private-algorithm 253/254 framing and `Mint --ds-digest` for types 1/2/4/5/6; algorithm 5 vectors and documentation updates. | Done in 0.4.7 |
| 0.4.8 | Ladder Longing research overlay/fixtures/regression harness, A5 r2 MTL research core and operation-owned verifier paths, explicit `--no-rss` fallback, Phase 11 Mint planning/native packed rung construction, Phase 13 reference controls and decimal-escape tokenizer, and shared-main Assay callable integration. Defaults remain draft 05, ordinary engine, Python cSHAKE, subprocess ML-DSA-44 and standard CLI; no live zone, resolver or server changes. | Done in 0.4.8 |
| 0.4.9 | Modern DNSSEC policy gates: GoJoe IANA-derived `epp`, `signing`, `validation` and `cds` profiles, NSEC3/ZONEMD/DNSKEY checks, PRIVATEOID parser fixes, Mint legacy locks for RFC 9905/9276 parameters, private algorithm 253/254 findings document and 153-check GoJoe regression. No live zone, resolver or server changes. | Done in 0.4.9 |
| 0.4.10 | Ladder Longing Phase 11–13 research presentation: review, corrected Phase 12/13 run results, derived publication tables and offline data check. No toolkit runtime, default, fixture or live change. | Done in 0.4.10 |
| 0.4.11 | Cutover: Mint, Assay, Chain-ganger, Operator-Report and `mldsa44.py` default to draft 07 framing; `--mtl-draft 05` keeps draft 05 framing selectable for the frozen vectors and fixtures; tests and CI pass explicit `--mtl-draft 05` when verifying frozen draft 05 assets. No live zone, resolver or server changes. | Done in 0.4.11 |
| 0.4.12 | Operator-Report EDE decoding and UDP/TCP stream-transport probe; selective-RRSIG omission experiment (`tools/selective-rrsig-proxy.py`, tests, evidence); PQ transition position (`docs/PQ-TRANSITION.md`); DoT and DoH on the public validator; no draft 07 default change. | Done in 0.4.12 |
| 0.4.13 | Selective-RRSIG proxy fixes: compressed RDATA name expansion on rebuild; TC for oversized responses with or without omission; real-zone capture and 20-check tests. | Done in 0.4.13 |
| 0.4.14 | End-to-end reduced-response validation evidence (`evidence/reduced-response-e2e-20261226/`): patched Unbound 1.26.4 and stock Unbound 1.21.0 results; DoH HTTP/2 wording in `docs/PQ-TRANSITION.md`. | Done in 0.4.14 |

## Zone and server rules for the steps

- Keep draft 05 labels, vectors, signed snapshots and resolver captures.
- Keep AXFR and IXFR non-deduplicated while any secondary, including
  NS-Global, does not implement draft 07 ladder reuse.
- A draft 07 zone uses its own evidence capture and version label.
- Do not change live zones before the isolated server step passes.
- `9teen-bind.outbackup.love` is the public BIND draft 07 trial zone. Its
  parent publishes DS13 only; algorithm 19 signatures travel in-zone. Keep
  draft 07 zones non-deduplicated while public secondaries lack ladder reuse.
  BIND upstream scope, residual limits and evidence are in
  `docs/BIND-ALG19.md`.
