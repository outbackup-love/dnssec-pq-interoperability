# Tool reference

Run commands from the repository root. Each tool accepts `--help`.

## Mint

`Mint` signs presentation-format zones without Verisign MTL, ldns, NSD or Unbound code. It uses OpenSSL for RSA, ECDSA, EdDSA and ML-DSA-44. cSHAKE128, the algorithm-19 Merkle tree, algorithm 17 SM2/SM3 primitives (`sm2.py`) and algorithm 23 GOST primitives (`gost12.py`) are implemented in Python.

Input is a master-format zone with `$ORIGIN`, `$TTL`, `@`, relative or absolute owners and supported record types. Existing `DNSKEY`, `RRSIG` and `NSEC` lines are skipped; Mint creates keys, NSEC or NSEC3 chains, RRSIGs, DS records and optional ZONEMD. Input types are listed in `docs/RECORD-COVERAGE.md`. Output is one canonical RR per line.

| Option | Effect |
|---|---|
| `--algorithm N` | Single-algorithm mode for `5`, `7`, `8`, `10`, `13`, `14`, `15`, `16`, `17`, `18`, `19` or `23`; default `19`. Algorithms 5 and 7 require `--allow-legacy` (RFC 9905). |
| `--ksk PATH`, `--zsk PATH` | Private PEM keys for single-algorithm mode; omit `--zsk` for a single CSK. |
| `--alg-key ALG:KSK[:ZSK]` | Add an algorithm key set; repeat for mixed-algorithm zones. |
| `--extra-ksk ALG:PATH[:sign]`, `--extra-zsk ALG:PATH` | Publish rollover DNSKEYs; `:sign` makes an extra KSK sign DNSKEY. |
| `--out PATH`, `--ds-out PATH` | Signed zone and DS output files. |
| `--ds-digest N` | Emit DS records for digest type 1, 2, 4, 5 or 6; repeatable. Default uses algorithm-specific 2/5/6; the GoJoe signing profile allows 2/4/5/6. Digest type 1 requires `--allow-legacy` (RFC 9905). |
| `--allow-legacy` | Test-only override for RFC 9905-deprecated algorithm 5/7 signing, DS digest type 1, or RFC 9276 legacy NSEC3 parameters. |
| `--inception`, `--expiration`, `--now`, `--validity-days` | Signature and fault reference times; accepts `YYYYMMDDHHMMSS` or Unix time. |
| `--nsec3`, `--nsec3-iterations N`, `--nsec3-salt-hex HEX` | Emit NSEC3 and NSEC3PARAM instead of NSEC. Default output uses iterations `0` and empty salt (`-`); non-zero iterations and non-empty salt require `--allow-legacy` (RFC 9276), except algorithm 17 which rejects both under RFC 9563 Section 5. |
| `--compact-denial QNAME` | Sign an RFC 9824 compact-denial response fixture for a nonexistent name (NSEC, or NSEC3 with `--nsec3`) instead of a zone denial chain. |
| `--zonemd sha384`, `--zonemd sha512` | Emit RFC 8976 SIMPLE ZONEMD; repeat for both hashes. |
| `--mtl-draft 05/07` | Algorithm 19 MTL framing: `07` (default, no type octet; condensed signature starts with Flags `0x0000`) or `05` (leading `0x01` MTL-Type octet). |
| `--mtl-dedup` | Draft 07 only: put the signed ladder in the first RRSIG of each node set and emit later RRSIGs as condensed signatures. Rejected with draft 05. This emits a verifier fixture; draft 07 server deduplication is per response or transfer and is not a static zone format. |
| `--fault NAME[:ALG]` | Inject `expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`, `bad-a`, `bad-dnskey`, `omit-a`, `omit-dnskey`, `bad-www-a` or `omit-www-a`. |
| `--deterministic`, `--seed-hex HEX` | Deterministic test signing with fixed MTL SID/randomizers and seeded SM2/GOST test nonces. |
| `--work-dir PATH`, `--quiet` | Temporary OpenSSL workspace and output suppression. |

Single algorithm with NSEC3 and both ZONEMD hashes:

```sh
python3 Mint zonefile --algorithm 14 \
  --ksk p384-ksk.pem --zsk p384-zsk.pem \
  --nsec3 --zonemd sha384 --zonemd sha512 \
  --out zone.signed --ds-out zone.ds
```

Mixed algorithms:

```sh
python3 Mint zonefile \
  --alg-key 8:rsa.pem --alg-key 13:ecdsa.pem \
  --alg-key 18:ksk18.pem:zsk18.pem \
  --alg-key 19:ksk19.pem:zsk19.pem \
  --alg-key 17:sm2-ksk.pem:sm2-zsk.pem \
  --alg-key 23:gost-ksk.pem:gost-zsk.pem \
  --out zone.signed --ds-out zone.ds
```

RFC 9824 compact-denial response fixture:

```sh
python3 Mint zonefile --algorithm 15 --ksk ksk.pem --zsk zsk.pem \
  --compact-denial nothere.example.test. --out compact-nsec.signed
python3 Mint zonefile --algorithm 15 --ksk ksk.pem --zsk zsk.pem --nsec3 \
  --compact-denial nothere.example.test. --out compact-nsec3.signed
```

## Assay

`Assay` verifies a signed zone without a resolver.

Checks:

- Every RRSIG for algorithms 5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23.
- RSA/SHA-1/256/512, ECDSA P-256/P-384, Ed25519/Ed448, algorithm-17 SM2/SM3, ML-DSA-44, full algorithm-19 MTL and algorithm-23 GOST R 34.10-2012 signatures.
- DS authentication from an expected digest or complete DS files (`--ds-file`) using shared DS digest types 1 (SHA-1), 2 (SHA-256), 4 (SHA-384), 5 (GOST R 34.11-2012) and 6 (SM3), matching tag, algorithm, digest type and exact DNSKEY identity.
- DNSKEY protocol 3, Zone Key flag, revoked-key exclusion, 1312-octet ML-DSA-44 key length for algorithms 18/19, key tag and RDATA identity.
- RRSIG signer apex, wildcard-aware label count, covered type and validity window.
- NSEC circular owner order and type bitmaps; NSEC3PARAM, hash, iteration, salt, coverage, chain order, empty non-terminals and bitmaps, including empty bitmaps; non-apex NS delegation cuts and glue exclusion.
- RFC 9824 compact-denial mode with `--compact-denial QNAME`: NSEC bitmap `RRSIG NSEC NXNAME` and `\000.qname` successor, or NSEC3 sole `NXNAME` bitmap and hash + 1 next hash.
- Strict canonical input: one absolute-owner RR per line with TTL, class `IN`, supported type and valid RDATA. Directives, relative or omitted owners, multiline records and malformed lines fail with file and line.

```sh
python3 Assay zone.signed [expected-ds-digest] \
  [--ds-file complete-ds-file ...] \
  [--profile crypto|complete|authenticated] \
  [--require-algorithms 13,19] \
  [--require-dnskey-signers 19:65115:<sha256-of-dnskey-rdata>] \
  [--require-dnskey-signers-any 19:65115:<sha256-of-dnskey-rdata>] \
  [--compact-denial QNAME] \
  [--mtl-draft 05|07] \
  [--hash-backend python|native|auto] \
  [--at-time YYYYMMDDHHMMSS] [--json]
```

`--hash-backend` selects the algorithm 18/19 cSHAKE128 backend: `python` (default reference), `native` (loads `libmtlcshake.so` built from `csrc/mtlcshake.c`, from `MTL_CSHAKE_LIB` or next to the toolkit) or `auto` (native when loadable, else Python). `native` fails clearly when the library is missing; `auto` falls back to Python. The native helper keeps per-call stack state, C11 atomic aggregate counters with `-DMTL_DISABLE_COUNTERS`, and precomputed `MTLLEAF`/`MTLINT` prefix states; native counters are `cshake128_calls_native`, `cshake128_calls_native_prefix`, `cshake128_calls_native_generic` and `keccak_f_native_calls`.

`--mtl-draft` selects the algorithm 19 signature framing: `07` (default) expects the condensed signature first with Flags `0x0000` and no type octet; `05` expects the leading `0x01` MTL-Type octet. For draft 07, Assay pre-authenticates every full signed ladder before verifying RRSIGs in file order, keys its cache by SID and public key, retains every authenticated exact tail, reuses exact tails, re-verifies altered tails, and accepts condensed signatures that resolve against any compatible retained ladder (including before their carrier in file order). Rung proofs use offsets relative to `rung_left`, accepting unaligned perfect-binary rungs; ladder rungs must be strictly ascending, non-overlapping and unique. Assay rejects nonzero Flags, wrong SID, reversed/overlapping/duplicate rungs, rung-size/leaf mismatches, inner signature lengths other than 2420, malformed trailing octets or a condensed signature with no matching ladder. Duplicate RRs are excluded from the canonical RRset. Full and condensed-signature steps are recorded in `docs/MTL-DRAFT-07.md`.

`--ds-file` accepts one or more DS presentation files (full `owner [TTL] IN DS ...` lines or bare `tag algorithm digest-type digest` lines) and authenticates with the complete DS record: tag, algorithm, digest type, digest value and exact DNSKEY identity. Unsupported or non-matching DS records are reported and skipped when another DS record yields a valid authentication path; a file with no matching DS fails. The positional `expected-ds-digest` form remains supported for compatibility and matches any supported DS digest type against usable zone keys. Supplying either form selects `authenticated` and rejects explicit `crypto`/`complete` profiles with exit 2. `--ds-file` plus `--require-dnskey-signers` can enforce a strict all-signer policy.

`--profile crypto` requires every examined signature to verify. `--profile complete` (the default when no expected DS is supplied) adds full authoritative RRset coverage and valid NSEC/NSEC3 denial; without `--require-algorithms`, every usable DNSKEY algorithm must cover every authoritative RRset. `--profile authenticated` adds an expected DS authentication path bound to an exact DNSKEY that signed the DNSKEY RRset; a DS for key A with only key B signing DNSKEY fails this profile. Supplying an expected DS digest or DS file selects `authenticated` automatically. An explicit `--profile crypto` or `--profile complete` with an expected DS is rejected with exit status 2. A supplied DS set that matches no usable zone key, or matches no key that signed DNSKEY, fails authentication and exits 1. `--require-dnskey-signers` uses an ALL policy: every listed `ALG:TAG[:RDATA_SHA256]` identity must sign the DNSKEY RRset. `--require-dnskey-signers-any` uses an ANY policy: at least one listed identity must sign the DNSKEY RRset. `--require-algorithms` requires every listed algorithm to cover every RRset. `expected-ds-digest` matches any supported DS digest type against usable zone keys. Assay also accepts RFC 3597 opaque `TYPE<code> \# <len> <hex>` records for unknown zone types and generic RDATA for known types; unknown types require generic RDATA, query/pseudo-RR/reserved codes are rejected as zone RRs, known-type generic wire is validated for its native structure, and generic DNSKEY/CDNSKEY, NSEC, NSEC3, NSEC3PARAM and RRSIG records are decoded from wire for semantic checks.

Status lines report `PROFILE`, `CRYPTO`, `COVERAGE`, `DS`, `AUTH`, `DENIAL`, `CHAIN NOT_CHECKED`, `ZONEMD NOT_CHECKED` and final `PASS` or `FAIL`. `--json` appends:

```json
{"auth_ok": true, "coverage_ok": true, "crypto_ok": true, "denial_ok": true,
 "dnskey_signers_all_ok": true, "dnskey_signers_any_ok": true,
 "dnskey_signers_ok": true, "ds_ok": true, "ok": true, "profile": "authenticated"}
```

Exit status is 0 for pass, 1 for fail and 2 for usage errors such as an incompatible `--profile` with an expected DS. `ASSAY_WORK` sets the workspace directory.

## Chain-ganger

`Chain-ganger` walks DNS from `root-anchors.txt` or an optional root-anchor path to a local signed child zone. It discovers each delegation from the DS records present at the parent, so multi-label cuts are followed without assuming every DNS suffix is a zone. Parent and intermediate DNSKEY/DS signatures are verified for algorithms 5/7/8/10/13/14/15/16/17/18/19/23, including ML-DSA-44 and MTL. `--mtl-draft` selects algorithm 19 framing for both intermediate and child verification: `07` (default, no type octet; condensed signature starts with Flags `0x0000`) or `05` (leading `0x01` MTL-Type octet). `--hash-backend python|native|auto` selects the same cSHAKE128 backend for intermediate verification and is passed through to the child Assay call. It uses the shared `dsdigest.py` helper to bind each matching DS record to exact child DNSKEY identity, requires the Zone Key flag on the matched key (SEP is not required), skips non-matching or unsupported DS records when another DS in the parent-signed RRset matches, passes `--mtl-draft`, `--require-algorithms`, `--require-dnskey-signers-any` for DS-matched keys and `--json` to Assay, and consumes the child JSON result. A per-traversal ladder cache and per-response ladder pre-scan make draft 07 condensed signatures order-independent. `--strict-chain` requires a DS-matched key to sign the child DNSKEY RRset (ANY across matched keys).

```sh
python3 Chain-ganger child.signed --json
python3 Chain-ganger child.signed /path/to/root-anchors.txt \
  --strict-chain --at-time 20261220000000 --require-algorithms 13,19 \
  --mtl-draft 07
```

Status lines: `CHAIN`, `CRYPTO`, `COVERAGE`, `DENIAL`, `ZONEMD NOT_CHECKED`, `PASS` or `FAIL`. `--json` appends `chain_ok`, `crypto_ok`, `coverage_ok`, `denial_ok` and `ok`.

## GoJoe

`GoJoe` is the DNSSEC policy helper for `draft-jabley-regext-allowable-dnssec-parameters-03` and the modern policy gates in `docs/POLICY-GATES.md`. It computes the Section 5.2 EPP allowlists and the `signing`, `validation` and `cds` profiles from IANA XML, checks proposed values, validates RFC 4034 Appendix A private-algorithm prefixes, checks NSEC3, ZONEMD and DNSKEY parameters, and derives DS records under a selected profile.

```sh
python3 GoJoe allowlist --alg-xml fixtures/gojoe/dns-sec-alg-numbers.xml --ds-xml fixtures/gojoe/ds-rr-types.xml
python3 GoJoe profiles
python3 GoJoe check --profile epp --alg 18 --digest-type 2
python3 GoJoe check --profile signing --alg 5           # exit 1: RFC 9905 signing MUST NOT
python3 GoJoe check --profile validation --alg 5 --digest-type 1
python3 GoJoe check --profile cds --alg 13 --digest-type 4
python3 GoJoe check --alg 3 --digest-type 1             # exit 1: denied by Section 5.2
python3 GoJoe nsec3 --iterations 0 --salt - --flags 0
python3 GoJoe zonemd --scheme 1 --hash 1 --digest-length 48
python3 GoJoe dnskey --flags 257 --protocol 3 --alg 13 --pubkey-base64 <base64>
python3 GoJoe private-prefix --alg 253 --value-base64 <base64>
python3 GoJoe ds --profile signing --owner example. --flags 257 --alg 13 \
  --pubkey-base64 <base64> --digest-type 2
```

`GoJoe check` defaults to the `epp` profile. `GoJoe ds` defaults to `signing`. The `--alg-xml` and `--ds-xml` defaults are the committed IANA snapshots; pass IANA URLs to read the live registries. Each profile result includes the registry update dates.

Current EPP allowlists are algorithms `5,7,8,10,13,14,15,16,17,18,19,23,253,254` and digest types `2,4,5,6`. The `signing` profile retires algorithms 5 and 7 and digest type 1; the `validation` profile retains algorithms 5 and 7 and digest type 1 with legacy warnings; the `cds` profile admits algorithms `8,10,13,14,15,16` and digest types `2,4`. Private algorithms 253 and 254 are policy values only; `GoJoe` validates their framing and derives DS records but implements no private signing algorithm. Findings and future-use notes are in `docs/PRIVATE-ALGORITHMS-253-254.md`.

## ZonedUp

`ZonedUp` recomputes RFC 8976 SIMPLE SHA-384 (hash 1) and SHA-512 (hash 2) zone digests over canonical wire records, excluding apex ZONEMD records and their RRSIG. It checks SOA serial, scheme, hash, digest length, duplicate tuples and recomputed digests. The apex comes from the SOA owner so `$ORIGIN` changes after the apex work.

```sh
python3 ZonedUp zone.signed
python3 ZonedUp --require-all zone.signed
```

Output reports each record as `VALID` or `INVALID` with reasons, then record and valid counts. Exit status is 0 when at least one ZONEMD record is valid. `--require-all` also requires every apex ZONEMD record to be supported and valid.

## Zone-Codecs

`Zone-Codecs` is the canonical wire codec shared by Mint, Assay, ZonedUp, Chain-ganger, tools and tests. It supports 45 native types plus RFC 3597 opaque `TYPE<code>` records with generic `\# <len> <hex>` RDATA, including zero-length RDATA. Three predicates separate syntactically valid type names (`is_type_name`), ordinary zone RR types (`is_zone_rr_type`) and type-bitmap members (`is_bitmap_type`); query/pseudo-RR and reserved codes are excluded from zone records and bitmaps. Generic wire for known types is structurally validated by default via `validate_rdata_wire`; `rdata_wire(..., validate=False)` is the explicit mutation-testing path. `canonical_rdata_wire` applies RFC 4034 section 6.2 / RFC 6840 section 5.1 name folding for NS, CNAME, PTR, DNAME, SOA, MX, RP, NAPTR, SRV and RRSIG (NSEC next names and newer types are left unchanged). `abs_name_preserve` and `wire_name_preserve` resolve and encode names without changing label case for SVCB, HTTPS, IPSECKEY, HIP, DSYNC, AMTRELAY, DELEG/DELEGPARAM and NSEC; SSHFP fingerprint types 1/2 enforce 20/32 octets and TLSA/SMIMEA usage, selector, matching type and SHA-256/SHA-512 lengths are enforced. `type_name_from_token`, `type_code_from_name`, `parse_generic_rdata`, `generic_rdata_text`, `wire_name`, `wire_name_text` and `type_names_from_bitmap` are exported. Run `python3 Zone-Codecs` for the native type count. Load it from Python when the file name contains a hyphen:

```python
import importlib.machinery
import importlib.util

loader = importlib.machinery.SourceFileLoader('zone_codecs', 'Zone-Codecs')
spec = importlib.util.spec_from_loader('zone_codecs', loader)
zone_codecs = importlib.util.module_from_spec(spec)
loader.exec_module(zone_codecs)
wire = zone_codecs.rdata_wire('TLSA', ['3', '1', '1', 'AABB'])
text = zone_codecs.rdata_to_text('TLSA', ['3', '1', '1', 'AABB'])
```

The module exports `TYPE_CODES`, `META_TYPES`, `RDATA_TYPES`, `rdata_wire(type, tokens, origin=None)`, `rdata_to_text(type, tokens)`, `svcb_wire(tokens, origin=None)`, name helpers and zone tokenizer helpers. `NXNAME` is in `TYPE_CODES` and `META_TYPES`, not in `RDATA_TYPES`.

## Operator-Report

`Operator-Report` emits a read-only per-zone operator diagnostic report in JSON and Markdown. It does not write DNS records or contact registrar APIs.

```sh
python3 Operator-Report zone.example --zone-file zone.signed \
  [--inventory records.json ...] \
  [--resolver cloudflare=1.1.1.1 ...] [--resolver cloudflare=[2606:4700:4700::1111]] \
  [--parent-server 198.51.100.1] \
  [--tlsa-owner _443._tcp.zone.example] \
  [--smimea-email user@zone.example] [--smimea-owner HASH._smimecert.zone.example] \
  [--sshfp-owner host.zone.example] \
  [--query www] [--dig dig] [--work-dir ./work/report] [--no-transport-probe] \
  [--expect-resolver cloudflare=NOERROR,ad ...] \
  [--out-json report.json] [--out-md report.md] \
  [--at-time YYYYMMDDHHMMSS] [--require-algorithms 13,19] [--mtl-draft 05|07]
```

Resolver and parent-server endpoints accept `NAME=SERVER[:PORT]`, `NAME=[IPv6]:PORT`,
or a bare IPv4/IPv6 server address.

Report sections:

- Parent DS records from parent servers or resolvers, matched by key tag, algorithm, digest type and digest against the served KSKs (digest types 1, 2, 4, 5 and 6).
- DNSKEY inventory with flags, algorithm, key tag, role and DS match.
- Assay (`--profile complete`) and ZonedUp results when `--zone-file` is supplied.
- RRSIG expiry inventory from the zone file, or from the live queried RRset when no zone file is supplied.
- Delegation NS set, apex NS agreement across delegated servers, per-server SOA serials and zone-file serial comparison.
- ZONEMD tuples and validity from ZonedUp, or `not_present`.
- Record inventory: every non-RRSIG record in the zone file and/or `--inventory` JSON is queried at every delegated nameserver. Each record reports `served_by`, `missing_from`, `unanswered_by`, `served_count` and `nameserver_count`. Missing records and nameservers that do not answer are issues. `--inventory` accepts the ClouDNS/Porkbun-style records list or an object with a `records` list (`name`, `type`, `content`).
- TLSA, SMIMEA and SSHFP records from the zone file and/or explicit `--tlsa-owner`, `--smimea-owner`, `--smimea-email` and `--sshfp-owner` requests, queried at every delegated nameserver. `--smimea-email` applies RFC 8162: SHA-256 of the lowercased local-part truncated to 28 octets in hex, then `_smimecert.<domain>`. An explicit owner with no record is an issue; partial service and RDATA differences are reported with counts. DNSSEC validation for explicit live owners comes from the resolver query; target certificate or SSH host-key matching is marked `not_checked` in v0.3.
- Per-resolver status, AD, RRSIG algorithms, EDE and policy class differences for one query name. `ede_detail` carries each EDE code, EXTRA-TEXT, IANA name and source; codes are decoded against the IANA Extended DNS Error Codes registry (checked 2026-12-26). Pending individual-draft purposes "Signatures Omitted" and "DNSSEC Bogus (Local Policy)" are recognised by EXTRA-TEXT with code `null` until IANA assigns one.
- Stream-transport probe per resolver (default; `--no-transport-probe` skips): a UDP query at the 1,232-octet EDNS buffer with `+ignore` records TC, status, AD and size; a `+tcp` query records the full response. `transport` carries `udp_status`, `udp_tc`, `udp_ad`, `udp_size`, `tcp_status`, `tcp_ad`, `tcp_size`, `stream_required`; Markdown adds a Transport table.
- Explicit resolver expectations: `--expect-resolver NAME=STATUS[,ad|no-ad]` (NAME may be `all`; repeatable). Supported statuses include `NOERROR`, `SERVFAIL`, `NXDOMAIN`, `REFUSED`, `NO-RESPONSE` or `ANY`; `ad` requires the AD flag, `no-ad` requires its absence, and omitting both ignores AD. A mismatch is an issue and exits 1 while the observation remains recorded. Matching is NOT required for success; agreed failure is reported as consistent observation and fails an expectation of success. Without expectations, consistency is informational.
- Parent DS matching and DNSKEY comparison use exact DNSKEY identity (SHA-256 of DNSKEY RDATA) rather than key tag alone, so same-tag keys are reported separately. The report prints DS digest matches and `matched_key_ids` in JSON.

Limits in v0.3: root-to-child chain verification is left to Chain-ganger and is listed under `Not checked`; ZONEMD needs a complete signed zone file; target matching for TLSA/SMIMEA/SSHFP is not performed; RRSIG records are excluded from inventory comparison because Assay verifies signatures. Exit status is 0 when the summary has no issues and 1 otherwise.

## Measurement and instrumentation

`Mint`, `Assay`, `ZonedUp` and `mldsa44.py` load `mtl_counters.py` and stay
inert unless `MTL_COUNTERS_OUT` names a JSON output path. When enabled, each
process writes counters and `time.perf_counter()` timers at exit; `MTL_PROCESS_TAG`
sets the process label. Counter names cover ML-DSA sign and verify calls,
OpenSSL `pkey`/`pkeyutl` conversion and verification subprocess launches,
cSHAKE128 calls split by hashlib fast path, pure-Python Keccak path and
native prefix/generic calls, `keccak_f` calls, signature and signed-ladder
parses, ladder-cache lookups,
hits, misses and retained entries, condensed candidate ladders examined,
`mtl_preverify` and `mtl_verify` calls, and proof roots. Timers cover zone
parse, canonicalisation, ladder parse, ML-DSA verify (including `pkey`
conversion and `pkeyutl` verify subsets), `proof_root`, cSHAKE128 and
`mtl_verify`. With `MTL_COUNTERS_OUT` unset the tools write no counter file and
produce byte-identical output for deterministic fixtures.

`tools/measure-mtl.py` runs the generated `bench.mtl.test.` zone for
algorithm 18, algorithm 19 draft 07 full and algorithm 19 draft 07
`--mtl-dedup`. Options: `--counts` (default `1,16,64,256`; `512` is supported),
`--repeats` (default `1`), `--repeats-512` (default `--repeats`), `--warmup`
(default `0` unrecorded warm-up rounds), `--seed` (default `20261220`),
`--no-shuffle`, `--theoretical-counts`, `--no-rss` (explicit no-RSS fallback
for environments without GNU time), `--at-time`, `--out-json` and
`--out-md`. Recorded rounds are written as `measurements` with per-round
counters and timers; `summary` holds median, minimum, maximum, mean and
standard deviation per count and variant; the Markdown output includes the
median wall-time and counter tables and the theoretical payload model.

```sh
python3 tools/measure-mtl.py --work-dir ./work/measure \
  --counts 1,16,64,256,512 --warmup 1 --repeats 5 --repeats-512 3 \
  --seed 20261220 --out-json ./work/measure.json --out-md ./work/measure.md
```

## Helper tools

| Path | Purpose |
|---|---|
| `tools/gen-vectors.py`, `tools/verify-vectors.py` | Generate and check known-answer vectors; defaults under `fixtures/vectors/`. |
| `tools/gen-test-zones.py`, `tools/validate-fixtures.py` | Generate and validate per-algorithm failure fixtures; defaults under `fixtures/algorithms/`. |
| `tools/gen-policy-zones.py`, `tools/validate-policy-fixtures.py` | Generate and validate mixed-algorithm policy fixtures; defaults under `fixtures/policy/`. |
| `tools/gen-showme-zone.py` | Generate the 38-input-type showme zone. `--app-profile <json>` appends application records and supports `replace` by `OWNER TYPE` and per-zone `zone_lines`. |
| `tools/to-ldns-input.py` | Convert a named unsigned zone into RFC 3597 generic input for patched `ldns-signzone`; SOA, NS, CNAME and DNAME stay native. |
| `tools/to-nsd-generic.py` | Convert non-structural RRsets to RFC 3597 generic presentation for NSD 4.10.1, preserving signed wire RDATA. |
| `tools/compact-auth-server.py` | Authoritative RFC 9824 NSEC compact-denial responder with on-demand ZSK signing; explicit NXNAME queries return FORMERR. |
| `tools/selective-rrsig-proxy.py` | UDP/TCP front for an authoritative server implementing draft-jabley-dnsop-selective-rrsig: omits RRSIGs from UDP responses where at least one remaining RRSIG uses a Validation-Mandatory algorithm in the Reference Algorithm Set; TCP passes every signature; statistics JSON; optional EDE with an explicit code. |
| `tools/resolver-matrix.py` | Query the public zone list through configured resolvers (public defaults, `--resolvers-file` for lab endpoints) and write JSON and Markdown. |
| `tools/measure-mtl.py` | Measure algorithm 18/19 signing, verification, ZONEMD, signature payload sizes, unique ladders, peak RSS, warm-up and repeated round statistics and measured MTL counters; write JSON and Markdown; `--no-rss` uses an explicit no-RSS fallback. |
| `tools/make_assay_integration_wrapper.py` | Generate a thin persistent callable wrapper over the shared `Assay.main(argv=None)` verification body; preserves CLI arguments, verdicts, `run()`/`SystemExit` behavior and scoped Operation statistics. |
| `tools/dhcid.py` | Compute RFC 4701 DHCID RDATA from a DHCP client-id/DUID, read a dnsmasq IPv4/IPv6 lease file, and print base64 or JSON. |
| `tools/monitor-draft07-zone.py` | Check `draft07.postquantum.love` primary/NS-Global serial parity, algorithm-19 RRSIG lifetime, parent DS and optional draft 07 resolver AD. |
| `tools/rollover-lab/`, `tools/rollover/` | Rollover fixture generator/validator and lab/live controllers. |
| `tools/ldns-ladder-cache-test.py` | Reproduce the mtl-mode-ldns ladder-cache ordering behaviour. |
| `tools/test_ec_keys.py`, `tools/test_rsa_keys.py`, `tools/test_sm2_keys.py`, `tools/test_gost_keys.py` | Public test-only key material for vectors and fixtures. |
| `mldsa44.py`, `csrc/mtlcshake.c` | Shared ML-DSA-44 and MTL draft 05/07 verification, per-key exact-tail ladder cache, concurrent-safe OpenSSL workspaces, key-bound condensed expansion and optional native cSHAKE128 backend (`mtl_verify`, `mtl_preverify`, `mtl_expand`, `configure_hash_backend`). |
| `dsdigest.py` | Shared DS digest types 1/2/4/5/6, DS file parser and exact DNSKEY matching helper used by Assay, Chain-ganger and Operator-Report. |
| `mtl_counters.py` | Optional `MTL_COUNTERS_OUT` counter and timer collector used by Mint, Assay, ZonedUp and mldsa44.py; inert when unset. |
