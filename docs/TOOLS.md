# Tool reference

## Mint — independent DNSSEC signer

`mint/sign-mtl19.py` signs presentation-format zones without Verisign MTL, ldns, NSD or Unbound code. It uses OpenSSL for RSA, ECDSA, EdDSA and ML-DSA-44; cSHAKE128 and the algorithm-19 Merkle tree are implemented in Python.

### Input

A simple master-format zone with `$ORIGIN`, `$TTL`, `@`, relative or absolute owners and supported record types. Existing `DNSKEY`, `RRSIG` and `NSEC` lines are skipped; the signer creates new keys, NSEC or NSEC3 chains, RRSIGs, DS records and optional ZONEMD.

Supported input types: `A`, `AAAA`, `NS`, `CNAME`, `SOA`, `HINFO`, `PTR`, `MX`, `TXT`, `RP`, `LOC`, `SRV`, `NAPTR`, `CERT`, `DNAME`, `APL`, `DS`, `SSHFP`, `IPSECKEY`, `DHCID`, `TLSA`, `SMIMEA`, `DELEGPARAM`, `HIP`, `CDS`, `CDNSKEY`, `OPENPGPKEY`, `CSYNC`, `SVCB`, `HTTPS`, `DSYNC`, `EUI48`, `EUI64`, `URI`, `CAA`, `AMTRELAY`, `RESINFO`, `DELEG`. `NXNAME` is accepted only in NSEC/NSEC3 type bitmaps. See `docs/RECORD-COVERAGE.md`.

### Options

| Option | Effect |
|---|---|
| `--algorithm N` | Single-algorithm mode for `7`, `8`, `10`, `13`, `14`, `15`, `16`, `18` or `19`; default `19`. |
| `--ksk PATH`, `--zsk PATH` | Private PEM keys for single-algorithm mode; omit `--zsk` for a single CSK. |
| `--alg-key ALG:KSK[:ZSK]` | Add an algorithm key set; repeat for mixed-algorithm zones. |
| `--extra-ksk ALG:PATH[:sign]`, `--extra-zsk ALG:PATH` | Publish rollover DNSKEYs; `:sign` makes the extra KSK sign DNSKEY. |
| `--out PATH`, `--ds-out PATH` | Signed zone and DS output files. |
| `--inception`, `--expiration`, `--now`, `--validity-days` | Signature times and fault reference time; accepts `YYYYMMDDHHMMSS` or Unix time. |
| `--nsec3`, `--nsec3-iterations N`, `--nsec3-salt-hex HEX` | Emit NSEC3/NSEC3PARAM instead of NSEC. |
| `--compact-denial QNAME` | Sign an RFC 9824 compact-denial response fixture for nonexistent `QNAME` (NSEC, or NSEC3 with `--nsec3`) instead of a zone NSEC chain. |
| `--zonemd sha384`, `--zonemd sha512` | Emit RFC 8976 SIMPLE ZONEMD; repeat for both hashes. |
| `--fault NAME[:ALG]` | Inject `expired-a`, `future-a`, `expired-dnskey`, `future-dnskey`, `bad-a`, `bad-dnskey`, `omit-a`, `omit-dnskey`, `bad-www-a` or `omit-www-a`; optional algorithm selector. |
| `--deterministic`, `--seed-hex HEX` | Deterministic test signing / fixed MTL SID and randomizers. |
| `--work-dir PATH`, `--quiet` | Temporary OpenSSL workspace and output suppression. |

### Examples

Single algorithm with NSEC3 and both ZONEMD digests:

```sh
python3 mint/sign-mtl19.py zonefile \
  --algorithm 14 --ksk p384-ksk.pem --zsk p384-zsk.pem \
  --nsec3 --zonemd sha384 --zonemd sha512 \
  --out zone.signed --ds-out zone.ds
```

Mixed algorithms:

```sh
python3 mint/sign-mtl19.py zonefile \
  --alg-key 8:rsa.pem --alg-key 13:ecdsa.pem \
  --alg-key 18:ksk18.pem:zsk18.pem \
  --alg-key 19:ksk19.pem:zsk19.pem \
  --out zone.signed --ds-out zone.ds
```

Rollover DNSKEY state:

```sh
python3 mint/sign-mtl19.py zonefile \
  --algorithm 19 --ksk K1.pem --zsk Z1.pem \
  --extra-ksk 19:K2.pem:sign \
  --out zone.signed --ds-out zone.ds
```

Injected fault fixture:

```sh
python3 mint/sign-mtl19.py zonefile \
  --algorithm 18 --ksk ksk.pem --zsk zsk.pem \
  --fault bad-dnskey:18 --out bad.signed --ds-out bad.ds
```

RFC 9824 compact-denial response fixture:

```sh
python3 mint/sign-mtl19.py zonefile \
  --algorithm 15 --ksk ksk.pem --zsk zsk.pem \
  --compact-denial nothere.example.test. --out compact-nsec.signed
python3 mint/sign-mtl19.py zonefile \
  --algorithm 15 --ksk ksk.pem --zsk zsk.pem --nsec3 \
  --compact-denial nothere.example.test. --out compact-nsec3.signed
```

Service-authentication records:

```dns
$ORIGIN auth.test.
$TTL 300
@ IN SOA ns1.auth.test. hostmaster.auth.test. 2026121601 300 60 86400 300
@ IN NS ns1.auth.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
_443._tcp.www IN TLSA 3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
host IN SSHFP 4 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
openpgp IN OPENPGPKEY AQIDBA==
cert IN CERT 1 12345 13 AQIDBA==
www IN HTTPS 1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1,192.0.2.2 ech=AQIDBA==
_dns IN SVCB 1 dns.example. alpn=dot port=853 mandatory=alpn,port
```

The signed output is one canonical RR per line: absolute owner, TTL, `IN`, type and RDATA.

## Assay — offline verifier

`assay/verify-mtl19.py` verifies a signed zone without a resolver.

### Checks

- Every RRSIG for algorithms 7, 8, 10, 13, 14, 15, 16, 18 and 19.
- RSA/SHA-1/256/512, ECDSA P-256/P-384, Ed25519/Ed448, ML-DSA-44 and full algorithm-19 MTL signatures.
- DS SHA-256 digests against the expected digest when supplied.
- DNSKEY protocol 3, Zone Key flag, revoked-key exclusion, key tag/RDATA identity.
- RRSIG signer equals the zone apex, labels match the owner (wildcard aware), covered type matches the RRset, validity window.
- NSEC circular owner order and type bitmaps; NSEC3PARAM/hash/iteration/salt consistency, name-to-hash coverage, hash-chain order and bitmaps.
- RFC 9824 compact-denial semantics with `--compact-denial QNAME`: NSEC bitmap `RRSIG NSEC NXNAME` and `\000.qname` successor, or NSEC3 sole `NXNAME` bitmap and hash + 1 next hash.
- Strict canonical presentation input: one absolute-owner RR per line with explicit TTL, class `IN`, supported type and valid RDATA; directives, relative/omitted owners, multiline records and malformed lines fail explicitly.

### Usage

```sh
python3 assay/verify-mtl19.py zone.signed [expected-ds-sha256] \
  [--require-algorithms 13,19] \
  [--require-dnskey-signers 19:65115:<sha256-of-dnskey-rdata>] \
  [--compact-denial QNAME] \
  [--at-time YYYYMMDDHHMMSS] [--json]
```

`--require-dnskey-signers` uses an ALL policy: every listed `ALG:TAG[:RDATA_SHA256]` identity must validly sign the DNSKEY RRset.

### Output

Status lines report `CRYPTO`, `COVERAGE`, `DENIAL`, `CHAIN NOT_CHECKED`, `ZONEMD NOT_CHECKED` and final `PASS`/`FAIL`. `--json` appends:

```json
{"crypto_ok": true, "coverage_ok": true, "denial_ok": true,
 "dnskey_signers_ok": true, "ds_ok": true, "ok": true}
```

Exit status is 0 for pass and 1 for fail.

## Chain verifier — live root to child

`assay/verify-chain.py` walks DNS from `assay/root-anchors.txt` (or an optional root-anchor path argument) through parent zones to a local signed child zone. It validates parent DNSKEY/DS RRsets, binds each DS record to exact child DNSKEY RDATA, requires the Zone Key flag on the matched key (SEP is not required), passes `--require-algorithms` and `--json` to the child verifier and consumes the child JSON result. `--strict-chain` also requires a DS-matched key to sign the child DNSKEY RRset.

```sh
python3 assay/verify-chain.py child.signed --json
python3 assay/verify-chain.py child.signed /path/to/root-anchors.txt \
  --strict-chain --at-time 20261220000000 --require-algorithms 13,19
```

Status lines: `CHAIN`, `CRYPTO`, `COVERAGE`, `DENIAL`, `ZONEMD NOT_CHECKED`, `PASS`/`FAIL`; `--json` appends `chain_ok`, `crypto_ok`, `coverage_ok`, `denial_ok` and `ok`.

## ZONEMD verifier — RFC 8976

`assay/verify-zonemd.py` recomputes the SIMPLE scheme SHA-384 (hash 1) and SHA-512 (hash 2) digests over canonical wire zone records, excluding apex ZONEMD records and their RRSIG. It checks SOA serial, scheme, hash, digest length, duplicate tuples and recomputed digests; the apex is taken from the SOA owner so trailing `$ORIGIN` changes are handled correctly.

```sh
python3 assay/verify-zonemd.py zone.signed
python3 assay/verify-zonemd.py --require-all zone.signed
```

Output reports each record as `VALID` or `INVALID` with reasons, followed by record and valid counts. Exit status is 0 when at least one ZONEMD record is valid and 1 otherwise; `--require-all` also requires every apex ZONEMD record to be supported and valid.

## Showme helper scripts

- `mint/gen-showme-zone.py --origin <apex> -o <zone>` generates the full record-suite unsigned zone (all 38 input types, RFC 9980 OPENPGPKEY payload). `--app-profile <json>` appends application records and supports `replace` by `OWNER TYPE` and per-zone `zone_lines`.
- `mint/compact-auth-server.py --zone-file <signed> --zsk <pem> --origin <apex> [--address <ip>] [--port 53]` runs an RFC 9824 compact-denial NSEC authoritative responder with on-demand ZSK signing; explicit NXNAME queries return FORMERR.
- `mint/to-nsd-generic.py <signed-zone> -o <nsd-zone>` converts non-structural RRsets to RFC 3597 `TYPE<code> \# <len> <hex>` presentation for NSD 4.10.1, preserving exact signed wire RDATA; RRSIG covered types and NSEC/NSEC3 bitmaps use `TYPE<code>` only for types NSD does not know.
- `mint/to-ldns-input.py <named-unsigned-zone> -o <zone>` converts a named unsigned zone into RFC 3597 generic input for patched `ldns-signzone`, keeping SOA/NS/CNAME/DNAME native. Assay and ZONEMD parse generic `TYPE<code> \# ...` records produced by ldns-signzone. `gen-showme-zone.py --ldns-ksk <key>` computes apex CDS/CDNSKEY from ldns/BIND `.key` KSK files.
- `tests/operational-suite.py --nsd <patched-nsd> --unbound <patched-unbound> [--stock-unbound <stock-unbound>] --work-dir <work>` runs the real NSD/Unbound suite.

## RDATA codec — direct use

`dns_rdata.py` exposes the same canonical wire encoding used by Mint, Assay and ZONEMD:

```python
import dns_rdata
wire = dns_rdata.rdata_wire('TLSA', ['3', '1', '1', 'AABB'])
text = dns_rdata.rdata_to_text('TLSA', ['3', '1', '1', 'AABB'])
```

`TYPE_CODES`, `META_TYPES`, `RDATA_TYPES`, `rdata_wire(type, tokens, origin=None)`, `rdata_to_text(type, tokens)` and `svcb_wire(tokens, origin=None)` are available for test harnesses and tooling. Name helpers decode DNS escapes and canonicalise labels; `NXNAME` is in `TYPE_CODES`/`META_TYPES` but not `RDATA_TYPES`. Record coverage is documented in `docs/RECORD-COVERAGE.md`.
