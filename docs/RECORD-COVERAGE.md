# DNS record-type coverage — 2026-12-16

The shared RDATA codec is `dns_rdata.py`, used by `mint/sign-mtl19.py`,
`assay/verify-mtl19.py` and `assay/verify-zonemd.py`. Mint parses
presentation records, Assay validates presentation and signature coverage,
and `verify-zonemd.py` uses the same wire encoding for ZONEMD digests.

## Supported input and verification types

| Type | Code | Mint sign | Assay verify | Service use |
|---|---:|---|---|---|
| A | 1 | yes | yes | IPv4 |
| NS | 2 | yes | yes | delegation |
| CNAME | 5 | yes | yes | alias |
| SOA | 6 | yes | yes | zone apex |
| HINFO | 13 | yes | yes | host metadata |
| PTR | 12 | yes | yes | reverse |
| MX | 15 | yes | yes | mail |
| TXT | 16 | yes | yes | policy/records |
| RP | 17 | yes | yes | responsible person |
| AAAA | 28 | yes | yes | IPv6 |
| SRV | 33 | yes | yes | service location |
| NAPTR | 35 | yes | yes | service discovery |
| CERT | 37 | yes | yes | certificate/key record |
| DNAME | 39 | yes | yes | subtree redirect |
| DS | 43 | yes | yes | parent trust |
| SSHFP | 44 | yes | yes | SSH host fingerprints |
| RRSIG | 46 | emitted | verified | DNSSEC signatures |
| NSEC | 47 | emitted | verified | denial |
| DNSKEY | 48 | emitted | verified | zone keys |
| NSEC3 | 50 | emitted | verified | denial |
| NSEC3PARAM | 51 | emitted | verified | NSEC3 params |
| TLSA | 52 | yes | yes | DANE TLS |
| SMIMEA | 53 | yes | yes | DANE S/MIME |
| CDS | 59 | yes | yes | child DS signal |
| CDNSKEY | 60 | yes | yes | child key signal |
| OPENPGPKEY | 61 | yes | yes | OpenPGP key |
| ZONEMD | 63 | emitted | digest | zone digest |
| SVCB | 64 | yes | yes | service binding |
| HTTPS | 65 | yes | yes | HTTPS service binding |
| URI | 256 | yes | yes | URI discovery |
| CAA | 257 | yes | yes | CA authorization |

## Denial proofs

`assay/verify-mtl19.py` validates NSEC circular owner order and type
bitmaps, and NSEC3PARAM/hash/iteration/salt consistency, name-to-hash
coverage, hash chain order and bitmaps. `DENIAL` reports `PASS`/`FAIL`;
`verify-chain.py` consumes `denial_ok` from child JSON. Tampered NSEC next
names and NSEC3 next hashes fail denial checks in `assay/test-verifier.py`.

## Validation scope

- Mint validates each presentation record while parsing and emits canonical
  wire RDATA.
- Assay `verify-mtl19.py` strictly parses record fields, verifies every RRSIG
  over the canonical RRset and checks DNSKEY/DS/chain semantics.
- `verify-zonemd.py` computes RFC 8976 SIMPLE SHA-384/SHA-512 digests over the
  same canonical wire records, excluding apex ZONEMD and its RRSIG.
- Application-layer payload checks (for example matching a TLSA hash to a
  specific certificate, an SSHFP to an SSH host key, or an OPENPGPKEY to a
  parsed OpenPGP key) remain separate from DNSSEC verification. The
  service-auth test checks exact wire bytes for these types and signs/verifies
  them through Mint, Assay, BIND and patched ldns.

## Tests

```sh
python3 tests/test-service-auth.py --work-dir <scratch>
LD_LIBRARY_PATH=<...> python3 tests/differential.py --work-dir <scratch> \
  --bind-bin <bind root> --liboqs <liboqs.so> --ldns-verify <ldns-verify-zone>
```

Evidence: `evidence/differential-20261216/`.
