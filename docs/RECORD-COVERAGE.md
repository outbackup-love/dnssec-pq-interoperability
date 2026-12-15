# DNS record coverage

The shared canonical RDATA codec is `dns_rdata.py`, imported by `mint/sign-mtl19.py`, `assay/verify-mtl19.py` and `assay/verify-zonemd.py`. Mint parses input records and emits canonical wire RDATA; Assay validates presentation, wire structure and signature coverage; `verify-zonemd.py` hashes the same canonical records.

## Supported record types

| Type | Code | Mint input | Assay verify | ZONEMD wire | Notes |
|---|---:|---|---|---|---|
| A | 1 | yes | yes | yes | IPv4 |
| NS | 2 | yes | yes | yes | Delegation |
| CNAME | 5 | yes | yes | yes | Alias |
| SOA | 6 | yes | yes | yes | Zone apex |
| HINFO | 13 | yes | yes | yes | CPU / OS strings |
| PTR | 12 | yes | yes | yes | Reverse name |
| MX | 15 | yes | yes | yes | Mail exchange |
| TXT | 16 | yes | yes | yes | Character strings |
| RP | 17 | yes | yes | yes | Responsible person |
| AAAA | 28 | yes | yes | yes | IPv6 |
| SRV | 33 | yes | yes | yes | Service location |
| NAPTR | 35 | yes | yes | yes | Service discovery |
| CERT | 37 | yes | yes | yes | Certificate/key record |
| DNAME | 39 | yes | yes | yes | Subtree redirect |
| DS | 43 | yes | yes | yes | Parent trust |
| SSHFP | 44 | yes | yes | yes | SSH host fingerprint |
| RRSIG | 46 | emitted | verified | yes | Signature RR |
| NSEC | 47 | emitted | verified | yes | Denial chain |
| DNSKEY | 48 | emitted | verified | yes | Zone keys |
| NSEC3 | 50 | emitted | verified | yes | Hashed denial chain |
| NSEC3PARAM | 51 | emitted | verified | yes | NSEC3 parameters |
| TLSA | 52 | yes | yes | yes | DANE TLS association |
| SMIMEA | 53 | yes | yes | yes | DANE S/MIME association |
| CDS | 59 | yes | yes | yes | Child DS signal |
| CDNSKEY | 60 | yes | yes | yes | Child DNSKEY signal |
| OPENPGPKEY | 61 | yes | yes | yes | OpenPGP key blob |
| ZONEMD | 63 | emitted | digest | excluded at apex | RFC 8976 zone digest |
| SVCB | 64 | yes | yes | yes | Service binding |
| HTTPS | 65 | yes | yes | yes | HTTPS service binding |
| URI | 256 | yes | yes | yes | URI discovery |
| CAA | 257 | yes | yes | yes | CA authorization |

## Validation scope

- **Mint** parses and validates presentation records, resolves relative names for name-bearing types, emits canonical wire RDATA and builds NSEC/NSEC3 bitmaps from all types present.
- **Assay** `verify-mtl19.py` strictly parses one canonical RR per line, rejects malformed or unsupported input with file and line, verifies every RRSIG and DS digest, validates DNSKEY/RRSIG fields and verifies NSEC/NSEC3 denial chains and bitmaps.
- **Denial proofs:** NSEC checks circular canonical owner order, next-name pointers, one NSEC per owner, exact type bitmaps and valid NSEC RRSIGs. NSEC3 checks NSEC3PARAM/hash/iteration/salt consistency, name-to-hash coverage, circular hash order, next-hash pointers, type bitmaps and valid NSEC3 RRSIGs. `DENIAL` reports `PASS`, `FAIL` or `NOT_CHECKED`; JSON adds `denial_ok`.
- **`verify-zonemd.py`** computes RFC 8976 SIMPLE SHA-384/SHA-512 digests over the same canonical wire records, excluding apex ZONEMD and its RRSIG, and tracks the SOA apex across `$ORIGIN` changes.

## Service-authentication records

- **TLSA / SMIMEA:** `usage selector matching-type` followed by hex certificate association data; wire is three octets plus decoded data.
- **SSHFP:** algorithm, fingerprint type and hex fingerprint; wire is two octets plus decoded fingerprint.
- **OPENPGPKEY:** base64 key material concatenated across tokens; wire is decoded bytes.
- **CERT:** certificate type, key tag, algorithm and base64 certificate data; wire is `uint16 uint16 uint8` plus decoded cert.
- **DNAME:** single domain name; wire is the canonical name.
- **NAPTR:** order, preference, three character-strings and replacement name.
- **URI:** priority, weight and target bytes.
- **HINFO:** CPU and OS character-strings.
- **RP:** two domain names.
- **HTTPS / SVCB:** priority, target name and RFC 9460 SvcParams (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `dohpath`, `ohttp`, numeric `keyNNN`), sorted by numeric key.

`tests/test-service-auth.py` signs a zone containing all of the above with Mint, verifies it with Assay and `verify-zonemd.py`, compares exact wire bytes with independently constructed expectations, rejects malformed presentations, and runs BIND 9.21.28 `dnssec-verify` and patched `ldns-verify-zone -ZZ` when provided.

Application-layer payload checks — matching a TLSA digest to an X.509 certificate, matching SSHFP to an SSH host key, parsing OpenPGP packets — remain separate from DNSSEC verification. The toolkit validates DNS encoding, RRset signing and DNSSEC validation; it does not claim certificate, key or OpenPGP semantic validation.
