# DNS record coverage

The shared canonical RDATA codec is `dns_rdata.py`, imported by
`mint/sign-mtl19.py`, `assay/verify-mtl19.py` and `assay/verify-zonemd.py`.
Mint parses input records and emits canonical wire RDATA; Assay validates
presentation, wire structure and signature coverage; `verify-zonemd.py`
hashes the same canonical records.

The toolkit understands **45 record types**: 38 accepted as zone input, six
DNSSEC records emitted/verified by the toolkit, and `NXNAME`, a bitmap-only
meta-type for RFC 9824 compact denial.

## Supported record types

| Type | Code | Mint input | Assay verify | ZONEMD wire | Notes |
|---|---:|---|---|---|---|
| A | 1 | yes | yes | yes | IPv4 |
| NS | 2 | yes | yes | yes | Delegation |
| CNAME | 5 | yes | yes | yes | Alias |
| SOA | 6 | yes | yes | yes | Zone apex |
| PTR | 12 | yes | yes | yes | Reverse name |
| HINFO | 13 | yes | yes | yes | CPU / OS strings |
| MX | 15 | yes | yes | yes | Mail exchange |
| TXT | 16 | yes | yes | yes | Character strings |
| RP | 17 | yes | yes | yes | Responsible person |
| AAAA | 28 | yes | yes | yes | IPv6 |
| LOC | 29 | yes | yes | yes | WGS-84 location and precision |
| SRV | 33 | yes | yes | yes | Service location |
| NAPTR | 35 | yes | yes | yes | Service discovery |
| CERT | 37 | yes | yes | yes | Certificate/key record |
| DNAME | 39 | yes | yes | yes | Subtree redirect |
| APL | 42 | yes | yes | yes | Address prefix list |
| DS | 43 | yes | yes | yes | Parent trust |
| SSHFP | 44 | yes | yes | yes | SSH host fingerprint |
| IPSECKEY | 45 | yes | yes | yes | IPsec key/gateway |
| RRSIG | 46 | emitted | verified | yes | Signature RR |
| NSEC | 47 | emitted | verified | yes | Denial chain |
| DNSKEY | 48 | emitted | verified | yes | Zone keys |
| DHCID | 49 | yes | yes | yes | DHCP identifier |
| NSEC3 | 50 | emitted | verified | yes | Hashed denial chain |
| NSEC3PARAM | 51 | emitted | verified | yes | NSEC3 parameters |
| TLSA | 52 | yes | yes | yes | DANE TLS association |
| SMIMEA | 53 | yes | yes | yes | DANE S/MIME association |
| DELEGPARAM | 54 | yes | yes | yes | Experimental DELEG indirection |
| HIP | 55 | yes | yes | yes | Host Identity Protocol |
| CDS | 59 | yes | yes | yes | Child DS signal |
| CDNSKEY | 60 | yes | yes | yes | Child DNSKEY signal |
| OPENPGPKEY | 61 | yes | yes | yes | OpenPGP transferable public key |
| CSYNC | 62 | yes | yes | yes | Child-to-parent sync |
| ZONEMD | 63 | emitted | digest | excluded at apex | RFC 8976 zone digest |
| SVCB | 64 | yes | yes | yes | Service binding |
| HTTPS | 65 | yes | yes | yes | HTTPS service binding |
| DSYNC | 66 | yes | yes | yes | Delegation sync endpoint |
| EUI48 | 108 | yes | yes | yes | 48-bit link-layer address |
| EUI64 | 109 | yes | yes | yes | 64-bit link-layer address |
| NXNAME | 128 | bitmap only | compact denial | yes | RFC 9824 meta-type |
| URI | 256 | yes | yes | yes | URI discovery |
| CAA | 257 | yes | yes | yes | CA authorization |
| AMTRELAY | 260 | yes | yes | yes | AMT multicast relay |
| RESINFO | 261 | yes | yes | yes | Resolver information |
| DELEG | 61440 | yes | yes | yes | Experimental delegation |

`DELEG` and `DELEGPARAM` use temporary IANA code points from
`draft-ietf-deleg-12`. `NXNAME` is excluded from Mint zone input and appears
only in NSEC/NSEC3 type bitmaps.

## Validation scope

- **Mint** parses and validates presentation records, resolves relative names
  for name-bearing types, emits canonical wire RDATA and builds NSEC/NSEC3
  bitmaps from all types present. `--compact-denial QNAME` signs an RFC 9824
  compact response fixture (NSEC, or NSEC3 with `--nsec3`) instead of a zone
  NSEC chain.
- **Assay** `verify-mtl19.py` strictly parses one canonical RR per line,
  rejects malformed or unsupported input with file and line, verifies every
  RRSIG and DS digest, validates DNSKEY/RRSIG fields and verifies NSEC/NSEC3
  denial chains and bitmaps. It accepts RFC 3597 generic presentation
  (`TYPE<code> \# <len> <hex>`) for supported type codes, maps `TYPE<code>`
  tokens in RRSIG covered types and NSEC/NSEC3 bitmaps, and does not require
  an RRSIG for unsigned delegation NS records at a non-apex name carrying DS.
  `verify-zonemd.py` hashes the same generic wire bytes.
- **Compact denial:** `assay/verify-mtl19.py --compact-denial QNAME` checks
  the RFC 9824 NSEC bitmap (`RRSIG NSEC NXNAME`), the `\000.qname` successor,
  the NSEC3 sole `NXNAME` bitmap, hash coverage, hash + 1 next hash and
  `NSEC3PARAM` consistency. `NXNAME` is rejected as ordinary zone RDATA.
- **Denial proofs:** ordinary NSEC checks circular canonical owner order,
  next-name pointers, one NSEC per owner, exact type bitmaps and valid NSEC
  RRSIGs. NSEC3 checks NSEC3PARAM/hash/iteration/salt consistency,
  name-to-hash coverage, circular hash order, next-hash pointers, type
  bitmaps and valid NSEC3 RRSIGs. `DENIAL` reports `PASS`, `FAIL` or
  `NOT_CHECKED`; JSON adds `denial_ok`.
- **`verify-zonemd.py`** computes RFC 8976 SIMPLE SHA-384/SHA-512 digests over
  the same canonical wire records, excluding apex ZONEMD and its RRSIG, and
  tracks the SOA apex across `$ORIGIN` changes.

## Service-authentication records

- **TLSA / SMIMEA:** `usage selector matching-type` followed by hex certificate association data; wire is three octets plus decoded data.
- **SSHFP:** algorithm, fingerprint type and hex fingerprint; wire is two octets plus decoded fingerprint.
- **OPENPGPKEY:** base64 OpenPGP transferable public key; wire is decoded bytes.
- **CERT:** certificate type, key tag, algorithm and base64 certificate data; wire is `uint16 uint16 uint8` plus decoded cert.
- **DNAME:** single domain name; wire is the canonical name.
- **NAPTR:** order, preference, three character-strings and replacement name.
- **URI:** priority, weight and target bytes.
- **HINFO:** CPU and OS character-strings.
- **RP:** two domain names.
- **HTTPS / SVCB:** priority, target name and RFC 9460 SvcParams (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `dohpath`, `ohttp`, numeric `keyNNN`), sorted by numeric key.

`tests/test-service-auth.py` signs a zone containing all of the above with Mint, verifies it with Assay and `verify-zonemd.py`, compares exact wire bytes with independently constructed expectations, rejects malformed presentations, and runs BIND 9.21.28 `dnssec-verify` and patched `ldns-verify-zone -ZZ` when provided.

## Additional standard and operational records

- **LOC:** RFC 1876 latitude/longitude in thousandths of a second from 2^31, altitude in centimetres from 100,000 m below the WGS-84 spheroid, and size/precision in `mantissa*10^exponent` centimetres; defaults are size 1 m, horizontal 10,000 m, vertical 10 m.
- **APL:** RFC 3123 items `[!]afi:address/prefix`; each wire item is AFI, prefix length, negation bit plus address length and the address part with trailing zero octets omitted.
- **IPSECKEY:** RFC 4025 precedence, gateway type, algorithm, gateway (none/IPv4/IPv6/name) and optional base64 public key; IPSECKEY algorithm 0-2 and HIP PK algorithm 1-3 validated.
- **HIP:** RFC 8005 HIT length, PK algorithm, PK length, 16-octet HIT, public key and uncompressed rendezvous names.
- **DHCID:** RFC 4701 base64 RDATA: 2-octet identifier type 0-2, digest type 1 (SHA-256) and 32-octet digest.
- **CSYNC:** RFC 7477 32-bit serial, 16-bit flags (bits 0-1 only) and type bitmap.
- **DSYNC:** RFC 9859 16-bit RRtype (`CDS`/`CSYNC`), scheme 1 (`NOTIFY`), 16-bit port and absolute target name.
- **DELEG / DELEGPARAM:** `draft-ietf-deleg-12` sorted `DelegInfoKey`/length/value elements with `mandatory`, `server-ipv4`, `server-ipv6`, `server-name` and `include-delegparam`; one valid server-information key set is required for non-empty records.
- **RESINFO:** RFC 9606 key/value character-strings with validated key syntax and 255-octet string limit.
- **AMTRELAY:** RFC 8777 precedence, D-bit/type byte and none/IPv4/IPv6/name relay.
- **EUI48 / EUI64:** RFC 7043 fixed 6- or 8-octet addresses in hyphen-separated hex.

`tests/test-new-records.py` signs and verifies a zone carrying these types,
checks exact wire bytes and rejects malformed presentations. RFC 9980 OpenPGP
v6/PQC key checks live in `tests/test-openpgp-rfc9980.py`; details and status
are in `docs/NEW-STANDARDS.md`.

Application-layer payload checks — matching a TLSA digest to an X.509 certificate, matching SSHFP to an SSH host key, parsing OpenPGP packets — remain separate from DNSSEC verification. The toolkit validates DNS encoding, RRset signing and DNSSEC validation; it does not claim certificate, key or OpenPGP semantic validation.
