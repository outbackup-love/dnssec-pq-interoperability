# DNS record coverage

`Zone-Codecs` is the canonical wire codec shared by Mint, Assay, ZonedUp, Chain-ganger, tools and tests. Mint parses input records and emits canonical wire RDATA. Assay validates presentation, wire structure and signature coverage. ZonedUp hashes the same canonical records.

The toolkit covers **45 native record types**: 38 accepted as zone input, six DNSSEC records generated and verified by the tools, and `NXNAME`, a bitmap-only meta-type for RFC 9824 compact denial. It also carries any RFC 3597 opaque `TYPE<code>` record with generic `\# <len> <hex>` RDATA through Mint, Assay, ZonedUp and Operator-Report.

## Supported record types

| Type | Code | Mint input | Assay verify | ZonedUp wire | Notes |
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
| CERT | 37 | yes | yes | yes | Certificate or key record |
| DNAME | 39 | yes | yes | yes | Subtree redirect |
| APL | 42 | yes | yes | yes | Address prefix list |
| DS | 43 | yes | yes | yes | Parent trust |
| SSHFP | 44 | yes | yes | yes | SSH host fingerprint |
| IPSECKEY | 45 | yes | yes | yes | IPsec key and gateway |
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

`DELEG` and `DELEGPARAM` use temporary IANA code points from `draft-ietf-deleg-12`. `NXNAME` is excluded from Mint zone input and appears only in NSEC or NSEC3 type bitmaps.

## RFC 3597 opaque records

- **Type predicates:** `is_type_name(token)` answers syntactic validity; `is_zone_rr_type(token)` answers whether the token may appear as an ordinary zone RR; `is_bitmap_type(token)` answers whether it may appear in an NSEC/NSEC3/CSYNC type bitmap. Query/pseudo-RR codes `OPT`/41, `TKEY`/249, `TSIG`/250, `IXFR`/251, `AXFR`/252, `MAILB`/253, `MAILA`/254, `ANY`/255 and reserved codes 0/65535 are syntactic type names but are excluded as zone RRs and bitmap members. `NXNAME` is a bitmap-only meta-type. Private-use and unknown zone RR types remain supported.
- **Presentation:** `TYPE<code> \# <length> [<hex> ...]` accepts any zone RR type code not mapped to a native mnemonic, including zero-length RDATA written as `TYPE65280 \# 0`. `TYPE<code>` tokens for known codes map to the known mnemonic; generic RDATA is also accepted for known types. Unknown types without generic RDATA and query/reserved types as zone records are rejected.
- **Known-type generic validation:** Generic wire for a known RR type is decoded and validated for its native wire structure by default (for example A requires 4 octets, names must be uncompressed valid wire names, TXT/HINFO/NAPTR character-string lengths must fit, DNSKEY requires protocol 3 and key bytes, SSHFP fingerprint types 1/2 require 20/32 octets, TLSA/SMIMEA usage/selector/matching values and SHA-256/SHA-512 lengths are checked, NSEC/NSEC3 bitmaps must be well formed with permitted types, SVCB/HTTPS SvcParams must be ordered and structurally valid, and all other native types in the table have structural checks). `rdata_wire(..., validate=False)` is available as an explicit codec-level mutation-testing path; normal Mint/Assay/ZonedUp parsing uses validation. Native presentation and generic wire are both validated.
- **Canonical name folding:** `canonical_rdata_wire` applies RFC 4034 section 6.2 and RFC 6840 section 5.1 lowercasing to embedded names for NS, CNAME, PTR, DNAME, SOA, MX, RP, NAPTR, SRV and RRSIG in native and generic RDATA. NSEC next names are not folded (RFC 6840 section 5.1), and newer types whose specifications do not require folding are preserved. `abs_name_preserve` and `wire_name_preserve` keep original label case for SVCB, HTTPS, IPSECKEY, HIP, DSYNC, AMTRELAY, DELEG/DELEGPARAM and NSEC in native and generic paths; Mint resolves these names without lowercasing. ZonedUp reuses Zone-Codecs tokenization, `wire_name`, `canonical_owner_key` and label-aware `is_in_zone`.
- **Semantic consumers:** Assay decodes generic DNSKEY/CDNSKEY, NSEC, NSEC3, NSEC3PARAM and RRSIG records from wire before key and denial checks; Mint and ZonedUp decode generic SOA/ZONEMD/RRSIG fields where required. Mint and Assay include canonical wire bytes in RRSIG canonical data, NSEC/NSEC3 type bitmaps and ZONEMD digest payloads, and exclude duplicate RRs. ZonedUp hashes canonical wire bytes. Operator-Report normalizes generic RDATA by canonical wire bytes for inventory comparison.
- **Limits:** Unknown opaque types have no native RDATA semantic validation beyond declared length/hex and no application-layer interpretation. `NXNAME` remains a meta-type and is rejected as ordinary RDATA. Malformed known-type records require an explicit codec-level `validate=False` mutation path, not normal CLI acceptance.

## Validation scope

- **Mint** parses and validates presentation records, resolves relative names for name-bearing types, emits canonical wire RDATA and builds NSEC/NSEC3 bitmaps from all types present, including opaque `TYPE<code>` values. `--compact-denial QNAME` signs an RFC 9824 compact response fixture (NSEC, or NSEC3 with `--nsec3`) instead of a zone NSEC chain.
- **Assay** strictly parses one canonical RR per line, rejects malformed or unsupported input with file and line, verifies every RRSIG and DS authentication path (including complete DS files), validates DNSKEY/RRSIG fields and verifies NSEC/NSEC3 denial chains and bitmaps. It accepts RFC 3597 generic presentation (`TYPE<code> \# <len> <hex>`) for any valid type code, including zero-length opaque RDATA, maps `TYPE<code>` tokens in RRSIG covered types and NSEC/NSEC3 bitmaps, and does not require an RRSIG for unsigned delegation NS records at any non-apex NS zone cut, rejects signatures covering delegation NS or glue, and excludes glue-only names from denial chains.
- **ZonedUp** computes RFC 8976 SIMPLE SHA-384 and SHA-512 digests over the same canonical wire records, including opaque generic RDATA, excluding apex ZONEMD and its RRSIG, and tracks the SOA apex across `$ORIGIN` changes.
- **Compact denial:** `Assay --compact-denial QNAME` checks the RFC 9824 NSEC bitmap (`RRSIG NSEC NXNAME`), the `\000.qname` successor, the NSEC3 sole `NXNAME` bitmap, hash coverage, hash + 1 next hash and `NSEC3PARAM` consistency. `NXNAME` is rejected as ordinary zone RDATA.
- **Denial proofs:** NSEC checks circular canonical owner order, next-name pointers, one NSEC per owner, exact type bitmaps and valid NSEC RRSIGs. NSEC3 checks NSEC3PARAM, hash, iteration and salt consistency, name-to-hash coverage, circular hash order, next-hash pointers, type bitmaps and valid NSEC3 RRSIGs. `DENIAL` reports `PASS`, `FAIL` or `NOT_CHECKED`; JSON adds `denial_ok`.

## Service-authentication records

- **TLSA / SMIMEA:** usage (0 to 3), selector (0 or 1), matching type (0 exact, 1 SHA-256, 2 SHA-512; unknown assignments raise `UnsupportedRdataError`) and hex certificate association data; matching types 1 and 2 require 32 and 64 octets and exact matching requires data; wire is three octets plus decoded data.
- **SSHFP:** algorithm, fingerprint type and hex fingerprint; fingerprint type 1 requires 20 octets and type 2 requires 32 octets; wire is two octets plus decoded fingerprint.
- **OPENPGPKEY:** base64 OpenPGP transferable public key; wire is decoded bytes.
- **CERT:** certificate type, key tag, algorithm and base64 certificate data; wire is `uint16 uint16 uint8` plus decoded certificate.
- **DNAME:** single domain name; wire is the canonical name.
- **NAPTR:** order, preference, three character-strings and replacement name.
- **URI:** priority, weight and target bytes.
- **HINFO:** CPU and OS character-strings.
- **RP:** two domain names.
- **HTTPS / SVCB:** priority, target name and RFC 9460 SvcParams (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `dohpath`, `ohttp`, numeric `keyNNN`), sorted by numeric key.

`tests/test-service-auth.py` signs and verifies these records with Mint and Assay, checks wire bytes and malformed input rejection, and runs BIND 9.21.28 `dnssec-verify` and patched `ldns-verify-zone -ZZ` when supplied.

## Operational and experimental records

- **LOC:** RFC 1876 latitude and longitude in thousandths of a second from 2^31, altitude in centimetres from 100,000 m below the WGS-84 spheroid, and size and precision in `mantissa*10^exponent` centimetres. Defaults: size 1 m, horizontal 10,000 m, vertical 10 m.
- **APL:** RFC 3123 items `[!]afi:address/prefix`; each wire item is AFI, prefix length, negation bit plus address length and address part with trailing zero octets omitted.
- **IPSECKEY:** RFC 4025 precedence, gateway type, algorithm, gateway (none, IPv4, IPv6 or name) and optional base64 public key. Algorithms 0 to 2 and HIP PK algorithms 1 to 3 are validated.
- **HIP:** RFC 8005 HIT length, PK algorithm, PK length, 16-octet HIT, public key and uncompressed rendezvous names.
- **DHCID:** RFC 4701 base64 RDATA: 2-octet identifier type 0 to 2, digest type 1 (SHA-256) and 32-octet digest.
- **CSYNC:** RFC 7477 32-bit serial, 16-bit flags (bits 0 and 1 only) and type bitmap.
- **DSYNC:** RFC 9859 16-bit RRtype (`CDS` or `CSYNC`), scheme 1 (`NOTIFY`), 16-bit port and absolute target name.
- **DELEG / DELEGPARAM:** `draft-ietf-deleg-12` sorted `DelegInfoKey` and length-value elements with `mandatory`, `server-ipv4`, `server-ipv6`, `server-name` and `include-delegparam`. A non-empty record requires one valid server-information key set.
- **RESINFO:** RFC 9606 key and value character-strings with validated key syntax and 255-octet string limit.
- **AMTRELAY:** RFC 8777 precedence, D-bit and type byte, and none, IPv4, IPv6 or name relay.
- **EUI48 / EUI64:** RFC 7043 fixed 6- or 8-octet addresses in hyphen-separated hex.

`tests/test-new-records.py` signs and verifies these types plus RFC 3597 opaque zero-length/non-empty records and generic known-type RDATA, checks wire bytes, ZonedUp and rejects malformed presentations. RFC 9980 OpenPGP v6 and PQC packet checks are in `tests/test-openpgp-rfc9980.py`; standards status is in `docs/NEW-STANDARDS.md`.

Application-layer checks such as TLSA certificate matching, SSHFP host-key matching and OpenPGP packet parsing are separate from DNSSEC verification.
