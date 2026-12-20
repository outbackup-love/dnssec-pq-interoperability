# ZONEMD: RFC 8976

The toolkit supports RFC 8976 ZONEMD with SIMPLE scheme (1), SHA-384 hash algorithm (1) and SHA-512 hash algorithm (2).

## Mint

`Mint --zonemd sha384 --zonemd sha512` emits two apex ZONEMD records, includes the ZONEMD RRset in NSEC or NSEC3 bitmaps before signing, computes the SIMPLE digest over canonical wire zone records excluding apex ZONEMD and its RRSIG, then signs the ZONEMD RRset with each zone ZSK. For algorithm 19, ZONEMD is signed in a second MTL node set with a distinct SID as required by the selected MTL draft (05 and 07 share the ladder and SID rules).

```sh
python3 Mint zonefile --algorithm 15 \
  --ksk ksk.pem --zsk zsk.pem \
  --zonemd sha384 --zonemd sha512 \
  --out zone.signed --ds-out zone.ds
```

## Verification

- `Assay` parses ZONEMD and verifies its RRSIG for every supported algorithm.
- `ZonedUp` independently checks:
  - SOA serial matches each ZONEMD serial;
  - scheme 1 and hash algorithm 1 (SHA-384, 48 octets) or 2 (SHA-512, 64 octets);
  - digest length, duplicate scheme and hash tuples and digest equality;
  - canonical owner, type and RDATA ordering with apex ZONEMD and RRSIG(ZONEMD) excluded;
  - apex taken from the SOA owner, including zones with `$ORIGIN` changes after the apex.

```sh
python3 ZonedUp --require-all zone.signed
```

`--require-all` fails if any apex ZONEMD record is unsupported or invalid.

## Reference checks

`ZonedUp` reproduces RFC 8976 Appendix A.1, A.2 and A.3 digests. `ldns-verify-zone -ZZ` is accepted as a cross-check on valid zones. All 25 public `sk8scott.love` zones carry both SHA-384 and SHA-512 ZONEMD records. `9teen-bind.outbackup.love` serial `2026122004` carries Mint-signed SHA-384 and SHA-512 ZONEMD over a zone signed with algorithms 13 and 19 draft 07; `ZonedUp --require-all` reports both valid and algorithm-19 ZONEMD is signed in a separate single-leaf MTL node set with a distinct SID. Evidence: `evidence/alg19-bind-live-20261220/`.

Digest codes:

- ZONEMD hash algorithms: `1` = SHA-384, `2` = SHA-512.
- DNSSEC DS digest types: `1` = SHA-1, `2` = SHA-256, `4` = SHA-384, `5` = GOST R 34.11-2012, `6` = SM3.

Evidence: `evidence/alg19-zonemd-20261215/`, `evidence/alg19-public-fixtures-zonemd-20261215/` and `evidence/alg19-bind-live-20261220/`.
