# ZONEMD — RFC 8976

The toolkit supports RFC 8976 ZONEMD with SIMPLE scheme (1), SHA-384 hash algorithm (1) and SHA-512 hash algorithm (2).

## Mint support

`mint/sign-mtl19.py --zonemd sha384 --zonemd sha512` emits two apex ZONEMD records, includes the ZONEMD RRset in NSEC/NSEC3 bitmaps before signing, computes the SIMPLE digest over canonical wire zone records excluding apex ZONEMD and its RRSIG, then signs the ZONEMD RRset with each zone ZSK. For algorithm 19, the ZONEMD RRset is signed in a second MTL node set with a distinct SID as required by draft-05.

```sh
python3 mint/sign-mtl19.py zonefile --algorithm 15 \
  --ksk ksk.pem --zsk zsk.pem \
  --zonemd sha384 --zonemd sha512 \
  --out zone.signed --ds-out zone.ds
```

## Assay support

- `assay/verify-mtl19.py` parses ZONEMD and verifies its RRSIG for every supported algorithm.
- `assay/verify-zonemd.py` independently checks:
  - SOA serial matches each ZONEMD serial;
  - scheme 1 and hash algorithm 1 (SHA-384, 48 octets) or 2 (SHA-512, 64 octets);
  - digest length, duplicate scheme/hash tuples and digest equality;
  - canonical owner/type/RDATA ordering with apex ZONEMD and RRSIG(ZONEMD) excluded;
  - apex taken from SOA owner, including zones with later `$ORIGIN` changes.

```sh
python3 assay/verify-zonemd.py --require-all zone.signed
```

`--require-all` fails if any apex ZONEMD record is unsupported or invalid.

## Reference checks

`assay/verify-zonemd.py` reproduces RFC 8976 Appendix A.1, A.2 and A.3 digests; `ldns-verify-zone -ZZ` is accepted as a cross-check on valid zones. All 25 public `sk8scott.love` zones carry both SHA-384 and SHA-512 ZONEMD records.

Digest codes:

- ZONEMD hash algorithms: `1` = SHA-384, `2` = SHA-512.
- DNSSEC DS digest types are separate: `1` = SHA-1, `2` = SHA-256, `4` = SHA-384, `5` = GOST R 34.11-2012.

Evidence: `evidence/alg19-zonemd-20261215/` and `evidence/alg19-public-fixtures-zonemd-20261215/`.
