# RFC 9824 compact-denial fixtures

Test-only fixtures for Compact Denial of Existence (RFC 9824) using the
`NXNAME` meta-type (type 128). Signed with the fixed Ed25519 test keys in
`../test_ec_keys.py` for `compact.test.`.

| File | Contents |
|---|---|
| `compact.test.zone` | Unsigned test zone. |
| `compact-nsec.signed`, `compact-nsec.ds` | Signed compact response fixture for nonexistent `nothere.compact.test.` using one dynamic NSEC with bitmap `RRSIG NSEC NXNAME`. |
| `compact-nsec3.signed`, `compact-nsec3.ds` | Signed compact response fixture for the same name using NSEC3 `1 0 0 -`, bitmap `NXNAME` only and next hash = hash + 1. |

Verify with Assay in compact-denial mode:

```sh
python3 assay/verify-mtl19.py mint/compact-fixtures/compact-nsec.signed \
  --at-time 20261220000000 --require-algorithms 15 \
  --compact-denial nothere.compact.test.
python3 assay/verify-mtl19.py mint/compact-fixtures/compact-nsec3.signed \
  --at-time 20261220000000 --require-algorithms 15 \
  --compact-denial nothere.compact.test.
```

`NXNAME` is a meta-type and is not accepted as ordinary zone input. It appears
only in the NSEC/NSEC3 type bitmap of a compact-denial response. The fixtures
exercise signing and verification; dynamic authoritative response generation
and the EDNS Compact Answers OK flag are described in `../../docs/NEW-STANDARDS.md`.
