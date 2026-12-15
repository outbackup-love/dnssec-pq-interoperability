# Multi-algorithm signer and policy fixtures

`mint/sign-mtl19.py` supports algorithms 13, 18 and 19 singly or combined
with repeatable `--alg-key ALG:KSK[:ZSK]`.

- Each configured algorithm publishes DNSKEY/RRSIG sets and one DS per KSK;
  its KSK signs DNSKEY and its ZSK signs other RRsets.
- `--fault` accepts an optional `:ALG` suffix; `omit-a` and `omit-dnskey`
  drop one algorithm's RRSIG.
- Mixed `13+18+19` zone validation passes Assay for every RRSIG/DS and
  patched Unbound returns `ad` with all three DS trust anchors.

Policy fixtures in `mint/policy-fixtures/` cover 11 scenarios (valid
mixed sets and downgrade/upgrade faults with `harden-algo-downgrade` on
and off): 11/11 pass. Generator and validator:
`mint/gen-policy-zones.py`, `mint/validate-policy-fixtures.py`.
