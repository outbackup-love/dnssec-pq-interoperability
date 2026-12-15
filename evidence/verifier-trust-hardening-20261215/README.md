# Verifier trust-binding and input-hardening evidence — 2026-12-15

Addresses external review notes 3.1–3.4 on `assay/verify-chain.py` and
`assay/verify-mtl19.py`.

## 3.1 Key tag is not a cryptographic identity

- `assay/verify-mtl19.py` stores each DNSKEY's full RDATA SHA-256 identity
  (`keyid`) and records exact `(alg, tag, keyid)` tuples for valid DNSKEY
  RRset signatures. `--require-dnskey-signers` accepts
  `ALG:TAG:RDATA_SHA256`; the two-field form remains for display/compatibility
  but the chain verifier always passes the exact key id.
- `assay/verify-chain.py` preserves exact key entries with full RDATA and
  key id; `matching_ds()` matches the DS digest over exact child DNSKEY
  RDATA, and the exact matched key id must be among the keys that validly
  signed the DNSKEY RRset and must sign the child DNSKEY RRset through the
  Assay.
- Root anchor matching compares exact DNSKEY RDATA/key ids, not tags alone.

## 3.2 Completeness and separate results

- `assay/verify-chain.py` invokes the child verifier with
  `--require-algorithms` derived from the child's usable DNSKEY algorithms
  (or an explicit `--require-algorithms`) and with exact
  `--require-dnskey-signers`.
- Chain output reports `CHAIN`, `CRYPTO`, `COVERAGE`, `DENIAL NOT_CHECKED`
  and `ZONEMD NOT_CHECKED` separately before the final `PASS`/`FAIL`.
- `assay/verify-mtl19.py` reports `CRYPTO` and `COVERAGE` separately (and
  `CHAIN`/`DENIAL`/`ZONEMD` as `NOT_CHECKED`).

## 3.3 DNSKEY protocol, flags, signer and labels

- DNSKEY protocol must be 3 and the Zone Key flag (0x0100) must be set;
  keys with the REVOKE flag (0x0080) are excluded as signers. Root trust
  anchors with invalid protocol/flags/revocation are rejected.
- RRSIG signer must equal the signing zone apex.
- RRSIG Labels must equal the owner label count (excluding `*` for a
  wildcard owner), and the covered type must match the RRset and be a valid
  RRSIG covered type.
- Owners outside the zone are rejected in the Assay zone verifier.

## 3.4 Parser cannot silently omit records

- `assay/verify-mtl19.py` now requires a documented canonical input format:
  one RR per line, absolute owner, explicit TTL, class `IN`, supported type
  and RDATA; blank lines and `;` comments are allowed.
- Directives (`$ORIGIN`, `$TTL`), relative/omitted owners, multiline or
  parenthesized records, unsupported types and malformed lines fail
  explicitly with file and line number. Nothing is silently skipped.

## Checks

- `assay/test-verifier.py --work-dir <scratch>`: 12 checks including exact
  key-id accept/reject, malformed-input rejection, DNSKEY protocol/Zone Key
  flag, RRSIG labels/signer and coverage separation.
- Live `assay/verify-chain.py` run passed `CHAIN`, `CRYPTO`, `COVERAGE` and
  final `PASS` for `quanta-classic.sk8scott.love.` (`chain-live.txt`).
- Existing vector checks, algorithm 8/13/18/19 zone checks and CI pass;
  algorithm 13 fixtures/vectors added at the same time (`mint/fixtures/alg13/`,
  `mint/vectors/alg13-vectors.json`, 40/40 fixture scenarios).
