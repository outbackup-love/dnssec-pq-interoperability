# Verifier trust-binding and input-hardening evidence — 2026-12-15

Review items 3.1–3.4 on `assay/verify-mtl19.py` and
`assay/verify-chain.py`.

- **Exact key identity:** DNSKEY RDATA SHA-256 (`keyid`) bound through
  `--require-dnskey-signers ALG:TAG:RDATA_SHA256`, DS matching and root
  anchor matching; two-field form retained for display only.
- **Completeness/results:** chain passes `--require-algorithms` and exact
  signers; output reports `CHAIN`, `CRYPTO`, `COVERAGE`, `DENIAL NOT_CHECKED`
  and `ZONEMD NOT_CHECKED` separately.
- **Semantics:** DNSKEY protocol 3, Zone Key flag, revoked-key exclusion;
  RRSIG signer, Labels (wildcard-aware) and covered type; owners outside
  zone rejected.
- **Strict parser:** canonical one-RR-per-line input; directives, relative
  or omitted owners, multiline/parenthesized records, unknown types and
  malformed lines fail with file/line.

Checks at capture: `assay/test-verifier.py` 12 checks (current suite has
17 checks including CDS/CDNSKEY), live `verify-chain.py` PASS for
`quanta-classic.sk8scott.love`, 40/40 fixture scenarios and CI pass. Files:
`test-verifier.txt`, `chain-live.txt`, `README.md`, `SHA256SUMS`.
