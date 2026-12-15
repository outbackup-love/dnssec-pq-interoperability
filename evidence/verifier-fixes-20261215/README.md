# Independent verifier review fixes — 2026-12-15

Findings fixed in `assay/verify-mtl19.py`, `assay/verify-chain.py`,
`mint/verify-vectors.py` and `mint/sign-mtl19.py`:

- Chain verifier passes exact DS-matched `ALG:TAG` bindings to the child
  verifier; a DS-matched KSK must sign DNSKEY.
- Completeness via `--require-algorithms`; `--verify-present` mode;
  validity window enforcement with `--at-time`; `-O` refusal in
  `verify-vectors.py`; DNSKEY lookup by full candidate list; strict MTL
  auth-path bounds; P-256 curve OID check; multi-KSK summary/DS checks.

Captured checks: `verify-valid19.txt`, `verify-multi.txt`,
`verify-rollover-s3.txt`, `completeness-no19-require.txt`,
`completeness-no19-present.txt`, `time-expired.txt`,
`require-signer-bad.txt`, `vectors-normal.txt`, `vectors-O-refusal.txt`,
`chain-quanta-classic.txt`, `ec-p384-rejected.txt`, `SHA256SUMS`.
