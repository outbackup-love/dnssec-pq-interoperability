# Independent verifier review fixes — 2026-12-15

Static review findings addressed in `verify-mtl19.py`, `verify-chain.py`,
`verify-vectors.py` and `sign-mtl19.py`. Lab checks captured in this directory.

| Review finding | Fix |
|---|---|
| `verify-chain.py` final child DNSKEY authentication | Chain now passes DS-matched `ALG:TAG` pairs to `verify-mtl19.py --require-dnskey-signers`; at least one DS-matched KSK must validly sign the DNSKEY RRset before PASS |
| `verify-mtl19.py` signature completeness | Added `--require-algorithms 13,18,19` (listed algorithms must validly sign every RRset) plus `--verify-present` mode; missing algorithm signature fails |
| Inception/expiration not enforced | Both verifiers now enforce `inc <= evaluation_time <= exp`; `--at-time` selects YYYYMMDDHHMMSS or Unix time; default is current UTC |
| `verify-vectors.py` assertions under `-O` | Refuses execution unless `__debug__` is true; `-O` exits nonzero |
| DNSKEY lookup by 16-bit tag only | Keys stored as a list per tag; candidates filtered by algorithm; each candidate tried |
| MTL auth path stops early / sibling count | Enforces rung size equals `1 << sib_count`, leaf alignment to rung, exact rung at final step, non-empty ladder, no trailing/truncated bytes |
| ECDSA P-256 curve check | `sign-mtl19.py` checks both id-ecPublicKey OID and prime256v1 curve OID; P-384 key rejected |
| Multi-KSK verifier summary | Prints and checks every KSK DS digest; `--require-dnskey-signers` verified on two-KSK s3 rollover stage |

Captured checks:

- `verify-valid19.txt` — alg19 zone with `--require-algorithms 19`: PASS
- `verify-multi.txt` — triple 13+18+19 with `--require-algorithms 13,18,19`: PASS
- `verify-rollover-s3.txt` — two alg19 KSKs both signing DNSKEY: PASS
- `completeness-no19-require.txt` — triple zone with all alg19 RRSIGs
  removed and `--require-algorithms 13,18,19`: FAIL
- `completeness-no19-present.txt` — same zone in `--verify-present` mode:
  PASS (present signatures valid; completeness not claimed)
- `time-expired.txt` — `--at-time` after expiration: FAIL
- `require-signer-bad.txt` — wrong required DNSKEY signer tag: FAIL
- `vectors-normal.txt` — 87 checks PASS
- `vectors-O-refusal.txt` — `python3 -O` refused, nonzero
- `chain-quanta-classic.txt` — chain verifier from root anchors: PASS
- `ec-p384-rejected.txt` — P-384 key rejected for algorithm 13
