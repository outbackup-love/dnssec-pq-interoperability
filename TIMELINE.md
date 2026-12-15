# Timeline

All dates 2026 UTC unless noted. Commit links point to this public repository.

- **2026-08-10** — IANA assigns DNSSEC algorithm 18, ML-DSA-44.
- **2026-11-14** — Verisign MTL stack forks at research commits used in the
  lab (`MTL` fa19f72, `mtl-mode-ldns` 29d32aa, `mtl-mode-nsd` e8a1293,
  `mtl-mode-unbound` 15e5744).
- **2026-11-19** — draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 published.
- **2026-12-03** — IANA assigns algorithm 19, MTL-ML-DSA-44.
- **2026-12-11** — Level1Techs Forum post by sk8Scott, "ML-DSA-44 everywhere:
  BIND 9.21.28, OpenSSH 10.6, Stalwart. Dig it yourself o.O check my work",
  reports BIND 9.21.28 inline-signed child zones using algorithm 18 and
  13+18 dual signing:
  <https://forum.level1techs.com/t/ml-dsa-44-everywhere-bind-9-21-28-openssh-10-6-stalwart-dig-it-yourself-o-o-check-my-work/261950>.
- **2026-12-14** — Lab public test zones built on Kenzie with patched
  Verisign forks; patches, independent verifier, cSHAKE correction, chain
  verification and negative tests; audit evidence captured. Initial public
  evidence bundle (now `mint/`, `assay/`, `patches/`, `docs/`, `evidence/`):
  commit
  [`c585e14`](https://github.com/outbackup-love/dnssec-pq-interoperability/commit/c585e14260848772a4cb33c82df5847015966576).
- **2026-12-15** — Independent algorithm 18/19 signer built and verified;
  deterministic known-answer vectors; symmetric 18/19 failure fixtures;
  multi-algorithm signer and mixed policy fixtures; stock NSD wire test.
  Published in commit
  [`c585e14`](https://github.com/outbackup-love/dnssec-pq-interoperability/commit/c585e14260848772a4cb33c82df5847015966576).
- **2026-12-15** — Public resolver matrix snapshot (20 zones, five resolvers):
  commit
  [`3ec0037`](https://github.com/outbackup-love/dnssec-pq-interoperability/commit/3ec0037a9e7097a0c38f2769124b545afbe16bc9).
- **2026-12-15** — Verifier hardening: signature completeness,
  `--at-time`, strict DS-matched DNSKEY signers, key-tag collision handling,
  MTL path bounds, `-O` refusal, P-256 curve check: commit
  [`c4b9849`](https://github.com/outbackup-love/dnssec-pq-interoperability/commit/c4b9849f7d09c9b014f93fadcac19f21589e801e).
- **2026-12-15** — `ldns-verify-zone` ladder-cache four-test reproduction and
  upstream issue draft (not sent): commit
  [`9a7eed5`](https://github.com/outbackup-love/dnssec-pq-interoperability/commit/9a7eed53dd89545c442c5dfd21891841a89bfebe).
- **2026-12-15** — `patches/alg19-mtl-cshake.patch` revised: SP 800-185
  cSHAKE128/256 verified independently, bounds-safe streaming prefix,
  multi-block bytepad, empty-customization SHAKE case, cSHAKE KATs and
  regenerated upstream test vectors; upstream `mtltest` 91/91. No message
  sent to the draft authors. Commit
  [`792a753`](https://github.com/outbackup-love/dnssec-pq-interoperability/commit/792a753b7b6e3615a9cfd4234906ddc108ea37a8).
- **2026-12-15** — Public release
  [`v0.1.0`](https://github.com/outbackup-love/dnssec-pq-interoperability/releases/tag/v0.1.0):
  BSD 3-Clause licence for original work with upstream patch licences and
  notices, GitHub Actions CI, and release metadata.
- **2026-12-15** — Rollover evidence and tooling published: R710 16-stage
  ZSK/KSK trial, live `.polkadot` 8-stage drill with rollback/restore and
  old-key retention, cached-Unbound bogus-recovery probe, legacy `cccp`
  retirement to `cccp19`, and public `rollover19.sk8scott.love` baseline S0
  (`docs/ALG19-ROLLOVER19-PUBLIC.md`, `docs/ALG19-POLKADOT-ROLLOVER-LIVE.md`).
- **2026-12-15** — Block utilities renamed: `independent/` becomes `mint/`
  (the Mint) and `verifier/` becomes `assay/` (the Assay). Release
  [`v0.2.0`](https://github.com/outbackup-love/dnssec-pq-interoperability/releases/tag/v0.2.0).
- **2026-12-15** — Public `rollover19.sk8scott.love` KSK rollover cycle S0–S5
  completed: 5/5 stages PASS with 330 s waits; final K2 KSK tag `22027`, Z1
  tag `33421`, parent DS2 tag `22027`; K1 tag `12597` retired from DNSKEY and
  retained for rollback. Evidence:
  `evidence/alg19-rollover19-cycle-20261215/`.
- **2026-12-15** — Algorithm support notes and roadmap recorded in
  `docs/ALGORITHMS.md` (target set 7, 8, 10, 13–19, 23; 17 last).
  Algorithm 8 (RSA/SHA-256) added to Mint and Assay with RFC 3110 DNSKEY
  encoding, RFC 5702 signatures, 39-check vectors including the RFC 5702
  §6.1 example, and a 10-scenario fixture group; combined 8/18/19 fixture
  run passes 30/30.
- **2026-12-15** — Public resolver matrix refreshed: 25 zones (10 valid, 15
  failure or policy) at seven resolvers, adding `rollover19` final S5,
  `nsec3-18/19`, `wildcard18/19`, `cccp19`, stock BIND 9.21.28 and stock
  Unbound 1.21.0. Evidence:
  `evidence/alg19-resolver-matrix-20261215-refresh/`.
- **2026-12-15** — RFC 8976 ZONEMD SHA-384 and SHA-512 added to all 25
  public test zones (weekly valid zones, `rollover19` final serial
  `2026121505`, and 19 regenerated static fixtures with unchanged DS values).
  Mint `--zonemd`, Assay ZONEMD RR support and independent
  `assay/verify-zonemd.py`; RFC 8976 Appendix A examples pass. Evidence:
  `evidence/alg19-zonemd-20261215/`,
  `evidence/alg19-public-fixtures-zonemd-20261215/`.
- **2026-12-15** — Algorithm 13 fixture/vector gap closed: `mint/vectors/alg13-vectors.json` (35 checks including RFC 6605 §6.1) and `mint/fixtures/alg13/` (10 scenarios); combined 40-scenario fixture run with 8/13/18/19 passes with patched NSD/Unbound.
- **2026-12-15** — Assay trust hardening after external review 3.1–3.4: exact DS-matched DNSKEY RDATA/key-id binding through `verify-mtl19.py` and `verify-chain.py`; chain invokes `--require-algorithms`; separate CHAIN/CRYPTO/COVERAGE and DENIAL/ZONEMD status reporting; DNSKEY protocol/Zone Key/revoked, signer-name, labels and covered-type checks; strict canonical zone parser rejects malformed or unsupported input. Evidence: `evidence/verifier-trust-hardening-20261215/`.
