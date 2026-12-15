# Timeline

All dates 2026 UTC unless noted.

- **2026-08-10** — IANA assigns DNSSEC algorithm 18, ML-DSA-44.
- **2026-11-14** — Verisign MTL stack forks at research commits used in the
  lab (`MTL` fa19f72, `mtl-mode-ldns` 29d32aa, `mtl-mode-nsd` e8a1293,
  `mtl-mode-unbound` 15e5744).
- **2026-11-19** — draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 published.
- **2026-12-03** — IANA assigns algorithm 19, MTL-ML-DSA-44.
- **2026-12-14** — Lab public test zones built on Kenzie with patched
  Verisign forks; patches, independent verifier, cSHAKE correction, chain
  verification and negative tests; audit evidence captured.
- **2026-12-15** — Independent algorithm 18/19 signer built and verified;
  deterministic known-answer vectors; symmetric 18/19 failure fixtures;
  multi-algorithm signer and mixed policy fixtures; stock NSD wire test.
- **2026-12-15** — Public test-zone set names and test matrix work continued
  in the lab; snapshots in `evidence/` are dated.
- **2026-12-15** — `patches/alg19-mtl-cshake.patch` revised: SP 800-185
  cSHAKE128/256 verified independently, bounds-safe streaming prefix,
  multi-block bytepad, empty-customization SHAKE case, cSHAKE KATs and
  regenerated upstream test vectors; upstream `mtltest` 91/91. No message
  sent to the draft authors.
