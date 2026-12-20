# Licences and attribution

Original work in this repository (the Mint, the Assay, vectors, fixtures,
generators, documentation and evidence) is released under the BSD 3-Clause
License in [`../LICENSE`](../LICENSE).

The patch files in [`../patches/`](../patches/) modify upstream projects and
remain under the upstream terms. The full upstream licence texts are kept
here:

| patch | upstream base | licence |
|---|---|---|
| `alg19-mtl-cshake.patch` | Verisign `MTL` at `50ad053` (earlier base `fa19f72`) | Verisign IETF IPR notice and Clear BSD licence; [`MTL-LICENSE.md`](MTL-LICENSE.md) |
| `alg19-ldns-19.patch` | Verisign `mtl-mode-ldns` at `29d32aa` (ldns, NLnet Labs) | NLnet Labs BSD 3-Clause and Verisign fork notice/Clear BSD text; [`ldns-LICENSE.txt`](ldns-LICENSE.txt) |
| `alg19-nsd-19.patch` | Verisign `mtl-mode-nsd` at `e8a1293` (NSD, NLnet Labs) | NLnet Labs BSD 3-Clause and Verisign fork notice/Clear BSD text; [`NSD-LICENSE.txt`](NSD-LICENSE.txt) |
| `alg19-unbound-19.patch`, `alg19-unbound-openssl4.patch` | Verisign `mtl-mode-unbound` at `c2ba247`, earlier base `15e5744` (Unbound 1.26.3, NLnet Labs) | NLnet Labs BSD 3-Clause and Verisign fork notice/Clear BSD text; [`Unbound-LICENSE.txt`](Unbound-LICENSE.txt) |

The Verisign Clear BSD text in these files includes the licence conditions
and the IETF IPR declaration references; it states that no express or implied
patent rights are granted except as provided there.

Test-only key seeds and deterministic vectors are public test material, not
production keys. No upstream project endorses this repository.
