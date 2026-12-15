# Independent signer served by stock NSD — 2026-12-15

Lab wire test, local R710 only. No public deployment.

- Stock NSD 4.10.1 built from upstream tarball:
  `c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`,
  `--disable-systemd --without-ssl`.
- Zone `nineteen.polkadot.` signed by `valkyrie/alg19-independent/sign-mtl19.py`
  (algorithm 19, deterministic test inputs); no Verisign NSD fork or patch
  in the serving path.
- Patched Unbound 1.21.0 with the zone DS as trust anchor returned `ad` for
  `www.nineteen.polkadot A +dnssec +tcp` and logged
  `MTL signature (19) - Full Signature Verification SUCCESS!`.
- `nsd-checkzone`: `zone nineteen.polkadot is ok`.
- Evidence: `evidence/alg19-independent-wire-20261215/` (public zone, DS,
  configs, query, logs, versions, SHA256SUMS; no private keys).

This completes the wire-side proof for the independent signer before public
deployment.
