# Independent signer served by stock NSD

Lab wire test on R710, no public deployment.

- Stock NSD 4.10.1 from upstream tarball (SHA-256
  `c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`),
  built with `--disable-systemd --without-ssl`.
- Zone `nineteen.polkadot.` signed with `mint/sign-mtl19.py` (algorithm 19,
  deterministic test inputs); no Verisign NSD fork in the serving path.
- Patched Unbound 1.21.0 with the zone DS as trust anchor returned `ad` for
  `www.nineteen.polkadot A +dnssec +tcp` and logged
  `MTL signature (19) - Full Signature Verification SUCCESS!`.
- `nsd-checkzone`: `zone nineteen.polkadot is ok`.

Evidence: `evidence/alg19-independent-wire-20261215/`.
