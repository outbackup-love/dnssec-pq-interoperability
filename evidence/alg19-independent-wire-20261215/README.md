# Independent signer on the wire with stock NSD — 2026-12-15

Zone `nineteen.polkadot.` signed with `mint/sign-mtl19.py` (algorithm 19)
and served by stock NSD 4.10.1 built from `nsd-4.10.1.tar.gz` (SHA-256
`c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`,
`--disable-systemd --without-ssl`). No Verisign NSD patch is in the
serving path.

Patched Unbound 1.21.0 used the zone DS `45513 19 2 1C5B...4567` as trust
anchor:
- `nsd-checkzone`: zone OK.
- `www.nineteen.polkadot A +dnssec +tcp`: `NOERROR`, flags `qr rd ra ad`,
  RRSIG by ZSK `7355`.
- Unbound log: `MTL signature (19) - Full Signature Verification SUCCESS!`.

Files: `wire.zone`, `wire.ds`, `nsd.conf`, `unbound.conf`, `query.txt`,
`unbound-validation.txt`, `stock-nsd-version.txt`, `nsd-checkzone.txt`,
`SHA256SUMS`.
