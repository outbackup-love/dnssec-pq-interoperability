# Independent signer on the wire with stock NSD — 2026-12-15

Zone `nineteen.polkadot.` signed with `valkyrie/alg19-independent/sign-mtl19.py`
(algorithm 19) and served by stock NSD 4.10.1 built from
`nsd-4.10.1.tar.gz` (sha256
`c0190f923f0095995f2e6331dacd92c6e1f4d578b880d61690602b43a5acfd84`,
configure `--prefix=... --disable-systemd --without-ssl`). No Verisign NSD
fork or patch is involved in serving.

The validating resolver is patched Unbound 1.21.0 with the patched MTL
library, using the zone DS `45513 19 2 1C5B...4567` as its trust anchor.

## Result

- Stock NSD `nsd-checkzone`: `zone nineteen.polkadot is ok`.
- Query `www.nineteen.polkadot A +dnssec +tcp` through patched Unbound:
  `status: NOERROR`, flags `qr rd ra ad`, RRSIG `A 19 3 ... 7355`.
- Unbound log: `MTL signature (19) - Full Signature Verification SUCCESS!`
  and `validation success www.nineteen.polkadot. A IN`.
- `wire.zone` is the signed zone; no private keys are in this directory.

## Files

- `wire.zone` — signed zone output of the independent signer
- `wire.ds` — DS trust anchor
- `nsd.conf`, `unbound.conf` — test configs
- `query.txt` — dig response
- `unbound-validation.txt` — validator log lines
- `stock-nsd-version.txt`, `nsd-checkzone.txt`
- `SHA256SUMS`
