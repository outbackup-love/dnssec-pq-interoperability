# Independent algorithm-19 signer evidence — 2026-12-15

Independent Python/OpenSSL signer vectors and patched-Unbound validation for
algorithms 18 and 19.

- `test.zone`, `signed18.zone`/`signed18.ds`, `signed19.zone`/`signed19.ds`:
  unsigned input and independently signed algorithm-18 and algorithm-19
  zones with their DS records.
- `rich.zone`, `rich.signed`, `rich.ds`: richer RRset fixture signed with
  algorithm 19 and its DS.
- `verify-mtl19.txt`: independent verifier output.
- `unbound18-validation.txt`, `unbound19-validation.txt`,
  `unbound-rich-validation.txt`: patched Unbound validation captures.

`SHA256SUMS` covers the listed capture files.
