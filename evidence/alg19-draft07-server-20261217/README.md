# Algorithm 19 draft 07 isolated server check — 2026-12-17

Stock NSD 4.10.1 served two Mint-signed algorithm-19 zones on loopback port
15490 without deduplication. Patched Unbound 1.21.0 with
`patches/draft07/alg19-unbound-19.patch` listened on loopback port 15491 and
used each zone DS as a trust anchor.

- `draft07.suite.sk8scott.love` was signed with Mint `--mtl-draft 07`.
  `www.draft07.suite.sk8scott.love A +dnssec +tcp` returned `NOERROR` with
  `ad`, and Unbound logged `MTL signature (19) - Full Signature Verification
  SUCCESS!` and `validation success www.draft07.suite.sk8scott.love. A IN`.
- `draft05.suite.sk8scott.love` was signed with Mint default draft 05. The
  same draft 07 Unbound returned `SERVFAIL`, confirming the parser does not
  accept the draft 05 leading `0x01` octet.
- Both servers were stopped after the queries. Port 15490 and port 15491 were
  closed and no live zone or server changed.

`tests/test-draft07-server.py` runs the check. The script builds keys from the
public deterministic seeds, signs both zones, starts NSD and Unbound in a
work directory, captures query output, build and rollback records, and writes
the files copied here. `build.txt` records the binary hashes and versions;
`rollback.txt` records process shutdown and closed ports. `SHA256SUMS` covers
the files.
