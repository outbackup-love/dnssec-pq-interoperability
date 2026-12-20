# nineteen.postquantum.love draft 07 cutover — 2026-12-17

`nineteen.postquantum.love` was moved from MTL draft 05 to draft 07, one zone
at a time. The same keys and parent DS were retained; the draft 05 signed
snapshot, unsigned zone and backup copy were kept for rollback.

- Before: serial `2026121702`, draft 05 signatures (`AQA...` base64 prefix,
  leading `0x01`), draft 05 patched Unbound on lab host returned `ad`, local
  draft 07 patched Unbound rejected the draft 05 signature.
- After: serial `2026121703`, Mint re-signed with `--mtl-draft 07`, RRSIG A 19
  expiry `2027-01-16 10:50:54 UTC` (`AAB...` base64 prefix, Flags `0x0000`,
  no type octet), deployed to lab host BIND and propagated to NS-Global.
- NS-Global copies match primary for SOA, NS, DNSKEY, apex A and `www A`, with
  the draft 07 algorithm-19 RRSIG preserved.
- Resolver results after cutover: Cloudflare, Google and Quad9 return NOERROR
  without `ad`; lab host draft 05 patched Unbound returns SERVFAIL; local draft
  07 patched Unbound returns NOERROR with `ad` and logs `MTL signature (19) -
  Full Signature Verification SUCCESS!`.
- Monitor: `tools/monitor-draft07-zone.py --zone nineteen.postquantum.love
  --resolver 127.0.0.1 --resolver-port 15493` returns `RESULT PASS` for
  serial parity, 720.0 hours of RRSIG lifetime, parent DS and draft 07
  validator `ad`.
- Rollback: the draft 05 signed/zone/DS snapshot and keys are retained;
  `before-nineteen-draft05.signed` passes Assay with `--mtl-draft 05`.
  `rollback.txt` lists the backup paths and procedure. No rollback was
  deployed during this step.

`before-resolver-matrix.txt`, `after-resolver-matrix.txt`, `monitor-after.txt`,
`before-draft07-unbound-query.txt`, `before-draft07-unbound-log.txt`,
`after-draft07-unbound-query.txt`, `after-draft07-unbound-log.txt`,
`after-draft05-unbound-log.txt` and `checks.txt` are the captures;
`before-nineteen-draft05.*` and `after-nineteen-draft07.*` are the before and
after snapshots. `SHA256SUMS` covers the files.
