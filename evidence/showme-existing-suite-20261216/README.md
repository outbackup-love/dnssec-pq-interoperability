# Showme suite on existing sk8scott.love zones — 2026-12-16

The full suite moved from temporary showme names onto existing zones:

- `thirteen.sk8scott.love` (13, new delegation; KSK 16561, DS `16561 13 2 35b096890926ecc17dc337cc7d250a4d8b11cc216d13081a785faa35f1acfadf`)
- `eighteen.sk8scott.love` (18)
- `nineteen.sk8scott.love` (19)
- `3teen-9teen.sk8scott.love` (13+19)
- `quanta-classic.sk8scott.love` (13+18+19)
- `quantum-jewels.sk8scott.love` (18+19)
- `intimate-showme.polkadot` (19, private lab) already carries the suite.

`rollover19.sk8scott.love` was retired (NS and DS removed at Porkbun; NSD
stanza and zone files archived; DS slot reused for `thirteen`). The four
temporary `*-showme.sk8scott.love` NS records were deleted. Existing zone
keys and DS records were preserved; suite zones are signed with ldns-signzone
from RFC 3597 generic inputs (`mint/to-ldns-input.py`) and served from NSD
generic copies (`mint/to-nsd-generic.py`); Assay and ZONEMD now parse generic
presentation.

Live verification `live-suite-check.txt`: **PASS 276 checks**.

- For each of the six zones: 41 record types through patched Unbound with
  AD, RRSIG, exact new-type wire bytes; parent DS validation; NSEC NXDOMAIN AD.
- Public resolver checks on `loc.<zone>`:
  - Cloudflare: AD on all except alg-19-only `nineteen`.
  - Google and Quad9: AD on the algorithm-13 path (`thirteen`, `3teen-9teen`,
    `quanta-classic`), no AD on 18-only/19-only/18+19.
  - Patched Unbound: AD on all six.

lab host backup: `<remote-home>/alg19/backups-20261216-suite-migration/`.
