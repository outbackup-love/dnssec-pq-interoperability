# postquantum.love public validation parent — 2026-12-16

`postquantum.love` is a public validation parent bought at Porkbun. The
Porkbun zone is signed with algorithm 13 and delegates ten signed children to
`ns.postquantum.love.` (lab host, IPv4 `139.99.227.152`, IPv6
`2402:1f00:8102:100::93f`). The parent DS at `.love` is
`2371 13 2 2E77086E0D6D6249A74729DFF28B5CAE9FFA0C4F524AE1555D07CAAD10A52115`.
The default Porkbun parking ALIAS and wildcard CNAME were removed.

## Children

Signed with `Mint` from this repository (`v0.3.2`, `9a00f8a`), NSEC, 30-day
validity, with apex and `www` A/AAAA records pointing at lab host. `Assay`
passes every DS digest with `--require-algorithms`. Snapshots of signed zones
and DS files are in `zones/`.

| zone | algorithms |
| --- | --- |
| `thirteen.postquantum.love` | 13 |
| `fourteen.postquantum.love` | 14 |
| `fifteen.postquantum.love` | 15 |
| `sixteen.postquantum.love` | 16 |
| `eighteen.postquantum.love` | 18 |
| `nineteen.postquantum.love` | 19 |
| `3teen-8teen.postquantum.love` | 13+18 |
| `3teen-9teen.postquantum.love` | 13+19 |
| `8teen-9teen.postquantum.love` | 18+19 |
| `quanta-classic.postquantum.love` | 13+18+19 |

## Validation matrix

`matrix.json` and `matrix.md` record `dig +dnssec www.<zone>.postquantum.love A`
against Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9` and the
patched Unbound on lab host `<lab-validator>:5357`. All ten names answer NOERROR
`139.99.227.152` at every resolver. AD flags:

- Cloudflare sets AD for 13, 14, 15, 18 and mixed zones with a supported path;
  no AD for algorithm 16 or 19 alone.
- Google sets AD for 13, 14, 15 and mixed zones with 13; no AD for 16, 18, 19,
  `8teen-9teen`.
- Quad9 sets AD for 13, 14, 15, 16 and mixed zones with a supported path; no AD
  for 18, 19, `8teen-9teen`.
- Patched Unbound sets AD for all ten zones, including `nineteen` and
  `8teen-9teen`.

`delv @1.1.1.1` (local validator) reports `fully validated` for 13, 14, 15
and 16 and `unsigned answer` for `eighteen` and `nineteen`; see `delv.txt`.
`trace-fifteen.txt` shows root to `.love` delegation, `postquantum.love` DS
and NS referral, and the child DS signed by algorithm 13 in the parent.

`SHA256SUMS` covers every file in this directory.
