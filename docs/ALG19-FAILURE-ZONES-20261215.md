# Algorithm 18/19 public failure and policy zones

Static test zones under `sk8scott.love`, signed with `mint/sign-mtl19.py`
and served by patched NSD. They are not part of the weekly valid-zone
signing run. Manifest, signed zones, DS files and resolver results:
`evidence/alg19-public-fixtures-zonemd-20261215/` and
`evidence/alg19-resolver-matrix-20261215-refresh/`.

| Zone | Algorithms | Fault / feature | Expected at patched Unbound |
|---|---|---|---|
| `bad-ds18` | 18 | wrong published DS digest | `www` bogus |
| `bad-ds19` | 19 | wrong published DS digest | `www` bogus |
| `bad-key18` | 18 | DNSKEY RRSIG 18 corrupted | `www` bogus |
| `bad-key19` | 19 | DNSKEY RRSIG 19 corrupted | `www` bogus |
| `cccp13-19` | 13+19 | www A RRSIG 19 corrupted; 13 valid | `www` bogus |
| `cccp18` | 18 | www A RRSIG 18 corrupted | `www` bogus |
| `cccp19` | 19 | www A RRSIG 19 corrupted | `www` bogus (`SERVFAIL`) |
| `downgrade-pq` | 18+19 | www A RRSIG 19 corrupted; 18 valid | `www` bogus |
| `downgrade19` | 13+19 | www A RRSIG 19 omitted; 13 valid | `www` bogus |
| `expired18` | 18 | apex A RRSIG expired | apex A bogus; `www` secure |
| `expired19` | 19 | apex A RRSIG expired | apex A bogus; `www` secure |
| `future18` | 18 | apex A RRSIG inception +7 days | apex A bogus; `www` secure |
| `future19` | 19 | apex A RRSIG inception +7 days | apex A bogus; `www` secure |
| `reverse-pq` | 18+19 | www A RRSIG 18 corrupted; 19 valid | `www` bogus |
| `upgrade19` | 13+19 | www A RRSIG 13 corrupted; 19 valid | `www` bogus |
| `nsec3-18` | 18 | NSEC3 denial of existence | secure |
| `nsec3-19` | 19 | NSEC3 denial of existence | secure |
| `wildcard18` | 18 | signed `*` answer | `anything.<zone>` secure |
| `wildcard19` | 19 | signed `*` answer | `anything.<zone>` secure |

DS values, keys and exact Porkbun record IDs are in
`evidence/alg19-public-fixtures-zonemd-20261215/manifest.json` and
`porkbun-records.tsv`. All 19 fixtures include RFC 8976 ZONEMD SHA-384 and
SHA-512 records; keys and DS values were unchanged when ZONEMD was added.
Legacy `cccp` was retired; `cccp19` is the current broken control.
