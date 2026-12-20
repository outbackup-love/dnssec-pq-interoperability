# postquantum.love validation matrix — 2026-12-16

`dig +dnssec @resolver www.<zone>.postquantum.love A`; all returned NOERROR and `139.99.227.152`.

| zone | algs | Cloudflare 1.1.1.1 | Google 8.8.8.8 | Quad9 9.9.9.9 | lab host patched Unbound :5357 |
| --- | --- | --- | --- | --- | --- |
| `thirteen.postquantum.love` | 13 | AD | AD | AD | AD |
| `fourteen.postquantum.love` | 14 | AD | AD | AD | AD |
| `fifteen.postquantum.love` | 15 | AD | AD | AD | AD |
| `sixteen.postquantum.love` | 16 | no AD | no AD | AD | AD |
| `eighteen.postquantum.love` | 18 | AD | no AD | no AD | AD |
| `nineteen.postquantum.love` | 19 | no AD | no AD | no AD | AD |
| `3teen-8teen.postquantum.love` | 13, 18 | AD | AD | AD | AD |
| `3teen-9teen.postquantum.love` | 13, 19 | AD | AD | AD | AD |
| `8teen-9teen.postquantum.love` | 18, 19 | AD | no AD | no AD | AD |
| `quanta-classic.postquantum.love` | 13, 18, 19 | AD | AD | AD | AD |
