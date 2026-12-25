# Evidence: encrypted stream transport on the public validator 2026-12-26

## Summary

DoT and DoH front ends were added on the public algorithm-19 validator host
(`<lab-validator>`) in front of the patched Unbound service (`alg19-unbound`,
TCP 5357), using `dnsdist 2.1.4` and the existing Let's Encrypt certificate for
`kenzie.outbackup.love`. DoQ is not offered: the packaged dnsdist 2.1.4 build
has no QUIC support.

## Host changes

- Package: `dnsdist.x86_64 2.1.4-1.fc45` (Fedora 45), with abseil-cpp, re2,
  libsodium, tinycdb, luajit.
- Service: `dnsdist.service` enabled and active.
- Config: `/etc/dnsdist/dnsdist.conf` (root:dnsdist 0640): `setACL({"0.0.0.0/0",
  "::/0"})`, `newServer({address="127.0.0.1:5357", tcpOnly=true})`, DoT bind on
  TCP 853, DoH bind on TCP 4443, console key set.
- TLS: certificate and key for `kenzie.outbackup.love` copied from Caddy's
  CertMagic storage to `/var/lib/dnsdist/tls/` (dnsdist:dnsdist, dir 750, files
  640). Subject `CN=kenzie.outbackup.love`; issuer Let's Encrypt YE1; validity
  2026-12-08 to 2027-03-08; EC P-384.
- `alg19-unbound` untouched: same PID 103500, active, TCP/UDP 5357 answering
  with `ad`.

DoQ: `addDOQLocal()` returns "DNS over QUIC support is not present!" on this
build; no DoQ listener exists.

## Off-host checks from the lab host (`<lab-host>`)

Commands and raw output are in `probe-output.txt`; probe script is
`dns-probe-dot.py` (stdlib DoT; DoH via `curl --http2` because the dnsdist DoH
frontend answers HTTP/1.1 with 505).

```
$ openssl s_client -connect kenzie.outbackup.love:853 -servername kenzie.outbackup.love -alpn dot
subject=CN=kenzie.outbackup.love
issuer=C=US, O=Let's Encrypt, CN=YE1
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
ALPN protocol: dot
Verify return code: 0 (ok)

$ python3 dns-probe-dot.py --mode dot --name algorithm-apostle.com --type SOA
DoT kenzie.outbackup.love:853 algorithm-apostle.com SOA
  bytes=5378 rcode=0 qr=1 tc=0 ra=1 ad=1 answers=3
$ python3 dns-probe-dot.py --mode dot --name zone-zealot.net --type A
DoT kenzie.outbackup.love:853 zone-zealot.net A
  bytes=5477 rcode=0 qr=1 tc=0 ra=1 ad=1 answers=4
$ python3 dns-probe-dot.py --mode doh --name algorithm-apostle.com --type SOA
DoH https://kenzie.outbackup.love:4443/dns-query algorithm-apostle.com SOA
  bytes=5378 rcode=0 qr=1 tc=0 ra=1 ad=1 answers=3
$ python3 dns-probe-dot.py --mode doh --name zone-zealot.net --type A
DoH https://kenzie.outbackup.love:4443/dns-query zone-zealot.net A
  bytes=5477 rcode=0 qr=1 tc=0 ra=1 ad=1 answers=4
```

Plain TCP 5357 after the change:

```
$ dig +tcp @<public-ip> -p 5357 algorithm-apostle.com SOA +dnssec
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 1
```

Endpoints: DoT `kenzie.outbackup.love:853/tcp` (ALPN dot); DoH
`https://kenzie.outbackup.love:4443/dns-query` (HTTP/2 POST
`application/dns-message`); DoQ not offered. Plain DNS remains TCP/UDP 5357
with UDP TC at the 1,232-octet buffer.

## Limits

- DoH is on port 4443; port 443 is served by Caddy on the host and was not
  changed. Caddy also owns renewal of the certificate; the dnsdist copy is a
  snapshot that must be refreshed on renewal (not automated here).
- DoT/DoH rely on certificate verification against the public name; neither
  transport was tested with a QUIC client.
- The resolver's upstream queries to authoritative servers remain UDP with TCP
  fallback; these listeners change the client-facing transport only.
