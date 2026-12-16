# Showme live application and compact-denial checks — 2026-12-16

The six public suite zones carry real application data served by the OVH SYD1
test endpoint `showme` (139.99.222.241, 2402:1f00:8102:100::8f8).

- `live-application-checks.txt`: PASS 122 checks. For each of `thirteen`,
  `eighteen`, `nineteen`, `3teen-9teen`, `quanta-classic`, `quantum-jewels`:
  A/MX/CAA/HTTPS records with AD+RRSIG; `_443._tcp.app`, `_25._tcp.smtp`,
  `_465._tcp.smtp`, `_993._tcp.smtp` TLSA `3 1 1` matching the live server
  certificate SPKI; OpenSSL DANE validation; smtplib STARTTLS certificate
  verification and MAIL/RCPT/DATA; SSHFP matching three live host keys;
  SMIMEA `3 0 1`/`3 1 1` matching the S/MIME certificate and email SAN;
  OPENPGPKEY standard Ed25519 key and RFC 9980 key, parsed by `sq packet dump`.
  Also GnuPG `--auto-key-locate dane` live retrieval for
  `showme@thirteen.sk8scott.love` and OpenSSH `VerifyHostKeyDNS=yes` on
  `ssh.thirteen.sk8scott.love`.
- `live-nxname-checks.txt`: PASS 13 checks. `nxname.thirteen.sk8scott.love`
  delegated from `thirteen` with DS; authoritative NSEC `NXNAME` bitmap and
  RRSIG; patched Unbound AD for parent DS, child DNSKEY/SOA, positive A and
  compact NODATA for missing names; explicit type 128 query FORMERR; public
  resolver observation: Cloudflare `1.1.1.1` AD with NSEC, Google `8.8.8.8`
  and Quad9 `9.9.9.9` SERVFAIL.
- `live-suite-check.txt`: PASS 276 existing suite checks after the application
  profile update.
- `certbot-and-certificate.txt`: Let's Encrypt certificate for the twelve
  `app`/`smtp` names, issued under the zone CAA `letsencrypt.org`, valid
  2026-12-16 to 2027-03-16.
- `smime-cms.txt`: S/MIME certificate SAN, SMIMEA hashes and OpenSSL CMS
  sign/verify result.
- `server-status.txt`: running services and listening ports on the test server.

Profile and public certificate are in `fixtures/showme/showme-app-profile.json` and
`fixtures/showme/showme-app-smime-cert.pem`. The private keys, deploy key and console
password are in the private repository.
