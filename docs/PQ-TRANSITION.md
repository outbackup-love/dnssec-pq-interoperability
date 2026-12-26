# Post-quantum DNSSEC transition: toolkit position and measurements

Status: 2026-12-26, toolkit 0.4.14.

Sources are individual Internet-Drafts by Joe Abley, not working-group documents:
`draft-jabley-dnsop-pq-dnssec-transition` (Datatracker `-00`, editor's copy
`-01`), `draft-jabley-dnsop-selective-rrsig` (`-00`, editor `-01`),
`draft-jabley-dnsop-local-signing-algorithm-policy` (`-01`, editor `-02`) and
`draft-jabley-regext-allowable-dnssec-parameters` (`-03`, editor `-04`).

## Workstreams and the live estate

| Workstream | Draft action | Estate and toolkit |
|---|---|---|
| Registry | Registries and registrars accept DS records for new algorithms | Parent publishes algorithm 19 DS records (digest type 2, SHA-256) for `algorithm-apostle.com` (18, 19) and `zone-zealot.net` (13, 18, 19). `GoJoe` `epp` profile implements allowable-parameters Section 5.2. |
| Authoritative | Dual sign and omit signatures from UDP responses where needed | The roots and draft 07 zones are dual signed. All RRSIGs are served today. `tools/selective-rrsig-proxy.py` implements the omission rule as a local experiment (`docs/SELECTIVE-RRSIG.md`). |
| Resolver | Local policy keyed on the Reference Algorithm Set; stream transports | Patched Unbound verifies draft 07 algorithm 19 and validates any single secure path (RFC 6840 Section 5.11); stream transport is used after UDP TC; DoT and DoH listeners run on the public validator. |
| Final step | Remove traditional algorithms from the DS RRSet | Not attempted; no zone in the estate has retired a traditional algorithm. |

Dual signing alone provides no post-quantum protection while validators accept
any single valid path to a trust anchor (transition Security Considerations).

## Registry: DS acceptance

Observed from the parent servers (`dig @a.gtld-servers.net <zone> DS +dnssec
+norecurse`):

- `algorithm-apostle.com`: DS `18 2` and `19 2`.
- `zone-zealot.net`: DS `13 2`, `18 2` and `19 2`.

`GoJoe epp` derives the EPP acceptance set from the IANA DNSKEY algorithm
columns (`docs/POLICY-GATES.md`). Manual EPP DS provisioning is the route for
newly assigned algorithms under Section 5.5.2 of the draft; automated
CDS/CDNSKEY acceptance under RFC 10026 needs the algorithm's `Use for DNSSEC
Validation` value at RECOMMENDED or MUST. Algorithms 18 and 19 carry MAY in the
current IANA XML (updated 2026-12-03).

## Authoritative: selective RRSIG omission

The rule, the tool and the limits are in `docs/SELECTIVE-RRSIG.md`; evidence is
in `evidence/selective-rrsig-20261226/`.

- Validation-mandatory algorithms from the committed IANA XML: 5, 7, 8, 10 and
  13 have `impvalid=MUST`; 14 and 15 are RECOMMENDED; 18 and 19 are MAY.
- Unit tests: 20 checks pass (`python3 tests/test-selective-rrsig.py`).
- Loopback experiment (synthetic 13+19 answer, placeholder 32-octet signature
  bytes, reference algorithm set {13, 19}): UDP response 161 bytes carrying
  `RRSIG A 13` only, TC clear; TCP response 251 bytes carrying RRSIG
  algorithms 13 and 19, TC clear. Raw output in
  `evidence/selective-rrsig-20261226/experiment-output.txt`.
- The 18+19 scenario keeps both RRSIGs: neither algorithm is
  validation-mandatory, so the rule forbids omission.
- Real-zone capture through the proxy against the public authoritative
  `ns-mtl.sk8scott.love` over TCP, reference set {13, 18, 19}:
  `zone-zealot.net A` UDP 424 bytes carrying RRSIG A 13 and NS 13 (18 and 19
  omitted), TCP 10,957 bytes carrying 13, 18 and 19; `algorithm-apostle.com
  SOA` UDP 10,850 bytes with TC set and no omission, TCP 10,675 bytes with the
  same 18 and 19 RRSIGs. Raw capture in
  `evidence/selective-rrsig-20261226/real-zone-capture.txt`.
- The DNSKEY RRSet is left intact; this tool keeps all of its covering RRSIGs.
- EDE "Signatures Omitted" has no assigned INFO-CODE (TBD1). The proxy emits EDE
  only with `--ede-enable --ede-code N`, as EDNS option 15 with EXTRA-TEXT
  "Signatures Omitted".

Applied to the live roots: `zone-zealot.net` (13+18+19) has a
validation-mandatory algorithm, 13, in its DS set, so UDP responses could omit
the 18 and 19 RRSIGs and fit the 1,232-octet buffer. `algorithm-apostle.com`
(18+19) has no validation-mandatory algorithm in its DS set, so the rule
permits no omission. No public authoritative server has been changed.

## Resolver: local policy and EDE

The patched Unbound validator requires draft 07 algorithm 19: a zone whose DS or
trust anchor carries algorithm 19 validates under the draft 07 framing; zones
signed under pre-draft-07 framing return SERVFAIL. The policy is keyed on the
authenticated DS RRSet, as the local-policy draft requires, and not on the
signatures present in a response. No EDE "DNSSEC Bogus (Local Policy)" is
emitted; the code is unassigned (TBD1).

End-to-end reduced-response validation (2026-12-26): with the selective proxy in
front of the public authoritative and the parent DS RRsets as local trust
anchors, patched Unbound 1.26.4 returned NOERROR `ad` for `zone-zealot.net A`
over a UDP upstream path carrying only RRSIG A 13 (18 and 19 omitted); stock
Unbound 1.21.0 returned NOERROR `ad` for the same reduced response; for
`algorithm-apostle.com SOA` the proxy returned TC over UDP and Unbound retried
TCP, with both patched instances logging MTL signature 19 Full and Condensed
verification SUCCESS and returning `ad`. Fresh-name proxy counters:
`algorithm-apostle.com TXT` added one UDP query and one TCP query with no
omissions; `zone-zealot.net TXT` added one UDP query, no TCP query and four
omitted RRSIGs. Evidence: `evidence/reduced-response-e2e-20261226/`. The test
configs used `discard-timeout: 30000` so cold-cache algorithm 19 validation
completed; a cold query on R710 loopback took several seconds.

The chain dependency from the draft applies to the estate: the parents of the
two roots (Verisign `.com` and `.net`) are signed with traditional algorithms,
so protection above the estate depends on those signatures.

`Operator-Report` decodes dig's EDE values against the IANA Extended DNS Error
Codes registry (checked 2026-12-26, codes 0-35) into `ede_detail` records
(`code`, `text`, `name`, `source`). The pending purposes "Signatures Omitted"
and "DNSSEC Bogus (Local Policy)" are recognised by EXTRA-TEXT with code `null`
until IANA assigns numbers. See `docs/POLICY-GATES.md`.

## Stream transports

| Endpoint | Transport | Measured 2026-12-26 (off-host) |
|---|---|---|
| `<public-ip>:5357` UDP, EDNS 1,232 | Plain UDP | `algorithm-apostle.com SOA` returns TC, 0 answers, 50 bytes |
| `<public-ip>:5357` TCP | DNS over TCP | `algorithm-apostle.com SOA` returns NOERROR, ad, 5,378 bytes |
| `kenzie.outbackup.love:853` | DoT (TLS 1.3, ALPN dot) | `algorithm-apostle.com SOA` 5,378 bytes ad; `zone-zealot.net A` 5,477 bytes ad |
| `https://kenzie.outbackup.love:4443/dns-query` | DoH (HTTP/2 POST, `application/dns-message`) | Same two answers, sizes and ad; HTTP/1.1 returns 505 (dnsdist 2.1.4 uses nghttp2 and has no HTTP/1.1 listener; RFC 8484 Section 5.2 calls HTTP/2 the minimum recommended version) |
| UDP 853 | DoQ | Not offered: dnsdist 2.1.4 build has no QUIC support |

Implementation: `dnsdist 2.1.4` on the public validator forwards to patched
Unbound at `127.0.0.1:5357` over TCP (`tcpOnly=true`). Certificate:
`CN=kenzie.outbackup.love`, issuer Let's Encrypt YE1, validity 2026-12-08 to
2027-03-08, EC P-384, copied from Caddy's CertMagic storage into
`/var/lib/dnsdist/tls/`. Plain Unbound service and PID unchanged. Evidence:
`evidence/stream-transport-20261226/`; probe: `dns-probe-dot.py`.

`Operator-Report` records a per-resolver stream-transport probe by default
(`--no-transport-probe` skips): UDP query at the 1,232-octet buffer with
`+ignore` records TC, status, AD and size; `+tcp` records the full response;
`transport` carries `udp_status`, `udp_tc`, `udp_ad`, `udp_size`,
`tcp_status`, `tcp_ad`, `tcp_size` and `stream_required`. Example live probe on
the public validator: UDP NOERROR with TC, 54 bytes; TCP NOERROR ad, 5,260
bytes; `stream_required` true.

The resolver's own upstream queries remain UDP with TCP fallback. The TLS
listeners change the client-facing transport. While public authorities return
all RRSIGs, the UDP TC path yields the stream path for algorithm 19 answers.
The end-to-end test above shows a reduced UDP response validates while a
validation-mandatory algorithm from the Reference Algorithm Set remains in the
response; stream-first or EDE-based retry applies when no such signature
remains or a deployer's local policy requires a particular algorithm.

## Limits and open items

- Selective RRSIG omission is a local experiment, not deployed on public
  authorities. A forwarding validator may not obtain omitted signatures.
- Local-policy EDE emission is not implemented; both pending EDE codes are
  unassigned.
- DoQ is not offered; the packaged dnsdist build has no QUIC support.
- The dnsdist certificate copy is a snapshot; Caddy renews the certificate and
  the copy needs refreshing on renewal.
- The resolver upstream path is not encrypted; it uses UDP with TCP fallback.

## References

- Transition: https://datatracker.ietf.org/doc/draft-jabley-dnsop-pq-dnssec-transition/ and https://github.com/draft-jabley/draft-jabley-dnsop-pq-dnssec-transition
- Selective RRSIG: https://datatracker.ietf.org/doc/draft-jabley-dnsop-selective-rrsig/ and https://github.com/draft-jabley/draft-jabley-dnsop-selective-rrsig
- Local policy: https://datatracker.ietf.org/doc/draft-jabley-dnsop-local-signing-algorithm-policy/ and https://github.com/draft-jabley/draft-jabley-dnsop-local-signing-algorithm-policy
- Allowable DNSSEC parameters: https://datatracker.ietf.org/doc/draft-jabley-regext-allowable-dnssec-parameters/ and https://github.com/draft-jabley/draft-jabley-regext-allowable-dnssec-parameters
- IANA Extended DNS Error Codes: https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#extended-dns-errors-code
- The other draft-jabley repositories (bundle-query, empty-name, ordered-answer-section, no-longer-support-any, multicast-ptr, tsig-clarify, grow-rfc4786bis) have no bearing on this toolkit.
