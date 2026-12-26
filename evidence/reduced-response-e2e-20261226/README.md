# Reduced-response end-to-end validation 2026-12-26

Lab host R710. `tools/selective-rrsig-proxy.py` listened on `127.0.0.1:12053`
and forwarded over TCP to the public authoritative at `148.113.58.240:53`,
with reference algorithm set `{13, 18, 19}` and validation-mandatory set
`{5, 7, 8, 10, 13}` from the committed IANA XML.

Resolvers:

- Patched Unbound 1.26.4, branch `alg19-mtl-rebuilt` commit `74ea8aca`,
  upstream UDP to the proxy (port 15353) and upstream TCP only to the proxy
  (port 15354, `forward-tcp-upstream: yes`).
- Stock Unbound 1.21.0, upstream UDP to the proxy (port 15355).

Test configurations use the parent DS RRsets as local trust anchors:
`zone-zealot.net` DS 30117 (13), 58013 (18), 62866 (19); `algorithm-apostle.com`
DS 60991 (19), 34669 (18), all digest type 2. Forward zones point at the proxy,
so `do-not-query-localhost: no` is set. `discard-timeout: 30000` is set because
a cold-cache algorithm-19 query on R710 loopback took several seconds; with the
shipped discard timeout Unbound logged `drop reply, it is older than
discard-timeout` and the client timed out. Warm queries are immediate.

## Results

All queries are `dig +dnssec` to the resolver; raw headers in
`e2e-test-output.txt`, resolver logs in `resolver-logs.txt`.

| Resolver | Upstream | Query | Status | Flags | Answer RRs |
|---|---|---|---|---|---|
| Patched Unbound 1.26.4 | UDP to proxy | `zone-zealot.net A` | NOERROR | qr rd ra ad | 2 (A and RRSIG A 13; 18 and 19 omitted) |
| Patched Unbound 1.26.4 | UDP to proxy | `algorithm-apostle.com SOA` | NOERROR | qr rd ra ad | 3 (SOA and RRSIG 18 and 19 after TC/TCP retry) |
| Patched Unbound 1.26.4 | TCP only to proxy | `zone-zealot.net A` | NOERROR | qr rd ra ad | 4 (A and RRSIG 13, 18 and 19) |
| Patched Unbound 1.26.4 | TCP only to proxy | `algorithm-apostle.com SOA` | NOERROR | qr rd ra ad | 3 (SOA and RRSIG 18 and 19) |
| Stock Unbound 1.21.0 | UDP to proxy | `zone-zealot.net A` | NOERROR | qr rd ra ad | 2 (A and RRSIG A 13) |

`resolver-logs.txt` shows `validation success zone-zealot.net. A IN` after the
reduced UDP response, and `MTL signature (19) - Full Signature Verification
SUCCESS!` / `Condensed Signature Verification SUCCESS!` with `validation
success algorithm-apostle.com. SOA IN` for both patched instances. Proxy
counters (`transport-counters.txt`) for fresh names through the patched
UDP-to-proxy resolver:

- `algorithm-apostle.com TXT`: proxy UDP queries 72 -> 73, TCP queries 35 -> 36,
  omissions 202 -> 202. The UDP response exceeded the 1,232-octet payload
  (no omission allowed for 18+19), carried TC, and Unbound retried TCP.
- `zone-zealot.net TXT`: proxy UDP queries 73 -> 74, TCP queries 36 -> 36,
  omissions 202 -> 206. Reduced UDP response, no TCP retry, validated ad.

## Configuration and files

- `unbound-udp.conf`, `unbound-tcp.conf`, `unbound-stock.conf` are the test
  configurations with `<workdir>` for the test directory.
- `e2e-test-output.txt`: dig output captured 2026-12-26.
- `transport-counters.txt`: proxy counters before and after fresh-name queries.
- `resolver-logs.txt`: validation lines from the three resolver logs.

## Limits

- The resolver test uses local trust anchors for the two zones and direct
  forward zones to the proxy; root and parent resolution were not exercised.
- The patched validator verifies algorithm 19 with draft 07 framing and accepts
  a valid algorithm 13 path under RFC 6840 Section 5.11. No local policy
  requiring an algorithm 19 signature was configured or exercised.
- No EDE was emitted by any component in this test.
- Stock Unbound has no algorithm 18/19 cryptography; it was tested only on the
  reduced `zone-zealot.net` path that keeps the algorithm 13 signature.
