# Selective RRSIG Omission -- Current State

## Rule Summary

This document implements draft-jabley-dnsop-selective-rrsig (editor's copy -01).

**Over UDP only**, an authoritative server MAY omit one or more RRSIG records
covering an RRSet in the answer or authority section, provided that the response
still includes at least one RRSIG covering that RRSet that was made by a DNSKEY
whose algorithm satisfies both conditions:

1. The algorithm is a **Validation-Mandatory Algorithm**: its entry in the IANA
   DNSKEY Algorithm Numbers registry has `impvalid` ("Implement for DNSSEC
   Validation") equal to **"MUST"** (per RFC 9904).

2. The algorithm is a member of the zone's **Reference Algorithm Set**: the set
   of algorithms from the parent's DS RRSet, or an explicit list provided via
   `--reference-alg`.

If no RRSIG covering an RRSet satisfies both conditions, **no RRSIG** covering
that RRSet may be omitted. The DNSKEY RRSet itself is never modified; its
covering RRSIGs follow the same rule (this tool keeps all of them).

Responses sent over stream transports (TCP, DoT, DoH) carry every RRSIG.

The TC bit is set only if the reduced response still exceeds the client's
advertised EDNS payload size, never solely because signatures were omitted.

## Tool

### Location

`tools/selective-rrsig-proxy.py`

### What it does

A Python UDP+TCP front-end for an authoritative server. It:

1. Listens on a configurable port for both UDP and TCP queries.
2. For each incoming query, forwards to an upstream authoritative server over TCP
   to obtain the full (unreduced) response.
3. For **UDP clients**: parses the full response, applies `reduce_message()` to
   selectively omit RRSIGs per the rule above, and returns the reduced message.
4. For **TCP clients**: passes through the upstream response unchanged.
5. Writes optional statistics counters to a JSON file (`--stats-json`).
6. Optionally adds an EDE option to responses where RRSIGs were omitted
   (`--ede-enable --ede-code N`; no code is assigned yet so none is sent
   unless supplied).

### CLI options

```
--upstream ADDRESS        Upstream authoritative server address (default: 127.0.0.1)
--upstream-port PORT      Upstream port (default: 53)
--listen-address ADDRESS  Bind address (:: = dual-stack)
--listen-port PORT        Listen port for both UDP and TCP (default: 11053)
--reference-alg ALG [ALG] Explicit reference algorithm set (from parent DS)
--ds-file PATH            Path to DS records file
--alg-xml PATH            IANA DNSSEC algorithm XML (default: fixtures/gojoe/dns-sec-alg-numbers.xml)
--stats-json FILE         Write stats counters to JSON file
--log                     Verbose logging to stderr
--ede-enable              Emit EDE "Signatures Omitted" when RRSIGs dropped
--ede-code N              EDE INFO-CODE to send (unassigned; required with --ede-enable)
--val-mand ALG [ALG]      Override validation-mandatory algorithm list
```

### Running the experiment

```bash
# 1. Start the proxy pointing at your authoritative server
python3 tools/selective-rrsig-proxy.py \
    --upstream 10.0.0.53 --upstream-port 53 \
    --reference-alg 13 19 \
    --listen-address 127.0.0.1 --listen-port 11053 \
    --stats-json ./srr-stats.json --log

# 2. Query over UDP (reduced response)
dig @127.0.0.1 -p 11053 www.example.com. +noall +answer

# 3. Query over TCP (full response with all RRSIGs)
dig @127.0.0.1 -p 11053 www.example.com. +tcp +noall +answer
```

### Validation-mandatory source

The tool parses the IANA DNSSEC Algorithm Numbers registry XML at startup to
extract algorithms with `impvalid="MUST"`:

- Algorithm 5 (RSASHA1): MUST
- Algorithm 7 (RSASHA1-NSEC3-SHA1): MUST
- Algorithm 8 (RSASHA256): MUST
- Algorithm 10 (RSASHA512): MUST
- Algorithm 13 (ECDSAP256SHA256): MUST
- Algorithms 18 (MLDSA44), 19 (MTLMLDSA44): MAY (not mandatory)

The XML used is committed at `fixtures/gojoe/dns-sec-alg-numbers.xml`, last
updated 2026-12-03 per the IANA registry `<updated>` element. Update this file
periodically from https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xml.

## Tests

Run: `python3 tests/test-selective-rrsig.py`

Covers 20 test cases across 5 test classes:
- Validation-mandatory extraction from IANA XML
- DNS wire parsing correctness, compressed RDATA name expansion and round trip
- Core reduction logic (omission, non-omission, DNSKEY protection)
- TC handling against client payload (omission and no-omission responses)
- EDE emission control (EDNS option 15, explicit code only)
- Stats counter accuracy
- Handler integration

Real-zone capture: `evidence/selective-rrsig-20261226/real-zone-capture.txt`
(proxy in front of the public authoritative over TCP; `zone-zealot.net` UDP
424 bytes with RRSIG A/NS 13 only, TCP 10,957 bytes with 13, 18 and 19;
`algorithm-apostle.com` no omission, UDP TC set, TCP all RRSIGs).

## End-to-end validation

Evidence: `evidence/reduced-response-e2e-20261226/`. Patched Unbound 1.26.4
returned NOERROR `ad` through an upstream UDP path to the proxy for
`zone-zealot.net A`, whose reduced response carried only RRSIG A 13 (18 and 19
omitted; Answer count 2); stock Unbound 1.21.0 returned NOERROR `ad` for the
same reduced response. For `algorithm-apostle.com SOA`, the proxy's UDP
response exceeded the client payload with no omission allowed (TC set); Unbound
retried TCP and validated (MTL signature 19 Full and Condensed verification
SUCCESS, `ad`). Forced TCP upstream validated both zones (`zone-zealot.net A`
Answer count 4 with RRSIG 13, 18 and 19). The test configs use local trust
anchors from the parent DS RRsets, `do-not-query-localhost: no` and
`discard-timeout: 30000` for cold-cache algorithm 19 validation.

## Limits

### No assigned EDE code yet

An official IANA-assigned Extended DNS Error INFO-CODE for "Signatures Omitted"
(TBD1) is not yet assigned. The tool emits no EDE by default; `--ede-enable`
requires `--ede-code N`, which appends EDNS option 15 with INFO-CODE N and
EXTRA-TEXT "Signatures Omitted". Once the code is assigned, pass it or make it
the default in `reduce_message()`.

### Not deployed on public authorities

This tool is an experiment. No changes were made to any public-facing authoritative
server. Deployment on production authorities requires operator approval, policy
review, and resolver testing.

### Resolver must use stream transport or retry

Once servers begin omitting RRSIGs over UDP, resolvers that need every signature
(including post-quantum ones) must either:
- Retry the query over TCP (stream transport), or
- Accept the Reduced Response as valid since validation requires only one usable
  path to trust.

Validators accepting any valid signature path (per RFC 6840 Section 5.11) validate
Reduced Responses without modification. Resolvers applying stricter local policies
may prefer TCP.
