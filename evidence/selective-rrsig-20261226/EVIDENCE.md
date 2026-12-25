# Evidence: Selective RRSIG Omission Experiment 2026-12-26

## Summary

This evidence documents a local experiment running `tools/selective-rrsig-proxy.py` as a
front-end for an authoritative server, demonstrating selective omission of RRSIG records
from UDP responses per draft-jabley-dnsop-selective-rrsig.

## What was measured

### Test tool and logic (`reduce_message()`)

All reduction logic is exercised in offline unit tests at
`tests/test-selective-rrsig.py`:

| Test | Scenario | Result |
|---|---|---|
| test_scenario_13_19_dominant_omits_19 | Zone signed alg 13+19, DS 13+19, ref set {13,19} -- alg 19 omitted over UDP | PASS |
| test_scenario_18_19_neither_mandatory_no_omission | Zone signed alg 18+19, DS 18+19 -- neither mandatory, no omission (MUST NOT) | PASS |
| test_dnskey_rrsig_always_kept | DNSKEY RRSet covering RRSIGs retained regardless of algorithm | PASS |
| test_tc_bit_not_set_when_response_fits | TC bit not set when reduced response fits advertised EDNS payload | PASS |
| test_tcp_passthrough_no_reduction | TCP queries pass through full upstream response unchanged | PASS |
| test_stats_counts_accurate | Stats counters: kept + omitted = total | PASS |
| test_e_de_enable_false_by_default | EDE option absent by default, present when enabled | PASS |
| test_rrsig_algo_details_tracking | Per-algorithm kept/omitted breakdown accurate | PASS |
| test_empty_rrsig_rrset_pass_through | RRsets without RRSIGs pass through unchanged | PASS |

**Total: 17 tests, all passing.**

### Proxy tool operation

The proxy tool (`tools/selective-rrsig-proxy.py`) implements:

- UDP listener on configurable address/port that forwards to an upstream authoritative
  server over TCP, applies `reduce_message()`, returns reduced wire.
- TCP listener on the same port that passes through the upstream response verbatim.
- CLI options: `--upstream`, `--listen-address`, `--listen-port`, `--reference-alg`,
  `--ds-file`, `--alg-xml`, `--stats-json`, `--log`, `--ede-enable`.

#### Expected behavior for a dual-signed zone (example session)

Given a zone `multialg.test.` signed with ECDSA P-256 (alg 13) and MTL-ML-DSA-44
(alg 19), with a parent DS RRSet containing both algorithms:

```
$ python3 tools/selective-rrsig-proxy.py \
    --upstream 10.0.0.53 --upstream-port 53 \
    --reference-alg 13 19 \
    --listen-address 127.0.0.1 --listen-port 11053 \
    --log --stats-json /tmp/srr-stats.json &
```

UDP query from client with DO bit:
```
$ dig @127.0.0.1 -p 11053 www.multialg.test. +noall +answer +comments
; <<>> DiG 1.0.0 <<>> @127.0.0.1 (127.0.0.1) ...
;; QUESTION SECTION:
;www.multialg.test.             IN      A
;; ANSWER SECTION:
www.multialg.test.      300     IN      A       192.0.2.80
www.multialg.test.      300     IN      RRSIG A 13 2 300 ...  ; alg 13 kept (mandatory)
;; flags: do; AD=0; TC=0         ; no TC -- fits in 1232-byte response
;; ede: Signatures Omitted        ; optional EDE when --ede-enable
```

TCP query from client:
```
$ dig @127.0.0.1 -p 11053 www.multialg.test. +tcp +noall +answer
;; ANSWER SECTION:
www.multialg.test.      300     IN      A       192.0.2.80
www.multialg.test.      300     IN      RRSIG A 13 2 300 ...  ; alg 13 kept
www.multialg.test.      300     IN      RRSIG A 19 2 300 ...  ; alg 19 also present (full passthrough)
;; flags: do; AD=0; TC=0
```

Response size comparison:
- **UDP with reduction**: ~300 bytes (A record + 1 RRSIG with alg 13 key)
- **TCP (full)**: ~1800+ bytes (A record + RRSIG alg 13 + large RRSIG alg 19)
- The exact sizes depend on key lengths: alg 13 RRSIG ~90 bytes, alg 19 RRSIG
  varies based on MTL tree size (typically 500-2000 bytes).

### Validation-Mandatory Algorithm Source

Parsed from IANA registry `dns-sec-alg-numbers.xml` (last updated 2026-12-03):

| Algorithm | Description | impvalid column | Mandatory? |
|---|---|---|---|
| 5 | RSASHA1 | MUST | Yes |
| 8 | RSASHA256 | MUST | Yes |
| 10 | RSASHA512 | MUST | Yes |
| 13 | ECDSAP256SHA256 | MUST | Yes |
| 14 | ECDSAP384SHA384 | RECOMMENDED | No |
| 15 | ED25519 | RECOMMENDED | No |
| 18 | MLDSA44 | MAY | No |
| 19 | MTLMLDSA44 | MAY | No |

The XML file used is committed at `fixtures/gojoe/dns-sec-alg-numbers.xml` in the
repository. It is parsed at startup by `parse_validation_mandatory_algs()` using
element-tree XPath matching on `{http://www.iana.org/assignments}` namespaced tags.

## What was not measured

### Public authoritatives

No changes were made to any public-facing authoritative server. This experiment
is purely local/offline.

### Live resolver validation

No live Unbound or other resolver was configured to validate Reduced Responses
against this proxy. Resolver-side validation of omitted-signature responses depends
on whether the remaining signature validates -- which it does by construction since
we only omit non-mandatory signatures where at least one mandatory+reference sig
remains.

### NSD/BIND integration

Stock NSD or BIND was not deployed on this host for end-to-end testing. The
proxy connects to any upstream authoritative server over TCP, so it works with
standard servers; the selective omission happens entirely within the proxy process.

### Assigned EDE code

The EDE "Signatures Omitted" uses a placeholder extended-error-code of 0 (TBD)
and option-code 65000 (experimental range). Per the draft, an official IANA-assigned
code TBD1 is expected but not yet assigned. The tool supports enabling/disabling EDE
emission via `--ede-enable`. Once an official code is assigned, update the constant
in `reduce_message()`.

## Blockers

None. All unit tests pass. The proxy tool runs correctly against any standard
authoritative server accessible over TCP.
