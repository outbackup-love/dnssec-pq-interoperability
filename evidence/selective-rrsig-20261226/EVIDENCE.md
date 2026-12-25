# Evidence: selective RRSIG omission experiment 2026-12-26

## Summary

Loopback experiment for `tools/selective-rrsig-proxy.py`, implementing the UDP
RRSIG omission rule of draft-jabley-dnsop-selective-rrsig (editor's copy -01).
A local TCP responder served a synthetic answer signed with algorithms 13 and 19;
the proxy returned the UDP reduced response and passed the TCP response through.

## Unit tests

Command: `python3 tests/test-selective-rrsig.py` -- 20 tests, OK.

Covers validation-mandatory extraction from `fixtures/gojoe/dns-sec-alg-numbers.xml`
(algorithms 5, 7, 8, 10, 13 have `impvalid=MUST`; 18 and 19 are `MAY`), wire parsing,
reduction scenarios, DNSKEY handling, TC handling against client payload, EDE
emission, stats and handler integration.

## Loopback experiment

Script: `evidence/selective-rrsig-20261226/run_experiment.py`
Raw output: `evidence/selective-rrsig-20261226/experiment-output.txt`
Log: `evidence/selective-rrsig-20261226/proxy.log`

Setup: synthetic `multialg.test.` A answer with one RRSIG algorithm 13 and one
RRSIG algorithm 19, reference algorithm set {13, 19}, validation-mandatory set
from the IANA XML (5, 7, 8, 10, 13). The RRSIG signature bytes are a 32-octet
placeholder, so byte sizes show the omission effect and not real signature sizes.
No external network, public authority or resolver was touched.

Measured:

- UDP response: 161 bytes, RRSIG algorithms [13], TC clear. `dig` view over UDP
  shows only `RRSIG A 13 ...`.
- TCP response: 251 bytes, RRSIG algorithms [13, 19], TC clear (stream transport
  carries every signature).
- Proxy log: `rrsig_kept=1 rrsig_omitted=1 rrsets_proc=1 dnskey_kept=0 size=161 tc_bit=False ede=False`.
- Algorithm 18+19 scenario in unit tests: no omission (neither algorithm is
  validation-mandatory, so both RRSIGs are kept).

## Validation-mandatory algorithm source

`fixtures/gojoe/dns-sec-alg-numbers.xml` (IANA registry updated 2026-12-03):
algorithms 5, 7, 8, 10 and 13 have `impvalid=MUST`; 14 and 15 are RECOMMENDED;
18 and 19 are MAY.

## Real-zone capture

File: `evidence/selective-rrsig-20261226/real-zone-capture.txt`. Proxy in front
of the public authoritative `ns-mtl.sk8scott.love` over TCP, reference algorithm
set {13, 18, 19}:

- `zone-zealot.net A`: UDP 424 bytes carrying RRSIG A 13 and NS 13 (18 and 19
  omitted); TCP 10,957 bytes carrying A/NS 13, 18 and 19.
- `algorithm-apostle.com SOA`: no omission (DS set 18+19 has no
  validation-mandatory algorithm); UDP 10,850 bytes with TC set; TCP 10,675
  bytes with the same 18 and 19 RRSIGs.

## Limits

- EDE "Signatures Omitted" has no assigned IANA INFO-CODE (TBD1); the proxy emits
  no EDE unless `--ede-enable --ede-code N` is supplied (EDNS option 15).
- No live authoritative server or resolver was changed or queried; validation of
  Reduced Responses by patched Unbound was not measured here.
- The DNSKEY RRSet is never modified; its covering RRSIGs are kept by this tool.
