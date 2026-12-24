# Private-use DNSSEC algorithms 253 and 254

Research snapshot 2026-12-24. This document records how algorithms **253 (`PRIVATEDNS`)** and **254 (`PRIVATEOID`)** have been specified, implemented, tested and deployed, and how the lab handles them. Unverified items are listed as unknowns.

## Summary

- 253 and 254 are private-use policy values, not a shared algorithm suite. The code point identifies a private namespace; 253 carries a DNS name and 254 carries an OID in the DNSKEY public key and RRSIG signature fields.
- BIND 9 has hard-coded private-algorithm mappings and parser support. No other common authoritative server or validator implements generic 253/254 cryptography.
- One anonymous BIND customer case using PRIVATEDNS was reported in 2025. NSEC5 and Opt-In are documented experiments. No public TLD or public zone signed only with 253/254 was found.
- DS records do not carry the private name or OID. A validator without the matching private implementation treats a DS RRset using only 253/254 as unsigned under RFC 4035 Section 5.2 and RFC 6840 Sections 5.2 and 5.3.

## Specification and policy status

| Item | Evidence |
|---|---|
| First definition | RFC 2535 (March 1999) Section 3.2 assigned 253 for a private domain name and 254 for a private OID in KEY/SIG records. Local name compression was allowed. [RFC 2535](https://www.rfc-editor.org/rfc/rfc2535.html) |
| Current DNSSEC format | RFC 4034 Appendix A.1.1 (March 2005). For 253, the DNSKEY public key and RRSIG signature fields begin with an uncompressed DNS wire name followed by private data. For 254, they begin with an unsigned length byte and a BER-encoded ISO OID followed by private data. Use only names and OIDs the operator controls. [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034.html#appendix-A.1.1) |
| IANA registry | 253 `PRIVATEDNS` and 254 `PRIVATEOID`; Zone Signing `Y`, Trans. Sec. `Y`; Use and Implement for signing and validation `MAY`; reference RFC 4034. [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers) |
| Allocation rules | RFC 6014 (November 2010) preserves 253/254 for private testing and leaves their semantics unchanged. [RFC 6014](https://www.rfc-editor.org/rfc/rfc6014.html) |
| Validator behaviour | RFC 6840 Section 5.3 (February 2013): when a DS RRset relies on private algorithms, a validator supporting the matching private algorithm fetches the DNSKEY and inspects the embedded identifier. Validators without a matching implementation treat the zone as unsigned when no other DS establishes security. [RFC 6840](https://www.rfc-editor.org/rfc/rfc6840.html) |
| Recommendation status | RFC 8624 (2019) does not list 253/254. RFC 9904 (November 2025) places 253/254 at `MAY` in all four use and implementation columns. [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904.html) |
| DAU signalling | RFC 6975 discourages DAU use of 253/254 because one code point represents multiple private algorithms. [RFC 6975](https://www.rfc-editor.org/rfc/rfc6975.html) |
| DS limitation | RFC 4034 DS records do not carry the private name or OID. A DS record with algorithm 253 or 254 identifies only the private code point. Drafts for private DS digest types and DS extensions remain unadopted. |

## Experiments and proposals

- **RFC 4955** (July 2007) defines private algorithm identifiers for experimental zones that ordinary validators treat as unsigned. It recommends aliases such as `3.dnssec-experiment-a.example.com`. [RFC 4955](https://www.rfc-editor.org/rfc/rfc4955.html)
- **RFC 4956** (July 2007), experimental DNSSEC Opt-In, documents `3.optin.verisignlabs.com` as an alias for DSA (3) and `5.optin.verisignlabs.com` as an alias for RSASHA1 (5). No evidence was found that this experiment operated as a public zone; treat it as a documented experimental design. [RFC 4956 Section 3](https://www.rfc-editor.org/rfc/rfc4956.html)
- **NSEC5** (2015-2017) used 253 in prototypes built on modified Knot DNS 1.6.4 and Unbound 1.5.9. `draft-vcelak-nsec5-04` (March 2017) describes the prototypes using 253 as a temporary alias. DNS-OARC 26 slides (May 2017) show DNSKEY/RRSIG records with algorithm 253 and the label `NSEC5_ECP256SHA256`. The displayed DNSKEY public key is a 64-byte P-256 key with no visible wire-name prefix, which suggests the prototype used 253 as an experimental alias outside the RFC 4034 prefix format. [Draft](https://datatracker.ietf.org/doc/html/draft-vcelak-nsec5-04), [slides](https://indico.dns-oarc.net/event/26/contributions/428/attachments/408/690/nsec5.pdf)
- **`draft-hoffman-more-private-algs-00/01`** (March 2022, expired) proposed private-use values 245-251 for concurrent post-quantum experiments. Not adopted. [Draft](https://datatracker.ietf.org/doc/html/draft-hoffman-more-private-algs-01)
- **Private DS digest drafts** `draft-andrews-private-ds-digest-types-00` (July 2024) and `draft-andrews-ds-support-for-private-algorithms-00..02` (November 2025, expired) proposed embedding the 253/254 prefix in the DS digest field, for example SHA-256-PRIVATE as digest type 7. Not adopted. [Draft](https://datatracker.ietf.org/doc/html/draft-andrews-ds-support-for-private-algorithms-02)
- **`draft-johani-dnsop-dnssec-alg-experimental-range-00`** (June 2026, expired December 2026) argues that 253/254 do not distinguish concurrent experiments and that implementations must special-case the key field. It proposes experimental range 228-243 and private-use range 244-251, leaving 253/254 unchanged. Not adopted. [Draft](https://datatracker.ietf.org/doc/html/draft-johani-dnsop-dnssec-alg-experimental-range-00)
- **`draft-jabley-regext-allowable-dnssec-parameters-03`** (December 2026, active) recommends that EPP registries and registrars accept 253/254 under the Section 5.2 IANA rule and warns that zones using only private algorithms are unlikely to validate publicly. [Draft](https://datatracker.ietf.org/doc/html/draft-jabley-regext-allowable-dnssec-parameters-01)

## Implementation support

### BIND 9

BIND 9 is the server with implemented private-algorithm cryptography. The support uses hard-coded aliases; it is not a generic private-algorithm plugin interface.

- **2022:** issues [#3234](https://gitlab.isc.org/isc-projects/bind9/-/issues/3234) and [#3296](https://gitlab.isc.org/isc-projects/bind9/-/issues/3296) added parsing and validation of the embedded name or OID in DNSKEY and RRSIG records and display in `dig +rrcomments`. Issue [#3240](https://gitlab.isc.org/isc-projects/bind9/-/issues/3240), opened 2022-03-30 for cryptographic support, was deferred.
- **BIND 9.20.5 (2025-02-06):** issue [#5167](https://gitlab.isc.org/isc-projects/bind9/-/issues/5167) reported a customer PRIVATEDNS algorithm that does not always carry private data after the algorithm name. BIND rejected those zones. BIND 9.20.7 and 9.21.6 (March 2025) relaxed the empty key and signature material checks.
- **BIND 9.21.10 (2025-07-16, MR [!10341](https://gitlab.isc.org/isc-projects/bind9/-/merge_requests/10341)):** added private algorithm support and two PRIVATEOID test algorithms: `RSASHA256OID` using OID `1.2.840.113549.1.1.11` and `RSASHA512OID` using OID `1.2.840.113549.1.1.13`. [`lib/dns/dst_api.c`](https://github.com/isc-projects/bind9/blob/main/lib/dns/dst_api.c) and [`lib/dns/opensslrsa_link.c`](https://github.com/isc-projects/bind9/blob/main/lib/dns/opensslrsa_link.c) map only those OID prefixes; unknown OIDs return unsupported. Signing prepends the OID to DNSKEY key data and RRSIG signature data; validation strips and checks it. PRIVATEDNS mappings (`rsasha256.example.org.`, `rsasha512.example.org.`) are gated by `TEST_PRIVATEDNS`, enabled only in BIND `developer` build mode; the `meson.options` default is disabled.
- **BIND 9.21.8 (May 2025):** fixed the PRIVATEOID length-byte check ([#5270](https://gitlab.isc.org/isc-projects/bind9/-/issues/5270), [MR !10372](https://gitlab.isc.org/isc-projects/bind9/-/merge_requests/10372)).
- **BIND 9.21.25 (2026-08-19):** MR [!12485](https://gitlab.isc.org/isc-projects/bind9/-/merge_requests/12485) fixed `dst_algorithm_fromprivatedns()` reading the wrong buffer region; PRIVATEDNS keys were rejected as unsupported before this fix. The built-in name mappings remain gated by `TEST_PRIVATEDNS`.
- **CVE-2026-10822 (2026-07-22):** a malformed PRIVATEDNS key with an overlong identifier length was accepted and caused an assertion abort when rendered to text. Affected BIND 9.18.0-9.18.50, 9.20.0-9.20.24 and 9.21.0-9.21.23; fixed in 9.20.26 and 9.21.24. No active exploits were reported. [ISC advisory](https://kb.isc.org/docs/cve-2026-10822), [CVE](https://www.cve.org/CVERecord?id=CVE-2026-10822)
- **Stable 9.20 branch:** through 9.20.32 the source has prefix parsing, display and the security fix, and lacks the `RSASHA256OID`/`RSASHA512OID` DST mappings. Private-algorithm cipher mappings are in the 9.21 development branch.
- **Private DS digest code:** BIND contains `TEST_PRIVATE_DSDIGEST` code for digest types 7/8/9 (SHA-256-PRIVATE, SHA-384-PRIVATE, SM3-PRIVATE), disabled by default. Issue [#6042](https://gitlab.isc.org/isc-projects/bind9/-/issues/6042) reports a stack overflow in that disabled path and notes it is dead code in shipped builds.
- **Tests:** BIND system tests sign `rsasha256oid.example`, `rsasha512oid.example`, `unknownoid.example` and related zones. Test algorithm table: [`bin/tests/system/isctest/algorithms.py`](https://github.com/isc-projects/bind9/blob/main/bin/tests/system/isctest/algorithms.py).

### Other resolvers and servers

| Software | Private 253/254 behaviour | Source |
|---|---|---|
| Unbound | Upstream supports normal algorithm numbers and returns unsupported for 253/254; no prefix parsing. DS records using only 253/254 are skipped and the zone is treated as unsigned. The NSEC5 work used a separate modified Unbound 1.5.9 prototype. | [`validator/val_secalgo.c`](https://github.com/NLnetLabs/unbound/blob/master/validator/val_secalgo.c) |
| NSD | Authoritative-only; serves DNSKEY/RRSIG RDATA as pre-signed records. `rdata.c` maps 253/254 to the mnemonics for display; no signing or validation logic. | [`rdata.c`](https://github.com/NLnetLabs/nsd/blob/master/rdata.c) |
| Knot DNS | Signing policy accepts the assigned signing algorithms only. `rrset-dump.c` displays embedded PRIVATEDNS names and PRIVATEOID OIDs in key comments; Knot DNS 3.0.0 (2020-09-09) announced this display support. The NSEC5 work modified Knot DNS 1.6.4 in a research fork. | [Configuration reference](https://www.knot-dns.cz/docs/latest/html/reference.html), [`rrset-dump.c`](https://github.com/CZ-NIC/knot/blob/master/src/libknot/rrset-dump.c) |
| Knot Resolver | Uses libdnssec `dnssec_algorithm_key_support()`, which excludes 253/254; no practical validation support found. | Knot/libdnssec source |
| PowerDNS | Recognizes the mnemonics and maps algorithm numbers to names. The crypto-engine registry has no key maker for 253/254; `DNSCryptoKeyEngine::make()` throws unknown algorithm and `isAlgorithmSupported()` rejects them. No prefix handling found. | [`pdns/dnssec.hh`](https://github.com/PowerDNS/pdns/blob/master/pdns/dnssec.hh) |
| ldns | Has `LDNS_PRIVATEDNS`/`LDNS_PRIVATEOID` enum constants and name lookup entries. Signing and verification dispatch only normal algorithms; verification returns `LDNS_STATUS_CRYPTO_UNKNOWN_ALGO`. | [`dnssec_verify.c`](https://github.com/NLnetLabs/ldns/blob/master/dnssec_verify.c), [`keys.c`](https://github.com/NLnetLabs/ldns/blob/master/keys.c) |
| OpenDNSSEC | No PRIVATEDNS/PRIVATEOID handling found; signing depends on ldns. | OpenDNSSEC source |
| dnspython 2.4.0 | Explicit extensible private-algorithm support, commit `7d3cde8cb5` (2023-06-25). Applications call `register_algorithm_cls(algorithm, class, name=...)` for PRIVATEDNS or `oid=...` for PRIVATEOID; `get_algorithm_cls_from_dnskey()` extracts the prefix. No private algorithms are built in. | [`dns/dnssecalgs/__init__.py`](https://github.com/rthalley/dnspython/blob/main/dns/dnssecalgs/__init__.py), [`tests/test_dnssecalgs.py`](https://github.com/rthalley/dnspython/blob/main/tests/test_dnssecalgs.py) |
| miekg/dns | Has constants and mnemonic strings. Verification contains a commented TODO for private prefix stripping; signing and verification dispatch does not implement 253/254. | [`dnssec.go`](https://github.com/miekg/dns/blob/master/dnssec.go) |

`GoJoe` implements RFC 4034 Appendix A prefix parsing and DS derivation for 253/254. Mint and Assay implement no private signing or verification algorithm.

## Deployment reality

### Confirmed real use

One anonymous BIND customer using PRIVATEDNS was reported in BIND issue [#5167](https://gitlab.isc.org/isc-projects/bind9/-/issues/5167) on 2025-02-06. The report says the customer's algorithm does not always need data after the algorithm name. ISC fixed BIND's rejection of those records. The zone, domain name, identifier, software versions and whether signatures validated are unknown. This is the only concrete non-test, non-research deployment evidence found.

### Experimental and test use

- RFC 4956 Opt-In aliases under `*.optin.verisignlabs.com` (documented 2007); public operation is unverified.
- NSEC5 prototypes on modified Knot DNS 1.6.4 and Unbound 1.5.9 (2016-2017), with 253 used as a temporary alias.
- BIND test zones using `RSASHA256OID`, `RSASHA512OID` and unknown OIDs, plus unit tests for PRIVATEDNS name parsing.
- dnspython tests registering custom PRIVATEDNS and PRIVATEOID classes.
- The 2024 deSEC/SandboxAQ post-quantum field study modified BIND 9.19.7 and PowerDNS for Falcon, Dilithium, SPHINCS+ and XMSS. It used regular unassigned algorithm numbers and did not use 253/254. [ISC blog](https://isc.org/blogs/2024-pqc-study/), [PowerDNS blog](https://blog.powerdns.com/2024/07/15/more-pqc-in-powerdns-a-dnssec-field-study)

### Public production observations

- No public zone or TLD using 253/254 was found.
- IANA-root-derived TLD adoption counts show 0 TLDs for PRIVATEDNS and PRIVATEOID. This covers TLD apex records and not arbitrary subzones. [dns.tools](https://dns.tools/dnssec-algorithms)
- A 2020 DNSSEC algorithm-lifecycle study found four registrars (Alibaba, Network Solutions, Namebright and Register.com) accepted all algorithm numbers including 253 and 254, and one surveyed registry rejected 252-255. This is EPP/registrar interface acceptance and not evidence of zones signed with 253/254. [Muller et al. 2020](https://ris.utwente.nl/ws/portalfiles/portal/237707051/Muller2020reality.pdf)

## Lab handling and future use

- Treat 253 and 254 as private identifiers for a controlled DNS name or OID under operator control. They are not a mechanism for assigning a new public algorithm.
- Do not use 253/254 as the only DS path for a public validation experiment. Validators without the private implementation treat the delegation as unsigned. Publish a supported assigned algorithm alongside a private experiment when public validation is required.
- Use concurrent private experiments only with distinct names or OIDs under operator control. An algorithm number of 253/254 does not distinguish implementations.
- Avoid non-standard prefix forms. The BIND customer case allowed empty private data after the name; NSEC5 may have used P-256 key bytes without a wire-name prefix. Both are outside the RFC 4034 format.
- Audit parser edge cases. CVE-2026-10822 followed an overlong PRIVATEDNS identifier; `GoJoe` rejects compressed names, truncated labels, names over 255 octets and malformed OID lengths.
- Record BIND version requirements when a private algorithm is considered. The stable 9.20 branch lacks the OID cipher mappings. Full private OID support is in 9.21 development builds with hard-coded OIDs.
- Follow IANA and RFC 9904 for a future public algorithm. If the lab needs an experimental range, treat `draft-johani-dnsop-dnssec-alg-experimental-range` as an unadopted proposal.
- GoJoe policy handling:
  - `GoJoe check --profile epp --alg 253` admits the EPP value and warns that public validation is unlikely.
  - `GoJoe check --profile signing --alg 253` admits the IANA `MAY` value with a warning that GoJoe has no private signing implementation.
  - `GoJoe check --profile validation --alg 253` admits the IANA `MAY` value with a warning that a validator without a private implementation treats the zone as unsigned.
  - `GoJoe private-prefix` parses the RFC 4034 prefix; `GoJoe dnskey` validates DNSKEY framing; `GoJoe ds` derives a DS record for an allowed digest type.
  - Mint and Assay do not sign or verify 253/254. Assay reports private RRSIGs as unsupported.
- Keep a local inventory of any controlled private name or OID, its signer, verifier, DS publication date and the software version that implements it. No global registry exists for these identifiers.

## Unknowns

- No exhaustive public-DNS scan for 253/254 was found; current prevalence outside the BIND customer and research prototypes is unknown.
- The identity and wire/key format of the BIND customer's PRIVATEDNS deployment are unknown.
- Whether any NSEC5 prototype zone was publicly served is unverified.
- Whether official binary BIND packages enable `developer` mode and therefore include the example PRIVATEDNS mappings is unknown; the source default is disabled.
- RFC 4034 defines no registry, discovery mechanism or negotiation for private names or OIDs, and DS records cannot identify the specific private algorithm. No standard mechanism existed as of 2026-12-24.
