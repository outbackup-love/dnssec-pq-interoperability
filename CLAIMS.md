# Capabilities and evidence

Scope is limited to this repository and its archived lab captures. No priority, production-readiness or third-party audit claim is made.

## Demonstrated capabilities

- **Mint** (`Mint`) signs algorithms 7 (test-only), 8, 10, 13, 14, 15, 16, 17, 18, 19 and 23 without Verisign MTL, ldns, NSD or Unbound code. It supports KSK/ZSK or CSK, mixed algorithms, NSEC or NSEC3, `DS`, `CDS`, `CDNSKEY`, ZONEMD and rollover DNSKEY states. Algorithm 19 defaults to draft 05; `--mtl-draft 07` selects draft 07 full-signature framing.
- **Assay** (`Assay`) independently verifies every RRSIG, an expected DS digest when supplied (SHA-256 and, for algorithm 17, SM3 type 6 and, for algorithm 23, GOST R 34.11-2012 type 5), NSEC and NSEC3 denial chains and bitmaps (including empty non-terminals), delegation boundaries and glue exclusion, DNSKEY protocol, flags and revocation, RRSIG signer, labels, covered type and validity window, with strict canonical input, `crypto`, `complete` and `authenticated` profiles, exact DS-bound DNSKEY signer assurance, and structured `--json` output. Algorithm 19 defaults to draft 05; `--mtl-draft 07` verifies draft 07 full-signature framing.
- **Chain-ganger** (`Chain-ganger`) verifies the chain from root anchors to a child zone, discovers delegations from parent DS records across multi-label cuts, verifies intermediate DNSKEY/DS signatures for all supported algorithms including 18 and 19, binds DS matches to exact DNSKEY RDATA and consumes child Assay JSON.
- **ZonedUp** (`ZonedUp`) implements RFC 8976 SIMPLE SHA-384 and SHA-512 and tracks the SOA apex across `$ORIGIN` changes.
- **Zone-Codecs** (`Zone-Codecs`) covers 45 record types: DNSSEC, service authentication, RFC 9824 `NXNAME`, CSYNC and DSYNC, experimental DELEG and DELEGPARAM, LOC, APL, IPSECKEY, HIP, DHCID, EUI48, EUI64, RESINFO and AMTRELAY.
- **Vectors and fixtures:** vector checks pass for every supported algorithm; 110 algorithm failure scenarios pass with NSD and patched Unbound; 11 mixed policy scenarios pass with harden on and off; `tests/test-assay.py` passes 73 checks; `tests/test-sm2-external.py` passes 30 checks with gmssl 3.2.2; `tests/test-service-auth.py` passes 30 checks with BIND and patched ldns; `tests/test-new-records.py` passes 46 checks; `tests/test-openpgp-rfc9980.py` passes 6 checks.
- **Differential verification:** `tests/differential.py` passes 21 checks against Python cryptography, liboqs, BIND 9.21.28 and patched ldns.
- **Modern standards:** RFC 9824 compact-denial NSEC and NSEC3 fixtures, Assay verification and the dynamic NSEC responder `tools/compact-auth-server.py`; CSYNC and DSYNC; `draft-ietf-deleg-12` DELEG and DELEGPARAM codec; RFC 9980 OpenPGP v6 and PQC key structure and signed `OPENPGPKEY` fixture. Details: `docs/NEW-STANDARDS.md`.
- **Patched stack:** `patches/alg19-mtl-cshake.patch` implements SP 800-185 cSHAKE128 and cSHAKE256; upstream `mtltest` passes 91 checks. Other patches map algorithm 19, remove condensed signing and serving, add validator support and fix OpenSSL 4 builds. `patches/alg17-unbound-sm2.patch` adds algorithm 17 and DS digest type 6 to Unbound through the OpenSSL default provider with explicit SM2 ID `1234567812345678`. `patches/alg23-unbound-gost.patch` adds algorithm 23 and DS digest type 5 to Unbound through the OpenSSL `gostprov` provider loaded programmatically in a dedicated library context.
- **Rollover and test zones:** lab rollover fixtures and live drills cover ZSK and KSK phases, double-DS, removal, rollback, restore and cached-validator recovery. 25 public `sk8scott.love` zones (10 valid, 15 failure or policy) publish ZONEMD SHA-384 and SHA-512. The six baseline zones carry the showme suite and application profile: `thirteen`, `eighteen`, `nineteen`, `3teen-9teen`, `quanta-classic` and `quantum-jewels`. `intimate-showme.polkadot` carries the suite in the Namingo lab. Live suite check: 276 checks pass on patched Unbound and public resolvers. Lab check: 43 checks pass.
- **Public validation parent:** `postquantum.love` at Porkbun is signed with algorithm 13 and delegates eleven Mint-signed children (`thirteen`, `fourteen`, `fifteen`, `sixteen`, `eighteen`, `nineteen`, `3teen-8teen`, `3teen-9teen`, `8teen-9teen`, `quanta-classic`, `quantum-pentagon`) to Onesies. Observed AD: Cloudflare 13/14/15/18 and mixed paths; Google 13/14/15; Quad9 13/14/15/16; patched Unbound all eleven. Details: `evidence/postquantum-love-20261216/`, `evidence/quantum-pentagon-20261216/`.
- **Quantum Pentagon:** `quantum-pentagon.postquantum.love` is signed with algorithms 13, 17, 18, 19 and 23 in one zone. Mint native DS digests type 6 for algorithm 17 and type 5 for algorithm 23 and SHA-256 type 2 for all five live parent DS records pass Assay; Chain-ganger validates the full chain with all five DS records, and ZonedUp validates both ZONEMD hashes. Porkbun child DS API accepts digest types 1, 2 and 4 only; the live parent publishes SHA-256 type 2 for all five KSKs. Details: `evidence/quantum-pentagon-20261216/`.
- **OpenDNSSEC/SoftHSM algorithms 18 and 19:** patched OpenDNSSEC 2.1.14 on Queensland generates ML-DSA-44 keys in SoftHSM `main` via PKCS#11 and signs `eighteen.queensland.sk8scott.love` (algorithm 18; DS `64471 18 2 6D9233…061537`) and `nineteen.queensland.sk8scott.love` (algorithm 19 full MTL `0x01`, DS `18029 19 2 FAE66E…C00241`). `Assay --require-algorithms 18` and `--require-algorithms 19` each pass all nine RRSIGs; all nine algorithm-19 RRSIGs are 2569 bytes with distinct SIDs and 2420-byte inner ML-DSA-44 signatures. Patch: `patches/opendnssec-mldsa.patch`; evidence: `evidence/queensland-ods-mldsa-20261216/`.
- **Live application and compact-denial checks:** 122 application checks pass across the six baseline zones; 13 compact-denial checks pass for `nxname.thirteen.sk8scott.love`. Cloudflare and Quad9 validate compact NODATA with AD; Google returns SERVFAIL. Details: `evidence/showme-applications-20261216/`.

## Evidence

- Vectors and fixtures: `fixtures/vectors/`, `fixtures/algorithms/`, `fixtures/policy/`, `fixtures/rollover-lab/`, `fixtures/compact-denial/`, `fixtures/openpgp-rfc9980/`.
- Test evidence: `evidence/alg17-rfc9563-20261216/`, `evidence/alg23-rfc9558-20261216/`, `evidence/algorithm-support-20261216/`, `evidence/differential-20261216/`, `evidence/denial-proofs-20261216/`, `evidence/new-record-standards-20261216/`, `evidence/verifier-fixes-20261215/`, `evidence/verifier-trust-hardening-20261215/`.
- Public zones and resolver behaviour: `evidence/alg19-testzones-*`, `evidence/alg19-public-fixtures-*`, `evidence/alg19-resolver-matrix-*`, `evidence/postquantum-love-20261216/`, `evidence/quantum-pentagon-20261216/`, `evidence/queensland-ods-mldsa-20261216/`, `evidence/alg19-zonemd-*`, `evidence/showme-applications-20261216/`.
- Rollover and CDS/CDNSKEY: `evidence/alg19-rollover-*`, `evidence/alg19-polkadot-rollover-20261215/`, `evidence/alg19-cached-unbound-recovery-20261215/`, `evidence/cds-cdnskey-20261215/`.

## Not claimed

- No independent recursive resolver or production signer.
- No production readiness, third-party audit or priority claim.
- DELEG and DELEGPARAM use temporary IANA code points from `draft-ietf-deleg-12` and remain experimental.
- RFC 9824 support covers signed fixtures and the dynamic NSEC responder; the EDNS Compact Answers OK flag is not implemented.
- RFC 9980 packet checking validates OpenPGP key structure and DNSSEC; it does not verify OpenPGP self-signatures.
- Algorithms 18 and 19 are Internet-Draft code points; algorithm 19 is not an RFC or WG-adopted standard.
- Algorithm 17 is RFC 9563. RFC 9563 does not state the SM2 distinguishing ID; the tools use the GM/T default ID `1234567812345678` that verifies the RFC example. The Unbound algorithm-17 patch requires an OpenSSL build with SM2 and SM3 enabled.
- Algorithm 23 is RFC 9558 (Informational); the IETF has not analysed the cryptographic algorithm's suitability. The Unbound algorithm-23 patch requires the OpenSSL `gostprov` provider.
- Algorithm 7 signing is for test fixtures only.
- Public resolvers without algorithm 19 do not validate algorithm-19-only zones; patched Unbound is the lab validator.
- Application-layer checks such as certificate matching, SSH key matching and OpenPGP packet parsing are outside DNSSEC signature validation.
- Public zone snapshots are not a global DNSSEC deployment census.
- Evidence directory names and captured lab paths reflect historical captures.
