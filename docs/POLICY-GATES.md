# DNSSEC policy gates

`GoJoe` derives policy decisions from the IANA XML columns introduced by RFC 9904 and from the modern DNSSEC requirements below. Each JSON result includes the IANA registry update dates so a snapshot can be identified and audited. The committed snapshots are `fixtures/gojoe/dns-sec-alg-numbers.xml` and `fixtures/gojoe/ds-rr-types.xml`; pass IANA URLs to `--alg-xml` and `--ds-xml` to read the live registries.

## Policy sources

Checked 2026-12-25.

| Document or registry | Revision and date | Gate |
|---|---|---|
| `draft-jabley-regext-allowable-dnssec-parameters` | `-03`, 2026-12-18 (editor's copy `-04`) | EPP `secDNS:alg` and `secDNS:digestType` acceptance; CDS/CDNSKEY relationship in Section 5.5.2. `-04` changes wording and refers to the transition registry workstream. |
| RFC 9904 | November 2025 | IANA `Use for DNSSEC Signing`, `Use for DNSSEC Validation`, `Use for DNSSEC Delegation` and `Implement for` columns are canonical. |
| RFC 9905 | November 2025 | Algorithms 5 and 7 and digest type 1 are `MUST NOT` for DNSKEY, RRSIG and DS creation; validators retain validation support for existing records. |
| RFC 9906 | November 2025 | Algorithm 12 and digest type 3 are `MUST NOT` in all four IANA columns. |
| RFC 10026 / BCP 246 | July 2026 | Automated CDS/CDNSKEY acceptance requires a DS path with algorithm and digest `Use for DNSSEC Validation` equal to `RECOMMENDED` or `MUST`. |
| RFC 9975 | May 2026 | CDS/CDNSKEY consistency across authoritative servers and between the two record types. |
| RFC 9276 / BCP 236 | August 2022 | NSEC3 iterations `0`; empty salt recommended; Opt-Out limited to large, sparsely signed zones; validator iteration handling and EDE 27. |
| RFC 9563 | December 2024 | Algorithm 17 uses SM2/SM3 and requires NSEC3 iterations `0` and empty salt. |
| RFC 8976 | December 2020 | ZONEMD SIMPLE scheme 1 with SHA-384 (hash 1) or SHA-512 (hash 2). |
| RFC 4034, RFC 4035, RFC 6840 | 2005, 2013 | DNSKEY/DS/RRSIG formats, private algorithm 253/254 prefixes, unsupported algorithm/digest handling and single-valid-path validation. |
| RFC 6781, RFC 7583, RFC 6841 | 2012, 2015, 2013 | Rollover sequencing, timing and published DNSSEC practice statements. |
| `draft-westerbaan-dnssec-mldsa` | `-05`, 2026-12-21 | Algorithm 18 ML-DSA-44 framing and key/signature lengths. |
| `draft-kaizer-dnsop-ml-dsa-mtl-dnssec` | `-07`, 2026-12-16 | Algorithm 19 MTL-ML-DSA-44 framing, ladder structure and SID rules. |
| `draft-jabley-dnsop-pq-dnssec-transition` | `-00`, 2026-12-18 (editor's copy `-01`) | PQ transition context: registry, authoritative and resolver workstreams plus retirement of traditional algorithms; stream transports first; signed-ladder deduplication acknowledged in scope. `-01` names three parallel workstreams instead of phases. |
| `draft-jabley-dnsop-selective-rrsig` | `-00`, 2026-12-18 (editor's copy `-01`) | UDP RRSIG omission keeping one Validation-Mandatory algorithm signature from the Reference Algorithm Set; stream transports carry every signature; TC is not set for omitted RRSIGs; EDE "Signatures Omitted" (TBD1). |
| `draft-jabley-dnsop-local-signing-algorithm-policy` | `-01`, 2026-12-18 (editor's copy `-02`) | Local validator policy keyed on the Reference Algorithm Set from the authenticated DS RRSet or trust anchor; EDE "DNSSEC Bogus (Local Policy)" (TBD1); chain dependency; stream retry for omitted signatures. |

Revision notes: the table gives the Datatracker revision where published and the repository editor's copy where it is ahead. These are individual submissions, not working-group documents.

The live estate sits in the transition workstreams. Registry: the parent publishes algorithm 19 DS records (digest type 2, SHA-256) for `algorithm-apostle.com` (18, 19) and `zone-zealot.net` (13, 18, 19). Authoritative: the roots and draft 07 zones are dual signed. Resolver: the patched Unbound validator verifies draft 07 algorithm 19 and validates any single secure path (RFC 6840 Section 5.11); end-to-end reduced-response validation 2026-12-26: it returned NOERROR `ad` for the reduced `zone-zealot.net` UDP response (RRSIG 13 only) and for `algorithm-apostle.com` after UDP TC/TCP retry (`evidence/reduced-response-e2e-20261226/`); stock Unbound 1.21.0 returned `ad` for the reduced response. Selective RRSIG omission is implemented as the local experiment `tools/selective-rrsig-proxy.py` (`docs/SELECTIVE-RRSIG.md`), not deployed on public authorities; the local-policy EDE is not implemented. Our authoritative servers return every RRSIG. Per the transition security considerations, dual signing provides no post-quantum protection while validators accept any valid path to a trust anchor.

## Extended DNS Errors

`Operator-Report` decodes dig's `EDE:` lines against the IANA "Extended DNS Error Codes" registry (checked 2026-12-26, codes 0-35). Each resolver result carries `ede_detail` entries with `code`, `text`, `name` and `source`; Markdown prints the code with its name. Two individual-draft purposes are recognised by EXTRA-TEXT only, with code `null`: "Signatures Omitted" (draft-jabley-dnsop-selective-rrsig) and "DNSSEC Bogus (Local Policy)" (draft-jabley-dnsop-local-signing-algorithm-policy). No numeric code is assumed until IANA assigns one.

The IANA registry snapshots current on 2026-12-24 have algorithm XML `updated` 2026-12-03 and digest XML `updated` 2026-01-13. `GoJoe profiles` prints both dates and every derived set.

## GoJoe profiles

| Profile | Role | Algorithm rule | Digest rule | Current values |
|---|---|---|---|---|
| `epp` | Registry/registrar EPP `secDNS` acceptance, draft Section 5.2 | `Zone Signing == Y` and `Use for DNSSEC Validation != MUST NOT` | both `Use for DNSSEC Delegation` and `Use for DNSSEC Validation` are non-empty and not `MUST NOT` | algorithms `5,7,8,10,13,14,15,16,17,18,19,23,253,254`; digests `2,4,5,6` |
| `signing` | New DNSKEY/RRSIG and DS output gate | `Zone Signing == Y` and `Use for DNSSEC Signing != MUST NOT` | both `Use for DNSSEC Delegation` and `Use for DNSSEC Validation` are non-empty and not `MUST NOT` | algorithms `8,10,13,14,15,16,17,18,19,23,253,254`; digests `2,4,5,6` |
| `validation` | Validator support, including existing deployments | `Use for DNSSEC Validation` is non-empty and not `MUST NOT` | `Use for DNSSEC Validation` is non-empty and not `MUST NOT` | algorithms `5,7,8,10,13,14,15,16,17,18,19,23,253,254`; digests `1,2,4,5,6` |
| `cds` | Automated CDS/CDNSKEY provisioning eligibility, RFC 10026 and draft Section 5.5.2 | `Zone Signing == Y`, `Use for DNSSEC Signing != MUST NOT`, `Use for DNSSEC Validation == RECOMMENDED` | `Use for DNSSEC Delegation != MUST NOT`, `Use for DNSSEC Validation == RECOMMENDED` | algorithms `8,10,13,14,15,16`; digests `2,4` |

Notes:

- EPP acceptance allows algorithms 5 and 7 because draft Section 5.2 checks `Zone Signing` and `Use for DNSSEC Validation`. RFC 9905 marks them `MUST NOT` for creating DNSKEY, RRSIG and DS records. `GoJoe check --profile epp --alg 5` returns allowed with that warning. The `signing` profile denies them.
- Digest type 1 (SHA-1) remains supported for validation under RFC 9905 and is admitted by the `validation` profile with a legacy warning. The `epp`, `signing` and `cds` profiles deny it.
- RFC 9904 uses `NOT RECOMMENDED` and `MAY` values in `Use for` columns. The `signing` profile admits them and emits warnings. Algorithms 10 (`NOT RECOMMENDED`) and 14, 16, 17, 18, 19, 23, 253 and 254 (`MAY`) are admitted under this rule. The `check` JSON reports the IANA level.
- Algorithms 17, 18, 19 and 23 carry `Use for DNSSEC Validation: MAY`. A DS RRset using only one of these algorithms cannot pass the RFC 10026 CDS/CDNSKEY validation check. Manual EPP DS provisioning remains the route defined by draft Section 5.5.2.
- Private algorithms 253 and 254 are policy values with `MAY` in the IANA columns. GoJoe validates their RFC 4034 Appendix A prefix framing and can derive DS records; it implements no private signing or verification algorithm. See `docs/PRIVATE-ALGORITHMS-253-254.md`.
- `GoJoe ds` defaults to the `signing` profile. `GoJoe check` defaults to `epp` to preserve the draft acceptance check. Select a profile explicitly for other roles.
- `GoJoe` is a policy helper and audit command. It does not act as a runtime gate inside every tool. Mint enforces the signing and NSEC3 rules below in its own defaults.

## Mint default gates

Mint keeps output parameters inside the modern policy set unless a test explicitly requests legacy behavior:

| Parameter | Default behavior | Test override |
|---|---|---|
| Algorithm 5 or 7 signing | Rejected; RFC 9905 `MUST NOT` | `--allow-legacy` |
| DS digest type 1 | Rejected; RFC 9905 `MUST NOT` for delegation | `--allow-legacy` |
| Non-zero NSEC3 iterations | Rejected; RFC 9276 Section 3.1 `MUST` | `--allow-legacy` for non-algorithm-17 test fixtures; algorithm 17 keeps the RFC 9563 Section 5 error |
| Non-empty NSEC3 salt | Rejected; RFC 9276 Section 3.1 `SHOULD NOT` | `--allow-legacy` for non-algorithm-17 test fixtures; algorithm 17 keeps the RFC 9563 Section 5 error |

Default DS digest selection is type 2 (SHA-256), with type 6 for algorithm 17 and type 5 for algorithm 23. Assay retains validation support for algorithms 5 and 7 and DS digest type 1 as required by RFC 9905.

## Auxiliary gates

`GoJoe nsec3` checks `hash`, `flags`, `iterations`, `salt` and optional zone algorithm:

- hash algorithm 1 (SHA-1);
- iterations `0` (`RFC 9276 Section 3.1` requires this for zone publishers);
- flags `0` or `1`; Opt-Out emits a warning because RFC 9276 limits it to large, sparsely signed zones;
- empty salt recommended; a non-empty salt emits a warning, and is an error for algorithm 17 under RFC 9563 Section 5;
- `--strict` turns warnings into errors.

Validators may return insecure or SERVFAIL for non-zero NSEC3 iterations under RFC 9276 Section 3.2. A validator that does so after validating the NSEC3 signature SHOULD return EDE 27; a validator that ignores the response without validating MUST NOT return EDE 27.

`GoJoe zonemd` checks RFC 8976 scheme 1 with hash 1 (SHA-384, 48 octets) or hash 2 (SHA-512, 64 octets).

`GoJoe dnskey` and `GoJoe ds` check:

- DNSKEY protocol 3 and the Zone Key flag (`0x0100`); the Revoke flag (`0x0080`) emits a warning for new DS publication;
- RSA wire format and RFC 3110 / RFC 5702 modulus bounds (algorithms 5 and 7: 512-4096 bits; algorithm 8: 512-4096 bits; algorithm 10: 1024-4096 bits);
- fixed public key lengths: algorithm 13 64 octets, 14 96, 15 32, 16 57, 17 64, 18 1312, 19 1312, 23 64;
- RFC 4034 Appendix A private prefixes, including multi-byte OID first subidentifiers and minimal length/subidentifier checks.

## Consumer software gates

| Software | Existing policy controls | Lab gate |
|---|---|---|
| Mint, Assay, Chain-ganger, ZonedUp, Operator-Report | Mint legacy and NSEC3 locks; Assay validation profile | Run `GoJoe` profiles, `nsec3`, `zonemd` and `dnskey` on generated fixtures and operator reports. |
| BIND 9 | `dnssec-policy` algorithm/key settings, `nsec3param`, `disable-algorithms`, `disable-ds-digests`, `cds-digest-types` | Audit policy configuration against `GoJoe` `signing` and `cds`; set NSEC3 `iterations 0`, `salt-length 0` and `optout no` unless the zone qualifies for Opt-Out. The algorithm-19 patch uses the `dnssec-policy` engine. |
| Unbound | `trust-anchor`, `harden-algo-downgrade`, `val-nsec3-keysize-iterations` | Audit configured algorithms and digests against `GoJoe` `validation` and NSEC3 policy. The algorithm 17, 23 and 19 patches add cryptographic support and validator framing; they add no policy gate. `harden-algo-downgrade` enforces signature completeness; RFC 6840 Section 5.11 accepts any single valid path, and selective RRSIG inclusion applies the check to stream-transport responses only. Record the lab choice in the zone policy. |
| NSD | Serves zone data and NSEC3 parameters from the signed zone | Gate zone generation in Mint or a pre-sign wrapper with `GoJoe` `signing` and `nsec3`. |
| ldns | `ldns-signzone`, `ldns-verify-zone`; no policy engine | Wrap signing and verification with `GoJoe` checks. The algorithm-19 patches enforce framing. |
| OpenDNSSEC | `kasp.xml` algorithm and NSEC3 policy fields; `ods-kaspcheck` | Audit `kasp.xml` against `GoJoe` `signing`, `cds` and `nsec3` before policy import. The ML-DSA patch adds algorithms 18 and 19 without policy validation. |
| EPP registry/registrar | `<secDNS:alg>` and `<secDNS:digestType>` acceptance | Use the `epp` profile. Treat algorithm and digest values as opaque unsigned 8-bit numbers; never reject an allowed algorithm because the registry does not implement it; allow removal of existing denied DS data; publish the policy and deviations. |
| CDS/CDNSKEY parent | RFC 10026 acceptance checks and RFC 9975 consistency | Use the `cds` profile for eligibility and keep a manual EPP DS channel. |

## Audit commands

```sh
python3 GoJoe profiles
python3 GoJoe check --profile signing --alg 18 --digest-type 2
python3 GoJoe check --profile validation --alg 5 --digest-type 1
python3 GoJoe check --profile cds --alg 13 --digest-type 4
python3 GoJoe nsec3 --iterations 0 --salt - --flags 0
python3 GoJoe zonemd --scheme 1 --hash 1 --digest-length 48
python3 GoJoe dnskey --flags 257 --protocol 3 --alg 13 --pubkey-base64 <base64>
python3 GoJoe ds --profile signing --owner example. --flags 257 --alg 13 \
  --pubkey-base64 <base64> --digest-type 2
```

Refresh from the live registries:

```sh
python3 GoJoe allowlist \
  --alg-xml https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xml \
  --ds-xml https://www.iana.org/assignments/ds-rr-types/ds-rr-types.xml
```
