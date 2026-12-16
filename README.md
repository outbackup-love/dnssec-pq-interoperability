# DNSSEC toolkit 0.3

Independent DNSSEC signing, offline verification, chain verification, ZONEMD verification and record codecs for classical and post-quantum algorithms. The tools are Python programs using OpenSSL. Mint, Assay, Chain-ganger, ZonedUp and Zone-Codecs contain no Verisign MTL, ldns, NSD or Unbound code.

No production keys, credentials or customer data are in this repository. Test keys and seeds in `fixtures/` and `tools/test_*_keys.py` are public test material.

## Tools

| Tool | Entry point | Role |
|---|---|---|
| **Mint** | `Mint` | Sign zones for algorithms 7, 8, 10, 13, 14, 15, 16, 18 and 19 with KSK/ZSK or CSK, mixed algorithms, NSEC or NSEC3, DS/CDS/CDNSKEY, ZONEMD, rollover key states and injected faults. |
| **Assay** | `Assay` | Verify signatures, DS digests, DNSKEY and RRSIG fields, canonical input, NSEC/NSEC3 denial chains and RFC 9824 compact-denial fixtures. |
| **Chain-ganger** | `Chain-ganger` | Walk live DNS from root trust anchors through parent zones to a child zone, bind DS records to DNSKEY RDATA and verify the child with Assay. |
| **ZonedUp** | `ZonedUp` | Recompute RFC 8976 SIMPLE SHA-384 and SHA-512 ZONEMD digests and validate apex ZONEMD records. |
| **Zone-Codecs** | `Zone-Codecs` | Canonical DNS wire codec for 45 record types, shared by the tools and tests. |

All five entry points run directly (`./Mint --help`) or through Python (`python3 Mint --help`).

## Quick start

```sh
openssl genpkey -algorithm ML-DSA-44 -out ksk.pem
openssl genpkey -algorithm ML-DSA-44 -out zsk.pem
python3 Mint example.zone --algorithm 19 --ksk ksk.pem --zsk zsk.pem \
  --zonemd sha384 --zonemd sha512 \
  --out example.signed --ds-out example.ds
python3 Assay example.signed "$(awk '$5==19 {print $7}' example.ds)" \
  --require-algorithms 19 --json
python3 ZonedUp --require-all example.signed
```

Sign and verify a mixed-algorithm zone:

```sh
python3 Mint example.zone \
  --alg-key 13:p256.pem --alg-key 18:ksk18.pem:zsk18.pem \
  --alg-key 19:ksk19.pem:zsk19.pem \
  --nsec3 --out example.signed --ds-out example.ds
python3 Assay example.signed --require-algorithms 13,18,19
```

Verify a live parent chain:

```sh
python3 Chain-ganger child.signed --json
```

`Chain-ganger` reads `root-anchors.txt` at the repository root by default. See `docs/WORKFLOWS.md` for test recipes and `docs/TOOLS.md` for every option.

## Supported algorithms

Algorithms **7, 8, 10, 13, 14, 15, 16, 18 and 19** are implemented. Algorithms 17 and 23 are not implemented. Details and references are in `docs/ALGORITHMS.md`.

## Supported records

Zone-Codecs covers **45 record types**: 38 accepted as zone input, six DNSSEC records generated and verified by the tools, and `NXNAME` as a bitmap-only meta-type for RFC 9824 compact denial. The full list and validation scope are in `docs/RECORD-COVERAGE.md`. Modern extensions are described in `docs/NEW-STANDARDS.md`.

## Repository layout

| Path | Contents |
|---|---|
| `Mint`, `Assay`, `Chain-ganger`, `ZonedUp`, `Zone-Codecs` | Main tools. |
| `root-anchors.txt` | Root trust anchors for Chain-ganger. |
| `fixtures/` | Vectors, algorithm failure fixtures, policy fixtures, compact-denial fixtures, RFC 9980 OpenPGP key, showme profile and rollover stages. |
| `tools/` | Generators, validators, showme helpers, resolver matrix, rollover controllers and test key modules. |
| `tests/` | Offline regression, differential, operational and live checks. |
| `docs/` | Tool reference, workflows, algorithms, records, standards, testing, zones, rollover, ZONEMD and patches. |
| `patches/` | Verisign MTL, ldns, NSD and Unbound fork patches for the public lab stack. |
| `evidence/` | Archived captures, signed zones, queries, logs, reports and SHA-256 manifests. |
| `LICENSE`, `LICENSES/` | BSD 3-Clause licence plus upstream notices. |

## Documentation

- `docs/TOOLS.md`: command reference for the five tools and helpers.
- `docs/WORKFLOWS.md`: signing, verification, fixtures, rollover, CDS/CDNSKEY and compact denial.
- `docs/ALGORITHMS.md`: algorithm formats, vectors and limits.
- `docs/RECORD-COVERAGE.md`: record types, wire details and validation scope.
- `docs/NEW-STANDARDS.md`: RFC 9824, CSYNC/DSYNC, DELEG/DELEGPARAM and RFC 9980.
- `docs/TESTING.md`: test suites, CI and evidence layout.
- `docs/TEST-ZONES.md`: public `sk8scott.love` zones, application endpoints and resolver classes.
- `docs/ROLLOVER.md`: rollover scenarios, cache behaviour and retired public zone.
- `docs/ZONEMD.md`: RFC 8976 support and commands.
- `docs/PATCHES.md`: Verisign fork patch details and verification notes.
- `BUILD.md`: build and validation instructions.
- `CLAIMS.md`: capabilities and explicit non-claims.

## Limits

- Algorithms 18 and 19 are Internet-Draft code points; algorithm 19 follows `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05`.
- Algorithm 7 signing is for test fixtures only.
- Mint is a lab signer without HSM or production hardening; the patched Verisign forks are proof-of-concept code for public lab zones.
- Assay checks DNS and DNSSEC correctness offline. Certificate matching, SSH key matching and OpenPGP packet checks are separate application-layer checks.
- No third-party audit or priority claim is made.
- Evidence directories retain captured lab paths; portable commands live in the repository root, `tools/` and `tests/`.
- `DELEG` and `DELEGPARAM` use temporary IANA code points from `draft-ietf-deleg-12` and are experimental.
- RFC 9824 compact denial covers signed fixtures and the dynamic NSEC responder in `tools/compact-auth-server.py`; the EDNS Compact Answers OK flag is not implemented.
- The RFC 9980 checker validates OpenPGP key packet structure and DNSSEC; OpenPGP self-signature verification remains application-layer.
