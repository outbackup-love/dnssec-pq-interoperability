# RFC 9980 OpenPGP v6 PQC OPENPGPKEY fixture

`rfc9980-mldsa65-ed25519.pub.asc` is the Appendix A.3.2 Transferable Public
Key from RFC 9980, *Post-Quantum Cryptography in OpenPGP* (June 2026):
ML-DSA-65+Ed25519 primary key (algorithm 30) with an ML-KEM-768+X25519
subkey (algorithm 35), both OpenPGP v6.

`openpgp-rfc9980.zone` publishes the raw Transferable Public Key as an
`OPENPGPKEY` record under `pqc._openpgpkey.openpgp-rfc9980.test.`.
`openpgp-rfc9980.signed` and `.ds` are the algorithm-19 signed zone and DS
file, generated with the fixed test-only ML-DSA-44 seeds used by the
repository test fixtures. No private key is committed.

Check the packet structure and signed zone:

```sh
python3 tests/test-openpgp-rfc9980.py --work-dir ./work/openpgp-rfc9980
```

The checker validates OpenPGP v6 packet versions, RFC 9980 algorithm IDs,
key lengths, packet fingerprints and issuer fingerprint subpackets, then
verifies the DNSSEC signature with Assay. It does not perform OpenPGP
cryptographic self-signature verification; DNSSEC authenticates the DNS
record and OpenPGP signature validation remains an application-layer function.
