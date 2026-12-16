# Queensland OpenDNSSEC/libhsm ML-DSA algorithms 18 and 19 — 2026-12-16/17

One patch, `opendnssec-mldsa.patch`, applies to OpenDNSSEC 2.1.14
(`1f1bea2`, tag `2.1.14`) and adds both ML-DSA-44 algorithm 18 and
MTL-ML-DSA-44 algorithm 19 to libhsm/enforcer. It was built at
`/opt/opendnssec-mldsa` against the SoftHSM `main` `ad79831` module at
`/opt/softhsm-mldsa/lib/softhsm/libsofthsm2.so` (token `queensland-mldsa`)
and tested in an isolated state directory `/var/opendnssec-mldsa`. The system
OpenDNSSEC 2.1.14 service and `/var/opendnssec` are untouched.

## Patch contents

- PKCS#11 constants for ML-DSA (`CKK_ML_DSA`, `CKM_ML_DSA_KEY_PAIR_GEN`,
  `CKM_ML_DSA`, `CKA_PARAMETER_SET`, `CKP_ML_DSA_44`).
- `hsm_generate_mldsa_key()` through `CKM_ML_DSA_KEY_PAIR_GEN` /
  `CKP_ML_DSA_44`, used by key-factory cases for algorithms 18 and 19.
- ML-DSA public key extraction from `CKA_VALUE` (1312 bytes), key info name
  `ML-DSA`, and `ods-hsmutil` ML-DSA generate and DNSKEY checks.
- Algorithm 18 signing with direct `CKM_ML_DSA` and an 8192-byte signature
  buffer.
- Algorithm 19 signing per `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05`:
  - fresh 32-byte SID and 16-byte randomizer from the HSM RNG for each
    signature;
  - leaf hash `cSHAKE128(SID | randomizer | leaf_index=0 | 0x00 | msg, 16)`
    with customization `MTLLEAF` (SP 800-185 cSHAKE128 implemented in libhsm);
  - one-rung ladder `(flags=0, SID, rung_count=1, left=0, right=0, leaf_hash)`
    signed by `CKM_ML_DSA` as the inner ML-DSA-44 signature (2420 bytes);
  - full MTL-Type `0x01` signature containing the 76-byte condensed part and
    the 68-byte ladder + 4-byte length + 2420-byte inner signature, 2569 bytes
    total.
  - The signer produces a new single-leaf node set per RRset (draft section
    7.2 allows a new node set per response); every RRSIG in the test zone has
    a distinct SID and KSK/ZSK signatures have distinct SIDs.
The patch contains only ML-DSA changes; the Queensland build additionally used
the Fedora/GCC 16 include fixes tracked in upstream PRs #867 and #854.

Build used the same configure line as the first run:

```sh
./configure --prefix=/opt/opendnssec-mldsa \
  --sysconfdir=/opt/opendnssec-mldsa/etc \
  --localstatedir=/var/opendnssec-mldsa \
  --with-pkcs11-softhsm=/opt/softhsm-mldsa/lib/softhsm/libsofthsm2.so \
  --disable-doxygen-doc --disable-doxygen-html --disable-doxygen-man \
  --disable-doxygen-rtf --disable-doxygen-xml --disable-doxygen-chm \
  --disable-doxygen-chi --disable-doxygen-ps --disable-doxygen-pdf \
  --enable-installation-user=ods --enable-installation-group=ods \
  --with-enforcer-database=sqlite3 --disable-pedantic
make -j2 CFLAGS="-g -O2 -fPIE -D_GNU_SOURCE -include stdlib.h -include string.h"
```

## Results

| zone | alg | KSK | ZSK | DS SHA-256 | checks |
| --- | --- | --- | --- | --- | --- |
| `eighteen.queensland.sk8scott.love` | 18 | 64471 | 2482 | `6D9233EAABEFC8DF86C839ECC433D2C9B9793C48A26992E1E08FC67B4C061537` | `Assay` PASS, `named-checkzone` OK |
| `nineteen.queensland.sk8scott.love` | 19 | 18029 | 10388 | `FAE66EFAB94EF0AFE98734A7D56F27BEC48E06D34170EBF13F1ED4EAFEC00241` | `Assay` PASS, `named-checkzone` OK |

- Both zones were signed in the same isolated enforcer/signer run:
  `RRSIG[new=9 ...]` each; four ML-DSA keys and 136 ML-DSA keys in token
  `queensland-mldsa` (68 per algorithm).
- `Assay --require-algorithms 19 --json` returned `PASS` with all nine
  algorithm-19 RRSIGs cryptographically verified (`assay-19.txt`).
- `Assay --require-algorithms 18 --json` returned `PASS` (`assay-18.txt`).
- Algorithm-19 RRSIG structure check (`structure-19.txt`): 9 RRSIGs, all
  2569 bytes starting `0x01`, all flags 0, single-leaf rung, inner ML-DSA-44
  signature length 2420, 9 distinct SIDs.
- `named-checkzone` on Queensland loaded both zones as DNSSEC signed OK.
- `ds-18.txt` and `ds-19.txt` contain the DS records above.
- Isolated daemons were stopped; system `ods-enforcerd`/`ods-signerd`
  (`/var/opendnssec`) remain active.

Configs, unsigned inputs, signed snapshots, logs and patch are beside this
file; `SHA256SUMS` covers them. The earlier algorithm-18-only evidence remains
at `evidence/queensland-ods-alg18-20261216/`.
