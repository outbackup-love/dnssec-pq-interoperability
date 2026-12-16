# Queensland OpenDNSSEC/libhsm algorithm 18 signing — 2026-12-16

A patched OpenDNSSEC 2.1.14 built against the SoftHSM `main` ML-DSA module
(`/opt/softhsm-mldsa`) generated ML-DSA-44 keys, built the DNSKEY RRset and
signed `eighteen.queensland.sk8scott.love` with algorithm 18. The installed
system OpenDNSSEC service and its token `queensland-ods1` remain unchanged.

## Patch

`opendnssec-mldsa.patch` applies to OpenDNSSEC `2.1.14` (`1f1bea2`, tag
`2.1.14`). It adds:

- PKCS#11 constants `CKK_ML_DSA`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`,
  `CKA_PARAMETER_SET` and `CKP_ML_DSA_44` in libhsm's compatibility header.
- `hsm_generate_mldsa_key()` using `CKM_ML_DSA_KEY_PAIR_GEN` with
  `CKP_ML_DSA_44`, and the key-factory case for algorithm 18.
- ML-DSA public key extraction from `CKA_VALUE` (1312 bytes) for DNSKEY
  RDATA, and key info name `ML-DSA`.
- The signing path for algorithm 18: direct data to `CKM_ML_DSA` and a
  8192-byte signature buffer (ML-DSA-44 signatures are 2420 bytes).
- `ods-hsmutil generate ... mldsa` and DNSKEY algorithm-18 check.
- Two GCC 16 build fixes (`utilities.h` include in `task.c`, `stdlib.h` in
  `kaspcheck.c`).

The build on Queensland used this configure line and CFLAGS:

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

The `-fPIE` and header flags satisfy Fedora 45 GCC 16 and PIE linking; the
source tree also needs the `.rng` files from `/usr/share/opendnssec/` because
the build container has no Java/trang.

## Isolated run

- Config prefix `/opt/opendnssec-mldsa`, state `/var/opendnssec-mldsa`, token
  `queensland-mldsa` with module `/opt/softhsm-mldsa/lib/softhsm/libsofthsm2.so`
  and PIN from `valkyrie/credentials/queensland-softhsm` (`conf.xml.example`
  redacts it).
- `kasp.xml` policy `lab18` uses algorithm 18 length 1312 in repository
  `SoftHSMMLDSA`; zone `eighteen.queensland.sk8scott.love` is the test zone.
- Patched `ods-hsmutil generate SoftHSMMLDSA mldsa` created a key
  (`ML-DSA/1312`), `dnskey ... 257 18` produced a DNSKEY with algorithm 18,
  and the temporary key was removed.
- Enforcer created KSK tag `64471` (`db01cebe5faa3f4821655a0ba54a9ebc`) and
  ZSK tag `2482` (`caa64d65fb8f85e6755e89967ca28ead`) and signconf for the
  zone. HSM now holds 68 ML-DSA keys.
- Signer generated the zone with `RRSIG[new=9 ...]` and all records signed
  with algorithm 18. Signed snapshot: `signed/eighteen.queensland.sk8scott.love`.
- `named-checkzone` on Queensland returned `loaded serial 2026121602 (DNSSEC
  signed) OK`.
- `Assay` on the signed zone with `--require-algorithms 18` returned `PASS`
  (`CRYPTO PASS`, `COVERAGE PASS`, `DENIAL PASS`); see `assay.txt`.
- DS: `64471 18 2 6D9233EAABEFC8DF86C839ECC433D2C9B9793C48A26992E1E08FC67B4C061537`.

The isolated enforcer/signer daemons were stopped after the run; the system
`ods-enforcerd`/`ods-signerd` services remain active. The default listener
port 15354 conflicted with the system signer, so the isolated signer used
127.0.0.1:15355.
