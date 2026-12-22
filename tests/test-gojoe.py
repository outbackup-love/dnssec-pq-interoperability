#!/usr/bin/env python3
"""Offline checks for GoJoe draft-03 policy, private prefixes and digest types."""
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, 'tools'))
import test_rsa_keys  # noqa: E402


def load(name, filename):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, os.path.join(REPO, filename)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gojoe = load('gojoe_test', 'GoJoe')
dsdigest = load('gojoe_dsdigest_test', 'dsdigest.py')


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def reject(fn, message):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(message)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0

    # Draft-03 Appendix A allowlist from the committed IANA XML snapshots.
    allow = gojoe.allowlist(
        os.path.join(REPO, 'fixtures', 'gojoe', 'dns-sec-alg-numbers.xml'),
        os.path.join(REPO, 'fixtures', 'gojoe', 'ds-rr-types.xml'))
    check(allow['secDNS:alg']['allow'] ==
          [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254],
          'algorithm allowlist differs from draft-03')
    check(allow['secDNS:alg']['updated'] == '2026-12-03', 'algorithm registry date')
    check(allow['secDNS:digestType']['allow'] == [2, 4, 5, 6],
          'digest allowlist differs from draft-03')
    check(allow['secDNS:digestType']['updated'] == '2026-01-13', 'digest registry date')
    checks += 4
    for alg in gojoe.GOJOE_ALGORITHMS:
        check(gojoe.algorithm_allowed(alg), f'algorithm {alg} should be allowed')
        checks += 1
    for alg in (0, 1, 2, 3, 4, 6, 9, 11, 12, 20, 252, 255):
        check(not gojoe.algorithm_allowed(alg), f'algorithm {alg} should be denied')
        checks += 1
    for dtype in gojoe.GOJOE_DIGEST_TYPES:
        check(gojoe.digest_type_allowed(dtype), f'digest type {dtype} should be allowed')
        checks += 1
    for dtype in (0, 1, 3, 7, 255):
        check(not gojoe.digest_type_allowed(dtype), f'digest type {dtype} should be denied')
        checks += 1

    # RFC 4034 Appendix A.1 private algorithm framing.
    name_wire = b'\x07private\x07example\x00'
    priv253 = name_wire + b'\x01\x02\x03'
    parsed = gojoe.private_prefix(253, priv253)
    check(parsed['kind'] == 'PRIVATEDNS' and parsed['identifier'] == 'private.example.',
          'PRIVATEDNS name parse wrong: %r' % parsed)
    check(parsed['prefix_length'] == len(name_wire) and parsed['remainder_length'] == 3,
          'PRIVATEDNS lengths wrong: %r' % parsed)
    check(gojoe.validate_dnskey_public_key(253, priv253)['identifier'] == 'private.example.',
          'PRIVATEDNS DNSKEY validation wrong')
    checks += 3
    reject(lambda: gojoe.private_prefix(253, b'\xc0\x0cabc'), 'compressed PRIVATEDNS accepted')
    reject(lambda: gojoe.private_prefix(253, b'\x07short'), 'truncated PRIVATEDNS accepted')
    reject(lambda: gojoe.private_prefix(253, b''), 'empty PRIVATEDNS accepted')
    checks += 3

    oid_der = bytes.fromhex('06032a0304')  # OID 1.2.3.4
    priv254 = bytes([len(oid_der)]) + oid_der + b'\xaa\xbb'
    parsed = gojoe.private_prefix(254, priv254)
    check(parsed['kind'] == 'PRIVATEOID' and parsed['identifier'] == '1.2.3.4',
          'PRIVATEOID parse wrong: %r' % parsed)
    check(parsed['prefix_length'] == 1 + len(oid_der) and parsed['remainder_length'] == 2,
          'PRIVATEOID lengths wrong: %r' % parsed)
    reject(lambda: gojoe.private_prefix(254, bytes([len(oid_der) - 1]) + oid_der + b'\x00'),
           'PRIVATEOID length mismatch accepted')
    reject(lambda: gojoe.private_prefix(254, b'\x05\x05\x03\x2a\x03\x04'),
           'PRIVATEOID wrong tag accepted')
    reject(lambda: gojoe.private_prefix(254, b''), 'empty PRIVATEOID accepted')
    checks += 4

    # RFC 4034 section 2.3 algorithm 5 DNSKEY; key tag matches RRSIG example 2642.
    rfc_key = base64.b64decode(
        'AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8no'
        'kfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6z'
        'Mv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1U'
        'aNvv4w==')
    rdata = struct.pack('>HBB', 256, 3, 5) + rfc_key
    check(gojoe.key_tag(rdata) == 2642, 'RSA/SHA-1 key tag mismatch')
    ds1 = gojoe.ds_for_dnskey('dskey.example.com.', 256, 3, 5, rfc_key, 2)
    expected2 = hashlib.sha256(
        dsdigest.wire_name('dskey.example.com.') + rdata).hexdigest().upper()
    check(ds1['digest_type'] == 2 and ds1['digest'] == expected2,
          'algorithm 5 SHA-256 DS mismatch')
    for dtype, size in ((2, 64), (4, 96), (5, 64), (6, 64)):
        rec = gojoe.ds_for_dnskey('dskey.example.com.', 256, 3, 5, rfc_key, dtype)
        check(len(rec['digest']) == size, 'digest size wrong for type %d' % dtype)
        check(rec['digest'] == dsdigest.ds_digest(
            'dskey.example.com.', rdata, dtype), 'DS helper mismatch for type %d' % dtype)
        checks += 3
    checks += 2
    reject(lambda: gojoe.ds_for_dnskey('dskey.example.com.', 256, 3, 5, rfc_key, 1),
           'SHA-1 digest type accepted by GoJoe')
    reject(lambda: gojoe.ds_for_dnskey('dskey.example.com.', 256, 3, 3, rfc_key, 2),
           'denied algorithm accepted by GoJoe')
    checks += 2

    # Private algorithm public key framing plus generic key tag and DS digest.
    for alg, pub in ((253, priv253), (254, priv254)):
        for dtype in (2, 4, 5, 6):
            rec = gojoe.ds_for_dnskey('private.example.', 257, 3, alg, pub, dtype)
            check(rec['algorithm'] == alg and rec['digest_type'] == dtype,
                  'private DS fields wrong')
            check(len(rec['digest']) == {2: 64, 4: 96, 5: 64, 6: 64}[dtype],
                  'private DS length wrong')
            checks += 2
    reject(lambda: gojoe.ds_for_dnskey('private.example.', 257, 3, 253, b'\xc0\x0c', 2),
           'malformed PRIVATEDNS key accepted')
    reject(lambda: gojoe.ds_for_dnskey('private.example.', 257, 3, 254, b'\x05\x05\x2a', 2),
           'malformed PRIVATEOID key accepted')
    checks += 2

    # GoJoe CLI allowlist and check exit codes.
    p = subprocess.run([sys.executable, os.path.join(REPO, 'GoJoe'), 'allowlist',
                        '--alg-xml', os.path.join(REPO, 'fixtures', 'gojoe', 'dns-sec-alg-numbers.xml'),
                        '--ds-xml', os.path.join(REPO, 'fixtures', 'gojoe', 'ds-rr-types.xml')],
                       capture_output=True, text=True)
    check(p.returncode == 0 and json.loads(p.stdout)['secDNS:alg']['allow'] ==
          [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254],
          'GoJoe allowlist CLI failed: %s' % p.stderr)
    p = subprocess.run([sys.executable, os.path.join(REPO, 'GoJoe'), 'check',
                        '--alg', '5', '--digest-type', '4'],
                       capture_output=True, text=True)
    check(p.returncode == 0 and json.loads(p.stdout)['digest_type']['allowed'],
          'GoJoe check allowed CLI failed')
    p = subprocess.run([sys.executable, os.path.join(REPO, 'GoJoe'), 'check',
                        '--alg', '3', '--digest-type', '1'],
                       capture_output=True, text=True)
    check(p.returncode == 1 and not json.loads(p.stdout)['algorithm']['allowed'],
          'GoJoe check denied CLI failed')
    checks += 3

    # Mint algorithm 5 and all four GoJoe digest types; Assay verifies all.
    with tempfile.TemporaryDirectory(prefix='gojoe-', dir=args.work_dir) as td:
        zone = os.path.join(td, 'gojoe.test.zone')
        open(zone, 'w').write('''$ORIGIN gojoe.test.
$TTL 300
@ IN SOA ns1.gojoe.test. hostmaster.gojoe.test. 2026121501 300 60 86400 300
@ IN NS ns1.gojoe.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
''')
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        open(ksk, 'w').write(test_rsa_keys.RSA_KSK_PEM)
        open(zsk, 'w').write(test_rsa_keys.RSA_ZSK_PEM)
        signed = os.path.join(td, 'gojoe.signed')
        ds = os.path.join(td, 'gojoe.ds')
        p = subprocess.run([sys.executable, os.path.join(REPO, 'Mint'), zone,
                            '--algorithm', '5', '--ksk', ksk, '--zsk', zsk,
                            '--ds-out', ds, '--ds-digest', '2', '--ds-digest', '4',
                            '--ds-digest', '5', '--ds-digest', '6',
                            '--inception', '20261215000000', '--expiration', '20270114000000',
                            '--out', signed, '--work-dir', td, '--quiet'],
                           capture_output=True, text=True)
        check(p.returncode == 0, 'Mint algorithm 5 failed: %s\n%s' % (p.stdout, p.stderr))
        ds_lines = [ln.split() for ln in open(ds) if ln.strip()]
        check(len(ds_lines) == 4, 'Mint did not emit four DS digest types')
        types = sorted(int(ln[5]) for ln in ds_lines)
        check(types == [2, 4, 5, 6], 'Mint DS digest types wrong: %r' % types)
        for ln in ds_lines:
            check(int(ln[4]) == 5, 'Mint DS algorithm wrong')
        expected = {int(ln[5]): ln[6] for ln in ds_lines}
        # Validate every digest independently through dsdigest on the KSK RDATA.
        ksk_line = next(ln for ln in open(signed)
                        if '\tDNSKEY\t' in ln and ln.split('\t')[4].startswith('257 '))
        kf = ksk_line.split('\t')[4].split()
        pub = base64.b64decode(''.join(kf[3:]))
        rdata = struct.pack('>HBB', 257, 3, 5) + pub
        for dtype in (2, 4, 5, 6):
            check(expected[dtype] == dsdigest.ds_digest(
                'gojoe.test.', rdata, dtype), 'Mint DS digest mismatch type %d' % dtype)
        checks += 4
        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay')
        p = subprocess.run([sys.executable, os.path.join(REPO, 'Assay'), signed,
                            '--ds-file', ds, '--require-algorithms', '5',
                            '--at-time', '20261220000000', '--json'],
                           capture_output=True, text=True, env=env)
        check(p.returncode == 0 and '"ok": true' in p.stdout.lower(),
              'Assay algorithm 5 verification failed:\n%s\n%s' % (p.stdout, p.stderr))
        checks += 2

    print('PASS %d checks' % checks)
    return 0


if __name__ == '__main__':
    sys.exit(main())
