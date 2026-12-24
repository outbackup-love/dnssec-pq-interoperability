#!/usr/bin/env python3
"""Offline checks for GoJoe policy profiles, gates, private prefixes and digests."""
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
ALG_XML = os.path.join(REPO, 'fixtures', 'gojoe', 'dns-sec-alg-numbers.xml')
DS_XML = os.path.join(REPO, 'fixtures', 'gojoe', 'ds-rr-types.xml')
GOJOE = os.path.join(REPO, 'GoJoe')


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def reject(fn, message):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(message)


def run_gojoe(*args):
    return subprocess.run([sys.executable, GOJOE] + list(args),
                          capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0

    # Draft-03 Appendix A allowlist from the committed IANA XML snapshots.
    allow = gojoe.allowlist(ALG_XML, DS_XML)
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

    # Modern policy profiles derived from the same IANA columns.
    prof = gojoe.profiles(ALG_XML, DS_XML)
    check(prof['algorithm_registry_updated'] == '2026-12-03' and
          prof['digest_registry_updated'] == '2026-01-13', 'profile registry dates')
    check(prof['profiles']['epp']['algorithms'] ==
          [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254],
          'epp profile algorithms')
    check(prof['profiles']['epp']['digest_types'] == [2, 4, 5, 6], 'epp profile digests')
    check(prof['profiles']['signing']['algorithms'] ==
          [8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254],
          'signing profile must retire algorithms 5 and 7')
    check(prof['profiles']['signing']['digest_types'] == [2, 4, 5, 6],
          'signing profile digests')
    check(prof['profiles']['validation']['algorithms'] ==
          [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254],
          'validation profile algorithms')
    check(prof['profiles']['validation']['digest_types'] == [1, 2, 4, 5, 6],
          'validation profile must retain legacy digest validation')
    check(prof['profiles']['cds']['algorithms'] == [8, 10, 13, 14, 15, 16],
          'CDS/CDNSKEY profile algorithms')
    check(prof['profiles']['cds']['digest_types'] == [2, 4],
          'CDS/CDNSKEY profile digests')
    checks += 10

    # Profile decisions and reasons through the Python API.
    res, ok = gojoe.check_policy('signing', alg=5, digest_type=1, alg_xml=ALG_XML, ds_xml=DS_XML)
    check(not ok and not res['algorithm']['allowed'] and not res['digest_type']['allowed'],
          'signing profile must deny algorithm 5 and digest type 1')
    check('MUST NOT' in res['algorithm']['reason'] and 'MUST NOT' in res['digest_type']['reason'],
          'signing denial reasons should name MUST NOT')
    res, ok = gojoe.check_policy('validation', alg=5, digest_type=1, alg_xml=ALG_XML, ds_xml=DS_XML)
    check(ok and res['algorithm']['allowed'] and res['digest_type']['allowed'],
          'validation profile must allow legacy 5 and digest 1')
    check(any('RFC 9905' in w for w in res['algorithm']['warnings']) and
          any('SHA-1' in w for w in res['digest_type']['warnings']),
          'validation profile must flag legacy SHA-1 use')
    res, ok = gojoe.check_policy('epp', alg=5, alg_xml=ALG_XML, ds_xml=DS_XML)
    check(ok and any('RFC 9905' in w for w in res['algorithm']['warnings']),
          'epp acceptance of algorithm 5 must warn against signing')
    res, ok = gojoe.check_policy('signing', alg=18, alg_xml=ALG_XML, ds_xml=DS_XML)
    check(ok and any('MAY' in w for w in res['algorithm']['warnings']),
          'post-quantum MAY should be allowed with a warning')
    checks += 5

    # Dynamic XML mutation: profiles and allowlist follow changed registry columns.
    with tempfile.TemporaryDirectory(prefix='gojoe-xml-', dir=args.work_dir) as td:
        mut_alg = os.path.join(td, 'alg.xml')
        mut_ds = os.path.join(td, 'ds.xml')
        open(mut_alg, 'w').write('''<?xml version="1.0"?>
<registry xmlns="http://www.iana.org/assignments">
  <updated>2099-01-01</updated>
  <registry id="dns-sec-alg-numbers-1">
    <record><number>8</number><description>RSA/SHA-256</description><mnemonic>RSASHA256</mnemonic><signing>Y</signing><usesigning>RECOMMENDED</usesigning><usevalid>RECOMMENDED</usevalid></record>
    <record><number>18</number><description>ML-DSA-44</description><mnemonic>MLDSA44</mnemonic><signing>Y</signing><usesigning>MUST NOT</usesigning><usevalid>MAY</usevalid></record>
  </registry>
</registry>
''')
        open(mut_ds, 'w').write('''<?xml version="1.0"?>
<registry xmlns="http://www.iana.org/assignments">
  <updated>2099-01-02</updated>
  <registry id="ds-rr-types-1">
    <record><value>2</value><description>SHA-256</description><usedeleg>RECOMMENDED</usedeleg><usevalid>RECOMMENDED</usevalid></record>
    <record><value>4</value><description>SHA-384</description><usedeleg>MUST NOT</usedeleg><usevalid>RECOMMENDED</usevalid></record>
  </registry>
</registry>
''')
        mut_allow = gojoe.allowlist(mut_alg, mut_ds)
        check(mut_allow['secDNS:alg']['updated'] == '2099-01-01' and
              mut_allow['secDNS:alg']['allow'] == [8, 18],
              'allowlist did not follow mutated algorithm XML')
        check(mut_allow['secDNS:digestType']['allow'] == [2],
              'allowlist did not follow mutated digest XML')
        mut_prof = gojoe.profiles(mut_alg, mut_ds)
        check(mut_prof['profiles']['signing']['algorithms'] == [8],
              'signing profile did not follow mutated usesigning')
        check(mut_prof['profiles']['validation']['algorithms'] == [8, 18] and
              mut_prof['profiles']['validation']['digest_types'] == [2, 4],
              'validation profile did not follow mutated usevalid')
        check(mut_prof['profiles']['cds']['algorithms'] == [8] and
              mut_prof['profiles']['cds']['digest_types'] == [2],
              'CDS profile did not follow mutated registry')
        checks += 5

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
    # Single multi-byte first subidentifier OID 2.999.3.
    oid_2_999_3 = bytes.fromhex('0603883703')
    parsed = gojoe.private_prefix(254, bytes([len(oid_2_999_3)]) + oid_2_999_3)
    check(parsed['identifier'] == '2.999.3', 'multi-byte OID first arc parse wrong: %r' % parsed)
    reject(lambda: gojoe.private_prefix(254, b'\x04\x04\x81\x03\x2a\x03'),
           'non-minimal long-form OID length accepted')
    reject(lambda: gojoe.private_prefix(254, b'\x04\x04\x06\x03\x80\x2a'),
           'non-minimal OID subidentifier accepted')
    checks += 3

    # DNSKEY format, flags and algorithm bounds.
    rfc_key = base64.b64decode(
        'AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8no'
        'kfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6z'
        'Mv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1U'
        'aNvv4w==')
    rsa_info = gojoe.validate_dnskey_public_key(5, rfc_key)
    check(rsa_info['kind'] == 'RSA' and 512 <= rsa_info['modulus_bits'] <= 4096,
          'RSA DNSKEY info wrong: %r' % rsa_info)
    check(gojoe.validate_dnskey_public_key(13, b'\x01' * 64)['kind'] == 'fixed',
          'algorithm 13 key length accepted')
    reject(lambda: gojoe.validate_dnskey_public_key(13, b'\x01' * 63),
           'short algorithm 13 key accepted')
    reject(lambda: gojoe.validate_dnskey_public_key(18, b'\x01' * 1311),
           'short ML-DSA-44 key accepted')
    key_res = gojoe.validate_dnskey(257, 3, 13, b'\x01' * 64)
    check(key_res['valid'] and key_res['key_tag'] is not None, 'valid DNSKEY rejected')
    check(not gojoe.validate_dnskey(0, 3, 13, b'\x01' * 64)['valid'],
          'DNSKEY without Zone Key flag accepted')
    check(not gojoe.validate_dnskey(257, 2, 13, b'\x01' * 64)['valid'],
          'DNSKEY protocol 2 accepted')
    checks += 7

    # RFC 4034 section 2.3 algorithm 5 DNSKEY; key tag matches RRSIG example 2642.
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
           'SHA-1 digest type accepted by GoJoe default EPP profile')
    reject(lambda: gojoe.ds_for_dnskey('dskey.example.com.', 256, 3, 3, rfc_key, 2),
           'denied algorithm accepted by GoJoe')
    reject(lambda: gojoe.ds_for_dnskey('dskey.example.com.', 0, 3, 5, rfc_key, 2),
           'DS derived from DNSKEY without Zone Key flag')
    reject(lambda: gojoe.ds_for_dnskey('dskey.example.com.', 385, 3, 5, rfc_key, 2),
           'DS derived from revoked DNSKEY')
    checks += 4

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

    # GoJoe CLI allowlist, profiles and check exit codes.
    p = run_gojoe('allowlist', '--alg-xml', ALG_XML, '--ds-xml', DS_XML)
    check(p.returncode == 0 and json.loads(p.stdout)['secDNS:alg']['allow'] ==
          [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254],
          'GoJoe allowlist CLI failed: %s' % p.stderr)
    p = run_gojoe('check', '--alg', '5', '--digest-type', '4')
    check(p.returncode == 0 and json.loads(p.stdout)['digest_type']['allowed'],
          'GoJoe check allowed CLI failed')
    p = run_gojoe('check', '--alg', '3', '--digest-type', '1')
    check(p.returncode == 1 and not json.loads(p.stdout)['algorithm']['allowed'],
          'GoJoe check denied CLI failed')
    p = run_gojoe('check', '--profile', 'signing', '--alg', '5')
    check(p.returncode == 1 and not json.loads(p.stdout)['algorithm']['allowed'],
          'GoJoe signing profile allowed algorithm 5')
    p = run_gojoe('check', '--profile', 'validation', '--alg', '5', '--digest-type', '1')
    obj = json.loads(p.stdout)
    check(p.returncode == 0 and obj['algorithm']['allowed'] and
          any('RFC 9905' in w for w in obj['algorithm']['warnings']),
          'GoJoe validation profile CLI failed')
    p = run_gojoe('check', '--profile', 'signing', '--digest-type', '1')
    check(p.returncode == 1 and not json.loads(p.stdout)['digest_type']['allowed'],
          'GoJoe signing profile allowed digest type 1')
    p = run_gojoe('check', '--profile', 'cds', '--alg', '18')
    check(p.returncode == 1, 'GoJoe CDS profile allowed MAY-only algorithm 18')
    p = run_gojoe('check', '--profile', 'cds', '--alg', '13', '--digest-type', '4')
    check(p.returncode == 0, 'GoJoe CDS profile rejected algorithm 13/digest 4')
    p = run_gojoe('profiles')
    pobj = json.loads(p.stdout)
    check(p.returncode == 0 and pobj['profiles']['signing']['algorithms'][0] == 8,
          'GoJoe profiles CLI failed')
    p = run_gojoe('ds', '--owner', 'example.', '--flags', '257', '--alg', '5',
                  '--pubkey-base64', base64.b64encode(rfc_key).decode(),
                  '--digest-type', '4')
    check(p.returncode == 1, 'GoJoe default DS output allowed retired algorithm 5')
    p = run_gojoe('ds', '--owner', 'example.', '--flags', '257', '--alg', '5',
                  '--pubkey-base64', base64.b64encode(rfc_key).decode(),
                  '--digest-type', '4', '--profile', 'epp')
    check(p.returncode == 0 and json.loads(p.stdout)['algorithm'] == 5,
          'GoJoe epp DS derivation failed')
    p = run_gojoe('ds', '--owner', 'example.', '--flags', '257', '--alg', '13',
                  '--pubkey-base64', base64.b64encode(b'\x01' * 64).decode(),
                  '--digest-type', '2')
    check(p.returncode == 0 and json.loads(p.stdout)['digest_type'] == 2,
          'GoJoe signing DS derivation failed')
    p = run_gojoe('dnskey', '--flags', '257', '--protocol', '3', '--alg', '13',
                  '--pubkey-base64', base64.b64encode(b'\x01' * 64).decode())
    check(p.returncode == 0 and json.loads(p.stdout)['valid'],
          'GoJoe dnskey valid CLI failed')
    p = run_gojoe('dnskey', '--flags', '0', '--protocol', '3', '--alg', '13',
                  '--pubkey-base64', base64.b64encode(b'\x01' * 64).decode())
    check(p.returncode == 1 and not json.loads(p.stdout)['valid'],
          'GoJoe dnskey invalid CLI failed')
    checks += 13

    # NSEC3 and ZONEMD gates.
    n3 = gojoe.check_nsec3(1, 0, 0, '-')
    check(n3['ok'], 'modern NSEC3 parameters rejected')
    check(not gojoe.check_nsec3(1, 0, 1, '-')['ok'], 'NSEC3 iterations 1 accepted')
    n3_salt = gojoe.check_nsec3(1, 0, 0, 'aabb')
    check(n3_salt['ok'] and n3_salt['warnings'], 'non-empty salt should warn, not fail')
    check(not gojoe.check_nsec3(1, 0, 0, 'aabb', strict=True)['ok'],
          'strict NSEC3 salt warning did not fail')
    check(not gojoe.check_nsec3(1, 0, 0, 'aabb', zone_algorithm=17)['ok'],
          'algorithm 17 non-empty NSEC3 salt accepted')
    check(not gojoe.check_nsec3(2, 0, 0, '-')['ok'], 'NSEC3 hash 2 accepted')
    check(not gojoe.check_nsec3(1, 2, 0, '-')['ok'], 'NSEC3 reserved flags accepted')
    p = run_gojoe('nsec3', '--iterations', '0', '--salt', '-')
    check(p.returncode == 0 and json.loads(p.stdout)['ok'], 'GoJoe nsec3 CLI pass failed')
    p = run_gojoe('nsec3', '--iterations', '1')
    check(p.returncode == 1 and not json.loads(p.stdout)['ok'], 'GoJoe nsec3 CLI fail failed')
    check(gojoe.check_zonemd(1, 1, 48)['ok'] and gojoe.check_zonemd(1, 2, 64)['ok'],
          'valid ZONEMD parameters rejected')
    check(not gojoe.check_zonemd(1, 1, 64)['ok'], 'wrong ZONEMD digest length accepted')
    check(not gojoe.check_zonemd(2, 1, 48)['ok'], 'unknown ZONEMD scheme accepted')
    check(not gojoe.check_zonemd(1, 3, 48)['ok'], 'unknown ZONEMD hash accepted')
    p = run_gojoe('zonemd', '--scheme', '1', '--hash', '2', '--digest-length', '64')
    check(p.returncode == 0 and json.loads(p.stdout)['ok'], 'GoJoe zonemd CLI pass failed')
    p = run_gojoe('zonemd', '--scheme', '1', '--hash', '3')
    check(p.returncode == 1 and not json.loads(p.stdout)['ok'], 'GoJoe zonemd CLI fail failed')
    checks += 15

    # Mint legacy locks and algorithm 5 + all four GoJoe digest types; Assay verifies all.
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
        base_cmd = [sys.executable, os.path.join(REPO, 'Mint'), zone,
                    '--ksk', ksk, '--zsk', zsk,
                    '--inception', '20261215000000', '--expiration', '20270114000000',
                    '--work-dir', td, '--quiet']
        out_reject = os.path.join(td, 'reject.signed')
        p = subprocess.run(base_cmd + ['--algorithm', '5', '--out', out_reject],
                           capture_output=True, text=True)
        check(p.returncode != 0 and 'RFC 9905' in p.stderr,
              'Mint accepted algorithm 5 without --allow-legacy')
        p = subprocess.run(base_cmd + ['--algorithm', '8', '--ds-digest', '1',
                                       '--out', out_reject, '--ds-out',
                                       os.path.join(td, 'reject.ds')],
                           capture_output=True, text=True)
        check(p.returncode != 0 and 'RFC 9905' in p.stderr,
              'Mint accepted DS digest type 1 without --allow-legacy')
        p = subprocess.run(base_cmd + ['--algorithm', '15', '--nsec3',
                                       '--nsec3-iterations', '1', '--out', out_reject],
                           capture_output=True, text=True)
        check(p.returncode != 0 and 'RFC 9276' in p.stderr,
              'Mint accepted NSEC3 iterations 1 without --allow-legacy')
        p = subprocess.run(base_cmd + ['--algorithm', '15', '--nsec3',
                                       '--nsec3-salt-hex', 'aabb', '--out', out_reject],
                           capture_output=True, text=True)
        check(p.returncode != 0 and 'RFC 9276' in p.stderr,
              'Mint accepted non-empty NSEC3 salt without --allow-legacy')
        checks += 4

        signed = os.path.join(td, 'gojoe.signed')
        ds = os.path.join(td, 'gojoe.ds')
        p = subprocess.run([sys.executable, os.path.join(REPO, 'Mint'), zone,
                            '--algorithm', '5', '--allow-legacy',
                            '--ksk', ksk, '--zsk', zsk,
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
        rdata5 = struct.pack('>HBB', 257, 3, 5) + pub
        for dtype in (2, 4, 5, 6):
            check(expected[dtype] == dsdigest.ds_digest(
                'gojoe.test.', rdata5, dtype), 'Mint DS digest mismatch type %d' % dtype)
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
