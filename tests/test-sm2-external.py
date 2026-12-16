#!/usr/bin/env python3
"""External validation of DNSSEC algorithm 17 (SM2/SM3, RFC 9563).

Uses the independent gmssl package (SM2/SM3 implementation) and the OpenSSL
CLI to check the committed algorithm 17 vectors, RFC 9563 example values,
OpenSSL SM2 private-key loading, Mint/Assay interoperability and the RFC 9563
NSEC3 parameter restriction. Runs offline and writes only under --work-dir.
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
VECTORS = os.path.join(REPO, 'fixtures', 'vectors')
MINT = os.path.join(REPO, 'Mint')
ASSAY = os.path.join(REPO, 'Assay')

sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, 'tools'))
import sm2
import test_sm2_keys


def wire_name(name):
    out = b''
    for label in name.rstrip('.').split('.'):
        out += bytes([len(label)]) + label.encode('ascii')
    return out + b'\x00'


def run(cmd, **kwargs):
    p = subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    if p.returncode != 0:
        raise AssertionError(
            f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--gmssl-libs',
                    help='directory containing the gmssl Python package')
    args = ap.parse_args()
    if args.gmssl_libs:
        sys.path.insert(0, args.gmssl_libs)
    try:
        from gmssl import sm2 as gm_sm2, sm3 as gm_sm3
    except ImportError as exc:
        raise SystemExit(f'gmssl is required for this test: {exc}')
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0

    data = json.load(open(os.path.join(VECTORS, 'alg17-vectors.json')))
    r95 = data['rfc9563']
    keys = data['keys']
    pub_by_role = {role: k['public_key_hex'] for role, k in keys.items()}

    def sm3_gm(data_bytes):
        return bytes.fromhex(gm_sm3.sm3_hash(list(data_bytes)))

    # SM3 known-answer vectors through gmssl.
    for v in data['sm3']:
        got = sm3_gm(bytes.fromhex(v['input_hex'])).hex()
        assert got == v['output_hex'], (v['name'], got)
        checks += 1
    assert sm3_gm(b'abc').hex() == (
        '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0')
    assert sm3_gm(b'abcd' * 16).hex() == (
        'debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732')
    checks += 2

    # RFC 9563 DNSKEY RRSIG and DS digest type 6, verified with gmssl.
    zsk_pub = base64.b64decode(r95['zsk_public_key_base64'])
    rfc_msg = bytes.fromhex(r95['signed_message_hex'])
    rfc_sig = base64.b64decode(r95['signature_base64'])
    rfc_crypt = gm_sm2.CryptSM2(private_key='', public_key=zsk_pub.hex())
    assert rfc_crypt.verify_with_sm3(rfc_sig.hex(), rfc_msg) is True
    checks += 1
    bad_sig = rfc_sig[:-1] + bytes([rfc_sig[-1] ^ 1])
    assert rfc_crypt.verify_with_sm3(bad_sig.hex(), rfc_msg) is False
    checks += 1
    bad_msg = rfc_msg[:-1] + bytes([rfc_msg[-1] ^ 1])
    assert rfc_crypt.verify_with_sm3(rfc_sig.hex(), bad_msg) is False
    checks += 1
    ksk_rdata = bytes.fromhex(r95['ksk_dnskey_rdata_hex'])
    ds = sm3_gm(wire_name(r95['ds_owner_wire']) + ksk_rdata).hex()
    assert ds == r95['ds_digest_hex']
    assert ds == '86671f82dd872e4ee73647a95dff7fd0af599ff8a43ffa26c9a2593091653c0e'
    checks += 1

    # Every committed algorithm 17 vector RRSIG must verify under gmssl.
    for r in data['algorithm17']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = bytes.fromhex(pub_by_role[role])
        msg = bytes.fromhex(r['signed_message_hex'])
        sig = base64.b64decode(r['signature_base64'])
        crypt = gm_sm2.CryptSM2(private_key='', public_key=pub.hex())
        assert crypt.verify_with_sm3(sig.hex(), msg) is True, (
            r['owner'], r['type_covered'])
        checks += 1
    r = data['algorithm17']['rrsigs'][0]
    role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
    pub = bytes.fromhex(pub_by_role[role])
    msg = bytes.fromhex(r['signed_message_hex'])
    sig = base64.b64decode(r['signature_base64'])
    crypt = gm_sm2.CryptSM2(private_key='', public_key=pub.hex())
    tampered = sig[:-1] + bytes([sig[-1] ^ 1])
    assert crypt.verify_with_sm3(tampered.hex(), msg) is False
    checks += 1

    for role, k in keys.items():
        rdata = bytes.fromhex(k['dnskey_rdata_hex'])
        digest = sm3_gm(wire_name(data['zone']['apex']) + rdata).hex().upper()
        assert digest == k['ds_sm3_hex']
        checks += 1

    # gmssl sign_with_sm3 and our sm2 module with the same test nonce.
    d = sm2.sm2_private_from_pem(test_sm2_keys.SM2_KSK_PEM)
    pub = sm2.sm2_public_key(d)
    crypt = gm_sm2.CryptSM2(
        private_key=d.to_bytes(32, 'big').hex(), public_key=pub.hex())
    msg = b'external SM2/SM3 cross-check message ' * 3
    k = (int.from_bytes(sm3_gm(b'nonce' + msg), 'big') % (sm2.SM2_N - 1)) + 1
    gm_sig = bytes.fromhex(crypt.sign_with_sm3(msg, f'{k:064x}'))
    our_sig = sm2.sm2_sign_digest(sm2.sm2_digest(msg, pub), d, k)
    assert gm_sig == our_sig
    checks += 1
    assert crypt.verify_with_sm3(our_sig.hex(), msg) is True
    checks += 1
    ok, out = sm2.sm2_verify(msg, pub, gm_sig)
    assert ok, out
    checks += 1
    bad = msg + b'!'
    assert crypt.verify_with_sm3(gm_sig.hex(), bad) is False
    ok, _ = sm2.sm2_verify(bad, pub, gm_sig)
    assert not ok
    checks += 1

    with tempfile.TemporaryDirectory(prefix='sm2-external-', dir=args.work_dir) as td:
        # OpenSSL SM2 key generation, PKCS#8 and SEC1 parsing, and curve checks.
        pem = os.path.join(td, 'ossl-sm2.pem')
        run(['openssl', 'genpkey', '-algorithm', 'SM2', '-out', pem])
        d_ossl = sm2.sm2_private_from_pem(open(pem).read())
        pub_ossl = sm2.sm2_public_key(d_ossl)
        pub_der = os.path.join(td, 'pub.der')
        run(['openssl', 'pkey', '-in', pem, '-pubout', '-outform', 'DER',
             '-out', pub_der])
        assert open(pub_der, 'rb').read()[-64:] == pub_ossl
        checks += 1
        sec1 = os.path.join(td, 'ossl-sm2-sec1.pem')
        run(['openssl', 'ec', '-in', pem, '-out', sec1])
        assert sm2.sm2_private_from_pem(open(sec1).read()) == d_ossl
        checks += 1
        p256 = os.path.join(td, 'ossl-p256.pem')
        run(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey',
             '-noout', '-out', p256])
        try:
            sm2.sm2_private_from_pem(open(p256).read())
            raise AssertionError('P-256 SEC1 key accepted as SM2')
        except ValueError:
            checks += 1

        # Mint with an OpenSSL-generated SM2 CSK; Assay checks signatures and DS.
        zone = os.path.join(td, 'sm2.test.zone')
        open(zone, 'w').write(
            '$ORIGIN sm2.test.\n$TTL 300\n'
            '@ IN SOA ns1.sm2.test. hostmaster.sm2.test. 2026121601 '
            '300 60 86400 300\n'
            '@ IN NS ns1.sm2.test.\n@ IN A 192.0.2.10\n'
            'ns1 IN A 192.0.2.53\nwww IN A 192.0.2.80\n')
        signed = os.path.join(td, 'sm2.test.signed')
        dspath = os.path.join(td, 'sm2.test.ds')
        run([sys.executable, MINT, zone, '--algorithm', '17',
             '--ksk', pem, '--out', signed, '--ds-out', dspath,
             '--inception', '20261215000000', '--expiration', '20270114000000',
             '--work-dir', os.path.join(td, 'mint'), '--quiet'])
        ds_fields = open(dspath).read().split()
        assert ds_fields[2] == 'DS' and ds_fields[4] == '17' and ds_fields[5] == '6'
        checks += 1
        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay')
        p = run([sys.executable, ASSAY, signed, ds_fields[6],
                 '--at-time', '20261220000000', '--require-algorithms', '17',
                 '--json'], env=env)
        obj = json.loads(p.stdout.strip().splitlines()[-1])
        assert obj.get('ok') and obj.get('ds_ok')
        checks += 1

        # RFC 9563 section 5: algorithm 17 NSEC3 needs iterations 0, empty salt.
        sm2_keys = os.path.join(td, 'keys')
        os.makedirs(sm2_keys)
        ksk = os.path.join(sm2_keys, 'ksk.pem')
        zsk = os.path.join(sm2_keys, 'zsk.pem')
        open(ksk, 'w').write(test_sm2_keys.SM2_KSK_PEM)
        open(zsk, 'w').write(test_sm2_keys.SM2_ZSK_PEM)
        for extra in (['--nsec3-iterations', '1'],
                      ['--nsec3', '--nsec3-salt-hex', 'aabb']):
            cmd = [sys.executable, MINT, zone, '--algorithm', '17',
                   '--ksk', ksk, '--zsk', zsk, '--nsec3']
            if extra[0] == '--nsec3-iterations':
                cmd += extra
            else:
                cmd = [sys.executable, MINT, zone, '--algorithm', '17',
                       '--ksk', ksk, '--zsk', zsk] + extra
            p = subprocess.run(cmd + ['--out', os.path.join(td, 'reject.signed'),
                                      '--work-dir', os.path.join(td, 'mint-bad')],
                               capture_output=True, text=True)
            assert p.returncode != 0 and 'RFC 9563 section 5' in p.stderr
            checks += 1
        ok_nsec3 = os.path.join(td, 'sm2-nsec3.signed')
        run([sys.executable, MINT, zone, '--algorithm', '17',
             '--ksk', ksk, '--zsk', zsk, '--nsec3',
             '--inception', '20261215000000', '--expiration', '20270114000000',
             '--out', ok_nsec3, '--work-dir', os.path.join(td, 'mint-nsec3'),
             '--quiet'])
        assert 'IN\tNSEC3PARAM\t1 0 0 -' in open(ok_nsec3).read()
        checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
