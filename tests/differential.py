#!/usr/bin/env python3
"""Differential checks for Mint vectors and Assay against independent tools.

Checks:
  * RSA/SHA-1/256/512 and Ed25519/Ed448 exact signatures vs Python cryptography
  * ECDSA P-256/P-384 verification and reverse-signed zone acceptance
  * ML-DSA-44 verification via cryptography and optional liboqs ctypes
  * MTL inner ML-DSA-44 signature verification via cryptography/liboqs
  * Optional BIND dnssec-verify and patched ldns-verify-zone runs
"""
import argparse
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if os.path.join(REPO, 'mint') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'mint'))
import test_ec_keys
import test_rsa_keys

VERIFY = os.path.join(REPO, 'assay', 'verify-mtl19.py')
VECTORS = os.path.join(REPO, 'mint', 'vectors')


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def parse_rsa_dnskey(pub):
    if pub[0] == 0:
        elen = int.from_bytes(pub[1:3], 'big')
        off = 3
    else:
        elen = pub[0]
        off = 1
    e = int.from_bytes(pub[off:off + elen], 'big')
    n = int.from_bytes(pub[off + elen:], 'big')
    return e, n


def rsa_pub(pub):
    e, n = parse_rsa_dnskey(pub)
    return rsa.RSAPublicNumbers(e, n).public_key()


def ec_pub(pub, alg):
    size = 32 if alg == 13 else 48
    x = int.from_bytes(pub[:size], 'big')
    y = int.from_bytes(pub[size:], 'big')
    curve = ec.SECP256R1() if alg == 13 else ec.SECP384R1()
    return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()


def load_priv(pem, alg):
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    return key


def liboqs_ctx(path):
    if not path:
        return None
    import ctypes
    lib = ctypes.CDLL(path)
    lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    lib.OQS_SIG_new.restype = ctypes.c_void_p
    lib.OQS_SIG_verify.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.OQS_SIG_verify.restype = ctypes.c_int
    lib.OQS_SIG_free.argtypes = [ctypes.c_void_p]
    ctx = lib.OQS_SIG_new(b'ML-DSA-44')
    if not ctx:
        raise RuntimeError(f'liboqs ML-DSA-44 unavailable: {path}')
    return lib, ctx


def liboqs_verify(oqs, msg, sig, pub):
    if oqs is None:
        return None
    lib, ctx = oqs
    return lib.OQS_SIG_verify(ctx, msg, len(msg), sig, len(sig), pub) == 0


def replace_rrsig(src, dst, owner, covered, alg, tag, new_b64):
    lines = []
    changed = 0
    for line in open(src):
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 5 and parts[3] == 'RRSIG':
            fields = parts[4].split()
            if (changed == 0 and parts[0].lower() == owner.lower() and
                    fields[0] == covered and fields[1] == str(alg) and
                    fields[6] == str(tag)):
                fields[8] = new_b64
                line = '\t'.join(parts[:4] + [' '.join(fields)]) + '\n'
                changed += 1
        lines.append(line)
    if changed != 1:
        raise RuntimeError(f'did not replace exactly one RRSIG in {src}')
    open(dst, 'w').writelines(lines)


def assay_zone(zone, alg, work, td):
    ds_path = zone.replace('.signed', '.ds')
    if not os.path.exists(ds_path):
        raise RuntimeError(f'missing DS for {zone}')
    ds = next(line.split()[6] for line in open(ds_path)
              if len(line.split()) >= 7 and line.split()[4] == str(alg))
    env = {**os.environ, 'MTL19_WORK': os.path.join(td, f'v{alg}')}
    p = run([sys.executable, VERIFY, zone, ds, '--at-time', '20261220000000',
             '--require-algorithms', str(alg), '--json'], env=env)
    if p.returncode != 0:
        raise AssertionError(f'Assay failed on {zone}\n{p.stdout}\n{p.stderr}')
    result = json.loads(p.stdout.strip().splitlines()[-1])
    if not (result.get('ok') and result.get('crypto_ok') and
            result.get('coverage_ok') and result.get('ds_ok') and
            result.get('denial_ok')):
        raise AssertionError(f'Assay JSON failed on {zone}: {result}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--report')
    ap.add_argument('--bind-bin')
    ap.add_argument('--ldns-verify')
    ap.add_argument('--liboqs')
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    results = []
    failures = 0

    def record(name, ok, detail=''):
        nonlocal failures
        results.append({'name': name, 'ok': bool(ok), 'detail': str(detail)})
        if not ok:
            failures += 1
        print(f'{"PASS" if ok else "FAIL"} {name}' + (f': {detail}' if detail and not ok else ''))

    oqs = None
    if args.liboqs:
        try:
            oqs = liboqs_ctx(args.liboqs)
            record('liboqs availability', True, args.liboqs)
        except Exception as exc:
            record('liboqs availability', False, exc)

    with tempfile.TemporaryDirectory(prefix='differential-', dir=args.work_dir) as td:
        # RSA exact signing and verification.
        rsa_map = {
            7: ('alg7-vectors.json', hashes.SHA1(), test_rsa_keys.RSA_KSK_PEM, test_rsa_keys.RSA_ZSK_PEM),
            8: ('alg8-vectors.json', hashes.SHA256(), test_rsa_keys.RSA_KSK_PEM, test_rsa_keys.RSA_ZSK_PEM),
            10: ('alg10-vectors.json', hashes.SHA512(), test_rsa_keys.RSA_KSK_PEM, test_rsa_keys.RSA_ZSK_PEM),
        }
        for alg, (fname, digest, ksk_pem, zsk_pem) in rsa_map.items():
            d = json.load(open(os.path.join(VECTORS, fname)))
            pubs = {role: rsa_pub(bytes.fromhex(k['public_key_hex']))
                    for role, k in d['keys'].items()}
            privs = {'ksk': load_priv(ksk_pem, alg), 'zsk': load_priv(zsk_pem, alg)}
            try:
                for r in d[f'algorithm{alg}']['rrsigs']:
                    role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                    msg = bytes.fromhex(r['signed_message_hex'])
                    sig = base64.b64decode(r['signature_base64'])
                    pubs[role].verify(sig, msg, padding.PKCS1v15(), digest)
                    newsig = privs[role].sign(msg, padding.PKCS1v15(), digest)
                    if newsig != sig:
                        raise AssertionError(f'alg{alg} deterministic signature mismatch')
                record(f'alg{alg} RSA cryptography verify+exact sign', True)
            except Exception as exc:
                record(f'alg{alg} RSA cryptography verify+exact sign', False, exc)

        # ECDSA P-256/P-384 verification plus reverse-signed zone acceptance.
        ec_cases = [
            (13, 'alg13-vectors.json', hashes.SHA256(), 32,
             test_ec_keys.EC_P256_KSK_PEM, test_ec_keys.EC_P256_ZSK_PEM),
            (14, 'alg14-vectors.json', hashes.SHA384(), 48,
             test_ec_keys.EC_P384_KSK_PEM, test_ec_keys.EC_P384_ZSK_PEM),
        ]
        for alg, fname, digest, size, ksk_pem, zsk_pem in ec_cases:
            d = json.load(open(os.path.join(VECTORS, fname)))
            pubs = {role: ec_pub(bytes.fromhex(k['public_key_hex']), alg)
                    for role, k in d['keys'].items()}
            privs = {'ksk': load_priv(ksk_pem, alg), 'zsk': load_priv(zsk_pem, alg)}
            try:
                for r in d[f'algorithm{alg}']['rrsigs']:
                    role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                    msg = bytes.fromhex(r['signed_message_hex'])
                    raw_sig = base64.b64decode(r['signature_base64'])
                    if len(raw_sig) != 2 * size:
                        raise AssertionError(f'alg{alg} bad ECDSA signature length')
                    der_sig = encode_dss_signature(
                        int.from_bytes(raw_sig[:size], 'big'),
                        int.from_bytes(raw_sig[size:], 'big'))
                    pubs[role].verify(der_sig, msg, ec.ECDSA(digest))
                # Sign the first DNSKEY or SOA RRset message independently and
                # inject the cryptography-generated signature into a zone copy.
                r = next(x for x in d[f'algorithm{alg}']['rrsigs']
                         if x['type_covered'] in ('SOA', 'A'))
                role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                msg = bytes.fromhex(r['signed_message_hex'])
                der = privs[role].sign(msg, ec.ECDSA(digest))
                rr, ss = decode_dss_signature(der)
                raw = rr.to_bytes(size, 'big') + ss.to_bytes(size, 'big')
                src = os.path.join(VECTORS, f'vector.test.alg{alg}.signed')
                dst = os.path.join(td, f'vector.test.alg{alg}.crypto.signed')
                replace_rrsig(src, dst, r['owner'], r['type_covered'], alg,
                              r['key_tag'], base64.b64encode(raw).decode())
                ds_src = os.path.join(VECTORS, f'vector.test.alg{alg}.ds')
                open(dst.replace('.signed', '.ds'), 'w').write(
                    next(line for line in open(ds_src) if line.split()[4] == str(alg)))
                assay_zone(dst, alg, args.work_dir, td)
                record(f'alg{alg} ECDSA cryptography verify+reverse sign', True)
            except Exception as exc:
                record(f'alg{alg} ECDSA cryptography verify+reverse sign', False, exc)

        # Ed25519 / Ed448 exact signing and verification.
        ed_cases = [
            (15, 'alg15-vectors.json', ed25519.Ed25519PrivateKey,
             ed25519.Ed25519PublicKey, test_ec_keys.ED25519_KSK_PEM,
             test_ec_keys.ED25519_ZSK_PEM),
            (16, 'alg16-vectors.json', ed448.Ed448PrivateKey,
             ed448.Ed448PublicKey, test_ec_keys.ED448_KSK_PEM,
             test_ec_keys.ED448_ZSK_PEM),
        ]
        for alg, fname, priv_cls, pub_cls, ksk_pem, zsk_pem in ed_cases:
            d = json.load(open(os.path.join(VECTORS, fname)))
            pubs = {role: pub_cls.from_public_bytes(bytes.fromhex(k['public_key_hex']))
                    for role, k in d['keys'].items()}
            privs = {'ksk': load_priv(ksk_pem, alg), 'zsk': load_priv(zsk_pem, alg)}
            try:
                for r in d[f'algorithm{alg}']['rrsigs']:
                    role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                    msg = bytes.fromhex(r['signed_message_hex'])
                    sig = base64.b64decode(r['signature_base64'])
                    pubs[role].verify(sig, msg)
                    newsig = privs[role].sign(msg)
                    if newsig != sig:
                        raise AssertionError(f'alg{alg} EdDSA exact signature mismatch')
                record(f'alg{alg} EdDSA cryptography verify+exact sign', True)
            except Exception as exc:
                record(f'alg{alg} EdDSA cryptography verify+exact sign', False, exc)

        # ML-DSA-44 alg18 and MTL alg19 inner signatures via cryptography/liboqs.
        d19 = json.load(open(os.path.join(VECTORS, 'alg19-vectors.json')))
        try:
            pubs = {role: mldsa.MLDSA44PublicKey.from_public_bytes(
                        bytes.fromhex(k['public_key_hex']))
                    for role, k in d19['keys'].items()}
            privs = {role: mldsa.MLDSA44PrivateKey.from_seed_bytes(
                         bytes.fromhex(k['seed_hex']))
                     for role, k in d19['keys'].items()}
            for r in d19['algorithm18']['rrsigs']:
                role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                msg = bytes.fromhex(r['signed_message_hex'])
                sig = base64.b64decode(r['signature_base64'])
                pubs[role].verify(sig, msg)
                if oqs is not None:
                    if not liboqs_verify(oqs, msg, sig,
                                         bytes.fromhex(d19['keys'][role]['public_key_hex'])):
                        raise AssertionError('liboqs rejected alg18 signature')
            # Reverse: sign one alg18 RRset with cryptography and verify with Assay.
            r = next(x for x in d19['algorithm18']['rrsigs']
                     if x['type_covered'] in ('SOA', 'A'))
            role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
            msg = bytes.fromhex(r['signed_message_hex'])
            raw = privs[role].sign(msg)
            src = os.path.join(VECTORS, 'vector.test.alg18.signed')
            dst = os.path.join(td, 'vector.test.alg18.crypto.signed')
            replace_rrsig(src, dst, r['owner'], r['type_covered'], 18,
                          r['key_tag'], base64.b64encode(raw).decode())
            ds_src = os.path.join(VECTORS, 'vector.test.alg18.ds')
            open(dst.replace('.signed', '.ds'), 'w').write(
                next(line for line in open(ds_src) if line.split()[4] == '18'))
            assay_zone(dst, 18, args.work_dir, td)
            record('alg18 ML-DSA cryptography verify+reverse sign', True)
            if oqs is not None:
                record('alg18 liboqs verify', True)
        except Exception as exc:
            record('alg18 ML-DSA cryptography verify+reverse sign', False, exc)

        try:
            pubs = {role: mldsa.MLDSA44PublicKey.from_public_bytes(
                        bytes.fromhex(k['public_key_hex']))
                    for role, k in d19['keys'].items()}
            for r in d19['algorithm19']['rrsigs']:
                role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                m = r['mtl']
                ladder = bytes.fromhex(m['signed_ladder_hex'])
                inner = bytes.fromhex(m['inner_signature_hex'])
                pubs[role].verify(inner, ladder)
                if oqs is not None:
                    if not liboqs_verify(oqs, ladder, inner,
                                         bytes.fromhex(d19['keys'][role]['public_key_hex'])):
                        raise AssertionError('liboqs rejected alg19 inner signature')
            record('alg19 MTL inner ML-DSA cryptography verify', True)
            if oqs is not None:
                record('alg19 MTL inner liboqs verify', True)
        except Exception as exc:
            record('alg19 MTL inner ML-DSA cryptography verify', False, exc)

        # Optional BIND verification of Mint-signed vector zones.
        if args.bind_bin:
            env_b = dict(os.environ)
            env_b['LD_LIBRARY_PATH'] = os.path.join(args.bind_bin, 'lib64')
            bind_bin = os.path.join(args.bind_bin, 'bin', 'dnssec-verify')
            for alg in (7, 8, 10, 13, 14, 15, 16, 18):
                zone = os.path.join(VECTORS, f'vector.test.alg{alg}.signed')
                p = run([bind_bin, '-o', 'vector.test.', zone], env=env_b)
                record(f'alg{alg} BIND dnssec-verify', p.returncode == 0,
                       (p.stdout + p.stderr).strip()[-300:])
        # Optional patched ldns verification.
        if args.ldns_verify:
            p = run([args.ldns_verify,
                     os.path.join(VECTORS, 'vector.test.alg19.signed')])
            record('alg19 patched ldns-verify-zone', p.returncode == 0,
                   (p.stdout + p.stderr).strip()[-300:])

    report = {
        'results': results,
        'checks': len(results),
        'failures': failures,
        'cryptography_version': __import__('cryptography').__version__,
        'openssl_version': run(['openssl', 'version']).stdout.strip(),
        'liboqs': args.liboqs,
        'bind_bin': args.bind_bin,
        'ldns_verify': args.ldns_verify,
    }
    if args.report:
        with open(args.report, 'w') as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write('\n')
    if oqs is not None:
        oqs[0].OQS_SIG_free(oqs[1])
    print(f'{len(results)} checks, {failures} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
