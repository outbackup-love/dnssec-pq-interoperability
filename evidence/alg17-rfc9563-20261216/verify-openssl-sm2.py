#!/usr/bin/env python3
"""Verify algorithm 17 (SM2/SM3, RFC 9563) values with the OpenSSL CLI.

Checks the RFC 9563 DNSKEY RRSIG with the GM/T default distinguishing ID
1234567812345678, the RFC 9563 DS digest type 6, every Mint-signed RRSIG in
fixtures/vectors/alg17-vectors.json and the vector KSK DS digests.
"""
import argparse
import base64
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def wire_name(name):
    out = b''
    for label in name.rstrip('.').split('.'):
        out += bytes([len(label)]) + label.encode('ascii')
    return out + b'\x00'


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def der_int(x):
    b = x.to_bytes((x.bit_length() + 7) // 8 or 1, 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return b'\x02' + der_len(len(b)) + b


def sig_der(raw):
    r = int.from_bytes(raw[:32], 'big')
    s = int.from_bytes(raw[32:], 'big')
    body = der_int(r) + der_int(s)
    return b'\x30' + der_len(len(body)) + body


def verify_rrsig(openssl, pub, msg, raw_sig, td, label):
    spki = bytes.fromhex(
        '3059301306072a8648ce3d020106082a811ccf5501822d03420004') + pub
    pub_der = os.path.join(td, 'pub.der')
    pub_pem = os.path.join(td, 'pub.pem')
    msg_file = os.path.join(td, 'msg.bin')
    sig_file = os.path.join(td, 'sig.der')
    open(pub_der, 'wb').write(spki)
    open(msg_file, 'wb').write(msg)
    open(sig_file, 'wb').write(sig_der(raw_sig))
    p = subprocess.run([openssl, 'pkey', '-pubin', '-inform', 'DER',
                        '-in', pub_der, '-out', pub_pem],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f'OpenSSL public key conversion failed for {label}: '
                           f'{p.stderr.strip()}')
    p = subprocess.run([openssl, 'dgst', '-sm3', '-verify', pub_pem,
                        '-sigopt', 'distid:1234567812345678',
                        '-signature', sig_file, msg_file],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f'OpenSSL SM2 verify failed for {label}: '
                           f'{p.stdout.strip()} {p.stderr.strip()}')
    print(f'PASS OpenSSL verify {label}')


def sm3_hex(openssl, data, td):
    path = os.path.join(td, 'msg.bin')
    open(path, 'wb').write(data)
    p = subprocess.run([openssl, 'dgst', '-sm3', '-r', path],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f'OpenSSL SM3 failed: {p.stderr.strip()}')
    return p.stdout.split()[0].lower()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--openssl', default='openssl')
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--vectors',
                    default=os.path.join(REPO, 'fixtures', 'vectors',
                                         'alg17-vectors.json'))
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    version = subprocess.run([args.openssl, 'version'], capture_output=True,
                             text=True, check=True).stdout.strip()
    print(version)
    data = json.load(open(args.vectors))
    r95 = data['rfc9563']

    zsk_pub = base64.b64decode(r95['zsk_public_key_base64'])
    verify_rrsig(args.openssl, zsk_pub, bytes.fromhex(r95['signed_message_hex']),
                 base64.b64decode(r95['signature_base64']), args.work_dir,
                 'RFC 9563 DNSKEY RRSIG (ZSK tag 65042)')
    ds = sm3_hex(args.openssl,
                 wire_name(r95['ds_owner_wire']) +
                 bytes.fromhex(r95['ksk_dnskey_rdata_hex']), args.work_dir)
    if ds != r95['ds_digest_hex']:
        raise SystemExit(f'RFC 9563 DS SM3 mismatch: {ds}')
    print(f'PASS OpenSSL SM3 RFC 9563 DS digest type 6 {ds}')

    pub_by_role = {role: bytes.fromhex(k['public_key_hex'])
                   for role, k in data['keys'].items()}
    for r in data['algorithm17']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        verify_rrsig(args.openssl, pub_by_role[role],
                     bytes.fromhex(r['signed_message_hex']),
                     base64.b64decode(r['signature_base64']), args.work_dir,
                     f"Mint alg17 {r['owner']} {r['type_covered']} "
                     f"tag {r['key_tag']}")
    for role, k in data['keys'].items():
        digest = sm3_hex(args.openssl,
                         wire_name(data['zone']['apex']) +
                         bytes.fromhex(k['dnskey_rdata_hex']), args.work_dir).upper()
        if digest != k['ds_sm3_hex']:
            raise SystemExit(f'{role} DS SM3 mismatch: {digest}')
        print(f'PASS OpenSSL SM3 vector {role} DS digest type 6 {digest}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
