#!/usr/bin/env python3
"""Verify the deterministic algorithm 18/19 vector file with OpenSSL."""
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

if not __debug__:
    raise SystemExit('verify-vectors.py refuses to run with Python optimization (-O)')

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def load_signer():
    spec = importlib.util.spec_from_loader('mint_signer', importlib.machinery.SourceFileLoader('mint_signer', os.path.join(REPO, 'Mint')))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()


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


def rsa_verify(pub, msg, sig, td, hash_name='sha256'):
    e, n, modulus_len = mod.parse_rsa_dnskey(pub)
    if len(sig) != modulus_len:
        return False
    algid = bytes.fromhex('300d06092a864886f70d0101010500')
    rsapub = der_int(n) + der_int(e)
    rsapub_seq = b'\x30' + der_len(len(rsapub)) + rsapub
    bitstr = b'\x03' + der_len(len(rsapub_seq) + 1) + b'\x00' + rsapub_seq
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    pd = os.path.join(td, 'rsa-pub.der')
    pp = os.path.join(td, 'rsa-pub.pem')
    mf = os.path.join(td, 'rsa-msg.bin')
    sf = os.path.join(td, 'rsa-sig.bin')
    open(pd, 'wb').write(spki)
    open(mf, 'wb').write(msg)
    open(sf, 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', pd, '-out', pp],
                   check=True, capture_output=True)
    p = subprocess.run(['openssl', 'dgst', f'-{hash_name}', '-verify', pp,
                        '-signature', sf, mf], capture_output=True)
    return p.returncode == 0


def ecdsa_verify(pub, msg, sig, td, hash_name='sha256', size=32):
    if len(pub) != 2 * size or len(sig) != 2 * size:
        return False
    spki_alg = (bytes.fromhex('301306072a8648ce3d020106082a8648ce3d030107')
                if size == 32 else
                bytes.fromhex('301006072a8648ce3d020106052b81040022'))
    bitstr = b'\x03' + der_len(len(pub) + 2) + b'\x00\x04' + pub
    spki = b'\x30' + der_len(len(spki_alg) + len(bitstr)) + spki_alg + bitstr
    r = int.from_bytes(sig[:size], 'big')
    s = int.from_bytes(sig[size:], 'big')
    body = der_int(r) + der_int(s)
    der = b'\x30' + der_len(len(body)) + body
    pd = os.path.join(td, 'ec-pub.der')
    pp = os.path.join(td, 'ec-pub.pem')
    mf = os.path.join(td, 'ec-msg.bin')
    sf = os.path.join(td, 'ec-sig.der')
    open(pd, 'wb').write(spki)
    open(mf, 'wb').write(msg)
    open(sf, 'wb').write(der)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', pd, '-out', pp],
                   check=True, capture_output=True)
    p = subprocess.run(['openssl', 'dgst', f'-{hash_name}', '-verify', pp,
                        '-signature', sf, mf], capture_output=True)
    return p.returncode == 0


def eddsa_verify(pub, msg, sig, td, alg):
    size = 32 if alg == 15 else 57
    want = 64 if alg == 15 else 114
    if len(pub) != size or len(sig) != want:
        return False
    oid = bytes.fromhex('06032b6570' if alg == 15 else '06032b6571')
    algid = b'\x30' + der_len(len(oid)) + oid
    bitstr = b'\x03' + der_len(len(pub) + 1) + b'\x00' + pub
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    pd = os.path.join(td, f'ed{alg}-pub.der')
    pp = os.path.join(td, f'ed{alg}-pub.pem')
    mf = os.path.join(td, f'ed{alg}-msg.bin')
    sf = os.path.join(td, f'ed{alg}-sig.bin')
    open(pd, 'wb').write(spki)
    open(mf, 'wb').write(msg)
    open(sf, 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', pd, '-out', pp],
                   check=True, capture_output=True)
    p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pp,
                        '-rawin', '-in', mf, '-sigfile', sf], capture_output=True)
    return p.returncode == 0


def verify_alg13(d, args, td):
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert len(pub) == 64
        assert base64.b64decode(k['public_key_base64']) == pub
        rdata = struct.pack('>HBB', k['flags'], 3, 13) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds == k['ds_sha256_hex']
        checks += 5

    rfc = d['rfc6605']
    pub = bytes.fromhex(rfc['public_key_hex'])
    sig = bytes.fromhex(rfc['signature_hex'])
    assert base64.b64decode(rfc['public_key_base64']) == pub
    assert base64.b64decode(rfc['signature_base64']) == sig
    assert mod.key_tag(struct.pack('>HBB', 257, 3, 13) + pub) == rfc['key_tag']
    rr = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'A',
          'rdata': [rfc['rdata']]}
    rsig = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'RRSIG',
            'covered': rfc['type_covered'], 'alg': rfc['algorithm'],
            'labels': rfc['labels'], 'ottl': rfc['original_ttl'],
            'exp': rfc['expiration'], 'inc': rfc['inception'],
            'tag': rfc['key_tag'], 'signer': rfc['signer']}
    msg = mod.signed_message([rr], rsig)
    assert mod.make_rrsig_rdata_wo_sig(rsig).hex() == rfc['rrsig_rdata_wo_sig_hex']
    assert msg.hex() == rfc['signed_message_hex']
    assert ecdsa_verify(pub, msg, sig, td), 'RFC 6605 example signature failed'
    checks += 4

    pub_by_role = {role: bytes.fromhex(k['public_key_hex']) for role, k in d['keys'].items()}
    for r in d['algorithm13']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == 13
        assert sig.hex() == r['signature_hex']
        assert ecdsa_verify(pub, msg, sig, td), \
            f"alg13 signature failed: {r['owner']} {r['type_covered']}"
        checks += 3
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


def verify_alg8(d, args, td):
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert base64.b64decode(k['public_key_base64']) == pub
        e, n, modulus_octets = mod.parse_rsa_dnskey(pub)
        assert e == k['public_exponent']
        assert e.to_bytes((e.bit_length() + 7) // 8, 'big').hex() == k['public_exponent_hex']
        assert n.bit_length() == k['rsa_modulus_bits']
        assert modulus_octets == k['rsa_modulus_octets']
        rdata = struct.pack('>HBB', k['flags'], 3, 8) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds == k['ds_sha256_hex']
        checks += 6

    rfc = d['rfc5702']
    pub = bytes.fromhex(rfc['public_key_hex'])
    sig = bytes.fromhex(rfc['signature_hex'])
    assert base64.b64decode(rfc['public_key_base64']) == pub
    assert base64.b64decode(rfc['signature_base64']) == sig
    assert mod.key_tag(struct.pack('>HBB', 256, 3, 8) + pub) == rfc['key_tag']
    long_e = (1 << 2047) | 1
    long_n = (1 << 2047) | 3
    long_pub = mod.encode_rsa_dnskey(long_e, long_n)
    assert long_pub[0] == 0 and int.from_bytes(long_pub[1:3], 'big') == 256
    assert mod.parse_rsa_dnskey(long_pub) == (long_e, long_n, 256)
    rr = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'A',
          'rdata': [rfc['rdata']]}
    rsig = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'RRSIG',
            'covered': rfc['type_covered'], 'alg': rfc['algorithm'],
            'labels': rfc['labels'], 'ottl': rfc['original_ttl'],
            'exp': rfc['expiration'], 'inc': rfc['inception'],
            'tag': rfc['key_tag'], 'signer': rfc['signer']}
    msg = mod.signed_message([rr], rsig)
    assert mod.make_rrsig_rdata_wo_sig(rsig).hex() == rfc['rrsig_rdata_wo_sig_hex']
    assert msg.hex() == rfc['signed_message_hex']
    assert rsa_verify(pub, msg, sig, td), 'RFC 5702 example signature failed'
    checks += 6

    pub_by_role = {role: bytes.fromhex(k['public_key_hex']) for role, k in d['keys'].items()}
    for r in d['algorithm8']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == 8
        assert sig.hex() == r['signature_hex']
        assert rsa_verify(pub, msg, sig, td), \
            f"alg8 signature failed: {r['owner']} {r['type_covered']}"
        checks += 3
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


def verify_rsa_alg(d, args, td):
    fmt = d['format']
    alg = 7 if fmt == 'alg7-vectors-v1' else 10
    hash_name = 'sha1' if alg == 7 else 'sha512'
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert base64.b64decode(k['public_key_base64']) == pub
        e, n, modulus_octets = mod.parse_rsa_dnskey(pub)
        rdata = struct.pack('>HBB', k['flags'], 3, alg) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds == k['ds_sha256_hex']
        checks += 5
    if alg == 10:
        rfc = d['rfc5702_6_2']
        pub = bytes.fromhex(rfc['public_key_hex'])
        sig = bytes.fromhex(rfc['signature_hex'])
        assert base64.b64decode(rfc['public_key_base64']) == pub
        assert base64.b64decode(rfc['signature_base64']) == sig
        assert mod.key_tag(struct.pack('>HBB', 256, 3, 10) + pub) == rfc['key_tag']
        rr = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'A',
              'rdata': [rfc['rdata']]}
        rsig = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'RRSIG',
                'covered': rfc['type_covered'], 'alg': rfc['algorithm'],
                'labels': rfc['labels'], 'ottl': rfc['original_ttl'],
                'exp': rfc['expiration'], 'inc': rfc['inception'],
                'tag': rfc['key_tag'], 'signer': rfc['signer']}
        msg = mod.signed_message([rr], rsig)
        assert mod.make_rrsig_rdata_wo_sig(rsig).hex() == rfc['rrsig_rdata_wo_sig_hex']
        assert msg.hex() == rfc['signed_message_hex']
        assert rsa_verify(pub, msg, sig, td, hash_name='sha512'), 'RFC 5702 6.2 signature failed'
        checks += 6
    pub_by_role = {role: bytes.fromhex(k['public_key_hex']) for role, k in d['keys'].items()}
    for r in d[f'algorithm{alg}']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == alg
        assert sig.hex() == r['signature_hex']
        assert rsa_verify(pub, msg, sig, td, hash_name=hash_name), \
            f"alg{alg} signature failed: {r['owner']} {r['type_covered']}"
        checks += 3
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


def verify_alg14(d, args, td):
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert len(pub) == 96
        assert base64.b64decode(k['public_key_base64']) == pub
        rdata = struct.pack('>HBB', k['flags'], 3, 14) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds == k['ds_sha256_hex']
        checks += 5
    rfc = d['rfc6605_6_2']
    pub = bytes.fromhex(rfc['public_key_hex'])
    sig = bytes.fromhex(rfc['signature_hex'])
    assert base64.b64decode(rfc['public_key_base64']) == pub
    assert base64.b64decode(rfc['signature_base64']) == sig
    assert mod.key_tag(struct.pack('>HBB', 257, 3, 14) + pub) == rfc['key_tag']
    rr = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'A',
          'rdata': [rfc['rdata']]}
    rsig = {'owner': rfc['owner'], 'ttl': rfc['original_ttl'], 'type': 'RRSIG',
            'covered': rfc['type_covered'], 'alg': rfc['algorithm'],
            'labels': rfc['labels'], 'ottl': rfc['original_ttl'],
            'exp': rfc['expiration'], 'inc': rfc['inception'],
            'tag': rfc['key_tag'], 'signer': rfc['signer']}
    msg = mod.signed_message([rr], rsig)
    assert mod.make_rrsig_rdata_wo_sig(rsig).hex() == rfc['rrsig_rdata_wo_sig_hex']
    assert msg.hex() == rfc['signed_message_hex']
    assert ecdsa_verify(pub, msg, sig, td, hash_name='sha384', size=48), 'RFC 6605 6.2 signature failed'
    checks += 4
    pub_by_role = {role: bytes.fromhex(k['public_key_hex']) for role, k in d['keys'].items()}
    for r in d['algorithm14']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == 14
        assert sig.hex() == r['signature_hex']
        assert ecdsa_verify(pub, msg, sig, td, hash_name='sha384', size=48), \
            f"alg14 signature failed: {r['owner']} {r['type_covered']}"
        checks += 3
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


def verify_eddsa_alg(d, args, td):
    fmt = d['format']
    alg = 15 if fmt == 'alg15-vectors-v1' else 16
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert len(pub) == (32 if alg == 15 else 57)
        assert base64.b64decode(k['public_key_base64']) == pub
        rdata = struct.pack('>HBB', k['flags'], 3, alg) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds == k['ds_sha256_hex']
        checks += 5
    pub_by_role = {role: bytes.fromhex(k['public_key_hex']) for role, k in d['keys'].items()}
    for r in d[f'algorithm{alg}']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == alg
        assert sig.hex() == r['signature_hex']
        assert len(sig) == (64 if alg == 15 else 114)
        assert eddsa_verify(pub, msg, sig, td, alg), \
            f"alg{alg} signature failed: {r['owner']} {r['type_covered']}"
        checks += 4
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


def mldsa_verify(pub, msg, sig, td):
    oid = bytes.fromhex('0609608648016503040311')
    algid = bytes.fromhex('300b') + oid
    bitstr = b'\x03' + der_len(len(pub) + 1) + b'\x00' + pub
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    pd = os.path.join(td, 'pub.der')
    pp = os.path.join(td, 'pub.pem')
    mf = os.path.join(td, 'msg.bin')
    sf = os.path.join(td, 'sig.bin')
    open(pd, 'wb').write(spki)
    open(mf, 'wb').write(msg)
    open(sf, 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', pd, '-out', pp],
                   check=True, capture_output=True)
    p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pp,
                        '-rawin', '-in', mf, '-sigfile', sf], capture_output=True)
    return p.returncode == 0


def parse_mtl_sig(sig):
    assert sig[0] == 1, 'MTL-Type must be 0x01'
    b = sig[1:]
    flags = struct.unpack('>H', b[0:2])[0]
    assert flags == 0
    sid = b[2:34]
    rand = b[34:50]
    leaf, rl, rr = struct.unpack('>QQQ', b[50:74])
    sc = struct.unpack('>H', b[74:76])[0]
    siblings = [b[76 + 16 * i:76 + 16 * (i + 1)] for i in range(sc)]
    off = 76 + 16 * sc
    lflags = struct.unpack('>H', b[off:off + 2])[0]
    lsid = b[off + 2:off + 34]
    rc = struct.unpack('>H', b[off + 34:off + 36])[0]
    roff = off + 36
    rungs = []
    for _ in range(rc):
        l, r = struct.unpack('>QQ', b[roff:roff + 16])
        rungs.append((l, r, b[roff + 16:roff + 32]))
        roff += 32
    signed_ladder = b[off:roff]
    siglen = struct.unpack('>I', b[roff:roff + 4])[0]
    inner_sig = b[roff + 4:roff + 4 + siglen]
    assert roff + 4 + siglen == len(b)
    return {
        'flags': flags, 'sid': sid, 'rand': rand, 'leaf': leaf, 'rl': rl, 'rr': rr,
        'siblings': siblings, 'lflags': lflags, 'lsid': lsid, 'rungs': rungs,
        'signed_ladder': signed_ladder, 'inner_sig': inner_sig,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('vectors', nargs='?', default=os.path.join(REPO, 'fixtures', 'vectors', 'alg19-vectors.json'))
    ap.add_argument('--work-dir')
    args = ap.parse_args()
    d = json.load(open(args.vectors))
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
    if d.get('format') == 'alg8-vectors-v1':
        td_obj = tempfile.TemporaryDirectory(prefix='alg8-verify-', dir=args.work_dir)
        with td_obj as td:
            return verify_alg8(d, args, td)
    if d.get('format') == 'alg13-vectors-v1':
        td_obj = tempfile.TemporaryDirectory(prefix='alg13-verify-', dir=args.work_dir)
        with td_obj as td:
            return verify_alg13(d, args, td)
    if d.get('format') in ('alg7-vectors-v1', 'alg10-vectors-v1'):
        td_obj = tempfile.TemporaryDirectory(prefix='alg-rsa-verify-', dir=args.work_dir)
        with td_obj as td:
            return verify_rsa_alg(d, args, td)
    if d.get('format') == 'alg14-vectors-v1':
        td_obj = tempfile.TemporaryDirectory(prefix='alg14-verify-', dir=args.work_dir)
        with td_obj as td:
            return verify_alg14(d, args, td)
    if d.get('format') in ('alg15-vectors-v1', 'alg16-vectors-v1'):
        td_obj = tempfile.TemporaryDirectory(prefix='alg-ed-verify-', dir=args.work_dir)
        with td_obj as td:
            return verify_eddsa_alg(d, args, td)
    checks = 0

    for v in d['cshake128']:
        out = mod.cshake128(bytes.fromhex(v['input_hex']), v['outlen'],
                            bytes.fromhex(v['n_hex']),
                            bytes.fromhex(v['s_hex']))
        assert out.hex() == v['output_hex'], f"cSHAKE mismatch: {v['name']}"
        checks += 1

    lv = d['leaf_vector']
    leaf_input = bytes.fromhex(lv['input_hex'])
    sid = bytes.fromhex(lv['sid_hex'])
    rand = bytes.fromhex(lv['randomizer_hex'])
    msg = bytes.fromhex(lv['message_hex'])
    assert leaf_input == (sid + rand + struct.pack('>Q', lv['leaf_index']) + b'\x00' + msg)
    assert mod.cshake128(leaf_input, 16, s=b'MTLLEAF').hex() == lv['leaf_hash_hex']
    checks += 1

    iv = d['internal_vector']
    internal_input = (bytes.fromhex(iv['sid_hex']) +
                      struct.pack('>QQ', iv['left'], iv['right']) +
                      bytes.fromhex(iv['left_hash_hex']) +
                      bytes.fromhex(iv['right_hash_hex']))
    assert internal_input.hex() == iv['input_hex']
    assert mod.cshake128(internal_input, 16, s=b'MTLINT').hex() == iv['internal_hash_hex']
    checks += 1

    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert len(pub) == 1312
        assert base64.b64decode(k['public_key_base64']) == pub
        for alg_s, a in k['algorithms'].items():
            alg = int(alg_s)
            rdata = struct.pack('>HBB', k['flags'], 3, alg) + pub
            assert rdata.hex() == a['dnskey_rdata_hex']
            assert mod.key_tag(rdata) == a['key_tag']
            ds = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
            assert ds == a['ds_sha256_hex']
            checks += 3

    td_obj = tempfile.TemporaryDirectory(prefix='mtl19-verify-', dir=args.work_dir)
    with td_obj as td:
        pub_by_role = {role: bytes.fromhex(k['public_key_hex']) for role, k in d['keys'].items()}
        for section, alg in (('algorithm19', 19), ('algorithm18', 18)):
            for r in d[section]['rrsigs']:
                role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
                pub = pub_by_role[role]
                msg = bytes.fromhex(r['signed_message_hex'])
                rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
                assert msg.startswith(rrsig_rdata)
                sig = base64.b64decode(r['signature_base64'])
                assert r['algorithm'] == alg
                if alg == 19:
                    p = parse_mtl_sig(sig)
                    m = r['mtl']
                    assert p['sid'].hex() == m['sid_hex']
                    assert p['rand'].hex() == m['randomizer_hex']
                    assert p['leaf'] == m['leaf_index']
                    assert (p['rl'], p['rr']) == (m['rung_left'], m['rung_right'])
                    assert [x.hex() for x in p['siblings']] == m['sibling_hashes_hex']
                    assert p['signed_ladder'].hex() == m['signed_ladder_hex']
                    assert p['inner_sig'].hex() == m['inner_signature_hex']
                    assert p['sid'] == p['lsid']
                    assert p['flags'] == 0 and p['lflags'] == 0
                    assert r['mtl']['full_signature_hex'] == sig.hex()
                    leaf_input = p['sid'] + p['rand'] + struct.pack('>Q', p['leaf']) + b'\x00' + msg
                    h = mod.cshake128(leaf_input, 16, s=b'MTLLEAF')
                    assert h.hex() == m['leaf_hash_hex']
                    if not p['siblings']:
                        root = h
                    else:
                        root = h
                        for i in range(1, len(p['siblings']) + 1):
                            li = p['leaf'] & ~((1 << i) - 1)
                            ri = li + (1 << i) - 1
                            mid = li + (1 << (i - 1))
                            sib = p['siblings'][i - 1]
                            data = p['sid'] + struct.pack('>QQ', li, ri)
                            data += (root + sib) if p['leaf'] < mid else (sib + root)
                            root = mod.cshake128(data, 16, s=b'MTLINT')
                    rung_hash = next(x[2] for x in p['rungs']
                                     if (x[0], x[1]) == (p['rl'], p['rr']))
                    assert root == rung_hash
                    assert root.hex() == m['rung_hash_hex']
                    rungs_json = [{'left': l, 'right': rr, 'hash_hex': hh.hex()}
                                  for l, rr, hh in p['rungs']]
                    assert rungs_json == m['rungs']
                    assert m['rung_count'] == len(p['rungs'])
                    ladder = (struct.pack('>H', p['lflags']) + p['sid'] +
                              struct.pack('>H', len(p['rungs'])) +
                              b''.join(struct.pack('>QQ', l, rr) + hh for l, rr, hh in p['rungs']))
                    assert ladder == p['signed_ladder']
                    assert mldsa_verify(pub, p['signed_ladder'], p['inner_sig'], td), \
                        f"inner signature failed: {r['owner']} {r['type_covered']}"
                    expected_full = (b'\x01' + struct.pack('>H', 0) + p['sid'] + p['rand'] +
                                     struct.pack('>QQQH', p['leaf'], p['rl'], p['rr'],
                                                 len(p['siblings'])) +
                                     b''.join(p['siblings']) + p['signed_ladder'] +
                                     struct.pack('>I', len(p['inner_sig'])) + p['inner_sig'])
                    assert expected_full == sig
                    checks += 8
                else:
                    assert sig.hex() == r['signature_hex']
                    assert len(sig) == 2420
                    assert mldsa_verify(pub, msg, sig, td), \
                        f"alg18 signature failed: {r['owner']} {r['type_covered']}"
                    checks += 2
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
