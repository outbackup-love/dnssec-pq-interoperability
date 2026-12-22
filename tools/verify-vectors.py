#!/usr/bin/env python3
"""Verify known-answer vectors for algorithms 5, 7, 8, 10, 13-19 and 23."""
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




def sm2_verify_openssl(pub, msg, sig, td):
    if len(pub) != 64 or len(sig) != 64:
        return False
    spki = bytes.fromhex('3059301306072a8648ce3d020106082a811ccf5501822d03420004') + pub
    r = int.from_bytes(sig[:32], 'big')
    s = int.from_bytes(sig[32:], 'big')
    body = der_int(r) + der_int(s)
    der = b'\x30' + der_len(len(body)) + body
    pd = os.path.join(td, 'sm2-pub.der')
    pp = os.path.join(td, 'sm2-pub.pem')
    mf = os.path.join(td, 'sm2-msg.bin')
    sf = os.path.join(td, 'sm2-sig.der')
    open(pd, 'wb').write(spki)
    open(mf, 'wb').write(msg)
    open(sf, 'wb').write(der)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER',
                    '-in', pd, '-out', pp], check=True, capture_output=True)
    p = subprocess.run(['openssl', 'dgst', '-sm3', '-verify', pp,
                        '-sigopt', 'distid:1234567812345678',
                        '-signature', sf, mf], capture_output=True)
    return p.returncode == 0


def verify_alg17(d, args, td):
    g = mod._sm2
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert len(pub) == 64
        assert base64.b64decode(k['public_key_base64']) == pub
        g.sm2_public_point(pub)
        rdata = struct.pack('>HBB', k['flags'], 3, 17) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds_sha = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds_sha == k['ds_sha256_hex']
        ds_sm3 = g.sm3(mod.wire_name(d['zone']['apex']) + rdata).hex().upper()
        assert ds_sm3 == k['ds_sm3_hex']
        checks += 7

    for v in d['sm3']:
        assert g.sm3(bytes.fromhex(v['input_hex'])).hex() == v['output_hex']
        checks += 1
    assert g.sm3(b'abc').hex() == '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'
    assert g.sm3(b'abcd' * 16).hex() == 'debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732'
    checks += 2

    r95 = d['rfc9563']
    priv = base64.b64decode(r95['private_key_base64'])
    assert priv.hex() == r95['private_key_hex']
    dpriv = int.from_bytes(priv, 'big')
    ksk_pub = g.sm2_public_key(dpriv)
    ksk_b64 = ('jZbZMBImG9dtGWSVEwnv2l32OVKcX7MMJv+83/+A41iaZuO0ajXMcuy'
               'JbTr8Ud+kae6UlfqrnsG6tgADIPHxXA==')
    zsk_pub = base64.b64decode(
        '7EQ32PTAp+1ac6R9Ze2nfB8pPc2OJqkHSjugALr4SuD9awuQxhfw7wMpiXv7JK4/VwwTrCxJwu+qUuDsgoBK4w==')
    assert base64.b64encode(ksk_pub).decode('ascii') == ksk_b64 == r95['ksk_public_key_base64']
    ksk_rdata = struct.pack('>HBB', 257, 3, 17) + ksk_pub
    zsk_rdata = struct.pack('>HBB', 256, 3, 17) + zsk_pub
    assert ksk_rdata.hex() == r95['ksk_dnskey_rdata_hex']
    assert zsk_rdata.hex() == r95['zsk_dnskey_rdata_hex']
    assert mod.key_tag(ksk_rdata) == 27215 == r95['ksk_key_tag']
    assert mod.key_tag(zsk_rdata) == 65042 == r95['zsk_key_tag']
    ds = g.sm3(mod.wire_name('example.net.') + ksk_rdata).hex()
    assert ds == '86671f82dd872e4ee73647a95dff7fd0af599ff8a43ffa26c9a2593091653c0e'
    assert r95['ds_digest_hex'] == ds and r95['ds_digest_type'] == 6
    checks += 8
    rr_ksk = {'owner': 'example.', 'ttl': 3600, 'type': 'DNSKEY',
              'rdata': ['257', '3', '17', r95['ksk_public_key_base64']]}
    rr_zsk = {'owner': 'example.', 'ttl': 3600, 'type': 'DNSKEY',
              'rdata': ['256', '3', '17', r95['zsk_public_key_base64']]}
    rsig = {
        'owner': r95['owner'], 'ttl': r95['original_ttl'], 'type': 'RRSIG',
        'covered': r95['type_covered'], 'alg': r95['algorithm'],
        'labels': r95['labels'], 'ottl': r95['original_ttl'],
        'exp': r95['expiration'], 'inc': r95['inception'],
        'tag': r95['key_tag'], 'signer': r95['signer'],
    }
    msg = mod.signed_message([rr_ksk, rr_zsk], rsig)
    assert mod.make_rrsig_rdata_wo_sig(rsig).hex() == r95['rrsig_rdata_wo_sig_hex']
    assert msg.hex() == r95['signed_message_hex']
    assert g.sm2_za(zsk_pub).hex() == r95['za_hex']
    assert g.sm2_digest(msg, zsk_pub).hex() == r95['digest_hex']
    sig = base64.b64decode(r95['signature_base64'])
    assert sig.hex() == r95['signature_hex']
    assert base64.b64encode(g.SM2_DEFAULT_ID).decode('ascii') == r95['distinguishing_id_base64']
    ok, out = g.sm2_verify(msg, zsk_pub, sig)
    assert ok, out
    assert sm2_verify_openssl(zsk_pub, msg, sig, td), 'OpenSSL SM2 RFC 9563 verify failed'
    bad, _ = g.sm2_verify(msg, zsk_pub, sig[32:] + sig[:32])
    assert not bad
    checks += 10

    pub_by_role = {role: bytes.fromhex(k['public_key_hex'])
                   for role, k in d['keys'].items()}
    for r in d['algorithm17']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == 17
        assert sig.hex() == r['signature_hex']
        assert len(sig) == 64
        ok, out = g.sm2_verify(msg, pub, sig)
        assert ok, f"alg17 signature failed: {r['owner']} {r['type_covered']}: {out}"
        assert sm2_verify_openssl(pub, msg, sig, td), \
            f"OpenSSL alg17 signature failed: {r['owner']} {r['type_covered']}"
        checks += 6
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


def verify_alg23(d, args, td):
    g = mod._gost
    checks = 0
    for role, k in d['keys'].items():
        pub = bytes.fromhex(k['public_key_hex'])
        assert len(pub) == 64
        assert base64.b64decode(k['public_key_base64']) == pub
        g.gost_public_point(pub)
        rdata = struct.pack('>HBB', k['flags'], 3, 23) + pub
        assert rdata.hex() == k['dnskey_rdata_hex']
        assert mod.key_tag(rdata) == k['key_tag']
        ds_sha = hashlib.sha256(mod.wire_name(d['zone']['apex']) + rdata).hexdigest().upper()
        assert ds_sha == k['ds_sha256_hex']
        ds_gost = g.streebog(mod.wire_name(d['zone']['apex']) + rdata, 32).hex().upper()
        assert ds_gost == k['ds_gost12_256_hex']
        checks += 7

    # RFC 6986 sections 10.1 and 10.2 (printed least-significant byte first).
    rfc6986 = d['rfc6986']
    rfc_printed = {
        'm1_256_rfc_printed_hex': '00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d',
        'm1_512_rfc_printed_hex': ('486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00'
                                   'fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b'),
        'm2_256_rfc_printed_hex': '508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d',
        'm2_512_rfc_printed_hex': ('28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f03'
                                   '7613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e'),
    }
    for mkey, size, outkey in (
            ('m1_standard_hex', 32, 'm1_256_rfc_printed_hex'),
            ('m1_standard_hex', 64, 'm1_512_rfc_printed_hex'),
            ('m2_standard_hex', 32, 'm2_256_rfc_printed_hex'),
            ('m2_standard_hex', 64, 'm2_512_rfc_printed_hex')):
        digest = g.streebog(bytes.fromhex(rfc6986[mkey]), size)
        assert digest[::-1].hex() == rfc_printed[outkey]
        assert rfc6986[outkey] == rfc_printed[outkey]
        checks += 1

    # RFC 7091 section 7 test curve and signature example.
    r71 = d['rfc7091']
    p = int(r71['p_hex'], 16)
    a = int(r71['a_hex'], 16)
    b = int(r71['b_hex'], 16)
    q = int(r71['q_hex'], 16)
    px = int(r71['px_hex'], 16)
    py = int(r71['py_hex'], 16)
    dval = int(r71['d_hex'], 16)
    qx = int(r71['qx_hex'], 16)
    qy = int(r71['qy_hex'], 16)
    e = int(r71['e_hex'], 16)
    k = int(r71['k_hex'], 16)
    assert g._point_on_curve(px, py, p, a, b)
    assert g._point_affine(g._point_mul(dval, (px, py), p, a), p) == (qx, qy)
    cx, cy = g._point_affine(g._point_mul(k, (px, py), p, a), p)
    assert (cx, cy) == (int(r71['cx_hex'], 16), int(r71['cy_hex'], 16))
    r = cx % q
    ss = (r * dval + k * e) % q
    assert r == int(r71['r_hex'], 16)
    assert ss == int(r71['s_hex'], 16)
    v = pow(e, -1, q)
    z1 = ss * v % q
    z2 = (-r * v) % q
    c = g._point_affine(g._point_add(g._point_mul(z1, (px, py), p, a),
                                      g._point_mul(z2, (qx, qy), p, a), p, a), p)
    assert c[0] % q == r
    checks += 6

    # RFC 9558 sections 2.2, 3.1, 4.1 and RFC 6986 DS digest type 5.
    r95 = d['rfc9558']
    rfc9558_pub_b64 = ('XGiiHlKUJd5fSeAK5O3L4tUNCPxs4pGqum6wKbqjdkqu'
                       'IQ8nOXrilXZ9HcY8b2AETkWrtWHfwvJD4twPPJFQSA==')
    rfc9558_ksk_b64 = ('p8Req8DLJOfPymO5vExuK4gCcihF5N1YL7veCJ47av+w'
                       'h/qs9yJpD064k02rYUHfWnr7IjvJlbn3Z0sTZe9GRQ==')
    rfc9558_sig_b64 = ('EuLO0Qpn6zT1pzj9T2H5AWjcgzfmjNiK/vj811bExa0V'
                       'HMOVD9ma8rpf0B+D+V4Q0CWu1Ayzu+H/SyndnOWGxw==')
    rfc9558_msg_hex = ('000f1701000002586363b4de633ecadeb8fb076578616d706c6500'
                       '076578616d706c6500000f0001000002580010000a046d61696c076578616d706c6500')
    assert r95['private_key_base64'] == ('MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBBCD/Mw9o6R5lQHJ13'
                                         'jz0W+C1tdsS4W7RJn04rk9MGJq3Hg==')
    d_priv = g.gost_private_from_der(bytes.fromhex(r95['private_key_der_hex']))
    pub = g.gost_public_key(d_priv)
    assert base64.b64encode(pub).decode('ascii') == rfc9558_pub_b64
    assert r95['zsk_public_key_base64'] == rfc9558_pub_b64
    zsk_rdata = struct.pack('>HBB', 256, 3, 23) + pub
    assert mod.key_tag(zsk_rdata) == 47355 == r95['zsk_key_tag']
    ksk_pub = base64.b64decode(rfc9558_ksk_b64)
    ksk_rdata = struct.pack('>HBB', 257, 3, 23) + ksk_pub
    assert mod.key_tag(ksk_rdata) == 29468 == r95['ksk_key_tag']
    assert r95['ksk_public_key_base64'] == rfc9558_ksk_b64
    ds = g.streebog(mod.wire_name('example.') + ksk_rdata, 32).hex()
    assert ds == '6033725b0ccfc05d1e9d844d49c6cf890b13d5eac9439189947d5db6c8d1c1ec'
    assert r95['ds_digest_hex'] == ds and r95['ds_digest_type'] == 5
    checks += 6
    rr = {'owner': r95['owner'], 'ttl': r95['original_ttl'], 'type': 'MX',
          'rdata': r95['rdata'].split()}
    rsig = {
        'owner': r95['owner'], 'ttl': r95['original_ttl'], 'type': 'RRSIG',
        'covered': r95['type_covered'], 'alg': r95['algorithm'],
        'labels': r95['labels'], 'ottl': r95['original_ttl'],
        'exp': r95['expiration'], 'inc': r95['inception'],
        'tag': r95['key_tag'], 'signer': r95['signer'],
    }
    msg = mod.signed_message([rr], rsig)
    assert mod.make_rrsig_rdata_wo_sig(rsig).hex() == r95['rrsig_rdata_wo_sig_hex']
    assert msg.hex() == rfc9558_msg_hex == r95['signed_message_hex']
    digest = g.streebog(msg, 32)
    assert digest.hex() == 'dcb6fb2142ca449cfbfeacd745feca204f9b0f8e5c8a9b898f1b5df7204a9b00'
    assert digest.hex() == r95['streebog_digest_hex']
    rfc_k = int('8BBD0CE7CAF3FC1C2503DF30D13ED5DB75EEC44060FA22FB7E29628407C1E34', 16)
    assert int(r95['nonce_hex'], 16) == rfc_k
    exact_sig = g.gost_sign_digest(digest, d_priv, rfc_k)
    assert exact_sig is not None
    assert exact_sig.hex() == r95['signature_hex']
    assert base64.b64encode(exact_sig).decode('ascii') == rfc9558_sig_b64
    assert r95['signature_s_hex'] == exact_sig[:32].hex()
    assert r95['signature_r_hex'] == exact_sig[32:].hex()
    ok, out = g.gost_verify(msg, pub, exact_sig)
    assert ok, out
    bad, _ = g.gost_verify(msg, pub, exact_sig[32:] + exact_sig[:32])
    assert not bad
    checks += 9

    pub_by_role = {role: bytes.fromhex(k['public_key_hex'])
                   for role, k in d['keys'].items()}
    for r in d['algorithm23']['rrsigs']:
        role = 'ksk' if r['type_covered'] == 'DNSKEY' else 'zsk'
        pub = pub_by_role[role]
        msg = bytes.fromhex(r['signed_message_hex'])
        rrsig_rdata = bytes.fromhex(r['rrsig_rdata_wo_sig_hex'])
        assert msg.startswith(rrsig_rdata)
        sig = base64.b64decode(r['signature_base64'])
        assert r['algorithm'] == 23
        assert sig.hex() == r['signature_hex']
        assert len(sig) == 64
        ok, out = g.gost_verify(msg, pub, sig)
        assert ok, f"alg23 signature failed: {r['owner']} {r['type_covered']}: {out}"
        checks += 4
    print(f'PASS {checks} checks: {args.vectors}')
    return 0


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
    alg, hash_name = {
        'alg5-vectors-v1': (5, 'sha1'),
        'alg7-vectors-v1': (7, 'sha1'),
        'alg10-vectors-v1': (10, 'sha512'),
    }[fmt]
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


def parse_mtl_sig(sig, draft='05'):
    assert draft in ('05', '07'), f'unsupported MTL draft {draft}'
    if draft == '05':
        assert sig and sig[0] == 1, 'MTL-Type must be 0x01'
        b = sig[1:]
    else:
        assert sig, 'empty MTL signature'
        b = sig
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
    if d.get('format') == 'alg17-vectors-v1':
        td_obj = tempfile.TemporaryDirectory(prefix='alg17-verify-', dir=args.work_dir)
        with td_obj as td:
            return verify_alg17(d, args, td)
    if d.get('format') == 'alg23-vectors-v1':
        return verify_alg23(d, args, None)
    if d.get('format') in ('alg5-vectors-v1', 'alg7-vectors-v1', 'alg10-vectors-v1'):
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

    draft_ref = d.get('draft', '')
    if draft_ref.endswith('-07'):
        mtl_draft = '07'
    elif draft_ref.endswith('-05'):
        mtl_draft = '05'
    else:
        raise AssertionError(f"unknown MTL draft reference {draft_ref!r}")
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
                    p = parse_mtl_sig(sig, draft=mtl_draft)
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
                    root = h
                    offset = p['leaf'] - p['rl']
                    for i in range(1, len(p['siblings']) + 1):
                        if i == 64:
                            li, ri, mid = 0, (1 << 64) - 1, 1 << 63
                        else:
                            size_i = 1 << i
                            start = p['rl'] + (offset & ~(size_i - 1))
                            li = start
                            ri = start + size_i - 1
                            mid = start + (size_i >> 1)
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
                    prefix = b'\x01' if mtl_draft == '05' else b''
                    expected_full = (prefix + struct.pack('>H', 0) + p['sid'] + p['rand'] +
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
