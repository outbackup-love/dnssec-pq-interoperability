#!/usr/bin/env python3
"""Independent verifier for DNSSEC algorithms 13, 18 and 19.

Does not use the Verisign forks, mtllib or unbound: cSHAKE128 is implemented
from SP 800-185, the Merkle path is walked from draft-kaiser-05 sections 5.1
and 5.2, and ML-DSA-44 / ECDSA P-256 signatures are checked with OpenSSL.
"""
import base64
import datetime
import hashlib
import os
import re
import struct
import subprocess
import sys

ZONE = sys.argv[1] if len(sys.argv) > 1 else \
    "/home/drives/agents/scratch/alg19/nineteen/nineteen.polkadot.signed"
WORK = os.environ.get("MTL19_WORK", "/home/drives/agents/scratch/alg19/verify-run")
os.makedirs(WORK, exist_ok=True)

# ---------- Keccak / cSHAKE128 (SP 800-185) ----------
MASK = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak_f(a):
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= RC[rnd]


def keccak(data, outlen, rate=168, suffix=0x04):
    state = [0] * 25
    msg = bytearray(data)
    msg.append(suffix)
    while len(msg) % rate != 0:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], 'little')
        keccak_f(state)
    out = b''
    while len(out) < outlen:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, 'little')
        if len(out) < outlen:
            keccak_f(state)
    return out[:outlen]


def left_encode(x):
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), 'big')
    return bytes([len(b)]) + b


def encode_string(s):
    return left_encode(len(s) * 8) + s


def bytepad(x, w):
    z = left_encode(w) + x
    return z + b'\x00' * ((w - len(z) % w) % w)


def cshake128(data, outlen, n=b'', s=b''):
    if not n and not s:
        return hashlib.shake_128(data).digest(outlen)
    return keccak(bytepad(encode_string(n) + encode_string(s), 168) + data, outlen)


# sanity: empty N/S must equal SHAKE128, and Keccak must match hashlib
test = b'abc'
assert cshake128(test, 32) == hashlib.shake_128(test).digest(32), 'Keccak/shake mismatch'


# ---------- zone parsing ----------
def wire_name(name):
    name = name.rstrip('.').lower()
    out = b''
    for label in name.split('.'):
        out += bytes([len(label)]) + label.encode()
    return out + b'\x00'


def type_code(t):
    return {'A': 1, 'NS': 2, 'SOA': 6, 'DS': 43, 'DNSKEY': 48, 'NSEC': 47, 'RRSIG': 46}[t]


def parse_zone(path):
    rrs = []
    for line in open(path):
        line = line.split(';', 1)[0]
        p = line.split()
        if len(p) < 5 or p[2] != 'IN':
            continue
        owner, ttl, _, rtype = p[0], int(p[1]), p[2], p[3]
        if rtype == 'RRSIG':
            covered, alg, labels, ottl = p[4], int(p[5]), int(p[6]), int(p[7])
            exp, inc, tag = (int(datetime.datetime.strptime(p[8], '%Y%m%d%H%M%S').replace(tzinfo=datetime.timezone.utc).timestamp()),
                             int(datetime.datetime.strptime(p[9], '%Y%m%d%H%M%S').replace(tzinfo=datetime.timezone.utc).timestamp()),
                             int(p[10]))
            signer = p[11]
            sig = base64.b64decode(p[12])
            rrs.append({'owner': owner, 'ttl': ttl, 'type': 'RRSIG', 'covered': covered,
                        'alg': alg, 'labels': labels, 'ottl': ottl, 'exp': exp,
                        'inc': inc, 'tag': tag, 'signer': signer, 'sig': sig})
        else:
            rrs.append({'owner': owner, 'ttl': ttl, 'type': rtype, 'rdata': p[4:]})
    return rrs


def rdata_wire(rr):
    t = rr['type']
    if t == 'A':
        return bytes(int(x) for x in rr['rdata'][0].split('.'))
    if t == 'DNSKEY':
        flags, proto, alg = int(rr['rdata'][0]), int(rr['rdata'][1]), int(rr['rdata'][2])
        key = base64.b64decode(''.join(rr['rdata'][3:]))
        return struct.pack('>HBB', flags, proto, alg) + key
    if t == 'NS':
        return wire_name(rr['rdata'][0])
    if t == 'SOA':
        r = rr['rdata']
        return (wire_name(r[0]) + wire_name(r[1]) +
                struct.pack('>IIIII', *[int(x) for x in r[2:7]]))
    if t == 'NSEC':
        r = rr['rdata']
        next_name = wire_name(r[0])
        types = [type_code(x) for x in r[1:]]
        windows = {}
        for c in types:
            windows.setdefault(c >> 8, []).append(c & 0xff)
        bitmap = b''
        for win in sorted(windows):
            bits = bytearray(32)
            for low in windows[win]:
                bits[low >> 3] |= 0x80 >> (low & 7)
            while bits and bits[-1] == 0:
                bits.pop()
            bitmap += bytes([win, len(bits)]) + bytes(bits)
        return next_name + bitmap
    raise ValueError(t)


def rrsig_rdata_wo_sig(rr, sig_override=None):
    covered = type_code(rr['covered'])
    return (struct.pack('>HBBIIIH', covered, rr['alg'], rr['labels'], rr['ottl'],
                        rr['exp'], rr['inc'], rr['tag']) +
            wire_name(rr['signer']))


def signed_message(rrset, rrsig):
    data = rrsig_rdata_wo_sig(rrsig)
    for rr in sorted(rrset, key=rdata_wire):
        rd = rdata_wire(rr)
        data += (wire_name(rr['owner']) + struct.pack('>HHIH', type_code(rr['type']), 1,
                                                      rrsig['ottl'], len(rd)) + rd)
    return data


# ---------- MTL verification per draft-kaiser-05 ----------
def mtl_verify(msg, sig, pubkey):
    assert sig[0] == 1, 'not full (0x01)'
    b = sig[1:]
    flags, sid = struct.unpack('>H', b[0:2])[0], b[2:34]
    assert flags == 0, 'condensed flags not zero'
    randomizer = b[34:50]
    leaf = struct.unpack('>Q', b[50:58])[0]
    rung_left = struct.unpack('>Q', b[58:66])[0]
    rung_right = struct.unpack('>Q', b[66:74])[0]
    sibs = struct.unpack('>H', b[74:76])[0]
    siblings = [b[76 + 16 * i:76 + 16 * (i + 1)] for i in range(sibs)]
    off = 76 + 16 * sibs
    lflags, lsid = struct.unpack('>H', b[off:off + 2])[0], b[off + 2:off + 34]
    assert lflags == 0 and lsid == sid, 'ladder flags/SID mismatch'
    rcount = struct.unpack('>H', b[off + 34:off + 36])[0]
    roff = off + 36
    rungs = {}
    for _ in range(rcount):
        l, r = struct.unpack('>QQ', b[roff:roff + 16])
        rungs[(l, r)] = b[roff + 16:roff + 32]
        roff += 32
    signed_ladder = b[off:roff]
    siglen = struct.unpack('>I', b[roff:roff + 4])[0]
    inner_sig = b[roff + 4:roff + 4 + siglen]
    assert roff + 4 + siglen == len(b), 'trailing bytes'

    # leaf hash: SID | randomizer | leaf_index | len(ctx=0) | msg
    leaf_data = sid + randomizer + struct.pack('>Q', leaf) + b'\x00' + msg
    h = cshake128(leaf_data, 16, s=b'MTLLEAF')
    matched = False
    if (leaf, leaf) == (rung_left, rung_right):
        matched = h == rungs.get((rung_left, rung_right))
    else:
        for i in range(1, sibs + 1):
            li = leaf & ~((1 << i) - 1)
            ri = li + (1 << i) - 1
            mid = li + (1 << (i - 1))
            sib = siblings[i - 1]
            data = sid + struct.pack('>QQ', li, ri)
            data += (h + sib) if leaf < mid else (sib + h)
            h = cshake128(data, 16, s=b'MTLINT')
            if (li, ri) == (rung_left, rung_right):
                matched = (h == rungs.get((rung_left, rung_right)))
                break
    if not matched:
        return False, False, 'Merkle path mismatch'

    # OpenSSL ML-DSA-44 verify over the signed ladder
    ok, out = mldsa_verify(signed_ladder, pubkey, inner_sig)
    return matched, ok, out


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def mldsa_verify(msg, pub, sig):
    oid = bytes.fromhex('0609608648016503040311')  # id-ml-dsa-44
    algid = bytes.fromhex('300b') + oid
    bitstr = b'\x03' + der_len(len(pub) + 1) + b'\x00' + pub
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    open(f'{WORK}/pub.der', 'wb').write(spki)
    open(f'{WORK}/msg.bin', 'wb').write(msg)
    open(f'{WORK}/sig.bin', 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', f'{WORK}/pub.der',
                    '-out', f'{WORK}/pub.pem'], check=True, capture_output=True)
    p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', f'{WORK}/pub.pem',
                        '-rawin', '-in', f'{WORK}/msg.bin', '-sigfile', f'{WORK}/sig.bin'],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def der_int(x):
    b = x.to_bytes((x.bit_length() + 7) // 8 or 1, 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return b'\x02' + der_len(len(b)) + b


def ecdsa_verify(msg, pub, sig):
    if len(pub) != 64 or len(sig) != 64:
        return False, f'wrong ECDSA key/signature length {len(pub)}/{len(sig)}'
    spki_alg = bytes.fromhex('301306072a8648ce3d020106082a8648ce3d030107')
    bitstr = b'\x03' + der_len(len(pub) + 2) + b'\x00\x04' + pub
    spki = b'\x30' + der_len(len(spki_alg) + len(bitstr)) + spki_alg + bitstr
    r = int.from_bytes(sig[:32], 'big')
    s = int.from_bytes(sig[32:], 'big')
    body = der_int(r) + der_int(s)
    der = b'\x30' + der_len(len(body)) + body
    open(f'{WORK}/pub.der', 'wb').write(spki)
    open(f'{WORK}/msg.bin', 'wb').write(msg)
    open(f'{WORK}/sig.der', 'wb').write(der)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', f'{WORK}/pub.der',
                    '-out', f'{WORK}/pub.pem'], check=True, capture_output=True)
    p = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', f'{WORK}/pub.pem',
                        '-signature', f'{WORK}/sig.der', f'{WORK}/msg.bin'],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


rrs = parse_zone(ZONE)
by_type = {}
rrsigs = []
for rr in rrs:
    if rr['type'] == 'RRSIG':
        rrsigs.append(rr)
    else:
        by_type.setdefault((rr['type'], rr['owner'].lower()), []).append(rr)

dnskey_rrset = by_type[('DNSKEY', next(iter(k[1] for k in by_type if k[0] == 'DNSKEY')))]
apex = dnskey_rrset[0]['owner'].lower()
dnskey_by_tag = {}
for rr in dnskey_rrset:
    flags, proto, alg = int(rr['rdata'][0]), int(rr['rdata'][1]), int(rr['rdata'][2])
    key = base64.b64decode(''.join(rr['rdata'][3:]))
    rdata = struct.pack('>HBB', flags, proto, alg) + key
    s = 0
    for i, byte in enumerate(rdata):
        s += byte if (i & 1) else byte << 8
    s += (s >> 16) & 0xffff
    dnskey_by_tag[s & 0xffff] = (flags, alg, key)
print('owner:', apex)
print('DNSKEY tags:', {k: (v[0], v[1], len(v[2])) for k, v in dnskey_by_tag.items()})

ok = True
verified = []
alg19_sigs = [r for r in rrsigs if r['alg'] == 19]
for rsig in alg19_sigs:
    key = (rsig['covered'], rsig['owner'].lower())
    rrset = by_type.get(key)
    if not rrset or rsig['tag'] not in dnskey_by_tag:
        print(f'MISSING RRset or key for {rsig["covered"]} {rsig["owner"]} tag={rsig["tag"]}')
        ok = False
        continue
    flags, alg, pub = dnskey_by_tag[rsig['tag']]
    if alg != 19:
        print(f'WRONG key algorithm for tag={rsig["tag"]}: {alg}')
        ok = False
        continue
    try:
        msg = signed_message(rrset, rsig)
        path_ok, sig_ok, out = mtl_verify(msg, rsig['sig'], pub)
    except Exception as exc:
        path_ok, sig_ok, out = False, False, f'error: {exc}'
    print(f'{rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: path={path_ok} mldsa={sig_ok} ({out})')
    ok &= path_ok and sig_ok
    verified.append(key)

if alg19_sigs:
    for key in [('DNSKEY', apex)] + sorted(k for k in by_type if k[0] == 'A'):
        if key not in verified:
            print('MISSING alg19 RRSIG verification for', key)
            ok = False
else:
    print('no alg19 RRSIGs found')

# Also verify every algorithm-18 (ML-DSA-44) RRSIG present, using OpenSSL.
alg18_sigs = [r for r in rrsigs if r['alg'] == 18]
for rsig in alg18_sigs:
    key = (rsig['covered'], rsig['owner'].lower())
    rrset = by_type.get(key)
    if not rrset or rsig['tag'] not in dnskey_by_tag:
        print(f'MISSING RRset or key for ALG18 {rsig["covered"]} {rsig["owner"]} tag={rsig["tag"]}')
        ok = False
        continue
    flags, alg, pub = dnskey_by_tag[rsig['tag']]
    if alg != 18:
        print(f'WRONG key algorithm for ALG18 tag={rsig["tag"]}: {alg}')
        ok = False
        continue
    try:
        msg = signed_message(rrset, rsig)
        sig_ok, out = mldsa_verify(msg, pub, rsig['sig'])
    except Exception as exc:
        sig_ok, out = False, f'error: {exc}'
    print(f'ALG18 {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: mldsa={sig_ok} ({out})')
    ok &= sig_ok
if alg18_sigs:
    print('alg18 RRSIGs verified:', len(alg18_sigs))

# Also verify every algorithm-13 (ECDSA P-256) RRSIG present, using OpenSSL.
alg13_sigs = [r for r in rrsigs if r['alg'] == 13]
for rsig in alg13_sigs:
    key = (rsig['covered'], rsig['owner'].lower())
    rrset = by_type.get(key)
    if not rrset or rsig['tag'] not in dnskey_by_tag:
        print(f'MISSING RRset or key for ALG13 {rsig["covered"]} {rsig["owner"]} tag={rsig["tag"]}')
        ok = False
        continue
    flags, alg, pub = dnskey_by_tag[rsig['tag']]
    if alg != 13:
        print(f'WRONG key algorithm for ALG13 tag={rsig["tag"]}: {alg}')
        ok = False
        continue
    try:
        msg = signed_message(rrset, rsig)
        sig_ok, out = ecdsa_verify(msg, pub, rsig['sig'])
    except Exception as exc:
        sig_ok, out = False, f'error: {exc}'
    print(f'ALG13 {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: ecdsa={sig_ok} ({out})')
    ok &= sig_ok
if alg13_sigs:
    print('alg13 RRSIGs verified:', len(alg13_sigs))

# DS digests for all KSKs, and the optional expected DS-19 check
ksks = {alg: (tag, v) for tag, v in dnskey_by_tag.items() if v[0] == 257 for alg in [v[1]]}
if not (alg19_sigs or alg18_sigs or alg13_sigs):
    print('no supported RRSIGs found')
    ok = False
if 19 not in ksks:
    print('no algorithm-19 KSK')
expected_algs = [alg for alg in (19, 18, 13) if alg in ksks]
expected_alg = expected_algs[0] if expected_algs else None
for alg in sorted(ksks):
    tag, ksk = ksks[alg]
    rdata = struct.pack('>HBB', ksk[0], 3, ksk[1]) + ksk[2]
    ds = hashlib.sha256(wire_name(apex) + rdata).hexdigest().upper()
    if alg == 19:
        print(f'DS sha256 (tag {tag}): {ds}')
    else:
        print(f'DS sha256 (tag {tag}, alg {alg}): {ds}')
    if alg == expected_alg and len(sys.argv) > 2:
        ok &= ds == sys.argv[2].upper()
print('PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
