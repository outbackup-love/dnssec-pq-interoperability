#!/usr/bin/env python3
"""Independent DNSSEC algorithm 7/8/10/13/14/15/16/18/19 zone signer.

Does not use Verisign's MTL library, patched ldns, patched NSD or patched
Unbound. Algorithm 19 implements the full-signature (MTL-Type 0x01)
construction from draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 in Python and uses
OpenSSL's ML-DSA-44 implementation for the ladder signature.
RSA algorithms 7/8/10 use RFC 3110 DNSKEY encoding with SHA-1/256/512;
algorithm 13/14 are ECDSA P-256/P-384; 15/16 are Ed25519/Ed448;
algorithm 18 is ML-DSA-44; algorithm 19 is MTL-ML-DSA-44.

Signed zone output uses an NSEC chain (or NSEC3 with --nsec3), one KSK and
one ZSK (or a single CSK when --zsk is omitted).

Dependencies: Python 3, OpenSSL 3.5+ with ML-DSA-44.
"""
import argparse
import base64
import datetime
import hashlib
import ipaddress
import os
import secrets
import shlex
import struct
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(_HERE)
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
import dns_rdata as _rdata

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


# ---------- DNS wire helpers ----------
TYPE_BY_NAME = dict(_rdata.TYPE_CODES)
NAME_BY_TYPE = {v: k for k, v in TYPE_BY_NAME.items()}
SUPPORTED_INPUT = set(_rdata.RDATA_TYPES)


def wire_name(name):
    return _rdata.wire_name(name)


def canonical_owner_key(name):
    return _rdata.canonical_owner_key(name)


def abs_name(name, origin):
    return _rdata.abs_name(name, origin)


def txt_wire(tokens):
    out = b''
    for token in tokens:
        b = token.encode('utf-8')
        if not b:
            out += b'\x00'
            continue
        while b:
            chunk, b = b[:255], b[255:]
            out += bytes([len(chunk)]) + chunk
    return out


def rdata_wire(rr):
    return _rdata.rdata_wire(rr['type'], rr['rdata'])

def type_bitmap(type_names):
    types = sorted(TYPE_BY_NAME[x] for x in type_names)
    windows = {}
    for c in types:
        windows.setdefault(c >> 8, set()).add(c & 0xff)
    bitmap = b''
    for win in sorted(windows):
        bits = bytearray(32)
        for low in sorted(windows[win]):
            bits[low >> 3] |= 0x80 >> (low & 7)
        while bits and bits[-1] == 0:
            bits.pop()
        bitmap += bytes([win, len(bits)]) + bytes(bits)
    return bitmap


def b32hex_encode(data):
    return base64.b32hexencode(data).decode('ascii').rstrip('=').lower()


def b32hex_decode(text):
    t = text.upper()
    if len(t) % 8:
        t += '=' * (8 - len(t) % 8)
    return base64.b32hexdecode(t)


def rdata_to_text(rr):
    return _rdata.rdata_to_text(rr['type'], rr['rdata'])

def format_rr(rr):
    return f"{rr['owner']}\t{rr['ttl']}\tIN\t{rr['type']}\t{rdata_to_text(rr)}"


def key_tag(dnskey_rdata):
    s = 0
    for i, byte in enumerate(dnskey_rdata):
        s += byte if (i & 1) else (byte << 8)
    s += (s >> 16) & 0xffff
    return s & 0xffff


def make_rrsig_rdata_wo_sig(rrsig):
    return (struct.pack('>HBBIIIH', TYPE_BY_NAME[rrsig['covered']], rrsig['alg'],
                        rrsig['labels'], rrsig['ottl'], rrsig['exp'],
                        rrsig['inc'], rrsig['tag']) +
            wire_name(rrsig['signer']))


def signed_message(rrset, rrsig):
    data = make_rrsig_rdata_wo_sig(rrsig)
    for rr in sorted(rrset, key=rdata_wire):
        rd = rdata_wire(rr)
        data += (wire_name(rr['owner']) + struct.pack('>HHIH', TYPE_BY_NAME[rr['type']],
                                                      1, rrsig['ottl'], len(rd)) + rd)
    return data


def rrsig_rdata_wire(rrsig):
    return (make_rrsig_rdata_wo_sig(rrsig) + rrsig['sig'])


def name_labels(name):
    return _rdata.name_labels_count(name)


# ---------- zone parsing ----------
def parse_zone(path):
    origin = None
    default_ttl = 300
    last_owner = None
    records = []
    with open(path) as f:
        for lineno, raw in enumerate(f, 1):
            raw_line = raw.rstrip('\n').rstrip('\r')
            line = raw_line.strip()
            if not line:
                continue
            omitted_owner = bool(raw_line[:1].isspace())
            try:
                tokens = _rdata.tokenize_zone_line(line)
            except Exception as exc:
                raise ValueError(f'{path}:{lineno}: malformed quoting: {exc}')
            if not tokens:
                continue
            if tokens[0].startswith('$'):
                d = tokens[0].upper()
                if d == '$ORIGIN':
                    origin = tokens[1].lower()
                    if not origin.endswith('.'):
                        origin += '.'
                elif d == '$TTL':
                    default_ttl = int(tokens[1])
                else:
                    raise ValueError(f'{path}:{lineno}: unsupported directive {d}')
                continue
            if not omitted_owner:
                owner = abs_name(tokens.pop(0), origin)
                last_owner = owner
            else:
                if last_owner is None:
                    raise ValueError(f'{path}:{lineno}: missing owner')
                owner = last_owner
            ttl = default_ttl
            if tokens and tokens[0].isdigit():
                ttl = int(tokens.pop(0))
            if tokens and tokens[0].upper() == 'IN':
                tokens.pop(0)
            if not tokens:
                raise ValueError(f'{path}:{lineno}: missing type')
            rtype = tokens.pop(0).upper()
            if rtype in ('DNSKEY', 'RRSIG', 'NSEC'):
                continue
            if rtype not in SUPPORTED_INPUT:
                raise ValueError(f'{path}:{lineno}: unsupported type {rtype}')
            if origin is None:
                raise ValueError(f'{path}:{lineno}: zone must have $ORIGIN')
            if rtype in ('NS', 'CNAME', 'PTR', 'DNAME'):
                if len(tokens) != 1:
                    raise ValueError(f'{path}:{lineno}: bad {rtype} RDATA')
                tokens[0] = abs_name(tokens[0], origin)
            elif rtype == 'MX':
                if len(tokens) != 2:
                    raise ValueError(f'{path}:{lineno}: bad MX RDATA')
                tokens[1] = abs_name(tokens[1], origin)
            elif rtype == 'SRV':
                if len(tokens) != 4:
                    raise ValueError(f'{path}:{lineno}: bad SRV RDATA')
                tokens[3] = abs_name(tokens[3], origin)
            elif rtype == 'SOA':
                if len(tokens) != 7:
                    raise ValueError(f'{path}:{lineno}: bad SOA RDATA')
                tokens[0] = abs_name(tokens[0], origin)
                tokens[1] = abs_name(tokens[1], origin)
            elif rtype == 'NAPTR':
                if len(tokens) != 6:
                    raise ValueError(f'{path}:{lineno}: bad NAPTR RDATA')
                tokens[5] = abs_name(tokens[5], origin)
            elif rtype == 'RP':
                if len(tokens) != 2:
                    raise ValueError(f'{path}:{lineno}: bad RP RDATA')
                tokens[0] = abs_name(tokens[0], origin)
                tokens[1] = abs_name(tokens[1], origin)
            elif rtype in ('HTTPS', 'SVCB'):
                if len(tokens) < 2:
                    raise ValueError(f'{path}:{lineno}: bad {rtype} RDATA')
                tokens[1] = abs_name(tokens[1], origin)
            elif rtype == 'DSYNC':
                if len(tokens) != 4:
                    raise ValueError(f'{path}:{lineno}: bad DSYNC RDATA')
                tokens[3] = abs_name(tokens[3], origin)
            elif rtype == 'IPSECKEY':
                if len(tokens) < 4:
                    raise ValueError(f'{path}:{lineno}: bad IPSECKEY RDATA')
                if tokens[1] == '3':
                    tokens[3] = abs_name(tokens[3], origin)
            elif rtype == 'HIP':
                if len(tokens) < 3:
                    raise ValueError(f'{path}:{lineno}: bad HIP RDATA')
                tokens[3:] = [abs_name(x, origin) for x in tokens[3:]]
            elif rtype == 'AMTRELAY':
                if len(tokens) != 4:
                    raise ValueError(f'{path}:{lineno}: bad AMTRELAY RDATA')
                if tokens[2] == '3':
                    tokens[3] = abs_name(tokens[3], origin)
            elif rtype in ('DELEG', 'DELEGPARAM'):
                for idx, tok in enumerate(tokens):
                    if '=' not in tok:
                        continue
                    k, v = tok.split('=', 1)
                    if k.lower() in ('server-name', 'include-delegparam'):
                        names = _rdata._split_commas(v)
                        tokens[idx] = k + '=' + ','.join(abs_name(x, origin) for x in names)
            try:
                rdata_wire({'type': rtype, 'rdata': tokens})
            except Exception as exc:
                raise ValueError(f'{path}:{lineno}: bad {rtype} RDATA: {exc}')
            records.append({'owner': owner, 'ttl': ttl, 'type': rtype, 'rdata': tokens})
    if not records:
        raise ValueError('empty zone')
    soa = [r for r in records if r['type'] == 'SOA']
    if len(soa) != 1:
        raise ValueError('zone must contain exactly one SOA')
    apex = soa[0]['owner']
    for r in records:
        if not (r['owner'].endswith('.' + apex) or r['owner'] == apex):
            raise ValueError(f'owner {r["owner"]} outside apex {apex}')
    return records, apex, default_ttl


# ---------- ML-DSA-44 key and signature via OpenSSL ----------
def der_tlv(data, off):
    tag = data[off]
    off += 1
    l = data[off]
    off += 1
    if l & 0x80:
        n = l & 0x7f
        l = int.from_bytes(data[off:off + n], 'big')
        off += n
    if off + l > len(data):
        raise ValueError('DER truncated')
    return tag, data[off:off + l], off + l


SUPPORTED_ALGORITHMS = (7, 8, 10, 13, 14, 15, 16, 18, 19)
ALGORITHM_NAMES = {
    7: 'RSA/SHA-1 NSEC3-SHA1',
    8: 'RSA/SHA-256',
    10: 'RSA/SHA-512',
    13: 'ECDSA P-256',
    14: 'ECDSA P-384',
    15: 'Ed25519',
    16: 'Ed448',
    18: 'ML-DSA-44',
    19: 'MTL-ML-DSA-44',
}
RSA_SIGN_HASH = {7: 'sha1', 8: 'sha256', 10: 'sha512'}
ECDSA_SIGN = {13: ('sha256', 32), 14: ('sha384', 48)}
EDDSA_SIZES = {15: 32, 16: 57}


def der_positive_int(data, off, label):
    tag, val, off = der_tlv(data, off)
    if tag != 0x02 or not val:
        raise ValueError(f'{label} is not a DER INTEGER')
    if val[0] & 0x80:
        raise ValueError(f'{label} is negative')
    val = val.lstrip(b'\x00')
    if not val:
        raise ValueError(f'{label} is zero')
    return val, off


def encode_rsa_dnskey(e, n):
    """Encode RSA public key as RFC 3110 DNSKEY algorithm-specific data."""
    if e <= 0 or n <= 0:
        raise ValueError('RSA exponent and modulus must be positive')
    eb = e.to_bytes((e.bit_length() + 7) // 8, 'big')
    nb = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    if len(eb) > 512 or len(nb) > 512:
        raise ValueError('RSA exponent and modulus are limited to 4096 bits')
    if len(eb) <= 255:
        return bytes([len(eb)]) + eb + nb
    return b'\x00' + struct.pack('>H', len(eb)) + eb + nb


def parse_rsa_dnskey(pub):
    """Parse RFC 3110 RSA DNSKEY data into (e, n, modulus_octet_length)."""
    if not pub:
        raise ValueError('empty RSA DNSKEY')
    if pub[0] == 0:
        if len(pub) < 3:
            raise ValueError('truncated RSA exponent length')
        elen = int.from_bytes(pub[1:3], 'big')
        off = 3
        if elen <= 255:
            raise ValueError('non-minimal RSA exponent length')
    else:
        elen = pub[0]
        off = 1
    if elen == 0 or off + elen >= len(pub):
        raise ValueError('truncated RSA DNSKEY')
    eb = pub[off:off + elen]
    nb = pub[off + elen:]
    if eb[0] == 0 or nb[0] == 0:
        raise ValueError('leading zero in RSA exponent or modulus')
    e = int.from_bytes(eb, 'big')
    n = int.from_bytes(nb, 'big')
    if e.bit_length() > 4096:
        raise ValueError('RSA exponent exceeds 4096 bits')
    bits = n.bit_length()
    if not 512 <= bits <= 4096:
        raise ValueError(f'RSA modulus size {bits} outside RFC 5702 range 512..4096')
    return e, n, len(nb)


def load_key(path, algorithm=19):
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f'unsupported algorithm {algorithm}')
    p = subprocess.run(['openssl', 'pkey', '-in', path, '-pubout', '-outform', 'DER'],
                       capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f'cannot read public key from {path}: {p.stderr.decode().strip()}')
    der = p.stdout
    tag, body, _ = der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError('SPKI is not a SEQUENCE')
    t1, algid, off = der_tlv(body, 0)
    t2, bitstr, off = der_tlv(body, off)
    if t1 != 0x30 or t2 != 0x03:
        raise ValueError('unexpected SPKI structure')
    if not bitstr or bitstr[0] != 0:
        raise ValueError('unexpected BIT STRING')
    if algorithm in (7, 8, 10):
        if bytes.fromhex('06092a864886f70d010101') not in algid:
            raise ValueError(f'{path}: not an RSA key')
        seq_der = bitstr[1:]
        tag, rsa_body, end = der_tlv(seq_der, 0)
        if tag != 0x30 or end != len(seq_der):
            raise ValueError(f'{path}: unexpected RSA public key structure')
        nbytes, off = der_positive_int(rsa_body, 0, 'RSA modulus')
        ebytes, off = der_positive_int(rsa_body, off, 'RSA exponent')
        if off != len(rsa_body):
            raise ValueError(f'{path}: trailing bytes in RSA public key')
        return encode_rsa_dnskey(int.from_bytes(ebytes, 'big'),
                                 int.from_bytes(nbytes, 'big'))
    if algorithm in (13, 14):
        if bytes.fromhex('06072a8648ce3d0201') not in algid:
            raise ValueError(f'{path}: not an EC key')
        curve_oid = ('06082a8648ce3d030107' if algorithm == 13
                     else '06052b81040022')
        curve_name = 'P-256 (prime256v1)' if algorithm == 13 else 'P-384 (secp384r1)'
        if bytes.fromhex(curve_oid) not in algid:
            raise ValueError(f'{path}: EC curve is not {curve_name}')
        size = ECDSA_SIGN[algorithm][1]
        raw = bitstr[1:]
        if len(raw) != 1 + 2 * size or raw[0] != 0x04:
            raise ValueError(f'{path}: expected uncompressed {curve_name} point')
        return raw[1:]
    if algorithm in EDDSA_SIZES:
        oid = bytes.fromhex('06032b6570' if algorithm == 15 else '06032b6571')
        if oid not in algid:
            raise ValueError(f'{path}: not an {ALGORITHM_NAMES[algorithm]} key')
        pub = bitstr[1:]
        if len(pub) != EDDSA_SIZES[algorithm]:
            raise ValueError(
                f'{path}: {ALGORITHM_NAMES[algorithm]} public key length {len(pub)}')
        return pub
    if bytes.fromhex('0609608648016503040311') not in algid:
        raise ValueError(f'{path}: not an ML-DSA-44 key')
    pub = bitstr[1:]
    if len(pub) != 1312:
        raise ValueError(f'{path}: ML-DSA-44 public key length {len(pub)}')
    return pub


def der_ecdsa_raw(der, out_size=32):
    tag, body, _ = der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError('ECDSA signature is not a SEQUENCE')
    tr, r, off = der_tlv(body, 0)
    ts, s, off2 = der_tlv(body, off)
    if tr != 2 or ts != 2 or off2 != len(body):
        raise ValueError('unexpected ECDSA signature DER')
    return (int.from_bytes(r, 'big').to_bytes(out_size, 'big') +
            int.from_bytes(s, 'big').to_bytes(out_size, 'big'))


class SignerKey:
    def __init__(self, path, flags, algorithm):
        if algorithm not in SUPPORTED_ALGORITHMS:
            raise ValueError(f'algorithm must be one of {", ".join(str(a) for a in SUPPORTED_ALGORITHMS)}')
        self.path = path
        self.flags = flags
        self.algorithm = algorithm
        self.pub = load_key(path, algorithm)
        self.rdata = struct.pack('>HBB', flags, 3, algorithm) + self.pub
        self.tag = key_tag(self.rdata)
        self.dnskey = {
            'owner': None,
            'ttl': None,
            'type': 'DNSKEY',
            'rdata': [str(flags), '3', str(algorithm), base64.b64encode(self.pub).decode('ascii')],
        }

    def sign(self, msg, workdir, deterministic=False):
        with tempfile.TemporaryDirectory(prefix='mtl19-sign-', dir=workdir) as td:
            mf = os.path.join(td, 'msg.bin')
            sf = os.path.join(td, 'sig.bin')
            with open(mf, 'wb') as f:
                f.write(msg)
            if self.algorithm in RSA_SIGN_HASH:
                hash_name = RSA_SIGN_HASH[self.algorithm]
                p = subprocess.run(['openssl', 'dgst', f'-{hash_name}', '-sign', self.path,
                                    '-out', sf, mf], capture_output=True)
                if p.returncode != 0:
                    raise RuntimeError(f'OpenSSL RSA sign failed: {p.stderr.decode().strip()}')
                sig = open(sf, 'rb').read()
                _, _, modulus_len = parse_rsa_dnskey(self.pub)
                if len(sig) != modulus_len:
                    raise RuntimeError(
                        f'RSA signature length {len(sig)} != modulus length {modulus_len}')
                return sig
            if self.algorithm in ECDSA_SIGN:
                hash_name, size = ECDSA_SIGN[self.algorithm]
                p = subprocess.run(['openssl', 'dgst', f'-{hash_name}', '-sign', self.path,
                                    '-out', sf, mf], capture_output=True)
                if p.returncode != 0:
                    raise RuntimeError(f'OpenSSL ECDSA sign failed: {p.stderr.decode().strip()}')
                sig = der_ecdsa_raw(open(sf, 'rb').read(), size)
                if len(sig) != 2 * size:
                    raise RuntimeError(f'ECDSA signature length {len(sig)}')
                return sig
            if self.algorithm in EDDSA_SIZES:
                p = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', self.path,
                                    '-rawin', '-in', mf, '-out', sf], capture_output=True)
                if p.returncode != 0:
                    raise RuntimeError(f'OpenSSL EdDSA sign failed: {p.stderr.decode().strip()}')
                sig = open(sf, 'rb').read()
                if len(sig) != (64 if self.algorithm == 15 else 114):
                    raise RuntimeError(
                        f'{ALGORITHM_NAMES[self.algorithm]} signature length {len(sig)}')
                return sig
            cmd = ['openssl', 'pkeyutl', '-sign', '-inkey', self.path,
                   '-rawin', '-in', mf, '-out', sf]
            if deterministic:
                cmd += ['-pkeyopt', 'deterministic:1']
            p = subprocess.run(cmd, capture_output=True)
            if p.returncode != 0:
                raise RuntimeError(f'OpenSSL sign failed: {p.stderr.decode().strip()}')
            sig = open(sf, 'rb').read()
        if len(sig) != 2420:
            raise RuntimeError(f'ML-DSA-44 signature length {len(sig)}')
        return sig


# ---------- MTL full signature ----------
def full_mtl_signatures(messages, key, workdir, sid=None, randomizers=None, deterministic=False):
    n = len(messages)
    if n < 1:
        raise ValueError('empty node set')
    sid = sid or secrets.token_bytes(32)
    if len(sid) != 32:
        raise ValueError('SID must be 32 octets')
    if randomizers is None:
        randomizers = [secrets.token_bytes(16) for _ in range(n)]
    if len(randomizers) != n:
        raise ValueError('randomizer count mismatch')
    leaves = []
    for i, msg in enumerate(messages):
        leaf_data = sid + randomizers[i] + struct.pack('>Q', i) + b'\x00' + msg
        leaves.append(cshake128(leaf_data, 16, s=b'MTLLEAF'))
    memo = {}

    def node_hash(left, right):
        if left == right:
            return leaves[left]
        key_pair = (left, right)
        if key_pair in memo:
            return memo[key_pair]
        half = (right - left + 1) // 2
        mid = left + half
        hl = node_hash(left, mid - 1)
        hr = node_hash(mid, right)
        data = sid + struct.pack('>QQ', left, right) + hl + hr
        h = cshake128(data, 16, s=b'MTLINT')
        memo[key_pair] = h
        return h

    rungs = []
    left = 0
    for bit in range(n.bit_length() - 1, -1, -1):
        if n & (1 << bit):
            right = left + (1 << bit) - 1
            rungs.append((left, right, node_hash(left, right)))
            left = right + 1
    if left != n:
        raise AssertionError('rung construction failed')
    ladder_unsigned = struct.pack('>H', 0) + sid + struct.pack('>H', len(rungs))
    for l, r, h in rungs:
        ladder_unsigned += struct.pack('>QQ', l, r) + h
    inner_sig = key.sign(ladder_unsigned, workdir, deterministic=deterministic)
    signed_ladder = ladder_unsigned + struct.pack('>I', len(inner_sig)) + inner_sig

    results = []
    for i in range(n):
        target = next((l, r) for l, r, _ in rungs if l <= i <= r)
        rl, rr = target
        size = rr - rl + 1
        depth = size.bit_length() - 1
        if (1 << depth) != size:
            raise AssertionError('rung not power of two')
        siblings = []
        for k in range(1, depth + 1):
            li = i & ~((1 << k) - 1)
            ri = li + (1 << k) - 1
            mid = li + (1 << (k - 1))
            if i < mid:
                siblings.append(node_hash(mid, ri))
            else:
                siblings.append(node_hash(li, mid - 1))
        condensed = (struct.pack('>H', 0) + sid + randomizers[i] +
                     struct.pack('>QQQH', i, rl, rr, len(siblings)) +
                     b''.join(siblings))
        full = b'\x01' + condensed + signed_ladder
        results.append({'leaf': i, 'rung': (rl, rr), 'siblings': len(siblings),
                        'sid': sid, 'sig': full})
    return results, rungs, len(signed_ladder)


# ---------- zone signing ----------
def build_nsec(records, apex, ttl):
    owners = {}
    for r in records:
        if r['type'] in ('RRSIG', 'NSEC'):
            continue
        owners.setdefault(r['owner'], set()).add(r['type'])
    owners.setdefault(apex, set())
    owners[apex].add('SOA')
    owners[apex].add('NS')
    order = sorted(owners, key=canonical_owner_key)
    nsecs = []
    for idx, owner in enumerate(order):
        next_owner = order[(idx + 1) % len(order)]
        types = sorted(owners[owner] | {'NSEC', 'RRSIG'}, key=lambda x: TYPE_BY_NAME[x])
        nsecs.append({'owner': owner, 'ttl': ttl, 'type': 'NSEC',
                      'rdata': [next_owner] + types})
    return nsecs


def parse_time(value):
    if value is None:
        return None
    if value.isdigit() and len(value) == 14:
        dt = datetime.datetime.strptime(value, '%Y%m%d%H%M%S').replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    return int(value)


def nsec3_hash(name, salt, iterations):
    h = hashlib.sha1(wire_name(name) + salt).digest()
    for _ in range(iterations):
        h = hashlib.sha1(h + salt).digest()
    return h


def build_nsec3(records, apex, ttl, iterations=0, salt=b''):
    owners = {}
    for r in records:
        if r['type'] in ('RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM'):
            continue
        owners.setdefault(r['owner'], set()).add(r['type'])
    owners.setdefault(apex, set())
    owners[apex].add('SOA')
    owners[apex].add('NS')
    owners[apex].add('NSEC3PARAM')
    entries = []
    for owner, types in owners.items():
        h = nsec3_hash(owner, salt, iterations)
        entries.append((h, owner, types | {'RRSIG'}))
    entries.sort(key=lambda x: x[0])
    salt_token = salt.hex() if salt else '-'
    nsec3s = []
    for idx, (h, owner, types) in enumerate(entries):
        next_hash = entries[(idx + 1) % len(entries)][0]
        rdata = ['1', '0', str(iterations), salt_token, b32hex_encode(next_hash)]
        rdata += sorted(types, key=lambda x: TYPE_BY_NAME[x])
        nsec3s.append({'owner': b32hex_encode(h) + '.' + apex, 'ttl': ttl,
                       'type': 'NSEC3', 'rdata': rdata})
    nsec3param = {'owner': apex, 'ttl': ttl, 'type': 'NSEC3PARAM',
                  'rdata': ['1', '0', str(iterations), salt_token]}
    return nsec3s, nsec3param


FAULT_NAMES = {
    'expired-a', 'future-a', 'expired-dnskey', 'future-dnskey',
    'bad-a', 'bad-dnskey', 'omit-a', 'omit-dnskey',
    'bad-www-a', 'omit-www-a',
}


def parse_faults(values):
    out = []
    for value in values or []:
        name, _, alg_s = value.partition(':')
        if name not in FAULT_NAMES:
            raise ValueError(f'unknown fault {name}')
        alg = None
        if alg_s:
            alg = int(alg_s)
            if alg not in SUPPORTED_ALGORITHMS:
                raise ValueError(f'bad fault algorithm {alg}')
        out.append((name, alg))
    return out


def fault_matches(faults, name, alg):
    return any(n == name and (a is None or a == alg) for n, a in faults)


def main():
    ap = argparse.ArgumentParser(description='Independent DNSSEC algorithms 7/8/10/13/14/15/16/18/19 signer')
    ap.add_argument('zone', help='unsigned input zone file')
    ap.add_argument('--ksk', help='private key PEM for the KSK (single-algorithm mode)')
    ap.add_argument('--zsk', help='private key PEM for the ZSK (default: same as KSK)')
    ap.add_argument('--algorithm', type=int, choices=SUPPORTED_ALGORITHMS, default=19,
                    help='7 = RSA/SHA-1 NSEC3, 8 = RSA/SHA-256, 10 = RSA/SHA-512, '
                         '13 = ECDSA P-256, 14 = ECDSA P-384, 15 = Ed25519, '
                         '16 = Ed448, 18 = ML-DSA-44, 19 = MTL-ML-DSA-44 (default: 19)')
    ap.add_argument('--alg-key', action='append', metavar='ALG:KSK[:ZSK]',
                    help='add or combine an algorithm key set; repeat for multi-algorithm')
    ap.add_argument('--extra-ksk', action='append', default=[], metavar='ALG:PATH[:sign]',
                    help='additional KSK DNSKEY for rollover states; :sign also signs DNSKEY')
    ap.add_argument('--extra-zsk', action='append', default=[], metavar='ALG:PATH',
                    help='additional ZSK published in DNSKEY for rollover states')
    ap.add_argument('-o', '--out', help='output signed zone file (default: stdout)')
    ap.add_argument('--ds-out', help='write DS record(s) here')
    ap.add_argument('--inception', help='RRSIG inception, Unix time or YYYYMMDDHHMMSS')
    ap.add_argument('--expiration', help='RRSIG expiration, Unix time or YYYYMMDDHHMMSS')
    ap.add_argument('--now', help='reference time for faults, Unix time or YYYYMMDDHHMMSS')
    ap.add_argument('--validity-days', type=int, default=30, help='validity if expiration omitted')
    ap.add_argument('--work-dir', help='directory for OpenSSL temporary files')
    ap.add_argument('--deterministic', action='store_true',
                    help='use OpenSSL deterministic ML-DSA signing (test use)')
    ap.add_argument('--seed-hex', help='hex seed for fixed test SID/randomizers')
    ap.add_argument('--nsec3', action='store_true', help='emit NSEC3 and NSEC3PARAM')
    ap.add_argument('--nsec3-iterations', type=int, default=0)
    ap.add_argument('--nsec3-salt-hex', default='')
    ap.add_argument('--compact-denial', metavar='QNAME',
                    help='sign an RFC 9824 compact-denial response fixture for nonexistent QNAME '
                         '(NSEC, or NSEC3 with --nsec3) instead of a zone NSEC chain')
    ap.add_argument('--fault', action='append', default=[],
                    help='test fault: expired-a|future-a|expired-dnskey|future-dnskey|'
                         'bad-a|bad-dnskey|omit-a|omit-dnskey|bad-www-a|omit-www-a, '
                         'optionally :ALG')
    ap.add_argument('--zonemd', action='append', default=[], choices=('sha384', 'sha512'),
                    help='emit RFC 8976 SIMPLE ZONEMD record (repeat for both)')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args()
    try:
        faults = parse_faults(args.fault)
    except ValueError as exc:
        ap.error(str(exc))

    key_specs = []
    if args.alg_key:
        if args.ksk:
            ap.error('use --alg-key or --ksk/--zsk, not both')
        for spec in args.alg_key:
            parts = spec.split(':')
            if len(parts) not in (2, 3):
                ap.error(f'bad --alg-key {spec!r}; expected ALG:KSK[:ZSK]')
            try:
                alg = int(parts[0])
            except ValueError:
                ap.error(f'bad --alg-key algorithm {parts[0]!r}')
            if alg not in SUPPORTED_ALGORITHMS:
                ap.error(f'bad --alg-key algorithm {alg}')
            key_specs.append((alg, parts[1], parts[2] if len(parts) == 3 else parts[1]))
    else:
        if not args.ksk:
            ap.error('--ksk or --alg-key is required')
        key_specs = [(args.algorithm, args.ksk, args.zsk or args.ksk)]

    alg_keys = {}
    for alg, ksk_path, zsk_path in key_specs:
        if alg in alg_keys:
            ap.error(f'duplicate algorithm {alg}')
        ksk = SignerKey(ksk_path, 257, alg)
        if zsk_path and os.path.abspath(zsk_path) != os.path.abspath(ksk_path):
            zsk = SignerKey(zsk_path, 256, alg)
        else:
            zsk = ksk
        if zsk is not ksk and zsk.pub == ksk.pub:
            zsk = ksk
        alg_keys[alg] = (ksk, zsk)

    extra_ksks = {}
    for spec in args.extra_ksk:
        parts = spec.split(':')
        if len(parts) not in (2, 3):
            ap.error(f'bad --extra-ksk {spec!r}; expected ALG:PATH[:sign]')
        try:
            alg = int(parts[0])
        except ValueError:
            ap.error(f'bad --extra-ksk algorithm {parts[0]!r}')
        if alg not in alg_keys:
            ap.error(f'--extra-ksk algorithm {alg} has no --alg-key')
        sign = len(parts) == 3 and parts[2] == 'sign'
        if len(parts) == 3 and not sign:
            ap.error(f'bad --extra-ksk flag {parts[2]!r}')
        extra_ksks.setdefault(alg, []).append((SignerKey(parts[1], 257, alg), sign))

    records, apex, default_ttl = parse_zone(args.zone)
    dnskey_ttl = default_ttl
    keys = []
    for alg in sorted(alg_keys):
        for key in alg_keys[alg]:
            if all(key is not existing for existing in keys):
                keys.append(key)
    for alg in sorted(extra_ksks):
        for key, _ in extra_ksks[alg]:
            if all(key.rdata != existing.rdata for existing in keys):
                keys.append(key)
    extra_zsks = {}
    for spec in args.extra_zsk:
        parts = spec.split(':')
        if len(parts) != 2:
            ap.error(f'bad --extra-zsk {spec!r}; expected ALG:PATH')
        try:
            alg = int(parts[0])
        except ValueError:
            ap.error(f'bad --extra-zsk algorithm {parts[0]!r}')
        if alg not in alg_keys:
            ap.error(f'--extra-zsk algorithm {alg} has no --alg-key')
        extra_zsks.setdefault(alg, []).append(SignerKey(parts[1], 256, alg))
    for alg in sorted(extra_zsks):
        for key in extra_zsks[alg]:
            if all(key.rdata != existing.rdata for existing in keys):
                keys.append(key)
    for key in keys:
        key.dnskey['owner'] = apex
        key.dnskey['ttl'] = dnskey_ttl
        records.append(dict(key.dnskey))

    soa_record = next(r for r in records if r['type'] == 'SOA')
    soa_serial = int(soa_record['rdata'][2])
    zonemd_hashes = []
    for zh in args.zonemd:
        halg = 1 if zh == 'sha384' else 2
        if halg not in [h for h, _ in zonemd_hashes]:
            zonemd_hashes.append((halg, 48 if halg == 1 else 64))
    for halg, dlen in zonemd_hashes:
        records.append({'owner': apex, 'ttl': dnskey_ttl, 'type': 'ZONEMD',
                        'rdata': [str(soa_serial), '1', str(halg), '00' * dlen]})

    ksk_signers = {}
    for alg in sorted(alg_keys):
        signers = [alg_keys[alg][0]]
        for key, sign in extra_ksks.get(alg, []):
            if sign and all(key.rdata != s.rdata for s in signers):
                signers.append(key)
        ksk_signers[alg] = signers
    if args.compact_denial:
        qname = abs_name(args.compact_denial, apex)
        if any(r['owner'].lower() == qname.lower() for r in records):
            raise ValueError(f'compact-denial QNAME {qname} already exists in the input zone')
        if args.nsec3:
            salt = bytes.fromhex(args.nsec3_salt_hex) if args.nsec3_salt_hex else b''
            salt_token = salt.hex() if salt else '-'
            h = nsec3_hash(qname, salt, args.nsec3_iterations)
            next_h = ((int.from_bytes(h, 'big') + 1) % (1 << 160)).to_bytes(20, 'big')
            owner = b32hex_encode(h) + '.' + apex
            records.append({'owner': owner, 'ttl': dnskey_ttl, 'type': 'NSEC3',
                            'rdata': ['1', '0', str(args.nsec3_iterations), salt_token,
                                      b32hex_encode(next_h), 'NXNAME']})
            records.append({'owner': apex, 'ttl': dnskey_ttl, 'type': 'NSEC3PARAM',
                            'rdata': ['1', '0', str(args.nsec3_iterations), salt_token]})
        else:
            records.append({'owner': qname, 'ttl': dnskey_ttl, 'type': 'NSEC',
                            'rdata': ['\\000.' + qname, 'RRSIG', 'NSEC', 'NXNAME']})
    elif args.nsec3:
        salt = bytes.fromhex(args.nsec3_salt_hex) if args.nsec3_salt_hex else b''
        nsec3s, nsec3param = build_nsec3(records, apex, dnskey_ttl,
                                         args.nsec3_iterations, salt)
        records.extend(nsec3s)
        records.append(nsec3param)
    else:
        records.extend(build_nsec(records, apex, dnskey_ttl))

    now = parse_time(args.now) if args.now else int(time.time())
    inc = parse_time(args.inception)
    if inc is None:
        inc = now - 3600
    exp = parse_time(args.expiration)
    if exp is None:
        exp = now + args.validity_days * 86400

    groups = {}
    for r in records:
        if r['type'] == 'RRSIG':
            continue
        groups.setdefault((r['owner'], r['type']), []).append(r)
    ordered_groups = sorted(groups.items(),
                            key=lambda kv: (canonical_owner_key(kv[0][0]), TYPE_BY_NAME[kv[0][1]]))

    pending = []
    zonemd_rrset = None
    for (owner, rtype), rrset in ordered_groups:
        rrset_sorted = sorted(rrset, key=rdata_wire)
        if rtype == 'ZONEMD':
            zonemd_rrset = rrset_sorted
            continue
        ttl = rrset_sorted[0]['ttl']
        is_apex_a = owner == apex and rtype == 'A'
        is_dnskey = rtype == 'DNSKEY'
        for alg in sorted(alg_keys):
            _, zsk = alg_keys[alg]
            keys_for_group = ksk_signers[alg] if is_dnskey else [zsk]
            for key in keys_for_group:
                group_inc, group_exp = inc, exp
                if fault_matches(faults, 'expired-a', alg) and is_apex_a:
                    group_exp, group_inc = now - 3600, now - 7200
                elif fault_matches(faults, 'future-a', alg) and is_apex_a:
                    group_inc, group_exp = now + 7 * 86400, now + args.validity_days * 86400
                elif fault_matches(faults, 'expired-dnskey', alg) and is_dnskey:
                    group_exp, group_inc = now - 3600, now - 7200
                elif fault_matches(faults, 'future-dnskey', alg) and is_dnskey:
                    group_inc, group_exp = now + 7 * 86400, now + args.validity_days * 86400
                rrsig = {
                    'owner': owner, 'ttl': ttl, 'type': 'RRSIG', 'covered': rtype,
                    'alg': alg, 'labels': name_labels(owner), 'ottl': ttl,
                    'exp': group_exp, 'inc': group_inc, 'tag': key.tag, 'signer': apex,
                }
                msg = signed_message(rrset_sorted, rrsig)
                pending.append({'key': key, 'rrsig': rrsig, 'msg': msg,
                                'rrset': rrset_sorted})

    filtered = []
    for item in pending:
        rr = item['rrsig']
        if fault_matches(faults, 'omit-a', rr['alg']) and rr['owner'] == apex and rr['covered'] == 'A':
            continue
        if fault_matches(faults, 'omit-dnskey', rr['alg']) and rr['covered'] == 'DNSKEY':
            continue
        if (fault_matches(faults, 'omit-www-a', rr['alg'])
                and rr['owner'] == 'www.' + apex and rr['covered'] == 'A'):
            continue
        filtered.append(item)
    pending = filtered

    by_key = {}
    for item in pending:
        key = item['key']
        by_key.setdefault(id(key), (key, []))[1].append(item)

    workdir = args.work_dir
    if workdir:
        os.makedirs(workdir, exist_ok=True)
    seed = bytes.fromhex(args.seed_hex) if args.seed_hex else None
    summary = []
    for key, items in sorted(by_key.values(), key=lambda kv: (kv[0].algorithm, kv[0].tag)):
        tag = key.tag
        if key.algorithm == 19:
            messages = [x['msg'] for x in items]
            sid = None
            randomizers = None
            if seed is not None:
                sid = hashlib.shake_128(seed + b'SID' + struct.pack('>H', tag)).digest(32)
                randomizers = [
                    hashlib.shake_128(seed + b'RND' + struct.pack('>HI', tag, i)).digest(16)
                    for i in range(len(messages))
                ]
            results, rungs, ladder_len = full_mtl_signatures(
                messages, key, workdir, sid=sid, randomizers=randomizers,
                deterministic=args.deterministic)
            for item, result in zip(items, results):
                item['rrsig']['sig'] = result['sig']
                item['result'] = result
            summary.append({'algorithm': 19, 'tag': tag, 'flags': key.flags,
                            'messages': len(items),
                            'sid': results[0]['sid'].hex(),
                            'rungs': [(l, r, h.hex()) for l, r, h in rungs],
                            'ladder_len': ladder_len,
                            'full_sig_len': len(results[0]['sig'])})
        else:
            for item in items:
                item['rrsig']['sig'] = key.sign(
                    item['msg'], workdir,
                    deterministic=args.deterministic if key.algorithm == 18 else False)
            summary.append({'algorithm': key.algorithm, 'tag': tag, 'flags': key.flags,
                            'messages': len(items),
                            'sid': '-', 'rungs': [], 'ladder_len': 0,
                            'full_sig_len': len(items[0]['rrsig']['sig'])})

    for item in pending:
        rr = item['rrsig']
        sig = rr['sig']
        if fault_matches(faults, 'bad-a', rr['alg']) and rr['owner'] == apex and rr['covered'] == 'A':
            rr['sig'] = sig[:-1] + bytes([sig[-1] ^ 1])
        if fault_matches(faults, 'bad-dnskey', rr['alg']) and rr['covered'] == 'DNSKEY':
            rr['sig'] = rr['sig'][:-1] + bytes([rr['sig'][-1] ^ 1])
        if (fault_matches(faults, 'bad-www-a', rr['alg'])
                and rr['owner'] == 'www.' + apex and rr['covered'] == 'A'):
            rr['sig'] = sig[:-1] + bytes([sig[-1] ^ 1])

    if zonemd_hashes:
        # RFC 8976 SIMPLE digest: canonical wire RRs, apex ZONEMD and its RRSIG
        # excluded, owner then numeric type then canonical RDATA order.
        digest_items = []
        seen_digest = set()
        for r in records:
            if r['type'] == 'ZONEMD':
                continue
            rd = rdata_wire(r)
            code = TYPE_BY_NAME[r['type']]
            dedupe = (r['owner'].lower(), code, rd)
            if dedupe in seen_digest:
                continue
            seen_digest.add(dedupe)
            key = (canonical_owner_key(r['owner']), code, rd)
            wire = (wire_name(r['owner']) + struct.pack('>HHIH', code, 1, r['ttl'], len(rd)) + rd)
            digest_items.append((key, wire))
        for item in pending:
            rr = item['rrsig']
            if rr['owner'] == apex and rr['covered'] == 'ZONEMD':
                continue
            rd = rrsig_rdata_wire(rr)
            code = TYPE_BY_NAME['RRSIG']
            dedupe = (rr['owner'].lower(), code, rd)
            if dedupe in seen_digest:
                continue
            seen_digest.add(dedupe)
            key = (canonical_owner_key(rr['owner']), code, rd)
            wire = (wire_name(rr['owner']) + struct.pack('>HHIH', code, 1, rr['ttl'], len(rd)) + rd)
            digest_items.append((key, wire))
        digest_items.sort(key=lambda x: x[0])
        payload = b''.join(w for _, w in digest_items)
        for r in records:
            if r['type'] != 'ZONEMD':
                continue
            halg = int(r['rdata'][2])
            digest = hashlib.sha384(payload).hexdigest() if halg == 1 else hashlib.sha512(payload).hexdigest()
            r['rdata'] = [str(soa_serial), '1', str(halg), digest]

        zonemd_pending = []
        for alg in sorted(alg_keys):
            _, zsk = alg_keys[alg]
            rrsig = {
                'owner': apex, 'ttl': zonemd_rrset[0]['ttl'], 'type': 'RRSIG',
                'covered': 'ZONEMD', 'alg': alg, 'labels': name_labels(apex),
                'ottl': zonemd_rrset[0]['ttl'], 'exp': exp, 'inc': inc,
                'tag': zsk.tag, 'signer': apex,
            }
            msg = signed_message(zonemd_rrset, rrsig)
            zonemd_pending.append({'key': zsk, 'rrsig': rrsig, 'msg': msg,
                                   'rrset': zonemd_rrset})
        for item in zonemd_pending:
            key = item['key']
            if key.algorithm == 19:
                # ZONEMD is signed in a second MTL node set (RFC 8976 updates
                # the digest after the first signing pass), so draft-05
                # requires a SID distinct from the main ZSK node set.
                sid = None
                randomizers = None
                if seed is not None:
                    sid = hashlib.shake_128(
                        seed + b'SID-ZONEMD' + struct.pack('>H', key.tag)).digest(32)
                    randomizers = [hashlib.shake_128(
                        seed + b'RND-ZONEMD' + struct.pack('>H', key.tag)).digest(16)]
                results, _, _ = full_mtl_signatures(
                    [item['msg']], key, workdir, sid=sid, randomizers=randomizers,
                    deterministic=args.deterministic)
                item['rrsig']['sig'] = results[0]['sig']
            else:
                item['rrsig']['sig'] = key.sign(
                    item['msg'], workdir,
                    deterministic=args.deterministic if key.algorithm == 18 else False)
        for s in summary:
            count = len([x for x in zonemd_pending if x['key'].algorithm == s['algorithm']
                         and x['key'].tag == s['tag']])
            if count:
                s['messages'] += count
                s['full_sig_len'] = len([x for x in zonemd_pending
                                         if x['key'].algorithm == s['algorithm']
                                         and x['key'].tag == s['tag']][0]['rrsig']['sig'])
        pending.extend(zonemd_pending)

    out_lines = []
    for r in records:
        out_lines.append(format_rr(r))
    for item in pending:
        r = item['rrsig']
        exp_s = datetime.datetime.fromtimestamp(r['exp'], datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
        inc_s = datetime.datetime.fromtimestamp(r['inc'], datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
        sig_b64 = base64.b64encode(r['sig']).decode('ascii')
        out_lines.append(
            f"{r['owner']}\t{r['ttl']}\tIN\tRRSIG\t{r['covered']} {r['alg']} {r['labels']} "
            f"{r['ottl']} {exp_s} {inc_s} {r['tag']} {r['signer']} {sig_b64}")
    out_text = '\n'.join(out_lines) + '\n'

    ds_lines = []
    for key in keys:
        if key.flags == 257:
            digest = hashlib.sha256(wire_name(apex) + key.rdata).hexdigest().upper()
            ds_lines.append(f"{apex}\tIN\tDS\t{key.tag} {key.algorithm} 2 {digest}")
    ds_text = '\n'.join(ds_lines) + '\n'

    if args.out:
        with open(args.out, 'w') as f:
            f.write(out_text)
    else:
        sys.stdout.write(out_text)
    if args.ds_out:
        with open(args.ds_out, 'w') as f:
            f.write(ds_text)
    if not args.quiet:
        for line in ds_lines:
            print(line, file=sys.stderr)
        for s in summary:
            print(f"alg {s['algorithm']} key tag {s['tag']} flags {s['flags']} "
                  f"messages {s['messages']} SID {s['sid']} rungs {len(s['rungs'])} "
                  f"ladder {s['ladder_len']} full_sig {s['full_sig_len']}", file=sys.stderr)


if __name__ == '__main__':
    main()
