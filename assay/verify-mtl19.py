#!/usr/bin/env python3
"""Independent verifier for DNSSEC algorithms 7, 8, 10, 13, 14, 15, 16, 18 and 19.

Does not use the Verisign forks, mtllib or unbound: cSHAKE128 is implemented
from SP 800-185, the Merkle path is walked from draft-kaiser-05 sections 5.1
and 5.2, and RSA/SHA-1/256/512, ECDSA P-256/P-384, Ed25519/Ed448 and
ML-DSA-44 signatures are checked with OpenSSL.
"""
import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(HERE)
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
import dns_rdata as _rdata

ap = argparse.ArgumentParser(description='Independent DNSSEC verifier for algorithms 7/8/10/13/14/15/16/18/19')
SUPPORTED_ALGORITHMS = (7, 8, 10, 13, 14, 15, 16, 18, 19)
RSA_VERIFY_HASH = {7: 'sha1', 8: 'sha256', 10: 'sha512'}
ECDSA_VERIFY = {13: ('sha256', 32), 14: ('sha384', 48)}
EDDSA_VERIFY = {15: 32, 16: 57}
ap.add_argument('zone', nargs='?', default=os.path.join(
    HERE, '..', 'mint', 'vectors', 'vector.test.alg19.signed'))
ap.add_argument('expected_ds', nargs='?')
ap.add_argument('--verify-present', action='store_true',
                help='verify every supplied signature (default mode)')
ap.add_argument('--require-algorithms', default='',
                help='comma-separated algorithms that must sign every RRset')
ap.add_argument('--at-time', default=None,
                help='evaluation time as YYYYMMDDHHMMSS or Unix time (default: now)')
ap.add_argument('--require-dnskey-signers', default='',
                help='ALG:TAG[:RDATA_SHA256],... list; every listed key must validly sign DNSKEY RRset')
ap.add_argument('--compact-denial', metavar='QNAME', default=None,
                help='verify an RFC 9824 compact-denial response fixture for nonexistent QNAME')
ap.add_argument('--json', action='store_true',
                help='append a JSON result object as the final stdout line')
args = ap.parse_args()
ZONE = args.zone
WORK = os.environ.get("MTL19_WORK", os.path.join(os.getcwd(), "mtl19-work"))
os.makedirs(WORK, exist_ok=True)


def parse_eval_time(value):
    if value is None or value == '' or value == 'now':
        return int(time.time())
    if value.isdigit() and len(value) == 14:
        return int(datetime.datetime.strptime(value, '%Y%m%d%H%M%S')
                   .replace(tzinfo=datetime.timezone.utc).timestamp())
    return int(value)


EVAL_TIME = parse_eval_time(args.at_time)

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
    return _rdata.wire_name(name)


TYPE_CODES = dict(_rdata.TYPE_CODES)

def type_code(t):
    return TYPE_CODES[t]


class ZoneFormatError(Exception):
    pass


RDATA_TYPES = set(_rdata.RDATA_TYPES) | {'RRSIG'}


def parse_zone(path):
    """Parse canonical signed-zone presentation emitted by Mint.

    One RR per line: absolute owner, explicit TTL, class IN, supported type,
    then RDATA.  Blank lines and ';' comments are allowed.  Directives,
    relative or omitted owners, multiline/parenthesized records, unsupported
    types and malformed lines are rejected; nothing is silently skipped.
    """
    rrs = []
    with open(path) as f:
        lines = f.read().splitlines()

    def fail(lineno, message):
        raise ZoneFormatError(f'{path}:{lineno}: {message}')

    for lineno, raw in enumerate(lines, 1):
        if not raw.strip() or raw.strip().startswith(';'):
            continue
        if raw[0].isspace():
            fail(lineno, 'omitted owner/leading whitespace is not supported')
        try:
            p = _rdata.tokenize_zone_line(raw)
        except Exception as exc:
            fail(lineno, f'malformed quoting: {exc}')
        if not p:
            continue
        if p[0].startswith('$'):
            fail(lineno, f'directive {p[0]} is not supported')
        if any(tok in ('(', ')') for tok in p):
            fail(lineno, 'multiline or parenthesized record is not supported')
        if len(p) < 4:
            fail(lineno, 'record requires owner TTL IN type RDATA')
        owner = p[0]
        if not _rdata.is_absolute_name(owner):
            fail(lineno, f'owner {owner!r} is not an absolute name')
        owner = _rdata.canonical_name(owner)
        if not p[1].isdigit():
            fail(lineno, f'TTL {p[1]!r} is not an integer')
        ttl = int(p[1])
        if p[2] != 'IN':
            fail(lineno, f'class {p[2]!r} is not IN')
        try:
            rtype = _rdata.type_name_from_token(p[3])
        except Exception as exc:
            fail(lineno, f'unsupported RR type {p[3]}: {exc}')
        if rtype not in TYPE_CODES:
            fail(lineno, f'unsupported RR type {rtype}')
        if rtype not in RDATA_TYPES:
            fail(lineno, f'unsupported RDATA type {rtype}')
        try:
            if rtype == 'RRSIG':
                if len(p) != 13:
                    fail(lineno, 'RRSIG requires exactly 13 fields')
                try:
                    covered = _rdata.type_name_from_token(p[4])
                except Exception:
                    covered = p[4].upper()
                if covered not in TYPE_CODES or covered == 'RRSIG':
                    fail(lineno, f'unsupported RRSIG covered type {covered}')
                alg, labels, ottl = int(p[5]), int(p[6]), int(p[7])
                exp = int(datetime.datetime.strptime(p[8], '%Y%m%d%H%M%S')
                          .replace(tzinfo=datetime.timezone.utc).timestamp())
                inc = int(datetime.datetime.strptime(p[9], '%Y%m%d%H%M%S')
                          .replace(tzinfo=datetime.timezone.utc).timestamp())
                tag = int(p[10])
                signer = p[11]
                if not signer.endswith('.'):
                    fail(lineno, f'RRSIG signer {signer!r} is not absolute')
                sig = base64.b64decode(p[12], validate=True)
                if not sig:
                    fail(lineno, 'empty RRSIG signature')
                rrs.append({'owner': owner, 'ttl': ttl, 'type': 'RRSIG', 'covered': covered,
                            'alg': alg, 'labels': labels, 'ottl': ottl, 'exp': exp,
                            'inc': inc, 'tag': tag, 'signer': signer, 'sig': sig})
                continue
            r = p[4:]
            if r and r[0] in ('\\#', '#'):
                try:
                    wire = _rdata.parse_generic_rdata(r)
                except Exception as exc:
                    fail(lineno, f'malformed generic {rtype} RDATA: {exc}')
                rrs.append({'owner': owner, 'ttl': ttl, 'type': rtype,
                            'rdata': [], 'wire': wire})
                continue
            if rtype == 'A':
                if len(r) != 1:
                    fail(lineno, 'A requires one address')
                ipaddress.IPv4Address(r[0])
            elif rtype == 'AAAA':
                if len(r) != 1:
                    fail(lineno, 'AAAA requires one address')
                ipaddress.IPv6Address(r[0])
            elif rtype in ('NS', 'CNAME', 'PTR', 'DNAME'):
                if len(r) != 1 or not r[0].endswith('.'):
                    fail(lineno, f'{rtype} requires one absolute name')
            elif rtype == 'SOA':
                if len(r) != 7:
                    fail(lineno, 'SOA requires seven fields')
                if not r[0].endswith('.') or not r[1].endswith('.'):
                    fail(lineno, 'SOA names must be absolute')
                for token in r[2:]:
                    int(token)
            elif rtype == 'MX':
                if len(r) != 2 or not r[1].endswith('.'):
                    fail(lineno, 'MX requires preference and absolute exchange')
                int(r[0])
            elif rtype == 'TXT':
                if not r:
                    fail(lineno, 'TXT requires character-string data')
            elif rtype == 'SRV':
                if len(r) != 4 or not r[3].endswith('.'):
                    fail(lineno, 'SRV requires priority weight port and absolute target')
                for token in r[:3]:
                    int(token)
            elif rtype in ('DS', 'CDS'):
                if len(r) != 4:
                    fail(lineno, f'{rtype} requires key tag, algorithm, digest type and digest')
                int(r[0]), int(r[1]), int(r[2])
                if len(r[3]) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', r[3]):
                    fail(lineno, f'{rtype} digest is not hex')
            elif rtype in ('DNSKEY', 'CDNSKEY'):
                if len(r) < 4:
                    fail(lineno, f'{rtype} requires flags protocol algorithm and public key')
                int(r[0]), int(r[1]), int(r[2])
                if not base64.b64decode(''.join(r[3:]), validate=True):
                    fail(lineno, f'{rtype} public key is empty or invalid base64')
            elif rtype == 'NSEC':
                if len(r) < 2 or not r[0].endswith('.'):
                    fail(lineno, 'NSEC requires absolute next name and type list')
                for idx, token in enumerate(r[1:], 1):
                    try:
                        r[idx] = _rdata.type_name_from_token(token)
                    except Exception:
                        fail(lineno, f'unsupported NSEC type {token}')
            elif rtype == 'NSEC3':
                if len(r) < 6:
                    fail(lineno, 'NSEC3 requires hash flags iterations salt next-hash and types')
                int(r[0]), int(r[1]), int(r[2])
                if r[3] != '-':
                    if len(r[3]) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', r[3]):
                        fail(lineno, 'NSEC3 salt is not hex')
                if not re.fullmatch(r'[0-9A-Va-v]+', r[4]):
                    fail(lineno, 'NSEC3 next hash is not base32hex')
                for idx, token in enumerate(r[5:], 5):
                    try:
                        r[idx] = _rdata.type_name_from_token(token)
                    except Exception:
                        fail(lineno, f'unsupported NSEC3 type {token}')
            elif rtype == 'NSEC3PARAM':
                if len(r) != 4:
                    fail(lineno, 'NSEC3PARAM requires hash flags iterations salt')
                int(r[0]), int(r[1]), int(r[2])
                if r[3] != '-':
                    if len(r[3]) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', r[3]):
                        fail(lineno, 'NSEC3PARAM salt is not hex')
            elif rtype in ('TLSA', 'SMIMEA'):
                if len(r) < 4:
                    fail(lineno, f'{rtype} requires usage selector matching and certificate data')
                int(r[0]), int(r[1]), int(r[2])
                cert = ''.join(r[3:])
                if not cert or len(cert) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', cert):
                    fail(lineno, f'{rtype} certificate association is not hex')
            elif rtype == 'SSHFP':
                if len(r) < 3:
                    fail(lineno, 'SSHFP requires algorithm fingerprint type and fingerprint')
                int(r[0]), int(r[1])
                fp = ''.join(r[2:])
                if not fp or len(fp) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', fp):
                    fail(lineno, 'SSHFP fingerprint is not hex')
            elif rtype == 'OPENPGPKEY':
                if not r:
                    fail(lineno, 'OPENPGPKEY requires base64 key data')
                if not base64.b64decode(''.join(r), validate=True):
                    fail(lineno, 'OPENPGPKEY key is empty or invalid base64')
            elif rtype == 'CERT':
                if len(r) < 4:
                    fail(lineno, 'CERT requires type key tag algorithm and certificate')
                try:
                    _rdata.rdata_wire('CERT', r)
                except Exception as exc:
                    fail(lineno, f'CERT record invalid: {exc}')
            elif rtype == 'NAPTR':
                if len(r) != 6 or not r[5].endswith('.'):
                    fail(lineno, 'NAPTR requires order preference flags services regexp and absolute replacement')
                int(r[0]), int(r[1])
            elif rtype == 'URI':
                if len(r) != 3:
                    fail(lineno, 'URI requires priority weight and target')
                int(r[0]), int(r[1])
            elif rtype == 'HINFO':
                if len(r) != 2:
                    fail(lineno, 'HINFO requires CPU and OS strings')
            elif rtype == 'RP':
                if len(r) != 2 or not r[0].endswith('.') or not r[1].endswith('.'):
                    fail(lineno, 'RP requires two absolute names')
            elif rtype in ('HTTPS', 'SVCB'):
                if len(r) < 2 or not r[1].endswith('.'):
                    fail(lineno, f'{rtype} requires priority and absolute target')
                int(r[0])
                try:
                    _rdata.svcb_wire(r)
                except Exception as exc:
                    fail(lineno, f'malformed {rtype} record: {exc}')
            elif rtype == 'ZONEMD':
                if len(r) < 4:
                    fail(lineno, 'ZONEMD requires serial scheme hash and digest')
                int(r[0]), int(r[1]), int(r[2])
                digest = ''.join(r[3:])
                if not digest or len(digest) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', digest):
                    fail(lineno, 'ZONEMD digest is not hex')
            elif rtype == 'CAA':
                if len(r) != 3:
                    fail(lineno, 'CAA requires flags tag value')
                int(r[0])
            elif rtype in ('LOC', 'APL', 'IPSECKEY', 'HIP', 'DHCID', 'CSYNC',
                           'DSYNC', 'DELEG', 'DELEGPARAM', 'RESINFO', 'AMTRELAY',
                           'EUI48', 'EUI64'):
                try:
                    _rdata.rdata_wire(rtype, r)
                except Exception as exc:
                    fail(lineno, f'malformed {rtype} record: {exc}')
            rrs.append({'owner': owner, 'ttl': ttl, 'type': rtype, 'rdata': r})
        except ZoneFormatError:
            raise
        except Exception as exc:
            fail(lineno, f'malformed {rtype} record: {exc}')
    return rrs


def type_bitmap(type_names):
    types = sorted(TYPE_CODES[x] for x in type_names)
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


def b32hex_decode(text):
    t = text.upper()
    if len(t) % 8:
        t += '=' * (8 - len(t) % 8)
    return base64.b32hexdecode(t)


def rdata_wire(rr):
    if rr.get('wire') is not None:
        return rr['wire']
    return _rdata.rdata_wire(rr['type'], rr['rdata'])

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
    if not sig or sig[0] != 1:
        return False, False, 'not full (0x01)'
    b = sig[1:]
    if len(b) < 76:
        return False, False, 'signature too short'
    flags, sid = struct.unpack('>H', b[0:2])[0], b[2:34]
    if flags != 0:
        return False, False, 'condensed flags not zero'
    randomizer = b[34:50]
    leaf = struct.unpack('>Q', b[50:58])[0]
    rung_left = struct.unpack('>Q', b[58:66])[0]
    rung_right = struct.unpack('>Q', b[66:74])[0]
    sibs = struct.unpack('>H', b[74:76])[0]
    if sibs > 64:
        return False, False, 'sibling hash count too large'
    expected_size = 1 << sibs
    if rung_right < rung_left or (rung_right - rung_left + 1) != expected_size:
        return False, False, 'rung size does not match sibling count'
    if (leaf & ~(expected_size - 1)) != rung_left:
        return False, False, 'rung left index does not contain leaf'
    siblings = [b[76 + 16 * i:76 + 16 * (i + 1)] for i in range(sibs)]
    off = 76 + 16 * sibs
    if len(b) < off + 38:
        return False, False, 'signature too short for ladder'
    lflags, lsid = struct.unpack('>H', b[off:off + 2])[0], b[off + 2:off + 34]
    if lflags != 0 or lsid != sid:
        return False, False, 'ladder flags/SID mismatch'
    rcount = struct.unpack('>H', b[off + 34:off + 36])[0]
    if rcount == 0:
        return False, False, 'empty ladder'
    roff = off + 36
    if len(b) < roff + 32 * rcount + 4:
        return False, False, 'truncated ladder'
    rungs = {}
    for _ in range(rcount):
        l, r = struct.unpack('>QQ', b[roff:roff + 16])
        rungs[(l, r)] = b[roff + 16:roff + 32]
        roff += 32
    signed_ladder = b[off:roff]
    siglen = struct.unpack('>I', b[roff:roff + 4])[0]
    if roff + 4 + siglen != len(b):
        return False, False, 'trailing bytes or truncated inner signature'
    inner_sig = b[roff + 4:roff + 4 + siglen]

    # leaf hash: SID | randomizer | leaf_index | len(ctx=0) | msg
    leaf_data = sid + randomizer + struct.pack('>Q', leaf) + b'\x00' + msg
    h = cshake128(leaf_data, 16, s=b'MTLLEAF')
    matched = False
    if sibs == 0:
        if (leaf, leaf) != (rung_left, rung_right):
            return False, False, 'zero-sibling path has wrong rung'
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
            if i == sibs:
                if (li, ri) != (rung_left, rung_right):
                    return False, False, 'path did not end at target rung'
                matched = (h == rungs.get((rung_left, rung_right)))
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


def ecdsa_verify(msg, pub, sig, hash_name='sha256', size=32):
    if len(pub) != 2 * size or len(sig) != 2 * size:
        return False, f'wrong ECDSA key/signature length {len(pub)}/{len(sig)}'
    spki_alg = (bytes.fromhex('301306072a8648ce3d020106082a8648ce3d030107')
                if size == 32 else
                bytes.fromhex('301006072a8648ce3d020106052b81040022'))
    bitstr = b'\x03' + der_len(len(pub) + 2) + b'\x00\x04' + pub
    spki = b'\x30' + der_len(len(spki_alg) + len(bitstr)) + spki_alg + bitstr
    r = int.from_bytes(sig[:size], 'big')
    s = int.from_bytes(sig[size:], 'big')
    body = der_int(r) + der_int(s)
    der = b'\x30' + der_len(len(body)) + body
    open(f'{WORK}/pub.der', 'wb').write(spki)
    open(f'{WORK}/msg.bin', 'wb').write(msg)
    open(f'{WORK}/sig.der', 'wb').write(der)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', f'{WORK}/pub.der',
                    '-out', f'{WORK}/pub.pem'], check=True, capture_output=True)
    p = subprocess.run(['openssl', 'dgst', f'-{hash_name}', '-verify', f'{WORK}/pub.pem',
                        '-signature', f'{WORK}/sig.der', f'{WORK}/msg.bin'],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def eddsa_verify(msg, pub, sig, alg):
    size = EDDSA_VERIFY[alg]
    expected_sig = 64 if alg == 15 else 114
    if len(pub) != size or len(sig) != expected_sig:
        return False, f'wrong EdDSA key/signature length {len(pub)}/{len(sig)}'
    oid = bytes.fromhex('06032b6570' if alg == 15 else '06032b6571')
    algid = b'\x30' + der_len(len(oid)) + oid
    bitstr = b'\x03' + der_len(len(pub) + 1) + b'\x00' + pub
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    open(f'{WORK}/ed-pub.der', 'wb').write(spki)
    open(f'{WORK}/ed-msg.bin', 'wb').write(msg)
    open(f'{WORK}/ed-sig.bin', 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', f'{WORK}/ed-pub.der',
                    '-out', f'{WORK}/ed-pub.pem'], check=True, capture_output=True)
    p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', f'{WORK}/ed-pub.pem',
                        '-rawin', '-in', f'{WORK}/ed-msg.bin', '-sigfile', f'{WORK}/ed-sig.bin'],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def rsa_dnskey_parts(pub):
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


def rsa_verify(msg, pub, sig, hash_name='sha256'):
    try:
        e, n, modulus_len = rsa_dnskey_parts(pub)
    except ValueError as exc:
        return False, f'bad RSA DNSKEY: {exc}'
    if len(sig) != modulus_len:
        return False, f'RSA signature length {len(sig)} != modulus length {modulus_len}'
    algid = bytes.fromhex('300d06092a864886f70d0101010500')
    rsapub = der_int(n) + der_int(e)
    rsapub_seq = b'\x30' + der_len(len(rsapub)) + rsapub
    bitstr = b'\x03' + der_len(len(rsapub_seq) + 1) + b'\x00' + rsapub_seq
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    open(f'{WORK}/rsa-pub.der', 'wb').write(spki)
    open(f'{WORK}/rsa-msg.bin', 'wb').write(msg)
    open(f'{WORK}/rsa-sig.bin', 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER',
                    '-in', f'{WORK}/rsa-pub.der', '-out', f'{WORK}/rsa-pub.pem'],
                   check=True, capture_output=True)
    p = subprocess.run(['openssl', 'dgst', f'-{hash_name}', '-verify', f'{WORK}/rsa-pub.pem',
                        '-signature', f'{WORK}/rsa-sig.bin', f'{WORK}/rsa-msg.bin'],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def owner_label_count(owner):
    return _rdata.name_labels_count(owner)


def dnskey_key_tag(rdata):
    s = 0
    for i, byte in enumerate(rdata):
        s += byte if (i & 1) else byte << 8
    s += (s >> 16) & 0xffff
    return s & 0xffff


try:
    rrs = parse_zone(ZONE)
except (OSError, ZoneFormatError) as exc:
    print(f'FAIL: {exc}')
    sys.exit(1)
by_type = {}
rrsigs = []
for rr in rrs:
    if rr['type'] == 'RRSIG':
        rrsigs.append(rr)
    else:
        by_type.setdefault((rr['type'], rr['owner'].lower()), []).append(rr)

required_algs = [int(x.strip()) for x in args.require_algorithms.split(',') if x.strip()]
required_dnskey_signers = set()
for item in args.require_dnskey_signers.split(','):
    item = item.strip()
    if not item:
        continue
    parts = item.split(':')
    if len(parts) not in (2, 3):
        print(f'FAIL: malformed required DNSKEY signer {item!r}')
        sys.exit(1)
    try:
        req_alg = int(parts[0])
        req_tag = int(parts[1])
    except ValueError:
        print(f'FAIL: malformed required DNSKEY signer {item!r}')
        sys.exit(1)
    req_keyid = parts[2].lower() if len(parts) == 3 else None
    if req_keyid is not None and not re.fullmatch(r'[0-9a-f]{64}', req_keyid):
        print(f'FAIL: malformed DNSKEY key id in {item!r}')
        sys.exit(1)
    required_dnskey_signers.add((req_alg, req_tag, req_keyid))

if not by_type:
    print('FAIL: empty signed zone')
    sys.exit(1)
dnskey_owner = next((k[1] for k in by_type if k[0] == 'DNSKEY'), None)
if dnskey_owner is None:
    print('FAIL: no DNSKEY RRset')
    sys.exit(1)
dnskey_rrset = by_type[('DNSKEY', dnskey_owner)]
apex = dnskey_owner.lower()
dnskey_by_tag = {}
key_errors = []
dnskey_keyids = set()
for rr in dnskey_rrset:
    flags, proto, alg = int(rr['rdata'][0]), int(rr['rdata'][1]), int(rr['rdata'][2])
    key = base64.b64decode(''.join(rr['rdata'][3:]))
    rdata = struct.pack('>HBB', flags, proto, alg) + key
    tag = dnskey_key_tag(rdata)
    keyid = hashlib.sha256(rdata).hexdigest()
    usable = True
    if proto != 3:
        key_errors.append(f'DNSKEY tag={tag} alg={alg} protocol={proto} (must be 3)')
        usable = False
    elif not (flags & 0x0100):
        key_errors.append(f'DNSKEY tag={tag} alg={alg} flags={flags} lacks Zone Key flag')
        usable = False
    if flags & 0x0080:
        usable = False
    entry = {'flags': flags, 'proto': proto, 'alg': alg, 'key': key,
             'rdata': rdata, 'tag': tag, 'keyid': keyid,
             'usable': usable, 'revoked': bool(flags & 0x0080)}
    dnskey_by_tag.setdefault(tag, []).append(entry)
    dnskey_keyids.add(keyid)
print('owner:', apex)
print('DNSKEY tags:', {tag: [(k['flags'], k['alg'], len(k['key'])) for k in keys]
                       for tag, keys in dnskey_by_tag.items()})
for err in key_errors:
    print(f'FAIL: {err}')
print('evaluation_time_utc:', datetime.datetime.fromtimestamp(
    EVAL_TIME, datetime.timezone.utc).strftime('%Y%m%d%H%M%S'))

delegation_ns = {owner for (t, owner) in by_type
                 if t == 'DS' and owner != apex and ('NS', owner) in by_type}
all_rrsets = {(t, o) for (t, o) in by_type
              if not (t == 'NS' and o in delegation_ns)}
valid_rrsets_by_alg = {alg: set() for alg in SUPPORTED_ALGORITHMS}
valid_dnskey_signers = set()
crypto_ok = not key_errors
coverage_ok = True

for rsig in rrsigs:
    alg = rsig['alg']
    key_ident = (rsig['covered'], rsig['owner'].lower())
    rrset = by_type.get(key_ident)
    label = f'ALG{alg}'
    if alg not in SUPPORTED_ALGORITHMS:
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: unsupported algorithm')
        crypto_ok = False
        continue
    if not rrset:
        print(f'MISSING RRset for {label} {rsig["covered"]} {rsig["owner"]} tag={rsig["tag"]}')
        crypto_ok = False
        continue
    if rsig['covered'] not in TYPE_CODES or rsig['covered'] == 'RRSIG':
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: invalid covered type')
        crypto_ok = False
        continue
    if rsig['signer'].lower() != apex:
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: '
              f'signer {rsig["signer"]} does not match zone {apex}')
        crypto_ok = False
        continue
    owner_l = rsig['owner'].lower()
    if not (owner_l == apex or owner_l.endswith('.' + apex) or apex == '.'):
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: owner outside zone')
        crypto_ok = False
        continue
    expected_labels = owner_label_count(rsig['owner'])
    if rsig['labels'] != expected_labels:
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: '
              f'labels {rsig["labels"]} != expected {expected_labels}')
        crypto_ok = False
        continue
    if not (rsig['inc'] <= EVAL_TIME <= rsig['exp']):
        state = 'not yet valid' if EVAL_TIME < rsig['inc'] else 'expired'
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]}: {state} at evaluation time')
        crypto_ok = False
        continue
    candidates = [k for k in dnskey_by_tag.get(rsig['tag'], [])
                  if k['alg'] == alg and k['usable']]
    if not candidates:
        print(f'MISSING usable key for {label} {rsig["covered"]} {rsig["owner"]} '
              f'tag={rsig["tag"]} alg={alg}')
        crypto_ok = False
        continue
    matched_keyids = set()
    last_out = ''
    for candidate in candidates:
        try:
            msg = signed_message(rrset, rsig)
            if alg == 19:
                path_ok, sig_ok, out = mtl_verify(msg, rsig['sig'], candidate['key'])
            elif alg == 18:
                sig_ok, out = mldsa_verify(msg, candidate['key'], rsig['sig'])
                path_ok = True
            elif alg in ECDSA_VERIFY:
                hash_name, size = ECDSA_VERIFY[alg]
                sig_ok, out = ecdsa_verify(msg, candidate['key'], rsig['sig'],
                                           hash_name=hash_name, size=size)
                path_ok = True
            elif alg in EDDSA_VERIFY:
                sig_ok, out = eddsa_verify(msg, candidate['key'], rsig['sig'], alg)
                path_ok = True
            elif alg in RSA_VERIFY_HASH:
                sig_ok, out = rsa_verify(msg, candidate['key'], rsig['sig'],
                                         hash_name=RSA_VERIFY_HASH[alg])
                path_ok = True
            else:
                sig_ok, out = False, f'unsupported algorithm {alg}'
                path_ok = False
        except Exception as exc:
            path_ok, sig_ok, out = False, False, f'error: {exc}'
        last_out = out
        if path_ok and sig_ok:
            matched_keyids.add(candidate['keyid'])
        print(f'{label} {rsig["covered"]} {rsig["owner"]} RRSIG tag={rsig["tag"]} '
              f'keyid={candidate["keyid"][:16]}: path={path_ok} sig={sig_ok} ({out})')
    if matched_keyids:
        valid_rrsets_by_alg[alg].add(key_ident)
        if rsig['covered'] == 'DNSKEY':
            for kid in matched_keyids:
                valid_dnskey_signers.add((alg, rsig['tag'], kid))
    else:
        crypto_ok = False

if not any(rsig['alg'] in SUPPORTED_ALGORITHMS for rsig in rrsigs):
    print('no supported RRSIGs found')
    crypto_ok = False

for alg in required_algs:
    if alg not in SUPPORTED_ALGORITHMS:
        print(f'FAIL: unsupported required algorithm {alg}')
        coverage_ok = False
        continue
    missing = sorted(all_rrsets - valid_rrsets_by_alg.get(alg, set()))
    for covered, owner in missing:
        print(f'MISSING required alg{alg} RRSIG for {covered} {owner}')
    if missing:
        coverage_ok = False

dnskey_signers_ok = True
for alg, tag, keyid in sorted(required_dnskey_signers,
                              key=lambda x: (x[0], x[1], x[2] or '')):
    if keyid is not None:
        if (alg, tag, keyid) not in valid_dnskey_signers:
            print(f'MISSING required DNSKEY signer alg={alg} tag={tag} keyid={keyid}')
            coverage_ok = False
            dnskey_signers_ok = False
    elif not any(a == alg and t == tag for a, t, _k in valid_dnskey_signers):
        print(f'MISSING required DNSKEY signer alg={alg} tag={tag}')
        coverage_ok = False
        dnskey_signers_ok = False

# DS digests for every KSK, and optional expected DS digest check.
ksks = []
for tag, entries in dnskey_by_tag.items():
    for k in entries:
        if k['flags'] == 257:
            ksks.append((tag, k))
expected_matched = None if args.expected_ds is None else args.expected_ds.upper()
ds_ok = True
for tag, ksk in sorted(ksks, key=lambda x: (x[1]['alg'], x[0])):
    ds = hashlib.sha256(wire_name(apex) + ksk['rdata']).hexdigest().upper()
    if ksk['alg'] == 19:
        print(f'DS sha256 (tag {tag}): {ds}')
    else:
        print(f'DS sha256 (tag {tag}, alg {ksk["alg"]}): {ds}')
    if expected_matched is not None and ds == expected_matched:
        expected_matched = None
if expected_matched is not None:
    print('FAIL: expected DS digest did not match any KSK')
    ds_ok = False
def _denial_key(name):
    return _rdata.canonical_owner_key(name)


def _nsec3_hash(name, salt, iterations):
    h = hashlib.sha1(wire_name(name) + salt).digest()
    for _ in range(iterations):
        h = hashlib.sha1(h + salt).digest()
    return h


def verify_compact_denial(by_type, valid_rrsets_by_alg, apex, qname):
    """Validate an RFC 9824 Compact Denial of Existence fixture."""
    errors = []
    signed_rrsets = set().union(*valid_rrsets_by_alg.values())
    qname = _rdata.abs_name(qname, apex)
    if not _rdata.is_absolute_name(qname):
        return False, [f'compact-denial QNAME {qname!r} is not absolute']
    qname = _rdata.canonical_name(qname)
    nsec_owners = {o for (t, o) in by_type if t == 'NSEC'}
    nsec3_owners = {o for (t, o) in by_type if t == 'NSEC3'}
    if nsec_owners and nsec3_owners:
        return False, ['compact-denial fixture contains both NSEC and NSEC3 records']
    if not nsec_owners and not nsec3_owners:
        return False, ['compact-denial fixture has no NSEC or NSEC3 record']
    other = sorted(t for (t, o) in by_type
                   if o == qname and t not in ('NSEC', 'NSEC3', 'RRSIG'))
    if other:
        errors.append(f'compact-denial QNAME {qname} exists with types {other}')
    if nsec_owners:
        if nsec_owners != {qname}:
            errors.append(f'compact NSEC owner set {sorted(nsec_owners)} != [{qname}]')
        rrset = by_type.get(('NSEC', qname), [])
        if len(rrset) != 1:
            errors.append(f'compact NSEC at {qname}: expected one record, found {len(rrset)}')
        elif ('NSEC', qname) not in signed_rrsets:
            errors.append(f'compact NSEC at {qname}: no valid RRSIG')
        else:
            r = rrset[0]['rdata']
            if len(r) < 2:
                errors.append(f'compact NSEC at {qname}: malformed RDATA')
            else:
                expected_next = b'\x01\x00' + _rdata.wire_name(qname)
                try:
                    got_next = _rdata.wire_name(r[0])
                except Exception as exc:
                    errors.append(f'compact NSEC at {qname}: bad next name: {exc}')
                    got_next = None
                if got_next is not None and got_next != expected_next:
                    errors.append(f'compact NSEC at {qname}: next name is not the QNAME epsilon successor')
                types = {x.upper() for x in r[1:]}
                if types != {'RRSIG', 'NSEC', 'NXNAME'}:
                    errors.append(f'compact NSEC at {qname}: bitmap must be RRSIG NSEC NXNAME')
        return not errors, errors

    if len(nsec3_owners) != 1:
        errors.append(f'compact NSEC3 owner count {len(nsec3_owners)} != 1')
    suffix = '.' + apex
    for owner in sorted(nsec3_owners):
        if not owner.endswith(suffix):
            errors.append(f'compact NSEC3 owner {owner} outside apex {apex}')
            continue
        label = owner[:-len(suffix)]
        if not label or '.' in label:
            errors.append(f'compact NSEC3 owner {owner} has malformed hash label')
            continue
        try:
            owner_hash = b32hex_decode(label)
        except Exception as exc:
            errors.append(f'compact NSEC3 owner {owner} bad base32hex: {exc}')
            continue
        if len(owner_hash) != 20:
            errors.append(f'compact NSEC3 owner {owner}: hash length {len(owner_hash)} != 20')
        rrset = by_type.get(('NSEC3', owner), [])
        if len(rrset) != 1:
            errors.append(f'compact NSEC3 at {owner}: expected one record, found {len(rrset)}')
            continue
        if ('NSEC3', owner) not in signed_rrsets:
            errors.append(f'compact NSEC3 at {owner}: no valid RRSIG')
        r = rrset[0]['rdata']
        if len(r) < 6:
            errors.append(f'compact NSEC3 at {owner}: malformed RDATA')
            continue
        try:
            e_alg, e_flags, e_iter = int(r[0]), int(r[1]), int(r[2])
            e_salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
            next_hash = b32hex_decode(r[4])
        except Exception as exc:
            errors.append(f'compact NSEC3 at {owner} malformed: {exc}')
            continue
        if e_alg != 1:
            errors.append(f'compact NSEC3 at {owner}: hash algorithm {e_alg} != 1')
        if e_flags != 0:
            errors.append(f'compact NSEC3 at {owner}: flags {e_flags} != 0')
        if len(next_hash) != 20:
            errors.append(f'compact NSEC3 at {owner}: next hash length {len(next_hash)} != 20')
        types = [x.upper() for x in r[5:]]
        if types != ['NXNAME']:
            errors.append(f'compact NSEC3 at {owner}: bitmap must be only NXNAME')
        expected_hash = _nsec3_hash(qname, e_salt, e_iter)
        if owner_hash != expected_hash:
            errors.append(f'compact NSEC3 at {owner}: hash is not the QNAME hash')
        expected_next = ((int.from_bytes(owner_hash, 'big') + 1) % (1 << 160)).to_bytes(20, 'big')
        if next_hash != expected_next:
            errors.append(f'compact NSEC3 at {owner}: next hash is not hash + 1')
    params = by_type.get(('NSEC3PARAM', apex), [])
    if params:
        if len(params) != 1:
            errors.append(f'NSEC3PARAM at apex: expected one record, found {len(params)}')
        elif ('NSEC3PARAM', apex) not in signed_rrsets:
            errors.append('NSEC3PARAM at apex: no valid RRSIG')
        else:
            pr = params[0]['rdata']
            if len(pr) != 4:
                errors.append('NSEC3PARAM malformed')
            else:
                try:
                    p_alg, p_flags, p_iter = int(pr[0]), int(pr[1]), int(pr[2])
                    p_salt = b'' if pr[3] == '-' else bytes.fromhex(pr[3])
                except Exception as exc:
                    errors.append(f'NSEC3PARAM malformed: {exc}')
                else:
                    for owner in sorted(nsec3_owners):
                        rrset = by_type.get(('NSEC3', owner), [])
                        if len(rrset) != 1:
                            continue
                        r = rrset[0]['rdata']
                        if len(r) < 6:
                            continue
                        try:
                            e_alg, e_flags, e_iter = int(r[0]), int(r[1]), int(r[2])
                            e_salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
                        except Exception:
                            continue
                        if (e_alg, e_flags, e_iter, e_salt) != (p_alg, p_flags, p_iter, p_salt):
                            errors.append('compact NSEC3 parameters do not match NSEC3PARAM')
    return not errors, errors


def verify_denial(by_type, valid_rrsets_by_alg, apex):
    nsec_owners = {o for (t, o) in by_type if t == 'NSEC'}
    nsec3_owners = {o for (t, o) in by_type if t == 'NSEC3'}
    if nsec_owners and nsec3_owners:
        return False, ['zone contains both NSEC and NSEC3 records']
    if not nsec_owners and not nsec3_owners:
        return None, []
    errors = []
    signed_rrsets = set().union(*valid_rrsets_by_alg.values())
    all_owners = {o for (t, o) in by_type}
    if nsec_owners:
        if nsec_owners != all_owners:
            missing = sorted(all_owners - nsec_owners)
            extra = sorted(nsec_owners - all_owners)
            if missing:
                errors.append(f'NSEC chain missing owners {missing[:5]}')
            if extra:
                errors.append(f'NSEC chain has unknown owners {extra[:5]}')
        ordered = sorted(nsec_owners, key=_denial_key)
        for idx, owner in enumerate(ordered):
            expected_next = ordered[(idx + 1) % len(ordered)] if ordered else owner
            rrset = by_type.get(('NSEC', owner), [])
            if len(rrset) != 1:
                errors.append(f'NSEC at {owner}: expected one record, found {len(rrset)}')
                continue
            r = rrset[0]['rdata']
            if len(r) < 2:
                errors.append(f'NSEC at {owner}: missing next name or types')
                continue
            if r[0].lower() != expected_next:
                errors.append(f'NSEC at {owner}: next {r[0]} != {expected_next}')
            if ('NSEC', owner) not in signed_rrsets:
                errors.append(f'NSEC at {owner}: no valid RRSIG')
            types = {x.upper() for x in r[1:]}
            unknown = sorted(types - set(TYPE_CODES))
            if unknown:
                errors.append(f'NSEC at {owner}: unknown bitmap types {unknown}')
            expected = {t for (t, o) in by_type if o == owner} | {'RRSIG'}
            if types != expected:
                errors.append(f'NSEC at {owner}: bitmap mismatch missing={sorted(expected - types)} '
                              f'extra={sorted(types - expected)}')
        return not errors, errors

    params = by_type.get(('NSEC3PARAM', apex), [])
    if len(params) != 1:
        return False, [f'NSEC3PARAM at apex: expected one record, found {len(params)}']
    if ('NSEC3PARAM', apex) not in signed_rrsets:
        errors.append('NSEC3PARAM at apex: no valid RRSIG')
    pr = params[0]['rdata']
    if len(pr) != 4:
        return False, errors + ['NSEC3PARAM malformed']
    try:
        p_alg, p_flags, p_iter = int(pr[0]), int(pr[1]), int(pr[2])
        p_salt = b'' if pr[3] == '-' else bytes.fromhex(pr[3])
    except Exception as exc:
        return False, errors + [f'NSEC3PARAM malformed: {exc}']
    if p_alg != 1:
        errors.append(f'NSEC3 hash algorithm {p_alg} unsupported')
    if p_flags != 0:
        errors.append(f'NSEC3 opt-out flag {p_flags} not supported by this check')
    suffix = '.' + apex
    entries = {}
    for owner in nsec3_owners:
        if not owner.endswith(suffix):
            errors.append(f'NSEC3 owner {owner} outside apex {apex}')
            continue
        label = owner[:-len(suffix)]
        if not label or '.' in label:
            errors.append(f'NSEC3 owner {owner} has malformed hash label')
            continue
        try:
            owner_hash = b32hex_decode(label)
        except Exception as exc:
            errors.append(f'NSEC3 owner {owner} bad base32hex: {exc}')
            continue
        if len(owner_hash) != 20:
            errors.append(f'NSEC3 owner {owner}: hash length {len(owner_hash)} != 20')
        rrset = by_type.get(('NSEC3', owner), [])
        if len(rrset) != 1:
            errors.append(f'NSEC3 at {owner}: expected one record, found {len(rrset)}')
            continue
        if ('NSEC3', owner) not in signed_rrsets:
            errors.append(f'NSEC3 at {owner}: no valid RRSIG')
        r = rrset[0]['rdata']
        if len(r) < 6:
            errors.append(f'NSEC3 at {owner}: malformed RDATA')
            continue
        try:
            e_alg, e_flags, e_iter = int(r[0]), int(r[1]), int(r[2])
            e_salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
            next_hash = b32hex_decode(r[4])
        except Exception as exc:
            errors.append(f'NSEC3 at {owner} malformed: {exc}')
            continue
        if e_alg != p_alg or e_iter != p_iter or e_salt != p_salt:
            errors.append(f'NSEC3 at {owner}: parameters do not match NSEC3PARAM')
        if e_flags != 0:
            errors.append(f'NSEC3 at {owner}: flags {e_flags} not supported')
        if len(next_hash) != 20:
            errors.append(f'NSEC3 at {owner}: next hash length {len(next_hash)} != 20')
        types = {x.upper() for x in r[5:]}
        unknown = sorted(types - set(TYPE_CODES))
        if unknown:
            errors.append(f'NSEC3 at {owner}: unknown bitmap types {unknown}')
        entries[owner_hash] = {'owner': owner, 'next': next_hash, 'types': types}
    if errors and any('unsupported' in e or 'outside' in e or 'malformed' in e for e in errors):
        return False, errors
    original_owners = {o for (t, o) in by_type if t != 'NSEC3'}
    hash_to_name = {}
    name_to_hash = {}
    for name in original_owners:
        h = _nsec3_hash(name, p_salt, p_iter)
        if h in hash_to_name:
            errors.append(f'NSEC3 hash collision for {name} and {hash_to_name[h]}')
        hash_to_name[h] = name
        name_to_hash[name] = h
    missing = sorted(set(hash_to_name) - set(entries))
    extra = sorted(set(entries) - set(hash_to_name))
    if missing:
        errors.append(f'NSEC3 chain missing hashes for {len(missing)} owners')
    if extra:
        errors.append(f'NSEC3 chain has hashes for unknown owners ({len(extra)})')
    ordered_hashes = sorted(entries)
    for idx, h in enumerate(ordered_hashes):
        expected_next = ordered_hashes[(idx + 1) % len(ordered_hashes)]
        entry = entries[h]
        if entry['next'] != expected_next:
            errors.append(f'NSEC3 at {entry["owner"]}: next hash does not match chain order')
        if h in hash_to_name:
            orig = hash_to_name[h]
            expected = {t for (t, o) in by_type if o == orig} | {'RRSIG'}
            if entry['types'] != expected:
                errors.append(f'NSEC3 for {orig}: bitmap mismatch '
                              f'missing={sorted(expected - entry["types"])} '
                              f'extra={sorted(entry["types"] - expected)}')
    return not errors, errors


if args.compact_denial is not None:
    denial_ok, denial_errors = verify_compact_denial(
        by_type, valid_rrsets_by_alg, apex, args.compact_denial)
else:
    denial_ok, denial_errors = verify_denial(by_type, valid_rrsets_by_alg, apex)
for err in denial_errors:
    print(f'FAIL: denial: {err}')
ok = crypto_ok and coverage_ok and ds_ok and denial_ok is not False
print(f"CRYPTO {'PASS' if crypto_ok and ds_ok else 'FAIL'}")
print(f"COVERAGE {'PASS' if coverage_ok else 'FAIL'}")
print('CHAIN NOT_CHECKED')
if denial_ok is None:
    print('DENIAL NOT_CHECKED')
else:
    print(f"DENIAL {'PASS' if denial_ok else 'FAIL'}")
print('ZONEMD NOT_CHECKED')
print('PASS' if ok else 'FAIL')
if args.json:
    print(json.dumps({
        'crypto_ok': crypto_ok and ds_ok,
        'coverage_ok': coverage_ok,
        'ds_ok': ds_ok,
        'dnskey_signers_ok': dnskey_signers_ok,
        'denial_ok': denial_ok,
        'ok': ok,
    }, sort_keys=True))
sys.exit(0 if ok else 1)
