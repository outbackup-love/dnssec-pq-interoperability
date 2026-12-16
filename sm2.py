"""Pure-Python SM3 and SM2 (DNSSEC algorithm 17, RFC 9563 profile).

Implements SM3 (GB/T 32905-2016, GM/T 0004-2012), the SM2 signature scheme
on the RFC 9563 curve (GB/T 32918, GM/T 0003), the RFC 9563 DNSKEY (x||y)
and RRSIG (r||s) encodings, SM2 private-key decoding and the GM/T default
distinguishing ID "1234567812345678" (the value used by the RFC 9563 example
and the DNSSEC profile). DS digest type 6 uses SM3.
"""
import base64
import re

# ---------- SM3 (GB/T 32905-2016 / GM/T 0004-2012) ----------
_SM3_IV = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
           0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e]
_SM3_T = [0x79cc4519] * 16 + [0x7a879d8a] * 48
_M32 = 0xffffffff


def _rotl(x, n):
    n %= 32
    return ((x << n) | (x >> (32 - n))) & _M32 if n else x


def _p0(x):
    return x ^ _rotl(x, 9) ^ _rotl(x, 17)


def _p1(x):
    return x ^ _rotl(x, 15) ^ _rotl(x, 23)


def _sm3_compress(v, block):
    w = [int.from_bytes(block[4 * i:4 * i + 4], 'big') for i in range(16)]
    for j in range(16, 68):
        w.append(_p1(w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)) ^
                 _rotl(w[j - 13], 7) ^ w[j - 6])
    wp = [w[j] ^ w[j + 4] for j in range(64)]
    a, b, c, d, e, f, g, h = v
    for j in range(64):
        if j < 16:
            ff = a ^ b ^ c
            gg = e ^ f ^ g
        else:
            ff = (a & b) | (a & c) | (b & c)
            gg = (e & f) | ((~e & _M32) & g)
        ss1 = _rotl((_rotl(a, 12) + e + _rotl(_SM3_T[j], j)) & _M32, 7)
        ss2 = ss1 ^ _rotl(a, 12)
        tt1 = (ff + d + ss2 + wp[j]) & _M32
        tt2 = (gg + h + ss1 + w[j]) & _M32
        d = c
        c = _rotl(b, 9)
        b = a
        a = tt1
        h = g
        g = _rotl(f, 19)
        f = e
        e = _p0(tt2)
    return [x ^ y for x, y in zip(v, [a, b, c, d, e, f, g, h])]


def sm3(data):
    msg = bytearray(data)
    bitlen = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += (bitlen & ((1 << 64) - 1)).to_bytes(8, 'big')
    v = list(_SM3_IV)
    for off in range(0, len(msg), 64):
        v = _sm3_compress(v, msg[off:off + 64])
    return b''.join(x.to_bytes(4, 'big') for x in v)


# ---------- SM2 (GB/T 32918 / GM/T 0003, RFC 9563 curve) ----------
SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
SM2_A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
SM2_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
SM2_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
SM2_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
SM2_DEFAULT_ID = b'1234567812345678'
SM2_OID_EC_PUBLIC_KEY = bytes.fromhex('2a8648ce3d0201')
SM2_OID_SM2 = bytes.fromhex('2a811ccf5501822d')


def _point_double(pt):
    if pt is None:
        return None
    x, y, z = pt
    p = SM2_P
    if z == 0 or y % p == 0:
        return None
    yy = y * y % p
    s = 4 * x * yy % p
    m = (3 * x * x + SM2_A * z * z % p * z * z) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = 2 * y * z % p
    return x3, y3, z3


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    p = SM2_P
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = z1 * z1 % p
    z2z2 = z2 * z2 % p
    u1 = x1 * z2z2 % p
    u2 = x2 * z1z1 % p
    s1 = y1 * z2 % p * z2z2 % p
    s2 = y2 * z1 % p * z1z1 % p
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    if h == 0:
        if r == 0:
            return _point_double(p1)
        return None
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = h * z1 % p * z2 % p
    return x3, y3, z3


def _point_mul(k, pt):
    if k <= 0 or pt is None:
        return None
    result = None
    addend = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        k >>= 1
    return result


def _point_affine(pt):
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = SM2_P
    zi = pow(z, -1, p)
    z2 = zi * zi % p
    z3 = z2 * zi % p
    return x * z2 % p, y * z3 % p


def _point_on_curve(x, y):
    p = SM2_P
    return 0 <= x < p and 0 <= y < p and (y * y - (pow(x, 3, p) + SM2_A * x + SM2_B)) % p == 0


def sm2_public_key(d):
    if not 0 < d < SM2_N:
        raise ValueError('SM2 private scalar outside 1..n-1')
    x, y = _point_affine(_point_mul(d, (SM2_GX, SM2_GY)))
    return x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def sm2_public_point(pub):
    if len(pub) != 64:
        raise ValueError(f'SM2 public key length {len(pub)} != 64')
    x = int.from_bytes(pub[:32], 'big')
    y = int.from_bytes(pub[32:], 'big')
    if not _point_on_curve(x, y):
        raise ValueError('SM2 public key point is not on the curve')
    if _point_mul(SM2_N, (x, y)) is not None:
        raise ValueError('SM2 public key point is not in the prime-order subgroup')
    return x, y


def sm2_za(pub, identity=SM2_DEFAULT_ID):
    if len(identity) > 8191:
        raise ValueError('SM2 distinguishing ID too long')
    entl = (len(identity) * 8).to_bytes(2, 'big')
    material = (entl + identity +
                SM2_A.to_bytes(32, 'big') + SM2_B.to_bytes(32, 'big') +
                SM2_GX.to_bytes(32, 'big') + SM2_GY.to_bytes(32, 'big') + pub)
    return sm3(material)


def sm2_digest(msg, pub, identity=SM2_DEFAULT_ID):
    return sm3(sm2_za(pub, identity) + bytes(msg))


def sm2_sign_digest(digest, d, k):
    if len(digest) != 32:
        raise ValueError('SM2 digest length must be 32')
    if not 0 < d < SM2_N:
        raise ValueError('SM2 private scalar outside 1..n-1')
    if not 0 < k < SM2_N:
        raise ValueError('SM2 nonce outside 1..n-1')
    e = int.from_bytes(digest, 'big')
    x1, _ = _point_affine(_point_mul(k, (SM2_GX, SM2_GY)))
    r = (e + x1) % SM2_N
    if r == 0 or (r + k) % SM2_N == 0:
        return None
    inv = pow((1 + d) % SM2_N, -1, SM2_N)
    s = (inv * (k - r * d)) % SM2_N
    if s == 0:
        return None
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def sm2_verify_digest(digest, pub, signature, identity=SM2_DEFAULT_ID):
    if len(signature) != 64:
        return False, f'wrong SM2 signature length {len(signature)}'
    try:
        qx, qy = sm2_public_point(pub)
    except ValueError as exc:
        return False, str(exc)
    r = int.from_bytes(signature[:32], 'big')
    s = int.from_bytes(signature[32:], 'big')
    if not (0 < r < SM2_N and 0 < s < SM2_N):
        return False, 'SM2 signature r or s outside 1..n-1'
    t = (r + s) % SM2_N
    if t == 0:
        return False, 'SM2 r+s is zero'
    e = int.from_bytes(digest, 'big')
    p1 = _point_mul(s, (SM2_GX, SM2_GY))
    p2 = _point_mul(t, (qx, qy))
    c = _point_affine(_point_add(p1, p2))
    if c is None:
        return False, 'SM2 verification point is infinity'
    return (e + c[0]) % SM2_N == r, 'ok'


def sm2_verify(msg, pub, signature, identity=SM2_DEFAULT_ID):
    return sm2_verify_digest(sm2_digest(msg, pub, identity), pub, signature, identity)


def _der_tlv(data, off):
    if off + 2 > len(data):
        raise ValueError('DER truncated')
    tag = data[off]
    off += 1
    l = data[off]
    off += 1
    if l & 0x80:
        n = l & 0x7f
        if n == 0 or n > 4 or off + n > len(data):
            raise ValueError('unsupported DER length')
        l = int.from_bytes(data[off:off + n], 'big')
        off += n
    if off + l > len(data):
        raise ValueError('DER truncated')
    return tag, data[off:off + l], off + l


def _parse_sec1(der, require_curve=True):
    tag, body, end = _der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError('SM2 ECPrivateKey is not a DER SEQUENCE')
    tag, ver, off = _der_tlv(body, 0)
    if tag != 0x02 or ver != b'\x01':
        raise ValueError('SM2 ECPrivateKey has unexpected version')
    tag, key, off = _der_tlv(body, off)
    if tag != 0x04 or len(key) != 32:
        raise ValueError('SM2 ECPrivateKey OCTET STRING must be 32 octets')
    d = int.from_bytes(key, 'big')
    saw_curve = False
    embedded_pub = None
    while off < len(body):
        tag, val, off = _der_tlv(body, off)
        if tag == 0xa0 and not saw_curve:
            t, oid, rend = _der_tlv(val, 0)
            if t != 0x06 or oid != SM2_OID_SM2 or rend != len(val):
                raise ValueError('SM2 ECPrivateKey curve OID is not SM2')
            saw_curve = True
        elif tag == 0xa1 and embedded_pub is None:
            t, bits, rend = _der_tlv(val, 0)
            if t != 0x03 or rend != len(val) or len(bits) != 66 or bits[0] != 0:
                raise ValueError('SM2 ECPrivateKey public key is malformed')
            if bits[1] != 0x04:
                raise ValueError('SM2 ECPrivateKey public key is not uncompressed')
            embedded_pub = bits[2:]
        else:
            raise ValueError('SM2 ECPrivateKey has unexpected or duplicate field')
    if require_curve and not saw_curve:
        raise ValueError('SM2 ECPrivateKey is missing the SM2 curve OID')
    if embedded_pub is not None and embedded_pub != sm2_public_key(d):
        raise ValueError('SM2 ECPrivateKey public key does not match its private scalar')
    return d


def sm2_private_from_der(der):
    tag, body, end = _der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError('SM2 private key is not a DER SEQUENCE')
    tag, ver, off = _der_tlv(body, 0)
    if tag != 0x02:
        raise ValueError('SM2 private key missing version')
    # PKCS#8 PrivateKeyInfo: version 0, AlgorithmIdentifier, OCTET STRING
    if ver == b'\x00':
        tag, algid, off = _der_tlv(body, off)
        if tag != 0x30:
            raise ValueError('SM2 private key missing AlgorithmIdentifier')
        t, oid1, aoff = _der_tlv(algid, 0)
        if t != 0x06 or oid1 != SM2_OID_EC_PUBLIC_KEY:
            raise ValueError('SM2 private key algorithm OID is not id-ecPublicKey')
        t, oid2, aoff = _der_tlv(algid, aoff)
        if t != 0x06 or oid2 != SM2_OID_SM2:
            raise ValueError('SM2 private key curve OID is not SM2')
        tag, inner, off = _der_tlv(body, off)
        if tag != 0x04:
            raise ValueError('SM2 private key missing privateKey OCTET STRING')
        d = _parse_sec1(inner, require_curve=False)
    elif ver == b'\x01':
        # Direct SEC1 ECPrivateKey (already consumed nothing beyond version).
        d = _parse_sec1(der)
    else:
        raise ValueError('SM2 private key has unexpected version')
    if not 0 < d < SM2_N:
        raise ValueError('SM2 private scalar outside 1..n-1')
    return d


_PEM_RE = re.compile(
    r'-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----',
    re.DOTALL)


def sm2_private_from_pem(data):
    text = data.decode('ascii') if isinstance(data, bytes) else data
    matches = _PEM_RE.findall(text)
    if len(matches) != 1:
        raise ValueError('expected one PEM block in SM2 private key file')
    label, b64 = matches[0]
    if label not in ('PRIVATE KEY', 'EC PRIVATE KEY', 'SM2 PRIVATE KEY'):
        raise ValueError(f'SM2 private key PEM label {label!r} is unsupported')
    try:
        der = base64.b64decode(''.join(b64.split()), validate=True)
    except Exception as exc:
        raise ValueError(f'bad SM2 private key PEM base64: {exc}')
    if label in ('EC PRIVATE KEY', 'SM2 PRIVATE KEY'):
        return _parse_sec1(der)
    return sm2_private_from_der(der)
