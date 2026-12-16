"""Pure-Python GOST R 34.11-2012 (Streebog) and GOST R 34.10-2012 (256-bit).

DNSSEC algorithm 23 profile per RFC 9558:
  * Streebog-256 (RFC 6986)
  * GOST R 34.10-2012 256-bit signatures with TC26 2012 paramSetA (RFC 7836)
  * DNSKEY public key wire format: x little-endian (32) || y little-endian (32)
  * RRSIG signature wire format: s big-endian (32) || r big-endian (32)

Used by Mint, Assay and Chain-ganger for algorithm 23 and DS digest type 5.
No external library is required.
"""
import base64
import hashlib
import re

PI = bytes([
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
    233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
    249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
    5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
    235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
    181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
    21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
    50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
    223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
    224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
    167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
    173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
    7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
    225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
    32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
    89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
])
TAU = (
    0, 8, 16, 24, 32, 40, 48, 56, 1, 9, 17, 25, 33, 41, 49, 57,
    2, 10, 18, 26, 34, 42, 50, 58, 3, 11, 19, 27, 35, 43, 51, 59,
    4, 12, 20, 28, 36, 44, 52, 60, 5, 13, 21, 29, 37, 45, 53, 61,
    6, 14, 22, 30, 38, 46, 54, 62, 7, 15, 23, 31, 39, 47, 55, 63,
)
_A = [int(x, 16) for x in '''
8e20faa72ba0b470 47107ddd9b505a38 ad08b0e0c3282d1c d8045870ef14980e
6c022c38f90a4c07 3601161cf205268d 1b8e0b0e798c13c8 83478b07b2468764
a011d380818e8f40 5086e740ce47c920 2843fd2067adea10 14aff010bdd87508
0ad97808d06cb404 05e23c0468365a02 8c711e02341b2d01 46b60f011a83988e
90dab52a387ae76f 486dd4151c3dfdb9 24b86a840e90f0d2 125c354207487869
092e94218d243cba 8a174a9ec8121e5d 4585254f64090fa0 accc9ca9328a8950
9d4df05d5f661451 c0a878a0a1330aa6 60543c50de970553 302a1e286fc58ca7
18150f14b9ec46dd 0c84890ad27623e0 0642ca05693b9f70 0321658cba93c138
86275df09ce8aaa8 439da0784e745554 afc0503c273aa42a d960281e9d1d5215
e230140fc0802984 71180a8960409a42 b60c05ca30204d21 5b068c651810a89e
456c34887a3805b9 ac361a443d1c8cd2 561b0d22900e4669 2b838811480723ba
9bcf4486248d9f5d c3e9224312c8c1a0 effa11af0964ee50 f97d86d98a327728
e4fa2054a80b329c 727d102a548b194e 39b008152acb8227 9258048415eb419d
492c024284fbaec0 aa16012142f35760 550b8e9e21f7a530 a48b474f9ef5dc18
70a6a56e2440598e 3853dc371220a247 1ca76e95091051ad 0edd37c48a08a6d8
07e095624504536c 8d70c431ac02a736 c83862965601dd1b 641c314b2b8ee083
'''.split()]
_C_RFC = [bytes.fromhex(x) for x in '''
b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507
6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7
f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2
ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e
4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57
ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e
f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493
9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e
378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb
abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced
7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b
378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720
'''.split()]
# Transform constants are used in little-endian byte order (memory order).
_C = [c[::-1] for c in _C_RFC]
# Precompute linear transform contributions for each byte position.
_AXL = []
for _pos in range(8):
    _row = []
    for _v in range(256):
        _y = 0
        for _k in range(8):
            if (_v >> _k) & 1:
                _y ^= _A[63 - (8 * _pos + _k)]
        _row.append(_y)
    _AXL.append(_row)


def _lps(data):
    s = bytes(PI[x] for x in data)
    p = bytes(s[i] for i in TAU)
    out = bytearray(64)
    for g in range(8):
        y = 0
        base = 8 * g
        for b in range(8):
            y ^= _AXL[b][p[base + b]]
        out[base:base + 8] = y.to_bytes(8, 'little')
    return bytes(out)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _add512(a, b):
    return ((int.from_bytes(a, 'little') + int.from_bytes(b, 'little')) &
            ((1 << 512) - 1)).to_bytes(64, 'little')


def _g(h, n, m):
    k = _lps(_xor(h, n))
    state = _xor(k, m)
    for i in range(12):
        state = _lps(state)
        k = _lps(_xor(k, _C[i]))
        state = _xor(state, k)
    return _xor(_xor(state, h), m)


def streebog(data, digest_size=32):
    if digest_size not in (32, 64):
        raise ValueError('Streebog digest size must be 32 or 64')
    msg = bytes(data)
    h = b'\x01' * 64 if digest_size == 32 else b'\x00' * 64
    n = b'\x00' * 64
    sigma = b'\x00' * 64
    while len(msg) >= 64:
        m = msg[:64]
        msg = msg[64:]
        h = _g(h, n, m)
        n = _add512(n, (512).to_bytes(64, 'little'))
        sigma = _add512(sigma, m)
    pad = msg + b'\x01' + b'\x00' * (63 - len(msg))
    h = _g(h, n, pad)
    n = _add512(n, (len(msg) * 8).to_bytes(64, 'little'))
    sigma = _add512(sigma, pad)
    h = _g(h, b'\x00' * 64, n)
    h = _g(h, b'\x00' * 64, sigma)
    return h[-digest_size:]


# id-tc26-gost-3410-2012-256-paramSetA (RFC 7836 Appendix A.2)
GOST_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97
GOST_A = 0x00C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335
GOST_B = 0x295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513
GOST_Q = 0x400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67
GOST_PX = 0x0091E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28
GOST_PY = 0x32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C

GOST_OID_PUBLIC_KEY_ALG = bytes.fromhex('2a85030701010101')
GOST_OID_PARAM_SET_A = bytes.fromhex('2a8503070102010101')


def _point_double(pt, p, a):
    if pt is None:
        return None
    x, y, z = pt
    if z == 0 or y % p == 0:
        return None
    yy = y * y % p
    s = 4 * x * yy % p
    m = (3 * x * x + a * z * z % p * z * z) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = 2 * y * z % p
    return x3, y3, z3


def _point_add(p1, p2, p, a):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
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
            return _point_double(p1, p, a)
        return None
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = h * z1 % p * z2 % p
    return x3, y3, z3


def _point_mul(k, pt, p, a):
    if k <= 0 or pt is None:
        return None
    result = None
    addend = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            result = _point_add(result, addend, p, a)
        addend = _point_double(addend, p, a)
        k >>= 1
    return result


def _point_affine(pt, p):
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    zi = pow(z, -1, p)
    z2 = zi * zi % p
    z3 = z2 * zi % p
    return x * z2 % p, y * z3 % p


def _point_on_curve(x, y, p=GOST_P, a=GOST_A, b=GOST_B):
    return 0 <= x < p and 0 <= y < p and (y * y - (pow(x, 3, p) + a * x + b)) % p == 0


def gost_public_key(d, p=GOST_P, a=GOST_A, q=GOST_Q,
                    gx=GOST_PX, gy=GOST_PY):
    if not 0 < d < q:
        raise ValueError('GOST private scalar outside 1..q-1')
    x, y = _point_affine(_point_mul(d, (gx, gy), p, a), p)
    return x.to_bytes(32, 'little') + y.to_bytes(32, 'little')


def gost_public_point(pub, p=GOST_P, a=GOST_A, b=GOST_B, q=GOST_Q,
                      gx=GOST_PX, gy=GOST_PY):
    if len(pub) != 64:
        raise ValueError(f'GOST public key length {len(pub)} != 64')
    x = int.from_bytes(pub[:32], 'little')
    y = int.from_bytes(pub[32:], 'little')
    if not _point_on_curve(x, y, p, a, b):
        raise ValueError('GOST public key point is not on the curve')
    # The RFC 7836 curve has cofactor 4; require the prime-order subgroup.
    if _point_mul(q, (x, y), p, a) is not None:
        raise ValueError('GOST public key point is not in the prime-order subgroup')
    return x, y


def _digest_e(digest, q):
    e = int.from_bytes(digest, 'little') % q
    return 1 if e == 0 else e


def gost_sign_digest(digest, d, k, p=GOST_P, a=GOST_A, q=GOST_Q,
                     gx=GOST_PX, gy=GOST_PY):
    if len(digest) != 32:
        raise ValueError('GOST digest length must be 32')
    if not 0 < d < q:
        raise ValueError('GOST private scalar outside 1..q-1')
    if not 0 < k < q:
        raise ValueError('GOST nonce outside 1..q-1')
    e = _digest_e(digest, q)
    x_c, _ = _point_affine(_point_mul(k, (gx, gy), p, a), p)
    r = x_c % q
    if r == 0:
        return None
    s = (r * d + k * e) % q
    if s == 0:
        return None
    return s.to_bytes(32, 'big') + r.to_bytes(32, 'big')


def gost_verify_digest(digest, pub, signature, p=GOST_P, a=GOST_A, b=GOST_B,
                       q=GOST_Q, gx=GOST_PX, gy=GOST_PY):
    if len(signature) != 64:
        return False, f'wrong GOST signature length {len(signature)}'
    try:
        qx, qy = gost_public_point(pub, p, a, b, q, gx, gy)
    except ValueError as exc:
        return False, str(exc)
    s = int.from_bytes(signature[:32], 'big')
    r = int.from_bytes(signature[32:], 'big')
    if not (0 < r < q and 0 < s < q):
        return False, 'GOST signature r or s outside 1..q-1'
    e = _digest_e(digest, q)
    v = pow(e, -1, q)
    z1 = s * v % q
    z2 = (-r * v) % q
    c1 = _point_mul(z1, (gx, gy), p, a)
    c2 = _point_mul(z2, (qx, qy), p, a)
    c = _point_affine(_point_add(c1, c2, p, a), p)
    if c is None:
        return False, 'GOST verification point is infinity'
    return c[0] % q == r, 'ok'


def gost_verify(msg, pub, signature, p=GOST_P, a=GOST_A, b=GOST_B,
                q=GOST_Q, gx=GOST_PX, gy=GOST_PY):
    return gost_verify_digest(streebog(msg, 32), pub, signature,
                              p, a, b, q, gx, gy)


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


def gost_private_from_der(der):
    tag, body, end = _der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError('GOST private key is not a DER SEQUENCE')
    tag, version, off = _der_tlv(body, 0)
    if tag != 0x02 or version not in (b'\x00', b'\x01'):
        raise ValueError('GOST private key has unexpected version')
    tag, algid, off = _der_tlv(body, off)
    if tag != 0x30:
        raise ValueError('GOST private key missing AlgorithmIdentifier')
    t, oid1, aoff = _der_tlv(algid, 0)
    if t != 0x06 or oid1 != GOST_OID_PUBLIC_KEY_ALG:
        raise ValueError('GOST private key algorithm OID is not 1.2.643.7.1.1.1.1')
    t, params, aoff = _der_tlv(algid, aoff)
    if t != 0x30:
        raise ValueError('GOST private key missing parameter set')
    ptag, oid2, poff = _der_tlv(params, 0)
    if ptag != 0x06 or oid2 != GOST_OID_PARAM_SET_A:
        raise ValueError('GOST private key parameter set is not id-tc26-gost-3410-2012-256-paramSetA')
    tag, key, off = _der_tlv(body, off)
    if tag != 0x04 or len(key) != 32:
        raise ValueError('GOST private key OCTET STRING must be 32 octets')
    d = int.from_bytes(key, 'little')
    if not 0 < d < GOST_Q:
        raise ValueError('GOST private scalar outside 1..q-1')
    return d


_PEM_RE = re.compile(
    r'-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----',
    re.DOTALL)


def gost_private_from_pem(data):
    if isinstance(data, bytes):
        text = data.decode('ascii', errors='strict')
    else:
        text = data
    matches = _PEM_RE.findall(text)
    if not matches:
        raise ValueError('no PEM block found')
    if len(matches) != 1:
        raise ValueError('multiple PEM blocks in GOST private key file')
    label, b64 = matches[0]
    if label != 'PRIVATE KEY':
        raise ValueError(f'GOST private key PEM label {label!r} is not PRIVATE KEY')
    try:
        der = base64.b64decode(''.join(b64.split()), validate=True)
    except Exception as exc:
        raise ValueError(f'bad GOST private key PEM base64: {exc}')
    return gost_private_from_der(der)
