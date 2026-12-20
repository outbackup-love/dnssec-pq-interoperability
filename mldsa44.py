"""Shared ML-DSA-44 and MTL full-signature verification helpers.

Used by Assay and Chain-ganger for algorithms 18 and 19.  cSHAKE128 is
implemented from SP 800-185; ML-DSA-44 verification is delegated to OpenSSL.

MTL draft 05 is the default and starts the RRSIG signature with the 0x01
MTL-Type octet.  Draft 07 omits that octet and starts with the condensed
signature Flags field.  A verifier cache is keyed by SID and public key and
retains every authenticated signed ladder by exact tail hash, matching the
BIND draft 07 implementation.  Condensed signatures can therefore reuse any
compatible retained ladder, and repeated full signatures reuse an exact
authenticated tail.  Rung proofs use offsets relative to rung_left, so an
unaligned perfect-binary rung such as (1, 2) is accepted.
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import mtl_counters as _mc

MLDSA44_PUBLIC_KEY_SIZE = 1312
MLDSA44_SIGNATURE_SIZE = 2420
MTL_CONDENSED_BASE_SIZE = 76
MTL_LADDER_BASE_SIZE = 36
MTL_MAX_SIBLINGS = 64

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
    if _mc.ENABLED:
        _mc.inc('keccak_f_calls')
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
    if _mc.ENABLED:
        _t0 = time.perf_counter()
        _mc.inc('cshake128_calls_total')
        try:
            if not n and not s:
                _mc.inc('cshake128_calls_hashlib_fast')
                return hashlib.shake_128(data).digest(outlen)
            _mc.inc('cshake128_calls_keccak_pure')
            return keccak(bytepad(encode_string(n) + encode_string(s), 168) + data, outlen)
        finally:
            _mc.add_timer('cshake128_seconds', time.perf_counter() - _t0)
    if not n and not s:
        return hashlib.shake_128(data).digest(outlen)
    return keccak(bytepad(encode_string(n) + encode_string(s), 168) + data, outlen)


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def mldsa_verify(msg, pub, sig, workdir):
    if not _mc.ENABLED:
        return _mldsa_verify_impl(msg, pub, sig, workdir)
    _mc.inc('mldsa_verify_calls')
    _t0 = time.perf_counter()
    try:
        return _mldsa_verify_impl(msg, pub, sig, workdir)
    finally:
        _mc.add_timer('mldsa_verify_seconds', time.perf_counter() - _t0)


def _mldsa_verify_impl(msg, pub, sig, workdir):
    if len(pub) != MLDSA44_PUBLIC_KEY_SIZE:
        return False, (f'ML-DSA-44 public key length {len(pub)} '
                       f'(must be {MLDSA44_PUBLIC_KEY_SIZE})')
    if len(sig) != MLDSA44_SIGNATURE_SIZE:
        return False, (f'ML-DSA-44 signature length {len(sig)} '
                       f'(must be {MLDSA44_SIGNATURE_SIZE})')
    oid = bytes.fromhex('0609608648016503040311')  # id-ml-dsa-44
    algid = bytes.fromhex('300b') + oid
    bitstr = b'\x03' + der_len(len(pub) + 1) + b'\x00' + pub
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    os.makedirs(workdir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mldsa44-', dir=workdir) as td:
        pub_der = os.path.join(td, 'pq-pub.der')
        msg_bin = os.path.join(td, 'pq-msg.bin')
        sig_bin = os.path.join(td, 'pq-sig.bin')
        pub_pem = os.path.join(td, 'pq-pub.pem')
        open(pub_der, 'wb').write(spki)
        open(msg_bin, 'wb').write(msg)
        open(sig_bin, 'wb').write(sig)
        _t_pk = time.perf_counter() if _mc.ENABLED else 0.0
        subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', pub_der,
                        '-out', pub_pem], check=True, capture_output=True)
        if _mc.ENABLED:
            _mc.inc('mldsa_pkey_convert_calls')
            _mc.add_timer('mldsa_pkey_convert_seconds', time.perf_counter() - _t_pk)
        _t_vf = time.perf_counter() if _mc.ENABLED else 0.0
        p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pub_pem,
                            '-rawin', '-in', msg_bin, '-sigfile', sig_bin],
                           capture_output=True, text=True)
        if _mc.ENABLED:
            _mc.inc('mldsa_pkeyutl_verify_calls')
            _mc.add_timer('mldsa_pkeyutl_verify_seconds', time.perf_counter() - _t_vf)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def _parse_signature(sig, draft):
    if not _mc.ENABLED:
        return _parse_signature_impl(sig, draft)
    _mc.inc('parse_signature_calls')
    parsed, err = _parse_signature_impl(sig, draft)
    if parsed is None:
        _mc.inc('parse_signature_error_calls')
    elif parsed['tail']:
        _mc.inc('parse_signature_full_calls')
    else:
        _mc.inc('parse_signature_condensed_calls')
    return parsed, err


def _parse_signature_impl(sig, draft):
    if draft not in ('05', '07'):
        return None, f'unsupported MTL draft {draft}'
    if draft == '05':
        if not sig or sig[0] != 1:
            return None, 'not full (0x01)'
        body = sig[1:]
    else:
        if not sig:
            return None, 'empty signature'
        body = sig
    if len(body) < MTL_CONDENSED_BASE_SIZE:
        return None, 'signature too short'
    flags = struct.unpack('>H', body[0:2])[0]
    if flags != 0:
        return None, 'condensed flags not zero'
    sid = body[2:34]
    randomizer = body[34:50]
    leaf, rung_left, rung_right, sibs = struct.unpack('>QQQH', body[50:76])
    if sibs > MTL_MAX_SIBLINGS:
        return None, 'sibling hash count too large'
    if sibs == MTL_MAX_SIBLINGS:
        if rung_left != 0 or rung_right != (1 << 64) - 1:
            return None, 'rung size does not match sibling count'
    else:
        expected_size = 1 << sibs
        if rung_right < rung_left or (rung_right - rung_left + 1) != expected_size:
            return None, 'rung size does not match sibling count'
    if not (rung_left <= leaf <= rung_right):
        return None, 'rung does not contain leaf index'
    condensed_len = MTL_CONDENSED_BASE_SIZE + 16 * sibs
    if len(body) < condensed_len:
        return None, 'truncated condensed signature'
    siblings = [body[MTL_CONDENSED_BASE_SIZE + 16 * i:
                     MTL_CONDENSED_BASE_SIZE + 16 * (i + 1)]
                for i in range(sibs)]
    return {
        'flags': flags, 'sid': sid, 'randomizer': randomizer, 'leaf': leaf,
        'rung_left': rung_left, 'rung_right': rung_right, 'sibs': sibs,
        'siblings': siblings, 'condensed': body[:condensed_len],
        'tail': body[condensed_len:],
    }, None


def _parse_signed_ladder(data, expected_sid):
    if not _mc.ENABLED:
        return _parse_signed_ladder_impl(data, expected_sid)
    _mc.inc('parse_signed_ladder_calls')
    _t0 = time.perf_counter()
    try:
        return _parse_signed_ladder_impl(data, expected_sid)
    finally:
        _mc.add_timer('parse_signed_ladder_seconds', time.perf_counter() - _t0)


def _parse_signed_ladder_impl(data, expected_sid):
    if len(data) < MTL_LADDER_BASE_SIZE + 4:
        return None, 'signature too short for ladder'
    lflags = struct.unpack('>H', data[0:2])[0]
    lsid = data[2:34]
    if lflags != 0 or lsid != expected_sid:
        return None, 'ladder flags/SID mismatch'
    rcount = struct.unpack('>H', data[34:36])[0]
    if rcount == 0:
        return None, 'empty ladder'
    roff = MTL_LADDER_BASE_SIZE
    if len(data) < roff + 32 * rcount + 4:
        return None, 'truncated ladder'
    rungs = {}
    prev_right = None
    for _ in range(rcount):
        l, r = struct.unpack('>QQ', data[roff:roff + 16])
        if l > r:
            return None, 'ladder rung indexes reversed'
        if prev_right is not None and l <= prev_right:
            return None, 'ladder rungs overlap or are out of order'
        prev_right = r
        rungs[(l, r)] = data[roff + 16:roff + 32]
        roff += 32
    signed_ladder = data[:roff]
    siglen = struct.unpack('>I', data[roff:roff + 4])[0]
    if siglen != MLDSA44_SIGNATURE_SIZE:
        return None, 'inner signature length is not 2420'
    if roff + 4 + siglen != len(data):
        return None, 'trailing bytes or truncated inner signature'
    inner_sig = data[roff + 4:roff + 4 + siglen]
    return {
        'signed_ladder': signed_ladder, 'rungs': rungs, 'inner_sig': inner_sig,
        'tail': data, 'tailhash': hashlib.sha256(data).digest(),
    }, None


def _cache_bucket(ladder_cache, sid, pubkey, create=False):
    if ladder_cache is None:
        return None
    key = (sid, pubkey)
    bucket = ladder_cache.get(key)
    if bucket is None and create:
        bucket = {}
        ladder_cache[key] = bucket
    return bucket


def _store_ladder(ladder_cache, sid, pubkey, ladder):
    bucket = _cache_bucket(ladder_cache, sid, pubkey, create=True)
    if bucket is not None:
        _new = ladder['tailhash'] not in bucket
        bucket[ladder['tailhash']] = ladder
        if _mc.ENABLED:
            _mc.inc('ladder_cache_store_calls')
            if _new:
                _mc.inc('ladder_cache_entries_retained')


def _proof_root(parsed, msg, rung_left, rung_right):
    if not _mc.ENABLED:
        return _proof_root_impl(parsed, msg, rung_left, rung_right)
    _mc.inc('proof_root_calls')
    _t0 = time.perf_counter()
    try:
        return _proof_root_impl(parsed, msg, rung_left, rung_right)
    finally:
        _mc.add_timer('proof_root_seconds', time.perf_counter() - _t0)


def _proof_root_impl(parsed, msg, rung_left, rung_right):
    leaf = parsed['leaf']
    if not (rung_left <= leaf <= rung_right):
        return None
    sid = parsed['sid']
    leaf_data = sid + parsed['randomizer'] + struct.pack('>Q', leaf) + b'\x00' + msg
    h = cshake128(leaf_data, 16, s=b'MTLLEAF')
    li = ri = leaf
    offset = leaf - rung_left
    for k in range(1, parsed['sibs'] + 1):
        sib = parsed['siblings'][k - 1]
        if k == MTL_MAX_SIBLINGS:
            li = 0
            ri = (1 << 64) - 1
            mid = 1 << 63
        else:
            size_k = 1 << k
            start = rung_left + (offset & ~(size_k - 1))
            li = start
            ri = start + size_k - 1
            mid = start + (size_k >> 1)
        data = sid + struct.pack('>QQ', li, ri)
        data += (h + sib) if leaf < mid else (sib + h)
        h = cshake128(data, 16, s=b'MTLINT')
    if (li, ri) != (rung_left, rung_right):
        return None
    return h


def mtl_preverify(sig, pubkey, workdir, draft='07', ladder_cache=None):
    """Authenticate the signed ladder in a full signature and retain it.

    This is the pre-scan pass used before per-RRset verification so condensed
    signatures are independent of RRSIG order.  The cache is keyed by SID and
    public key and every authenticated tail is retained.
    """
    if _mc.ENABLED:
        _mc.inc('mtl_preverify_calls')
    parsed, err = _parse_signature(sig, draft)
    if err:
        return False, err
    if not parsed['tail']:
        return False, 'condensed signature has no signed ladder'
    ladder, err = _parse_signed_ladder(parsed['tail'], parsed['sid'])
    if err:
        return False, err
    bucket = _cache_bucket(ladder_cache, parsed['sid'], pubkey)
    _hit = bucket is not None and ladder['tailhash'] in bucket
    if _mc.ENABLED and ladder_cache is not None:
        _mc.inc('ladder_cache_lookups')
        _mc.inc('ladder_cache_hits' if _hit else 'ladder_cache_misses')
    if _hit:
        return True, 'cached signed ladder for SID ' + parsed['sid'].hex()
    ok, out = mldsa_verify(ladder['signed_ladder'], pubkey, ladder['inner_sig'], workdir)
    if ok:
        _store_ladder(ladder_cache, parsed['sid'], pubkey, ladder)
    return ok, out


def mtl_verify(msg, sig, pubkey, workdir, draft='05', ladder_cache=None):
    if not _mc.ENABLED:
        return _mtl_verify_impl(msg, sig, pubkey, workdir, draft=draft,
                                ladder_cache=ladder_cache)
    _mc.inc('mtl_verify_calls')
    _t0 = time.perf_counter()
    try:
        return _mtl_verify_impl(msg, sig, pubkey, workdir, draft=draft,
                                ladder_cache=ladder_cache)
    finally:
        _mc.add_timer('mtl_verify_seconds', time.perf_counter() - _t0)


def _mtl_verify_impl(msg, sig, pubkey, workdir, draft='05', ladder_cache=None):
    parsed, err = _parse_signature(sig, draft)
    if err:
        return False, False, err
    if _mc.ENABLED:
        _mc.inc('rrsig_full_verifications' if parsed['tail']
                else 'rrsig_condensed_verifications')
    sid = parsed['sid']
    rung_left = parsed['rung_left']
    rung_right = parsed['rung_right']
    rung = (rung_left, rung_right)
    if parsed['tail']:
        ladder, err = _parse_signed_ladder(parsed['tail'], sid)
        if err:
            return False, False, err
        root = _proof_root(parsed, msg, rung_left, rung_right)
        if root is None or root != ladder['rungs'].get(rung):
            return False, False, 'Merkle path mismatch'
        bucket = _cache_bucket(ladder_cache, sid, pubkey)
        _hit = bucket is not None and ladder['tailhash'] in bucket
        if _mc.ENABLED and ladder_cache is not None:
            _mc.inc('ladder_cache_lookups')
            _mc.inc('ladder_cache_hits' if _hit else 'ladder_cache_misses')
        if _hit:
            return True, True, 'signed ladder reused for SID ' + sid.hex()
        ok, out = mldsa_verify(ladder['signed_ladder'], pubkey, ladder['inner_sig'], workdir)
        if ok:
            _store_ladder(ladder_cache, sid, pubkey, ladder)
        return True, ok, out
    if draft == '05':
        return False, False, 'signature too short for ladder'
    bucket = _cache_bucket(ladder_cache, sid, pubkey)
    if _mc.ENABLED:
        _mc.inc('ladder_cache_condensed_bucket_lookups')
    if not bucket:
        return False, False, 'condensed signature has no signed ladder'
    root = _proof_root(parsed, msg, rung_left, rung_right)
    if root is not None:
        for ladder in bucket.values():
            if _mc.ENABLED:
                _mc.inc('condensed_candidate_ladders_examined')
            if rung in ladder['rungs'] and root == ladder['rungs'][rung]:
                return True, True, 'signed ladder reused for SID ' + sid.hex()
    return False, False, 'no signed ladder matches condensed signature'


def mtl_expand(sig, msg, pubkey, workdir, draft='07', ladder_cache=None):
    """Expand a verified condensed draft 07 signature to full form.

    The retained ladder must belong to the same SID and public key and its
    Merkle proof must match this message and rung.  A full signature is
    verified before being returned.  Returns (full_signature, message).
    """
    parsed, err = _parse_signature(sig, draft)
    if err:
        return None, err
    if parsed['tail']:
        path_ok, sig_ok, out = mtl_verify(msg, sig, pubkey, workdir,
                                          draft=draft, ladder_cache=ladder_cache)
        return (sig if path_ok and sig_ok else None), out
    if draft == '05':
        return None, 'signature too short for ladder'
    bucket = _cache_bucket(ladder_cache, parsed['sid'], pubkey)
    if not bucket:
        return None, 'condensed signature has no signed ladder'
    rung = (parsed['rung_left'], parsed['rung_right'])
    root = _proof_root(parsed, msg, rung[0], rung[1])
    if root is not None:
        for ladder in bucket.values():
            if rung in ladder['rungs'] and root == ladder['rungs'][rung]:
                return parsed['condensed'] + ladder['tail'], (
                    'signed ladder reused for SID ' + parsed['sid'].hex())
    return None, 'no signed ladder matches condensed signature'
