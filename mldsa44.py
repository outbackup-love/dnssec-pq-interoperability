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
import collections
import ctypes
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

# Optional native cSHAKE128 backend. The pure-Python path is the default
# reference; csrc/mtlcshake.c builds libmtlcshake.so for --hash-backend native.
_HASH_BACKEND = 'python'
_CSHAKE_C_LIB = None
_CSHAKE_C_FUNCS = None
_CSHAKE_C_PATH = None

# Optional in-process ML-DSA-44 backend (mldsa_inproc.py).  The subprocess
# OpenSSL CLI path is the default reference; select with --mldsa-backend or
# MTL_MLDSA_BACKEND=subprocess|inproc|auto.
_MLDSA_BACKEND = None
_MLDSA_INPROC = None


class _MtlCounts(ctypes.Structure):
    _fields_ = [('keccak_f', ctypes.c_uint64),
                ('cshake128', ctypes.c_uint64)]


class _ProofDesc(ctypes.Structure):
    # matches csrc/mtlcshake.h mtl_proof_desc_t (80 bytes on LP64)
    _fields_ = [('sid32', ctypes.c_void_p),
                ('rand16', ctypes.c_void_p),
                ('msg', ctypes.c_void_p),
                ('msglen', ctypes.c_size_t),
                ('sibs16', ctypes.c_void_p),
                ('nsibs', ctypes.c_size_t),
                ('leaf', ctypes.c_uint64),
                ('rung_left', ctypes.c_uint64),
                ('rung_right', ctypes.c_uint64),
                ('out16', ctypes.c_void_p)]


def _load_native_cshake(path):
    lib = ctypes.CDLL(path)
    funcs = {}
    for name in ('mtl_cshake128_counted', 'mtl_cshake128_mtlleaf_counted',
                 'mtl_cshake128_mtlint_counted'):
        fn = getattr(lib, name)
        if name == 'mtl_cshake128_counted':
            fn.argtypes = [
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
            ]
        else:
            fn.argtypes = [
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
            ]
        fn.restype = None
        funcs[name] = fn
    for name in ('mtl_keccak_f_count', 'mtl_cshake128_count',
                 'mtl_prefix_setup_keccak_f'):
        fn = getattr(lib, name)
        fn.argtypes = []
        fn.restype = ctypes.c_uint64
        funcs[name] = fn
    fn = lib.mtl_instrumentation_enabled
    fn.argtypes = []
    fn.restype = ctypes.c_int
    funcs['mtl_instrumentation_enabled'] = fn
    fn = lib.mtl_counters_reset
    fn.argtypes = []
    fn.restype = None
    funcs['mtl_counters_reset'] = fn
    # Optional whole-proof Merkle root API (added after the per-call cSHAKE
    # exports).  Older libraries lack these symbols and keep the per-cSHAKE
    # path; presence is detected per symbol.
    fn = getattr(lib, 'mtl_proof_root_counted', None)
    if fn is not None:
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_uint64, ctypes.c_uint64,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_void_p, ctypes.c_void_p]
        fn.restype = ctypes.c_int
        funcs['mtl_proof_root_counted'] = fn
    fn = getattr(lib, 'mtl_proof_roots_batch_counted', None)
    if fn is not None:
        fn.argtypes = [ctypes.POINTER(_ProofDesc), ctypes.c_size_t,
                       ctypes.POINTER(ctypes.c_int), ctypes.c_void_p]
        fn.restype = ctypes.c_int
        funcs['mtl_proof_roots_batch_counted'] = fn
    return lib, funcs


def configure_hash_backend(name='python', lib_path=None):
    """Select the cSHAKE128 backend: python (default), native or auto.

    native loads libmtlcshake.so from lib_path, MTL_CSHAKE_LIB or next to
    mldsa44.py and raises when it cannot be loaded. auto uses the native
    library when loadable and otherwise keeps the Python reference path.
    Returns the selected backend name ('python' or 'native').
    """
    global _HASH_BACKEND, _CSHAKE_C_LIB, _CSHAKE_C_FUNCS, _CSHAKE_C_PATH
    if name not in ('python', 'native', 'auto'):
        raise ValueError(f'unknown hash backend {name!r}')
    if name == 'python':
        _HASH_BACKEND = 'python'
        if _mc.ENABLED:
            _mc.set_meta('hash_backend', 'python')
        return 'python'
    path = lib_path or os.environ.get('MTL_CSHAKE_LIB') or os.path.join(_HERE, 'libmtlcshake.so')
    if _CSHAKE_C_FUNCS is None or _CSHAKE_C_PATH != path:
        try:
            lib, funcs = _load_native_cshake(path)
        except Exception as exc:
            if name == 'auto':
                _HASH_BACKEND = 'python'
                if _mc.ENABLED:
                    _mc.set_meta('hash_backend', 'python')
                    _mc.set_meta('hash_backend_fallback', f'{path}: {exc}')
                return 'python'
            raise RuntimeError(f'native cSHAKE128 backend unavailable ({path}): {exc}') from exc
        _CSHAKE_C_LIB, _CSHAKE_C_FUNCS, _CSHAKE_C_PATH = lib, funcs, path
    _HASH_BACKEND = 'native'
    if _mc.ENABLED:
        _mc.set_meta('hash_backend', 'native')
        _mc.set_meta('cshake_native_path', path)
        _mc.set_meta('cshake_native_instrumentation_enabled',
                     _CSHAKE_C_FUNCS['mtl_instrumentation_enabled']())
        _mc.set_meta('cshake_native_prefix_setup_keccak_f',
                     _CSHAKE_C_FUNCS['mtl_prefix_setup_keccak_f']())
        api = []
        if _CSHAKE_C_FUNCS.get('mtl_proof_root_counted') is not None:
            api.append('single')
            _mc.set_meta('native_proof_root_single', 1)
        if _CSHAKE_C_FUNCS.get('mtl_proof_roots_batch_counted') is not None:
            api.append('batch')
            _mc.set_meta('native_proof_root_batch', 1)
        _mc.set_meta('native_proof_root_api', '+'.join(api) if api else 'none')
    return 'native'


def configure_mldsa_backend(name=None):
    """Select the ML-DSA-44 verification backend: subprocess, inproc or auto.

    ``None`` resolves MTL_MLDSA_BACKEND, defaulting to the subprocess OpenSSL
    reference path.  ``inproc`` imports mldsa_inproc.py and raises when it is
    unavailable; ``auto`` falls back to subprocess.
    """
    global _MLDSA_BACKEND, _MLDSA_INPROC
    if name is None:
        name = os.environ.get('MTL_MLDSA_BACKEND') or 'subprocess'
    if name not in ('subprocess', 'inproc', 'auto'):
        raise ValueError(f'unknown ML-DSA backend {name!r}')
    if name == 'subprocess':
        _MLDSA_BACKEND = 'subprocess'
        if _mc.ENABLED:
            _mc.set_meta('mldsa_backend', 'subprocess')
        return 'subprocess'
    try:
        import mldsa_inproc as mod
    except Exception as exc:
        if name == 'auto':
            _MLDSA_BACKEND = 'subprocess'
            if _mc.ENABLED:
                _mc.set_meta('mldsa_backend', 'subprocess')
                _mc.set_meta('mldsa_backend_fallback', str(exc))
            return 'subprocess'
        raise RuntimeError(f'in-process ML-DSA backend unavailable: {exc}') from exc
    _MLDSA_INPROC = mod
    _MLDSA_BACKEND = 'inproc'
    if _mc.ENABLED:
        _mc.set_meta('mldsa_backend', 'inproc')
        _mc.set_meta('mldsa_inproc_libcrypto', mod.libcrypto_path())
    return 'inproc'


def _mldsa_backend_name():
    global _MLDSA_BACKEND
    if _MLDSA_BACKEND is None:
        configure_mldsa_backend(None)
    return _MLDSA_BACKEND


def _cshake128_native(data, outlen, n, s):
    if _CSHAKE_C_FUNCS is None:
        raise RuntimeError('native cSHAKE128 backend is not configured')
    funcs = _CSHAKE_C_FUNCS
    if not n and s in (b'MTLLEAF', b'MTLINT'):
        fn = funcs['mtl_cshake128_mtlleaf_counted' if s == b'MTLLEAF'
                    else 'mtl_cshake128_mtlint_counted']
        kind = 'prefix'
    else:
        fn = funcs['mtl_cshake128_counted']
        kind = 'generic'
    out = ctypes.create_string_buffer(outlen) if outlen else None
    counts = _MtlCounts()
    if kind == 'prefix':
        fn(data, len(data), outlen, out, ctypes.byref(counts))
    else:
        fn(data, len(data), n, len(n), s, len(s), outlen, out,
           ctypes.byref(counts))
    return (out.raw if out is not None else b''), counts.keccak_f, kind


_mc.set_meta('hash_backend', 'python')
_mc.set_meta('mldsa_backend', 'subprocess')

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
    if _HASH_BACKEND == 'native':
        if _mc.ENABLED:
            _t0 = time.perf_counter()
            _mc.inc('cshake128_calls_total')
            try:
                out, kf, kind = _cshake128_native(data, outlen, n, s)
                _mc.inc('cshake128_calls_native')
                _mc.inc('cshake128_calls_native_prefix' if kind == 'prefix'
                        else 'cshake128_calls_native_generic')
                if kf:
                    _mc.inc('keccak_f_calls', kf)
                    _mc.inc('keccak_f_native_calls', kf)
                return out
            finally:
                _mc.add_timer('cshake128_seconds', time.perf_counter() - _t0)
        return _cshake128_native(data, outlen, n, s)[0]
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


def mldsa_verify(msg, pub, sig, workdir, key_obj=None):
    if not _mc.ENABLED:
        return _mldsa_verify_impl(msg, pub, sig, workdir, key_obj=key_obj)
    _mc.inc('mldsa_verify_calls')
    _t0 = time.perf_counter()
    try:
        return _mldsa_verify_impl(msg, pub, sig, workdir, key_obj=key_obj)
    finally:
        _mc.add_timer('mldsa_verify_seconds', time.perf_counter() - _t0)


def _mldsa_verify_impl(msg, pub, sig, workdir, key_obj=None):
    if len(pub) != MLDSA44_PUBLIC_KEY_SIZE:
        return False, (f'ML-DSA-44 public key length {len(pub)} '
                       f'(must be {MLDSA44_PUBLIC_KEY_SIZE})')
    if len(sig) != MLDSA44_SIGNATURE_SIZE:
        return False, (f'ML-DSA-44 signature length {len(sig)} '
                       f'(must be {MLDSA44_SIGNATURE_SIZE})')
    if _mldsa_backend_name() == 'inproc':
        return _mldsa_verify_inproc(msg, pub, sig, workdir, key_obj=key_obj)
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


# Bounded LRU parse-once cache for MTL signatures.  Preverify scans a full
# signature and the per-RRSIG verify pass parses the same bytes again, as do
# repeat condensed/proof operations in Chain-ganger.  Keys are (draft, bytes)
# and every entry holds its exact signature bytes; the cache is clearable via
# clear_signature_parse_cache() and bounded by MTL_PARSE_CACHE_MAX (default
# 4096 entries; 0 disables).  Returned parsed dicts are read-only by contract.
_PARSE_CACHE_MAX = max(0, int(os.environ.get('MTL_PARSE_CACHE_MAX', '65536') or '0'))
_PARSE_CACHE = collections.OrderedDict()


def clear_signature_parse_cache():
    """Drop every cached parsed signature (bounded cache remains active)."""
    _PARSE_CACHE.clear()


def signature_parse_cache_info():
    """Return (entries, max_entries) for diagnostics/tests."""
    return len(_PARSE_CACHE), _PARSE_CACHE_MAX


def _mldsa_verify_inproc(msg, pub, sig, workdir, key_obj=None):
    global _MLDSA_INPROC
    _t = time.perf_counter() if _mc.ENABLED else 0.0
    try:
        if key_obj is not None and hasattr(key_obj, 'verify_ex'):
            ok, err = key_obj.verify_ex(msg, sig)
        else:
            if _MLDSA_INPROC is None:
                configure_mldsa_backend('inproc')
            ok, err = _MLDSA_INPROC.verify_ex(pub, msg, sig)
    except Exception as exc:
        ok, err = False, str(exc)
    if _mc.ENABLED:
        _mc.inc('mldsa_verify_inproc_calls')
        _mc.add_timer('mldsa_verify_inproc_seconds', time.perf_counter() - _t)
    if ok:
        return True, 'Signature Verified Successfully'
    return False, err or 'Signature Verification Failure'


def _parse_signature(sig, draft):
    key = None
    if _PARSE_CACHE_MAX > 0:
        try:
            key = (draft, sig)
            hash(key)
        except TypeError:
            key = None
    if key is not None:
        entry = _PARSE_CACHE.get(key)
        if entry is not None:
            parsed, err = entry
            _PARSE_CACHE.move_to_end(key)
            if _mc.ENABLED:
                _mc.inc('parse_signature_cache_hits')
                if parsed is None:
                    _mc.inc('parse_signature_error_calls')
                elif parsed['tail']:
                    _mc.inc('parse_signature_full_calls')
                else:
                    _mc.inc('parse_signature_condensed_calls')
            return parsed, err
    if _mc.ENABLED:
        _mc.inc('parse_signature_calls')
    parsed, err = _parse_signature_impl(sig, draft)
    if key is not None:
        _PARSE_CACHE[key] = (parsed, err)
        _PARSE_CACHE.move_to_end(key)
        while len(_PARSE_CACHE) > _PARSE_CACHE_MAX:
            _PARSE_CACHE.popitem(last=False)
        if _mc.ENABLED:
            _mc.inc('parse_signature_cache_misses')
    if _mc.ENABLED:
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


def _parse_signature_uncached(sig, draft):
    """Parse a signature without touching the module-global LRU cache.

    Counters match a global-cache miss (parse_signature_calls plus the
    full/condensed/error outcome counters) but parse_signature_cache_hits is
    not incremented.  Used by mtl_operation for operation-local parsed
    records.
    """
    if _mc.ENABLED:
        _mc.inc('parse_signature_calls')
    parsed, err = _parse_signature_impl(sig, draft)
    if _mc.ENABLED:
        if parsed is None:
            _mc.inc('parse_signature_error_calls')
        elif parsed['tail']:
            _mc.inc('parse_signature_full_calls')
        else:
            _mc.inc('parse_signature_condensed_calls')
    return parsed, err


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


_PRECOMPUTED_ROOTS = {}


def proof_root_input_key(parsed, msg):
    """SHA-256 of the exact proof-root inputs: SID, randomizer, leaf, rung,
    sibling list and signed message.  Precomputed roots are bound to this
    digest, never to a leaf index, SID or key tag alone."""
    h = hashlib.sha256()
    h.update(parsed['sid'])
    h.update(parsed['randomizer'])
    h.update(struct.pack('>QQQH', parsed['leaf'], parsed['rung_left'],
                         parsed['rung_right'], parsed['sibs']))
    for sib in parsed['siblings']:
        h.update(sib)
    h.update(struct.pack('>Q', len(msg)))
    h.update(msg)
    return h.digest()


def proof_roots_preload(parsed, msg, root):
    if root is not None:
        _PRECOMPUTED_ROOTS[proof_root_input_key(parsed, msg)] = bytes(root)


def proof_roots_clear():
    _PRECOMPUTED_ROOTS.clear()


def proof_root_native_available():
    return (_HASH_BACKEND == 'native' and _CSHAKE_C_FUNCS is not None
            and _CSHAKE_C_FUNCS.get('mtl_proof_root_counted') is not None)


def _proof_root_native_single(parsed, msg, rung_left, rung_right):
    fn = _CSHAKE_C_FUNCS['mtl_proof_root_counted']
    counts = _MtlCounts()
    out = ctypes.create_string_buffer(16)
    sibs = b''.join(parsed['siblings'])
    rc = fn(parsed['sid'], parsed['randomizer'], parsed['leaf'],
            msg, len(msg), int(rung_left), int(rung_right),
            sibs if sibs else None, parsed['sibs'], out, ctypes.byref(counts))
    if _mc.ENABLED:
        _mc.inc('proof_root_native_calls')
        if counts.keccak_f:
            _mc.inc('keccak_f_calls', counts.keccak_f)
            _mc.inc('keccak_f_native_calls', counts.keccak_f)
        if counts.cshake128:
            _mc.inc('cshake128_calls_total', counts.cshake128)
            _mc.inc('cshake128_calls_native', counts.cshake128)
            _mc.inc('cshake128_calls_native_prefix', counts.cshake128)
    if rc != 0:
        return None
    return out.raw


def proof_roots_batch(requests):
    """Proof roots for [(parsed, msg, rung_left, rung_right), ...].

    Uses the native batch API when the loaded library exports it and the
    native backend is selected; otherwise falls back to _proof_root_impl per
    request.  Returns 16-byte roots or None per request (None = invalid
    proof inputs, same as _proof_root_impl)."""
    if not requests:
        return []
    fn = None
    if _HASH_BACKEND == 'native' and _CSHAKE_C_FUNCS is not None:
        fn = _CSHAKE_C_FUNCS.get('mtl_proof_roots_batch_counted')
    if fn is None:
        return [_proof_root_impl(p, m, l, r) for (p, m, l, r) in requests]
    n = len(requests)
    keep = []
    descs = (_ProofDesc * n)()
    outbufs = [ctypes.create_string_buffer(16) for _ in range(n)]
    results = (ctypes.c_int * n)()
    counts = _MtlCounts()
    for i, (parsed, msg, rl, rr) in enumerate(requests):
        b_sid = ctypes.create_string_buffer(parsed['sid'])
        b_rnd = ctypes.create_string_buffer(parsed['randomizer'])
        b_msg = ctypes.create_string_buffer(msg) if msg else None
        sibs = b''.join(parsed['siblings'])
        b_sib = ctypes.create_string_buffer(sibs) if sibs else None
        keep.extend([b_sid, b_rnd, b_msg, b_sib])
        d = descs[i]
        d.sid32 = ctypes.addressof(b_sid)
        d.rand16 = ctypes.addressof(b_rnd)
        d.msg = ctypes.addressof(b_msg) if b_msg is not None else 0
        d.msglen = len(msg)
        d.sibs16 = ctypes.addressof(b_sib) if b_sib is not None else 0
        d.nsibs = parsed['sibs']
        d.leaf = parsed['leaf']
        d.rung_left = int(rl)
        d.rung_right = int(rr)
        d.out16 = ctypes.addressof(outbufs[i])
    failures = fn(descs, n, results, ctypes.byref(counts))
    if _mc.ENABLED:
        _mc.inc('proof_root_native_batch_calls')
        _mc.inc('proof_root_native_batch_proofs', n)
        if counts.keccak_f:
            _mc.inc('keccak_f_calls', counts.keccak_f)
            _mc.inc('keccak_f_native_calls', counts.keccak_f)
        if counts.cshake128:
            _mc.inc('cshake128_calls_total', counts.cshake128)
            _mc.inc('cshake128_calls_native', counts.cshake128)
            _mc.inc('cshake128_calls_native_prefix', counts.cshake128)
    if failures:
        if _mc.ENABLED:
            _mc.inc('proof_root_native_batch_failures', failures)
    return [outbufs[i].raw if results[i] == 0 else None for i in range(n)]


def _proof_root(parsed, msg, rung_left, rung_right):
    if not _mc.ENABLED:
        return _proof_root_impl(parsed, msg, rung_left, rung_right)
    _mc.inc('proof_root_calls')
    _t0 = time.perf_counter()
    try:
        return _proof_root_impl(parsed, msg, rung_left, rung_right)
    finally:
        _mc.add_timer('proof_root_seconds', time.perf_counter() - _t0)


def proof_root_cached(parsed, msg, rung_left, rung_right, precomputed=None):
    """Proof root with an optional operation-local precomputed map.

    ``precomputed`` maps proof_root_input_key(parsed, msg) to a 16-byte root
    (exact-input binding, same digest as proof_roots_preload).  The global
    _PRECOMPUTED_ROOTS map remains checked through _proof_root_impl when no
    operation-local entry matches.
    """
    if not _mc.ENABLED:
        if precomputed:
            cached = precomputed.get(proof_root_input_key(parsed, msg))
            if cached is not None:
                return cached
        return _proof_root_impl(parsed, msg, rung_left, rung_right)
    _mc.inc('proof_root_calls')
    _t0 = time.perf_counter()
    try:
        if precomputed:
            cached = precomputed.get(proof_root_input_key(parsed, msg))
            if cached is not None:
                _mc.inc('proof_root_precomputed_hits')
                return cached
        return _proof_root_impl(parsed, msg, rung_left, rung_right)
    finally:
        _mc.add_timer('proof_root_seconds', time.perf_counter() - _t0)


def _proof_root_impl(parsed, msg, rung_left, rung_right):
    if _PRECOMPUTED_ROOTS:
        cached = _PRECOMPUTED_ROOTS.get(proof_root_input_key(parsed, msg))
        if cached is not None:
            if _mc.ENABLED:
                _mc.inc('proof_root_precomputed_hits')
            return cached
    if proof_root_native_available():
        return _proof_root_native_single(parsed, msg, rung_left, rung_right)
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
    sid = parsed['sid']
    tail = parsed['tail']
    bucket = _cache_bucket(ladder_cache, sid, pubkey)
    if bucket is not None:
        _th = hashlib.sha256(tail).digest()
        if _th in bucket:
            if _mc.ENABLED:
                _mc.inc('ladder_cache_lookups')
                _mc.inc('ladder_cache_hits')
                _mc.inc('ladder_decode_skipped_cached')
            return True, 'cached signed ladder for SID ' + sid.hex()
    ladder, err = _parse_signed_ladder(tail, sid)
    if err:
        return False, err
    if _mc.ENABLED and ladder_cache is not None:
        _mc.inc('ladder_cache_lookups')
        _mc.inc('ladder_cache_misses')
    ok, out = mldsa_verify(ladder['signed_ladder'], pubkey, ladder['inner_sig'], workdir)
    if ok:
        _store_ladder(ladder_cache, sid, pubkey, ladder)
    return ok, out


def _resolve_prepared_ladder(tail, sid, ladder_parse):
    """Return (ladder_mapping, error) for an optional prepared ladder record.

    Matches _parse_signed_ladder(tail, sid) semantics: a prepared record was
    parsed with the embedded SID (tail[2:34]); if that SID differs from the
    signature header SID the error is the historical 'ladder flags/SID
    mismatch' that _parse_signed_ladder(tail, sid) would report.
    """
    if ladder_parse is None:
        return _parse_signed_ladder(tail, sid)
    if ladder_parse['err'] or ladder_parse['ladder'] is None:
        return None, ladder_parse['err'] or 'invalid signed ladder'
    if ladder_parse['sid'] != sid:
        return None, 'ladder flags/SID mismatch'
    return ladder_parse['ladder'], None


def mtl_preverify_prepared(parsed, pubkey, workdir, draft='07',
                           ladder_cache=None, ladder_parse=None,
                           authenticate=None, tailhash=None):
    """Preverify a pre-parsed full signature (operation-prepared record)."""
    if _mc.ENABLED:
        _mc.inc('mtl_preverify_calls')
    if parsed is None:
        return False, 'parse error'
    if not parsed['tail']:
        return False, 'condensed signature has no signed ladder'
    sid = parsed['sid']
    tail = parsed['tail']
    if tailhash is None:
        tailhash = hashlib.sha256(tail).digest()
    bucket = _cache_bucket(ladder_cache, sid, pubkey)
    if bucket is not None and tailhash in bucket:
        if _mc.ENABLED:
            _mc.inc('ladder_cache_lookups')
            _mc.inc('ladder_cache_hits')
            _mc.inc('ladder_decode_skipped_cached')
        return True, 'cached signed ladder for SID ' + sid.hex()
    ladder, err = _resolve_prepared_ladder(tail, sid, ladder_parse)
    if err:
        return False, err
    if _mc.ENABLED and ladder_cache is not None:
        _mc.inc('ladder_cache_lookups')
        _mc.inc('ladder_cache_misses')
    if authenticate is not None:
        ok, out = authenticate(pubkey, ladder, tailhash)
    else:
        ok, out = mldsa_verify(ladder['signed_ladder'], pubkey,
                               ladder['inner_sig'], workdir)
    if ok:
        _store_ladder(ladder_cache, sid, pubkey, ladder)
    return ok, out


def mtl_verify_prepared(parsed, msg, pubkey, workdir, draft='05',
                        ladder_cache=None, authenticate=None,
                        precomputed_roots=None, ladder_parse=None,
                        tailhash=None):
    """mtl_verify using a pre-parsed signature record (operation-prepared)."""
    if not _mc.ENABLED:
        return _mtl_verify_prepared_impl(
            parsed, msg, pubkey, workdir, draft=draft,
            ladder_cache=ladder_cache, authenticate=authenticate,
            precomputed_roots=precomputed_roots,
            ladder_parse=ladder_parse, tailhash=tailhash)
    _mc.inc('mtl_verify_calls')
    _t0 = time.perf_counter()
    try:
        return _mtl_verify_prepared_impl(
            parsed, msg, pubkey, workdir, draft=draft,
            ladder_cache=ladder_cache, authenticate=authenticate,
            precomputed_roots=precomputed_roots,
            ladder_parse=ladder_parse, tailhash=tailhash)
    finally:
        _mc.add_timer('mtl_verify_seconds', time.perf_counter() - _t0)


def _mtl_verify_prepared_impl(parsed, msg, pubkey, workdir, draft='05',
                              ladder_cache=None, authenticate=None,
                              precomputed_roots=None, ladder_parse=None,
                              tailhash=None):
    if parsed is None:
        return False, False, 'parse error'
    if _mc.ENABLED:
        _mc.inc('rrsig_full_verifications' if parsed['tail']
                else 'rrsig_condensed_verifications')
    sid = parsed['sid']
    rung_left = parsed['rung_left']
    rung_right = parsed['rung_right']
    rung = (rung_left, rung_right)
    if parsed['tail']:
        tail = parsed['tail']
        if tailhash is None:
            tailhash = hashlib.sha256(tail).digest()
        bucket = _cache_bucket(ladder_cache, sid, pubkey)
        cached = None
        if bucket is not None:
            cached = bucket.get(tailhash)
        if cached is not None:
            root = proof_root_cached(parsed, msg, rung_left, rung_right,
                                     precomputed_roots)
            if root is None or root != cached['rungs'].get(rung):
                return False, False, 'Merkle path mismatch'
            if _mc.ENABLED:
                _mc.inc('ladder_cache_lookups')
                _mc.inc('ladder_cache_hits')
                _mc.inc('ladder_decode_skipped_cached')
            return True, True, 'signed ladder reused for SID ' + sid.hex()
        ladder, err = _resolve_prepared_ladder(tail, sid, ladder_parse)
        if err:
            return False, False, err
        root = proof_root_cached(parsed, msg, rung_left, rung_right,
                                 precomputed_roots)
        if root is None or root != ladder['rungs'].get(rung):
            return False, False, 'Merkle path mismatch'
        if _mc.ENABLED and ladder_cache is not None:
            _mc.inc('ladder_cache_lookups')
            _mc.inc('ladder_cache_misses')
        if authenticate is not None:
            ok, out = authenticate(pubkey, ladder, tailhash)
        else:
            ok, out = mldsa_verify(ladder['signed_ladder'], pubkey,
                                   ladder['inner_sig'], workdir)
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
    root = proof_root_cached(parsed, msg, rung_left, rung_right,
                             precomputed_roots)
    if root is not None:
        for ladder in bucket.values():
            if _mc.ENABLED:
                _mc.inc('condensed_candidate_ladders_examined')
            if rung in ladder['rungs'] and root == ladder['rungs'][rung]:
                return True, True, 'signed ladder reused for SID ' + sid.hex()
    return False, False, 'no signed ladder matches condensed signature'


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
        tail = parsed['tail']
        bucket = _cache_bucket(ladder_cache, sid, pubkey)
        cached = None
        if bucket is not None:
            cached = bucket.get(hashlib.sha256(tail).digest())
        if cached is not None:
            root = _proof_root(parsed, msg, rung_left, rung_right)
            if root is None or root != cached['rungs'].get(rung):
                return False, False, 'Merkle path mismatch'
            if _mc.ENABLED:
                _mc.inc('ladder_cache_lookups')
                _mc.inc('ladder_cache_hits')
                _mc.inc('ladder_decode_skipped_cached')
            return True, True, 'signed ladder reused for SID ' + sid.hex()
        ladder, err = _parse_signed_ladder(tail, sid)
        if err:
            return False, False, err
        root = _proof_root(parsed, msg, rung_left, rung_right)
        if root is None or root != ladder['rungs'].get(rung):
            return False, False, 'Merkle path mismatch'
        if _mc.ENABLED and ladder_cache is not None:
            _mc.inc('ladder_cache_lookups')
            _mc.inc('ladder_cache_misses')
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
