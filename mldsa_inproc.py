"""In-process OpenSSL ML-DSA-44 (DNSSEC algorithms 18 and 19) via ctypes.

This module talks directly to libcrypto's EVP interface; it never spawns a
subprocess.  It is used by the toolkit's ``mldsa44.mldsa_verify`` and
``Mint.SignerKey.sign`` when the in-process ML-DSA backend is selected.

Public API
----------
verify(pub_raw, msg, sig) -> bool
    Verify an ML-DSA-44 signature.  ``pub_raw`` is the 1312-byte DNSKEY
    algorithm-specific public key, ``sig`` the 2420-byte raw signature.
    A small content-addressed public-key cache is used.
verify_ex(pub_raw, msg, sig) -> (bool, str)
    Same, but returns the toolkit-compatible ``(ok, error_text)`` pair
    (error_text is '' on success and on a plain crypto mismatch).
sign(priv, msg, deterministic=False) -> bytes
    Sign ``msg`` (2420-byte ML-DSA-44 signature).  ``priv`` may be a
    ``PrivateKey``, a path to a PEM or DER PKCS#8 private key, PEM/DER
    bytes, or a raw 2560-byte expanded ML-DSA-44 private key.  (OpenSSL
    3.5.3 rejects a bare 32-byte seed in EVP_PKEY_new_raw_private_key_ex
    and in a seed-only PKCS#8.)  Path/bytes keys are cached with rollover
    validation.
derive_public_key(priv) -> bytes
    Return the 1312-byte raw DNSKEY public key for a private key.
load_private_key(priv) -> PrivateKey
    Explicit, caller-owned key handle (no cache lookup).
PublicKey(raw), PrivateKey(...)
    Context-managed key handles with explicit per-operation ownership.
clear_cache()
    Drop all cached handles (in-flight operations keep their references).

Lifecycle / rollover
--------------------
Every key wrapper owns one reference to an internal ``_KeyHandle`` that in
turn owns the ``EVP_PKEY*``.  Each sign/verify acquires its own reference
(lease) for the duration of the call.  ``close()`` is idempotent, rejects new
operations with ``KeyClosedError``, and defers ``EVP_PKEY_free`` until no
in-flight operation still holds a lease.  All lifecycle state transitions are
protected by locks.

The path cache validates entries against file identity (st_dev, st_ino,
st_mtime_ns, st_size, st_ctime_ns).  When a key file is atomically replaced,
the next lookup loads the new key and releases the cache's reference to the
old key; operations that already acquired the old handle continue safely and
the old ``EVP_PKEY`` is freed when its last lease ends.  The bytes cache is
content-addressed by SHA-256 digest, so it cannot go stale.

Signing is hedged by default, matching ``openssl pkeyutl -sign`` without
options.  ``deterministic=True`` sets the OpenSSL 3.5 ML-DSA signature
parameter ``deterministic=1`` (via ``EVP_DigestSignInit_ex``), which is the
same parameter exposed by the CLI as ``-pkeyopt deterministic:1``.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
import threading
import weakref

MLDSA44_PUBLIC_KEY_SIZE = 1312
MLDSA44_SIGNATURE_SIZE = 2420
MLDSA44_EXPANDED_PRIVATE_KEY_SIZE = 2560
KEYTYPE = b'ML-DSA-44'

_c_void_p = ctypes.c_void_p
_c_char_p = ctypes.c_char_p
_c_int = ctypes.c_int
_c_size_t = ctypes.c_size_t
_c_ulong = ctypes.c_ulong
_c_long = ctypes.c_long
_POINTER_SIZE_T = ctypes.POINTER(_c_size_t)
_POINTER_VOID_P = ctypes.POINTER(_c_void_p)

OSSL_PARAM_INTEGER = 1


class KeyClosedError(RuntimeError):
    """Raised when an operation is attempted on a closed key handle."""


class _OSSLParam(ctypes.Structure):
    _fields_ = [
        ('key', ctypes.c_char_p),
        ('data_type', ctypes.c_uint),
        ('data', ctypes.c_void_p),
        ('data_size', ctypes.c_size_t),
        ('return_size', ctypes.c_size_t),
    ]


def _find_libcrypto():
    env = (os.environ.get('MLDSA_INPROC_LIBCRYPTO')
           or os.environ.get('LIBCRYPTO_PATH'))
    candidates = []
    if env:
        candidates.append(env)
    candidates.extend([
        '/usr/lib64/libcrypto.so.3',
        '/lib64/libcrypto.so.3',
        '/usr/lib/x86_64-linux-gnu/libcrypto.so.3',
        '/lib/x86_64-linux-gnu/libcrypto.so.3',
    ])
    found = ctypes.util.find_library('crypto')
    if found:
        candidates.append(found)
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            return ctypes.CDLL(cand), cand
        except OSError:
            continue
    raise ImportError('mldsa_inproc: cannot load libcrypto (tried %r)' % (candidates,))


_lib, _LIB_PATH = _find_libcrypto()


def _bind(name, restype, argtypes):
    try:
        fn = getattr(_lib, name)
    except AttributeError as exc:
        raise ImportError(f'mldsa_inproc: libcrypto {_LIB_PATH!r} lacks {name}') from exc
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


_PKEY_new_raw_public_key_ex = _bind(
    'EVP_PKEY_new_raw_public_key_ex', _c_void_p,
    [_c_void_p, _c_char_p, _c_char_p, _c_char_p, _c_size_t])
_PKEY_new_raw_private_key_ex = _bind(
    'EVP_PKEY_new_raw_private_key_ex', _c_void_p,
    [_c_void_p, _c_char_p, _c_char_p, _c_char_p, _c_size_t])
_PKEY_free = _bind('EVP_PKEY_free', None, [_c_void_p])
_PKEY_get_raw_public_key = _bind(
    'EVP_PKEY_get_raw_public_key', _c_int,
    [_c_void_p, _c_char_p, _POINTER_SIZE_T])
_BIO_new_mem_buf = _bind('BIO_new_mem_buf', _c_void_p, [_c_char_p, _c_int])
_BIO_free = _bind('BIO_free', _c_int, [_c_void_p])
_PEM_read_bio_PrivateKey = _bind(
    'PEM_read_bio_PrivateKey', _c_void_p,
    [_c_void_p, _POINTER_VOID_P, _c_void_p, _c_void_p])
_d2i_AutoPrivateKey = _bind(
    'd2i_AutoPrivateKey', _c_void_p,
    [_c_void_p, _POINTER_VOID_P, _c_long])
_MD_CTX_new = _bind('EVP_MD_CTX_new', _c_void_p, [])
_MD_CTX_free = _bind('EVP_MD_CTX_free', None, [_c_void_p])
_DigestSignInit_ex = _bind(
    'EVP_DigestSignInit_ex', _c_int,
    [_c_void_p, _POINTER_VOID_P, _c_char_p, _c_void_p, _c_char_p,
     _c_void_p, ctypes.POINTER(_OSSLParam)])
_DigestSign = _bind(
    'EVP_DigestSign', _c_int,
    [_c_void_p, _c_char_p, _POINTER_SIZE_T, _c_char_p, _c_size_t])
_DigestVerifyInit_ex = _bind(
    'EVP_DigestVerifyInit_ex', _c_int,
    [_c_void_p, _POINTER_VOID_P, _c_char_p, _c_void_p, _c_char_p,
     _c_void_p, ctypes.POINTER(_OSSLParam)])
_DigestVerify = _bind(
    'EVP_DigestVerify', _c_int,
    [_c_void_p, _c_char_p, _c_size_t, _c_char_p, _c_size_t])
_ERR_get_error = _bind('ERR_get_error', _c_ulong, [])
_ERR_clear_error = _bind('ERR_clear_error', None, [])
_ERR_error_string_n = _bind(
    'ERR_error_string_n', None, [_c_ulong, _c_char_p, _c_size_t])


def libcrypto_path():
    """Path/name of the libcrypto shared object this module is bound to."""
    return _LIB_PATH


def _drain_errors():
    msgs = []
    while True:
        code = _ERR_get_error()
        if not code:
            break
        buf = ctypes.create_string_buffer(256)
        _ERR_error_string_n(code, buf, len(buf))
        msgs.append(buf.value.decode('utf-8', 'replace'))
    return '; '.join(msgs)


def _clear_errors():
    _ERR_clear_error()


# --------------------------------------------------------------------------
# Internal reference-counted EVP_PKEY handle
# --------------------------------------------------------------------------
_live_lock = threading.Lock()
_live_handles = 0


class _Lease:
    """Per-operation reference to an EVP_PKEY; released on context exit."""

    __slots__ = ('_handle', 'pkey', '_released')

    def __init__(self, handle, pkey):
        self._handle = handle
        self.pkey = pkey
        self._released = False

    def __enter__(self):
        return self.pkey

    def __exit__(self, *exc):
        self.release()
        return False

    def release(self):
        if not self._released:
            self._released = True
            self.pkey = None
            self._handle._release_lease()

    def __del__(self):
        # Last-resort safety; normal callers use the context manager.
        try:
            self.release()
        except Exception:
            pass


class _KeyHandle:
    """Owns one EVP_PKEY* with explicit reference counting.

    ``_refs`` counts the owner reference plus every in-flight lease.
    ``release_owner``/``close`` marks the handle closed (no new leases) and
    drops the owner reference; the EVP_PKEY is freed immediately when the last
    lease ends.
    """

    __slots__ = ('_lock', '_pkey', '_refs', '_owner_released',
                 '_finalizer', '_source', '__weakref__')

    def __init__(self, pkey, source=None):
        global _live_handles
        self._lock = threading.RLock()
        self._pkey = pkey
        self._refs = 1              # owner reference
        self._owner_released = False
        self._source = source
        self._finalizer = weakref.finalize(self, _PKEY_free, pkey)
        with _live_lock:
            _live_handles += 1

    @property
    def refs(self):
        with self._lock:
            return self._refs

    @property
    def is_open(self):
        with self._lock:
            return self._pkey is not None and not self._owner_released

    def acquire(self):
        """Acquire a per-operation lease; raises KeyClosedError if closed."""
        with self._lock:
            if self._owner_released or self._pkey is None:
                raise KeyClosedError('ML-DSA-44 key handle is closed')
            self._refs += 1
            return _Lease(self, self._pkey)

    def release_owner(self):
        """Drop the owner reference (idempotent); free when no leases remain."""
        global _live_handles
        freed = False
        with self._lock:
            if self._owner_released:
                return
            self._owner_released = True
            self._refs -= 1
            if self._refs == 0:
                freed = self._free_locked()
        if freed:
            with _live_lock:
                _live_handles -= 1

    def _release_lease(self):
        global _live_handles
        freed = False
        with self._lock:
            self._refs -= 1
            if self._refs < 0:
                raise RuntimeError('mldsa_inproc: key handle refcount underflow')
            if self._refs == 0:
                freed = self._free_locked()
        if freed:
            with _live_lock:
                _live_handles -= 1

    def _free_locked(self):
        pkey = self._pkey
        self._pkey = None
        if pkey:
            self._finalizer.detach()
            _PKEY_free(pkey)
            return True
        return False

    def raw_public_key(self):
        with self._lock:
            if self._pkey is None or self._owner_released:
                raise KeyClosedError('ML-DSA-44 key handle is closed')
            return _pkey_get_raw_public(self._pkey)


def live_key_count():
    """Number of live EVP_PKEY handles (owner or in-flight leases)."""
    with _live_lock:
        return _live_handles


def _pkey_get_raw_public(pkey):
    raw_len = _c_size_t(MLDSA44_PUBLIC_KEY_SIZE)
    out = ctypes.create_string_buffer(MLDSA44_PUBLIC_KEY_SIZE)
    rc = _PKEY_get_raw_public_key(pkey, out, ctypes.byref(raw_len))
    if rc != 1 or raw_len.value != MLDSA44_PUBLIC_KEY_SIZE:
        raise ValueError(
            f'not an ML-DSA-44 private key: {_drain_errors()}')
    return out.raw[:raw_len.value]


def _verify_pkey(pkey, msg, sig):
    _clear_errors()
    ctx = _MD_CTX_new()
    if not ctx:
        raise RuntimeError(f'EVP_MD_CTX_new failed: {_drain_errors()}')
    try:
        rc = _DigestVerifyInit_ex(ctx, None, None, None, None, pkey, None)
        if rc != 1:
            raise RuntimeError(
                f'EVP_DigestVerifyInit_ex failed: {_drain_errors()}')
        rc = _DigestVerify(ctx, sig, len(sig), msg, len(msg))
    finally:
        _MD_CTX_free(ctx)
    if rc == 1:
        return True
    if rc == 0:
        return False
    raise RuntimeError(f'EVP_DigestVerify failed: {_drain_errors()}')


def _sign_pkey(pkey, msg, deterministic=False):
    _clear_errors()
    ctx = _MD_CTX_new()
    if not ctx:
        raise RuntimeError(f'EVP_MD_CTX_new failed: {_drain_errors()}')
    try:
        params = None
        keep = None
        if deterministic:
            one = _c_int(1)
            arr = (_OSSLParam * 2)()
            arr[0].key = b'deterministic'
            arr[0].data_type = OSSL_PARAM_INTEGER
            arr[0].data = ctypes.cast(ctypes.byref(one), _c_void_p)
            arr[0].data_size = ctypes.sizeof(one)
            arr[0].return_size = 0
            params = arr
            keep = one  # keep the int storage alive through the calls
        rc = _DigestSignInit_ex(ctx, None, None, None, None, pkey, params)
        if rc != 1:
            raise RuntimeError(
                f'EVP_DigestSignInit_ex failed: {_drain_errors()}')
        siglen = _c_size_t(MLDSA44_SIGNATURE_SIZE)
        sig = ctypes.create_string_buffer(MLDSA44_SIGNATURE_SIZE)
        rc = _DigestSign(ctx, sig, ctypes.byref(siglen), msg, len(msg))
        if rc != 1:
            raise RuntimeError(f'EVP_DigestSign failed: {_drain_errors()}')
        if siglen.value != MLDSA44_SIGNATURE_SIZE:
            raise RuntimeError(
                f'ML-DSA-44 signature length {siglen.value} '
                f'(must be {MLDSA44_SIGNATURE_SIZE})')
        return sig.raw[:MLDSA44_SIGNATURE_SIZE]
    finally:
        _MD_CTX_free(ctx)


class _KeyBase:
    """Shared idempotent close / context-manager logic for key handles."""

    __slots__ = ('_lock', '_handle', '_closed', '_finalizer', '__weakref__')

    def __init__(self, handle):
        self._lock = threading.RLock()
        self._handle = handle
        self._closed = False
        self._finalizer = weakref.finalize(self, handle.release_owner)

    @property
    def closed(self):
        with self._lock:
            return self._closed

    def _lease(self):
        with self._lock:
            if self._closed:
                raise KeyClosedError('ML-DSA-44 key handle is closed')
            return self._handle.acquire()

    def close(self):
        """Idempotent close; frees only after in-flight operations finish."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._finalizer.detach()
            handle = self._handle
        handle.release_owner()

    def __enter__(self):
        with self._lock:
            if self._closed:
                raise KeyClosedError('ML-DSA-44 key handle is closed')
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class PublicKey(_KeyBase):
    """ML-DSA-44 public key built from the 1312-byte raw DNSKEY bytes."""

    __slots__ = ('raw',)

    def __init__(self, raw):
        raw = bytes(raw)
        if len(raw) != MLDSA44_PUBLIC_KEY_SIZE:
            raise ValueError(
                f'ML-DSA-44 public key length {len(raw)} '
                f'(must be {MLDSA44_PUBLIC_KEY_SIZE})')
        _clear_errors()
        pkey = _PKEY_new_raw_public_key_ex(
            None, KEYTYPE, None, raw, len(raw))
        if not pkey:
            raise ValueError(
                f'cannot load ML-DSA-44 public key: {_drain_errors()}')
        self.raw = raw
        super().__init__(_KeyHandle(pkey, source='public'))

    def verify(self, msg, sig):
        """Return True iff ``sig`` is a valid ML-DSA-44 signature over ``msg``."""
        with self._lease() as pkey:
            if not isinstance(msg, (bytes, bytearray, memoryview)):
                raise TypeError('msg must be bytes-like')
            if not isinstance(sig, (bytes, bytearray, memoryview)):
                raise TypeError('sig must be bytes-like')
            if len(sig) != MLDSA44_SIGNATURE_SIZE:
                return False
            return _verify_pkey(pkey, bytes(msg), bytes(sig))

    def verify_ex(self, msg, sig):
        """Return (bool, error_text); malformed lengths are reported, not raised."""
        with self._lock:
            if self._closed:
                raise KeyClosedError('ML-DSA-44 public key handle is closed')
        if len(sig) != MLDSA44_SIGNATURE_SIZE:
            return False, (f'ML-DSA-44 signature length {len(sig)} '
                           f'(must be {MLDSA44_SIGNATURE_SIZE})')
        try:
            return self.verify(msg, sig), ''
        except Exception as exc:
            return False, str(exc)


class PrivateKey(_KeyBase):
    """ML-DSA-44 private key (PEM/DER PKCS#8 or raw 2560-byte expanded key)."""

    __slots__ = ('public_raw', '_source')

    def __init__(self, material, source=None):
        self._source = source
        if isinstance(material, PrivateKey):
            raise TypeError('pass the PrivateKey instance directly instead of copying it')
        raw = bytes(material)
        _clear_errors()
        if raw.lstrip().startswith(b'-----BEGIN'):
            bio = _BIO_new_mem_buf(raw, len(raw))
            if not bio:
                raise ValueError(f'cannot allocate BIO: {_drain_errors()}')
            try:
                pkey = _PEM_read_bio_PrivateKey(bio, None, None, None)
            finally:
                _BIO_free(bio)
            if not pkey:
                raise ValueError(f'cannot read PEM private key: {_drain_errors()}')
        elif len(raw) == MLDSA44_EXPANDED_PRIVATE_KEY_SIZE:
            pkey = _PKEY_new_raw_private_key_ex(
                None, KEYTYPE, None, raw, len(raw))
            if not pkey:
                raise ValueError(
                    f'cannot load raw ML-DSA-44 private key: {_drain_errors()}')
        else:
            buf = ctypes.create_string_buffer(raw, len(raw))
            p = _c_void_p(ctypes.addressof(buf))
            pkey = _d2i_AutoPrivateKey(None, ctypes.byref(p), len(raw))
            if not pkey:
                raise ValueError(f'cannot read DER private key: {_drain_errors()}')
            consumed = (p.value or 0) - ctypes.addressof(buf)
            if consumed != len(raw):
                _PKEY_free(pkey)
                raise ValueError(
                    f'DER private key has {len(raw) - consumed} trailing bytes')
        handle = _KeyHandle(pkey, source=source)
        try:
            public_raw = _pkey_get_raw_public(pkey)
        except Exception:
            handle.release_owner()
            raise
        self.public_raw = public_raw
        super().__init__(handle)

    def sign(self, msg, deterministic=False):
        """Sign msg in-process; returns 2420 raw signature bytes."""
        with self._lease() as pkey:
            if not isinstance(msg, (bytes, bytearray, memoryview)):
                raise TypeError('msg must be bytes-like')
            return _sign_pkey(pkey, bytes(msg), bool(deterministic))


class _CacheEntry:
    __slots__ = ('identity', 'key')

    def __init__(self, identity, key):
        self.identity = identity
        self.key = key


# --------------------------------------------------------------------------
# Convenience functions with validated key caches
# --------------------------------------------------------------------------
_cache_lock = threading.RLock()
_pub_cache = {}          # raw pub bytes -> PublicKey (cache-owned, never exposed)
_priv_path_cache = {}    # abspath -> _CacheEntry(identity, PrivateKey)
_priv_bytes_cache = {}   # sha256 content digest -> PrivateKey
_CACHE_MAX = 64


def _file_identity(st):
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size,
            getattr(st, 'st_ctime_ns', 0))


def _acquire_public(raw):
    """Return a lease for the cached public key matching ``raw``."""
    with _cache_lock:
        pk = _pub_cache.get(raw)
        if pk is None:
            pk = PublicKey(raw)
            if len(_pub_cache) >= _CACHE_MAX:
                old = list(_pub_cache.values())
                _pub_cache.clear()
                for item in old:
                    item.close()
            _pub_cache[raw] = pk
        return pk._lease()


def _acquire_private_path(path):
    path = os.path.abspath(os.fspath(path))
    for _attempt in range(4):
        st = os.stat(path)
        identity = _file_identity(st)
        with _cache_lock:
            entry = _priv_path_cache.get(path)
            if entry is not None and entry.identity == identity:
                return entry.key._lease()
        with open(path, 'rb') as f:
            fst = os.fstat(f.fileno())
            fidentity = _file_identity(fst)
            if fidentity != identity:
                continue
            raw = f.read()
        # Load outside the cache lock; re-check identity before installing.
        key = PrivateKey(raw, source=path)
        try:
            st2 = os.stat(path)
            identity2 = _file_identity(st2)
        except OSError:
            key.close()
            raise
        with _cache_lock:
            if identity2 != fidentity:
                # File rolled over while loading; discard and retry.
                key.close()
                continue
            old = _priv_path_cache.get(path)
            if old is not None:
                old.key.close()
            _priv_path_cache[path] = _CacheEntry(fidentity, key)
            while len(_priv_path_cache) > _CACHE_MAX:
                victim = next(iter(_priv_path_cache))
                if victim == path:
                    break
                old_entry = _priv_path_cache.pop(victim)
                old_entry.key.close()
            return key._lease()
    raise OSError(f'{path}: key file changed repeatedly while loading')


def _acquire_private_bytes(raw):
    digest = hashlib.sha256(raw).digest()
    with _cache_lock:
        key = _priv_bytes_cache.get(digest)
        if key is None:
            key = PrivateKey(raw, source='bytes')
            if len(_priv_bytes_cache) >= _CACHE_MAX:
                old = list(_priv_bytes_cache.values())
                _priv_bytes_cache.clear()
                for item in old:
                    item.close()
            _priv_bytes_cache[digest] = key
        return key._lease()


def _acquire_private(priv):
    if isinstance(priv, PrivateKey):
        return priv._lease()
    if isinstance(priv, PublicKey):
        raise TypeError('expected a private key, got PublicKey')
    if isinstance(priv, (str, os.PathLike)):
        return _acquire_private_path(priv)
    if isinstance(priv, (bytes, bytearray, memoryview)):
        return _acquire_private_bytes(bytes(priv))
    raise TypeError('private key must be a PrivateKey, path, PEM/DER bytes, '
                    'or 2560-byte expanded private key')


def clear_cache():
    """Drop cached PublicKey/PrivateKey handles.

    In-flight operations keep their leases; handles are freed when the last
    lease ends.
    """
    with _cache_lock:
        pubs = list(_pub_cache.values())
        _pub_cache.clear()
        privs = [entry.key for entry in _priv_path_cache.values()]
        _priv_path_cache.clear()
        privs.extend(_priv_bytes_cache.values())
        _priv_bytes_cache.clear()
    for item in pubs:
        item.close()
    for item in privs:
        item.close()


def cache_info():
    """Snapshot of cache sizes and live handle count (diagnostics/tests)."""
    with _cache_lock:
        return {
            'public_entries': len(_pub_cache),
            'private_path_entries': sorted(_priv_path_cache),
            'private_bytes_entries': len(_priv_bytes_cache),
            'live_keys': live_key_count(),
        }


def _private_key_from_material(priv):
    """Return an explicit PrivateKey (kept for API compatibility)."""
    return load_private_key(priv)


def load_private_key(priv):
    """Return an explicit, caller-owned PrivateKey for path/bytes/PrivateKey."""
    if isinstance(priv, PrivateKey):
        return priv
    if isinstance(priv, (str, os.PathLike)):
        path = os.fspath(priv)
        with open(path, 'rb') as f:
            return PrivateKey(f.read(), source=path)
    if isinstance(priv, PublicKey):
        raise TypeError('expected a private key, got PublicKey')
    return PrivateKey(priv)


def derive_public_key(priv):
    """Return the 1312-byte raw ML-DSA-44 public key for a private key."""
    with _acquire_private(priv) as pkey:
        return _pkey_get_raw_public(pkey)


def verify(pub_raw, msg, sig):
    """Verify an ML-DSA-44 signature; returns bool.  Public keys are cached."""
    if isinstance(pub_raw, PublicKey):
        return pub_raw.verify(msg, sig)
    pub_raw = bytes(pub_raw)
    if len(pub_raw) != MLDSA44_PUBLIC_KEY_SIZE:
        return False
    if not isinstance(sig, (bytes, bytearray, memoryview)):
        raise TypeError('sig must be bytes-like')
    if len(sig) != MLDSA44_SIGNATURE_SIZE:
        return False
    if not isinstance(msg, (bytes, bytearray, memoryview)):
        raise TypeError('msg must be bytes-like')
    with _acquire_public(pub_raw) as pkey:
        return _verify_pkey(pkey, bytes(msg), bytes(sig))


def verify_ex(pub_raw, msg, sig):
    """Toolkit-compatible (bool, error_text) verification wrapper."""
    if isinstance(pub_raw, PublicKey):
        return pub_raw.verify_ex(msg, sig)
    pub_raw = bytes(pub_raw)
    if len(pub_raw) != MLDSA44_PUBLIC_KEY_SIZE:
        return False, (f'ML-DSA-44 public key length {len(pub_raw)} '
                       f'(must be {MLDSA44_PUBLIC_KEY_SIZE})')
    if len(sig) != MLDSA44_SIGNATURE_SIZE:
        return False, (f'ML-DSA-44 signature length {len(sig)} '
                       f'(must be {MLDSA44_SIGNATURE_SIZE})')
    try:
        with _acquire_public(pub_raw) as pkey:
            return _verify_pkey(pkey, bytes(msg), bytes(sig)), ''
    except Exception as exc:
        return False, str(exc)


def verify_uncached(pub_raw, msg, sig):
    """Verify without the public-key cache (constructs a fresh key handle)."""
    if len(pub_raw) != MLDSA44_PUBLIC_KEY_SIZE:
        return False
    if len(sig) != MLDSA44_SIGNATURE_SIZE:
        return False
    with PublicKey(pub_raw) as pk:
        return pk.verify(msg, sig)


def sign(priv, msg, deterministic=False):
    """Sign msg with an ML-DSA-44 private key; returns 2420 signature bytes."""
    if isinstance(priv, PrivateKey):
        return priv.sign(msg, deterministic=deterministic)
    with _acquire_private(priv) as pkey:
        if not isinstance(msg, (bytes, bytearray, memoryview)):
            raise TypeError('msg must be bytes-like')
        return _sign_pkey(pkey, bytes(msg), bool(deterministic))
