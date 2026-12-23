"""ctypes wrapper for the experimental native MTLINT branch-reuse library.

LADDER LONGING / STREAM B5 native experiment.  NOT production code.

The library under test is ``libmtl_native_reuse.so`` (override with
``MTL_NATIVE_REUSE_LIB``).  It embeds the frozen toolkit cSHAKE128/Keccak-f
implementation verbatim and adds a bounded exact-input LRU memo of interior
MTL draft-07 node hashes keyed by the complete 80-byte MTLINT plaintext.

Contexts are single-threaded.  Use one NativeReuse object per thread.

CLI: python3 mtl_native_reuse.py --selftest
"""
import ctypes
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIB_PATH = os.environ.get('MTL_NATIVE_REUSE_LIB',
                          os.path.join(HERE, 'libmtl_native_reuse.so'))

LP = ctypes.POINTER(ctypes.c_uint8)


class NativeReuseError(RuntimeError):
    def __init__(self, rc, message):
        super().__init__(message)
        self.rc = rc


class ReuseStats(ctypes.Structure):
    _fields_ = [
        ('proof_calls', ctypes.c_uint64),
        ('leaf_hashes', ctypes.c_uint64),
        ('lookups', ctypes.c_uint64),
        ('hits', ctypes.c_uint64),
        ('misses', ctypes.c_uint64),
        ('inserts', ctypes.c_uint64),
        ('evictions', ctypes.c_uint64),
        ('clears', ctypes.c_uint64),
        ('cleared_entries', ctypes.c_uint64),
        ('cshake_calls', ctypes.c_uint64),
        ('keccak_f', ctypes.c_uint64),
        ('prefix_keccak_f', ctypes.c_uint64),
        ('errors', ctypes.c_uint64),
        ('max_entries', ctypes.c_uint64),
        ('entries', ctypes.c_uint64),
        ('peak_entries', ctypes.c_uint64),
        ('table_bytes', ctypes.c_uint64),
        ('alloc_calls', ctypes.c_uint64),
        ('alloc_bytes', ctypes.c_uint64),
        ('lookup_probes', ctypes.c_uint64),
    ]


class ProofDesc(ctypes.Structure):
    """Mirror of mtl_proof_desc_t in the frozen toolkit header."""
    _fields_ = [
        ('sid32', LP),
        ('rand16', LP),
        ('msg', LP),
        ('msglen', ctypes.c_size_t),
        ('sibs16', LP),
        ('nsibs', ctypes.c_size_t),
        ('leaf', ctypes.c_uint64),
        ('rung_left', ctypes.c_uint64),
        ('rung_right', ctypes.c_uint64),
        ('out16', LP),
    ]


def _configure(lib):
    lib.mtl_reuse_table_bytes.argtypes = [ctypes.c_uint64]
    lib.mtl_reuse_table_bytes.restype = ctypes.c_size_t
    lib.mtl_reuse_ctx_bytes.argtypes = []
    lib.mtl_reuse_ctx_bytes.restype = ctypes.c_size_t
    lib.mtl_reuse_entry_bytes.argtypes = []
    lib.mtl_reuse_entry_bytes.restype = ctypes.c_size_t
    lib.mtl_reuse_create.argtypes = [ctypes.c_uint64]
    lib.mtl_reuse_create.restype = ctypes.c_void_p
    lib.mtl_reuse_destroy.argtypes = [ctypes.c_void_p]
    lib.mtl_reuse_destroy.restype = None
    lib.mtl_reuse_clear.argtypes = [ctypes.c_void_p]
    lib.mtl_reuse_clear.restype = None
    lib.mtl_reuse_reset_stats.argtypes = [ctypes.c_void_p]
    lib.mtl_reuse_reset_stats.restype = None
    lib.mtl_reuse_mtlint.argtypes = [
        ctypes.c_void_p, LP, ctypes.c_uint64, ctypes.c_uint64, LP, LP, LP]
    lib.mtl_reuse_mtlint.restype = ctypes.c_int
    lib.mtl_reuse_proof_root.argtypes = [
        ctypes.c_void_p, LP, LP, ctypes.c_uint64, LP, ctypes.c_size_t,
        ctypes.c_uint64, ctypes.c_uint64, LP, ctypes.c_size_t, LP]
    lib.mtl_reuse_proof_root.restype = ctypes.c_int
    lib.mtl_reuse_proof_roots_batch.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ProofDesc), ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_int)]
    lib.mtl_reuse_proof_roots_batch.restype = ctypes.c_int
    lib.mtl_reuse_stats_get.argtypes = [ctypes.c_void_p,
                                        ctypes.POINTER(ReuseStats)]
    lib.mtl_reuse_stats_get.restype = ctypes.c_int
    lib.mtl_reuse_bucket_hash.argtypes = [LP]
    lib.mtl_reuse_bucket_hash.restype = ctypes.c_uint64
    lib.mtl_keccak_f_count.argtypes = []
    lib.mtl_keccak_f_count.restype = ctypes.c_uint64
    lib.mtl_cshake128_count.argtypes = []
    lib.mtl_cshake128_count.restype = ctypes.c_uint64
    lib.mtl_prefix_setup_keccak_f.argtypes = []
    lib.mtl_prefix_setup_keccak_f.restype = ctypes.c_uint64
    lib.mtl_instrumentation_enabled.argtypes = []
    lib.mtl_instrumentation_enabled.restype = ctypes.c_int
    lib.mtl_counters_reset.argtypes = []
    lib.mtl_counters_reset.restype = None
    return lib


def load_library(path=None):
    return _configure(ctypes.CDLL(path or LIB_PATH))


_LIB = load_library()
_LIB_LOCK = _LIB


def _as_bytes(value, name):
    if value is None:
        return b''
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f'{name} must be bytes-like')


def _fixed(value, n, name):
    b = _as_bytes(value, name)
    if len(b) != n:
        raise ValueError(f'{name} must be exactly {n} bytes, got {len(b)}')
    arr = (ctypes.c_uint8 * n).from_buffer_copy(b)
    return b, arr, ctypes.cast(arr, LP)


def _varbuf(value, name, multiple=1):
    b = _as_bytes(value, name)
    if len(b) % multiple != 0:
        raise ValueError(f'{name} length {len(b)} is not a multiple of {multiple}')
    if not b:
        return b, None, None
    arr = (ctypes.c_uint8 * len(b)).from_buffer_copy(b)
    return b, arr, ctypes.cast(arr, LP)


class NativeReuse:
    """Bounded exact-input MTLINT memo context (single-threaded)."""

    def __init__(self, max_entries, lib=None):
        if not isinstance(max_entries, int) or max_entries < 0:
            raise ValueError('max_entries must be a non-negative int')
        self._lib = lib or _LIB
        self.max_entries = max_entries
        ctx = self._lib.mtl_reuse_create(ctypes.c_uint64(max_entries))
        if not ctx:
            raise MemoryError(
                f'mtl_reuse_create({max_entries}) failed (invalid size or OOM)')
        self._ctx = ctx

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def _check(self):
        if not self._ctx:
            raise RuntimeError('NativeReuse context is closed')

    def close(self):
        """Idempotent: destroy the C context once and mark closed."""
        ctx = getattr(self, '_ctx', None)
        if ctx:
            self._lib.mtl_reuse_destroy(ctx)
            self._ctx = None

    def clear(self):
        self._check()
        self._lib.mtl_reuse_clear(self._ctx)

    def reset_stats(self):
        self._check()
        self._lib.mtl_reuse_reset_stats(self._ctx)

    def stats(self):
        self._check()
        st = ReuseStats()
        rc = self._lib.mtl_reuse_stats_get(self._ctx, ctypes.byref(st))
        if rc != 0:
            raise NativeReuseError(rc, f'mtl_reuse_stats_get rc={rc}')
        return {name: int(getattr(st, name)) for name, _ in st._fields_}

    def mtlint(self, sid, li, ri, first16, second16):
        """Memoised interior node: returns 16-byte hash or raises."""
        self._check()
        _, sid_a, sid_p = _fixed(sid, 32, 'sid')
        _, f_a, f_p = _fixed(first16, 16, 'first16')
        _, s_a, s_p = _fixed(second16, 16, 'second16')
        out = (ctypes.c_uint8 * 16)()
        rc = self._lib.mtl_reuse_mtlint(
            self._ctx, sid_p, ctypes.c_uint64(li), ctypes.c_uint64(ri),
            f_p, s_p, ctypes.cast(out, LP))
        if rc != 0:
            raise NativeReuseError(rc, f'mtl_reuse_mtlint rc={rc}')
        return bytes(out)

    def proof_root(self, sid, rand16, leaf, msg, rung_left, rung_right,
                   sibs16):
        """Returns (rc, root16); root16 is None when rc != 0."""
        self._check()
        _, sid_a, sid_p = _fixed(sid, 32, 'sid')
        _, rand_a, rand_p = _fixed(rand16, 16, 'rand16')
        msg_b, msg_a, msg_p = _varbuf(msg, 'msg')
        sibs_b, sibs_a, sibs_p = _varbuf(sibs16, 'sibs16', multiple=16)
        nsibs = len(sibs_b) // 16
        out = (ctypes.c_uint8 * 16)()
        rc = self._lib.mtl_reuse_proof_root(
            self._ctx, sid_p, rand_p, ctypes.c_uint64(leaf),
            msg_p, ctypes.c_size_t(len(msg_b)),
            ctypes.c_uint64(rung_left), ctypes.c_uint64(rung_right),
            sibs_p, ctypes.c_size_t(nsibs), ctypes.cast(out, LP))
        root = bytes(out) if rc == 0 else None
        return int(rc), root

    def proof_roots_batch(self, requests):
        """Batch proof requests.

        Each item is a dict/tuple (sid, rand16, leaf, msg, rung_left,
        rung_right, sibs16).  Returns (nfail, results, roots); roots[i] is
        16 bytes when results[i] == 0 else None.
        """
        self._check()
        reqs = []
        for idx, item in enumerate(requests):
            if isinstance(item, dict):
                vals = (item['sid'], item['rand16'], item['leaf'], item['msg'],
                        item['rung_left'], item['rung_right'], item['sibs16'])
            else:
                vals = tuple(item)
                if len(vals) != 7:
                    raise ValueError(f'request {idx} must have 7 fields')
            reqs.append(vals)
        n = len(reqs)
        if n == 0:
            rc = self._lib.mtl_reuse_proof_roots_batch(self._ctx, None, 0, None)
            if rc != 0:
                raise NativeReuseError(rc, f'batch rc={rc}')
            return 0, [], []
        descs = (ProofDesc * n)()
        results = (ctypes.c_int * n)()
        outs = []
        keep = []
        for i, (sid, rand16, leaf, msg, rl, rr, sibs16) in enumerate(reqs):
            _, sid_a, sid_p = _fixed(sid, 32, f'request[{i}].sid')
            _, rand_a, rand_p = _fixed(rand16, 16, f'request[{i}].rand16')
            msg_b, msg_a, msg_p = _varbuf(msg, f'request[{i}].msg')
            sibs_b, sibs_a, sibs_p = _varbuf(
                sibs16, f'request[{i}].sibs16', multiple=16)
            out = (ctypes.c_uint8 * 16)()
            d = descs[i]
            d.sid32 = sid_p
            d.rand16 = rand_p
            d.msg = msg_p
            d.msglen = len(msg_b)
            d.sibs16 = sibs_p
            d.nsibs = len(sibs_b) // 16
            d.leaf = leaf
            d.rung_left = rl
            d.rung_right = rr
            d.out16 = ctypes.cast(out, LP)
            keep.append((sid_a, rand_a, msg_a, sibs_a, out))
            outs.append(out)
        nfail = self._lib.mtl_reuse_proof_roots_batch(
            self._ctx, descs, n, results)
        res_list = [int(results[i]) for i in range(n)]
        roots = [bytes(outs[i]) if res_list[i] == 0 else None
                 for i in range(n)]
        return int(nfail), res_list, roots

    @staticmethod
    def table_bytes(max_entries):
        return int(_LIB.mtl_reuse_table_bytes(ctypes.c_uint64(max_entries)))


def ctx_bytes():
    return int(_LIB.mtl_reuse_ctx_bytes())


def entry_bytes():
    return int(_LIB.mtl_reuse_entry_bytes())


def bucket_hash(key80):
    """Deterministic bucket hash of a complete 80-byte MTLINT plaintext."""
    b = _as_bytes(key80, 'key80')
    if len(b) != 80:
        raise ValueError(f'key80 must be exactly 80 bytes, got {len(b)}')
    arr = (ctypes.c_uint8 * 80).from_buffer_copy(b)
    return int(_LIB.mtl_reuse_bucket_hash(ctypes.cast(arr, LP)))


def counters():
    return {
        'keccak_f': int(_LIB.mtl_keccak_f_count()),
        'cshake128': int(_LIB.mtl_cshake128_count()),
        'prefix_keccak_f': int(_LIB.mtl_prefix_setup_keccak_f()),
        'instrumentation_enabled': int(_LIB.mtl_instrumentation_enabled()),
    }


def reset_counters():
    _LIB.mtl_counters_reset()


def prefix_setup_keccak_f():
    return int(_LIB.mtl_prefix_setup_keccak_f())


def _selftest():
    sid = hashlib.sha256(b'b5-native-reuse-selftest').digest()
    rand = bytes(range(16))
    msg = b'selftest.mtl.test. 300 IN A 192.0.2.1'
    sibs = b''.join(bytes([0x40 + i]) * 16 for i in range(3))
    leaf, rl, rr = 3, 0, 7  # 3-level perfect rung
    out = {'selftest': 'mtl_native_reuse', 'ok': False}
    with NativeReuse(16) as memo:
        rc1, r1 = memo.proof_root(sid, rand, leaf, msg, rl, rr, sibs)
        s1 = memo.stats()
        rc2, r2 = memo.proof_root(sid, rand, leaf, msg, rl, rr, sibs)
        s2 = memo.stats()
        rc0, r0 = NativeReuse(0).proof_root(sid, rand, leaf, msg, rl, rr, sibs)
        a1 = memo.mtlint(sid, 1, 2, b'A' * 16, b'B' * 16)
        a2 = memo.mtlint(sid, 1, 2, b'A' * 16, b'B' * 16)
        s3 = memo.stats()
        ok = (rc1 == 0 and rc2 == 0 and rc0 == 0 and
              r1 == r2 == r0 and len(r1) == 16 and len(r0) == 16 and
              s1['leaf_hashes'] == 1 and s1['hits'] == 0 and
              s2['leaf_hashes'] == 2 and s2['hits'] == 3 and
              s2['misses'] == 3 and s2['cshake_calls'] == 5 and
              a1 == a2 and s3['hits'] == 4 and
              s3['lookup_probes'] >= s3['lookups'])
        out.update({
            'ok': bool(ok),
            'root': r1.hex() if r1 else None,
            'proof_root_rc': [rc1, rc2, rc0],
            'stats_first': s1,
            'stats_second': s2,
            'mtlint_hex': a1.hex(),
            'prefix_setup_keccak_f': prefix_setup_keccak_f(),
            'table_bytes_16': NativeReuse.table_bytes(16),
            'ctx_bytes': ctx_bytes(),
            'entry_bytes': entry_bytes(),
        })
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out['ok'] else 1


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--selftest':
        sys.exit(_selftest())
    print('usage: python3 mtl_native_reuse.py --selftest')
    sys.exit(2)
