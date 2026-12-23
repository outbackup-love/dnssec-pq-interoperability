"""Lean prepared-call interface for the B5 experimental native reuse library.

Benchmark-support module (same .so as mtl_native_reuse.py).  The conservative
wrapper copies input buffers into fresh ctypes arrays on every call; this
module avoids per-call allocation:

  * FastReuse.proof_root(bytes, ...) passes Python bytes straight through
    ctypes as ``c_char_p`` (no copies) and reuses one 16-byte output buffer.
  * PreparedBatch builds the ``mtl_proof_desc_t`` array and per-request keep
    buffers ONCE (preparation cost measured separately by the harness); one
    ``run(ctx)`` call then executes the whole native loop with the memo.
"""
import ctypes
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LIB = os.environ.get('MTL_NATIVE_REUSE_LIB',
                             os.path.join(HERE, 'libmtl_native_reuse.so'))

LP = ctypes.POINTER(ctypes.c_uint8)
U8P = LP


class FastDesc(ctypes.Structure):
    _fields_ = [
        ('sid32', ctypes.c_void_p),
        ('rand16', ctypes.c_void_p),
        ('msg', ctypes.c_void_p),
        ('msglen', ctypes.c_size_t),
        ('sibs16', ctypes.c_void_p),
        ('nsibs', ctypes.c_size_t),
        ('leaf', ctypes.c_uint64),
        ('rung_left', ctypes.c_uint64),
        ('rung_right', ctypes.c_uint64),
        ('out16', ctypes.c_void_p),
    ]


def _load(path=None):
    lib = ctypes.CDLL(path or DEFAULT_LIB)
    lib.mtl_reuse_create.argtypes = [ctypes.c_uint64]
    lib.mtl_reuse_create.restype = ctypes.c_void_p
    lib.mtl_reuse_destroy.argtypes = [ctypes.c_void_p]
    lib.mtl_reuse_destroy.restype = None
    lib.mtl_reuse_reset_stats.argtypes = [ctypes.c_void_p]
    lib.mtl_reuse_reset_stats.restype = None
    lib.mtl_reuse_stats_get.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.mtl_reuse_stats_get.restype = ctypes.c_int
    lib.mtl_reuse_proof_root.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
    lib.mtl_reuse_proof_root.restype = ctypes.c_int
    lib.mtl_reuse_proof_roots_batch.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(FastDesc), ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_int)]
    lib.mtl_reuse_proof_roots_batch.restype = ctypes.c_int
    lib.mtl_cshake128_count.argtypes = []
    lib.mtl_cshake128_count.restype = ctypes.c_uint64
    lib.mtl_keccak_f_count.argtypes = []
    lib.mtl_keccak_f_count.restype = ctypes.c_uint64
    lib.mtl_counters_reset.argtypes = []
    lib.mtl_counters_reset.restype = None
    return lib


_LIB = None


def lib():
    global _LIB
    if _LIB is None:
        _LIB = _load()
    return _LIB


class FastReuse:
    """Context with a no-copy single proof_root call."""

    def __init__(self, cap, library=None):
        self.lib = library or lib()
        self.cap = int(cap)
        self.ctx = self.lib.mtl_reuse_create(self.cap)
        if not self.ctx:
            raise MemoryError('create failed')
        self._out = (ctypes.c_uint8 * 16)()
        self._outp = ctypes.cast(self._out, ctypes.c_void_p)
        self._str_at = ctypes.string_at
        self._pr = self.lib.mtl_reuse_proof_root
        self._pr.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]

    def close(self):
        if self.ctx:
            self.lib.mtl_reuse_destroy(self.ctx)
            self.ctx = None

    def proof_root(self, sid, rand16, leaf, msg, rl, rr, sibs):
        rc = self._pr(self.ctx, sid, rand16, leaf, msg, len(msg), rl, rr,
                      sibs, len(sibs) // 16, self._outp)
        if rc != 0:
            return rc, None
        return 0, self._str_at(self._out, 16)


class PreparedBatch:
    """Descriptor array + keep-alives built once; run() is one native call."""

    def __init__(self, requests, library=None):
        self.lib = library or lib()
        n = len(requests)
        self.n = n
        self.descs = (FastDesc * max(1, n))()
        self.results = (ctypes.c_int * max(1, n))()
        self._keep = []
        self._outs = []
        for i, (sid, rand16, leaf, msg, rl, rr, sibs) in enumerate(requests):
            sid_b = bytes(sid); rand_b = bytes(rand16); msg_b = bytes(msg); sibs_b = bytes(sibs)
            # c_char_p keeps a reference to the bytes buffer; keep it alive.
            csid = ctypes.c_char_p(sid_b); crand = ctypes.c_char_p(rand_b)
            cmsg = ctypes.c_char_p(msg_b) if msg_b else ctypes.c_char_p(None)
            csibs = ctypes.c_char_p(sibs_b) if sibs_b else ctypes.c_char_p(None)
            out = (ctypes.c_uint8 * 16)()
            self._keep.extend((sid_b, rand_b, msg_b, sibs_b, csid, crand, cmsg, csibs))
            self._outs.append(out)
            d = self.descs[i]
            d.sid32 = ctypes.cast(csid, ctypes.c_void_p)
            d.rand16 = ctypes.cast(crand, ctypes.c_void_p)
            d.msg = ctypes.cast(cmsg, ctypes.c_void_p) if msg_b else None
            d.msglen = len(msg_b)
            d.sibs16 = ctypes.cast(csibs, ctypes.c_void_p) if sibs_b else None
            d.nsibs = len(sibs_b) // 16
            d.leaf = leaf
            d.rung_left = rl
            d.rung_right = rr
            d.out16 = ctypes.cast(out, ctypes.c_void_p)

    def run(self, ctx):
        """Run the whole batch; returns nfail. Roots in self._outs."""
        nfail = self.lib.mtl_reuse_proof_roots_batch(
            ctx, self.descs if self.n else None, self.n,
            self.results if self.n else None)
        return nfail

    def roots(self):
        return [bytes(o) for o in self._outs]
