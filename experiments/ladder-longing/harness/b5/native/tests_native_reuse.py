"""Differential, invariant and security tests for the B5 native reuse lib.

LADDER LONGING / STREAM B5 native experiment.  NOT production code.

Run from the native/ directory (or with paths made absolute):
  MTL_TOOLKIT=../reference/toolkit \
  MTL_CSHAKE_LIB=../reference/toolkit/libmtlcshake.so \
  MTL_NATIVE_REUSE_LIB=./libmtl_native_reuse.so \
  python3 tests_native_reuse.py out.json
"""
import ctypes
import hashlib
import json
import os
import random
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLKIT = os.path.abspath(os.environ.get(
    'MTL_TOOLKIT', os.path.join(ROOT, 'reference', 'toolkit')))
SPARSE_DIR = os.path.abspath(os.environ.get(
    'MTL_SPARSE_DIR', os.path.join(ROOT, 'reference', 'python_sparse')))
os.environ['MTL_TOOLKIT'] = TOOLKIT
os.environ['MTL_CSHAKE_LIB'] = os.path.abspath(os.environ.get(
    'MTL_CSHAKE_LIB', os.path.join(TOOLKIT, 'libmtlcshake.so')))
os.environ['MTL_NATIVE_REUSE_LIB'] = os.path.abspath(os.environ.get(
    'MTL_NATIVE_REUSE_LIB', os.path.join(HERE, 'libmtl_native_reuse.so')))
for p in (TOOLKIT, SPARSE_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import mldsa44 as pq  # noqa: E402
import sparse_reuse as sr  # noqa: E402
import mtl_native_reuse as nr  # noqa: E402

ZSK = os.environ.get('B5_ZSK', os.path.join(HERE, 'fixtures', 'zsk.pem'))
FIXTURE = os.environ.get(
    'B5_FIXTURE', os.path.join(HERE, 'fixtures', 'a19full-1024.signed'))
if not os.path.exists(ZSK):
    raise SystemExit(f'missing synthetic lab signing key {ZSK} '
                     '(set B5_ZSK or unpack native/fixtures/)')
if not os.path.exists(FIXTURE):
    raise SystemExit(f'missing signed real-zone fixture {FIXTURE} '
                     '(set B5_FIXTURE or unpack native/fixtures/)')
WORKDIR = os.path.join(HERE, 'work')
N_SYNTH = 256
LP = ctypes.POINTER(ctypes.c_uint8)


class FrozenCounts(ctypes.Structure):
    _fields_ = [('keccak_f', ctypes.c_uint64),
                ('cshake128', ctypes.c_uint64)]


FROZEN_LIB = os.environ['MTL_CSHAKE_LIB']
frozen = ctypes.CDLL(FROZEN_LIB)
frozen.mtl_cshake128_mtlint_counted.argtypes = [
    LP, ctypes.c_size_t, ctypes.c_size_t, LP, ctypes.POINTER(FrozenCounts)]
frozen.mtl_cshake128_mtlint_counted.restype = None
frozen.mtl_cshake128_mtlint.argtypes = [
    LP, ctypes.c_size_t, ctypes.c_size_t, LP]
frozen.mtl_cshake128_mtlint.restype = None
frozen.mtl_proof_root.argtypes = [
    LP, LP, ctypes.c_uint64, LP, ctypes.c_size_t,
    ctypes.c_uint64, ctypes.c_uint64, LP, ctypes.c_size_t, LP]
frozen.mtl_proof_root.restype = ctypes.c_int
frozen.mtl_proof_roots_batch.argtypes = [
    ctypes.POINTER(nr.ProofDesc), ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_int)]
frozen.mtl_proof_roots_batch.restype = ctypes.c_int


def bbuf(b):
    if not b:
        return None, None
    arr = (ctypes.c_uint8 * len(b)).from_buffer_copy(b)
    return arr, ctypes.cast(arr, LP)


def flip_byte(b, idx=0, mask=0x01):
    ba = bytearray(b)
    ba[idx] ^= mask
    return bytes(ba)


def key80(sid, li, ri, first16, second16):
    return sid + struct.pack('>QQ', li, ri) + first16 + second16


def frozen_mtlint(sid, li, ri, first16, second16):
    key = key80(sid, li, ri, first16, second16)
    out = (ctypes.c_uint8 * 16)()
    counts = FrozenCounts()
    _, kp = bbuf(key)
    frozen.mtl_cshake128_mtlint_counted(
        kp, 80, 16, ctypes.cast(out, LP), ctypes.byref(counts))
    return bytes(out), int(counts.keccak_f), int(counts.cshake128)


def frozen_proof(sid, rand16, leaf, msg, rl, rr, sibs):
    out = (ctypes.c_uint8 * 16)()
    sa, sp = bbuf(sid)
    ra, rp = bbuf(rand16)
    ma, mp = bbuf(msg)
    sba, sbp = bbuf(sibs)
    rc = frozen.mtl_proof_root(
        sp, rp, leaf, mp, len(msg), rl, rr, sbp, len(sibs) // 16,
        ctypes.cast(out, LP))
    return int(rc), (bytes(out) if rc == 0 else None)


def req_tuple(req):
    p, msg, rl, rr = req
    sibs = b''.join(p['siblings'])
    assert len(sibs) == 16 * p['sibs']
    return (p['sid'], p['randomizer'], int(p['leaf']), msg,
            int(rl), int(rr), sibs)


def norm_req(item):
    if isinstance(item, dict):
        return (item['sid'], item['rand16'], item['leaf'], item['msg'],
                item['rung_left'], item['rung_right'], item['sibs16'])
    vals = tuple(item)
    if len(vals) != 7:
        raise ValueError('request must have 7 fields')
    return vals


def build_descs(requests):
    n = len(requests)
    descs = (nr.ProofDesc * n)()
    results = (ctypes.c_int * n)()
    outs = []
    keep = []
    for i, item in enumerate(requests):
        sid, rand16, leaf, msg, rl, rr, sibs = norm_req(item)
        sa, sp = bbuf(sid)
        ra, rp = bbuf(rand16)
        ma, mp = bbuf(msg)
        sba, sbp = bbuf(sibs)
        out = (ctypes.c_uint8 * 16)()
        d = descs[i]
        d.sid32 = sp
        d.rand16 = rp
        d.msg = mp
        d.msglen = len(msg)
        d.sibs16 = sbp
        d.nsibs = len(sibs) // 16
        d.leaf = leaf
        d.rung_left = rl
        d.rung_right = rr
        d.out16 = ctypes.cast(out, LP)
        keep.append((sa, ra, ma, sba, out))
        outs.append(out)
    return descs, results, outs, keep


def expected_leaf_kf(msglen):
    # MTLLEAF absorbs 32+16+8+1 = 57 bytes then msg; floor(total/168)
    # block permutations plus one finalization permutation.
    return (57 + msglen) // 168 + 1


def make_key(seed):
    h = hashlib.shake_128(f'b5-key-{seed}'.encode()).digest(64)
    sid = h[:32]
    first = h[32:48]
    second = h[48:64]
    li = (seed * 2654435761 + 17) & ((1 << 64) - 1)
    ri = (li + 1 + (seed & 7)) & ((1 << 64) - 1)
    return sid, li, ri, first, second


def main():
    os.makedirs(WORKDIR, exist_ok=True)
    results = []

    def run(name, fn):
        t0 = time.perf_counter()
        try:
            details = fn()
            results.append({'test': name, 'passed': True,
                            'seconds': time.perf_counter() - t0,
                            'details': details})
            print(f'PASS {name} ({time.perf_counter() - t0:.3f}s)',
                  flush=True)
        except Exception as exc:
            results.append({'test': name, 'passed': False,
                            'seconds': time.perf_counter() - t0,
                            'error': repr(exc)})
            print(f'FAIL {name}: {exc!r}', flush=True)

    # ------------------------------------------------------------------
    # Shared setup: synthetic N=256 node set with authenticated ladder.
    # ------------------------------------------------------------------
    ns = sr.make_synthetic_node_set(N_SYNTH, ZSK, WORKDIR)
    reqs = ns['reqs']
    rung_roots = ns['rung_roots']
    assert len(reqs) == N_SYNTH
    assert all(reqs[i][0]['leaf'] == i for i in range(N_SYNTH))
    assert reqs[0][0]['sibs'] == 8
    assert ns['ladder_authenticated'] is True

    table_map = {str(c): nr.NativeReuse.table_bytes(c)
                 for c in (0, 1, 2, 4, 8, 16, 256, 1024, 4096)}

    # ------------------------------------------------------------------
    def t_table_and_lifecycle():
        entry = nr.entry_bytes()
        cbytes = nr.ctx_bytes()
        assert entry == 108, entry
        assert cbytes > 0

        def expect(cap):
            if cap == 0:
                return 0
            buckets = 16
            while buckets < 2 * cap:
                buckets <<= 1
            return buckets * 4 + cap * entry

        for cap in (0, 1, 2, 3, 4, 5, 8, 16, 17, 64, 256, 1024, 4096,
                    65537):
            got = nr.NativeReuse.table_bytes(cap)
            exp = expect(cap)
            assert got == exp, (cap, got, exp)
        assert nr.NativeReuse.table_bytes(0) == 0
        assert nr.NativeReuse.table_bytes((1 << 30) + 1) == 0
        assert nr.NativeReuse.table_bytes(1024) == 118784
        assert nr.NativeReuse.table_bytes(4096) == 475136

        per_cap = []
        for cap in (0, 4, 1024):
            with nr.NativeReuse(cap) as m:
                st = m.stats()
                assert st['max_entries'] == cap
                assert st['entries'] == 0 and st['peak_entries'] == 0
                assert st['table_bytes'] == expect(cap)
                assert st['alloc_calls'] == 1
                assert st['alloc_bytes'] == cbytes + expect(cap)
                assert st['prefix_keccak_f'] == 2
                assert st['lookup_probes'] == 0
                assert nr.prefix_setup_keccak_f() == 2
                per_cap.append({'cap': cap, 'table_bytes': st['table_bytes'],
                                'alloc_bytes': st['alloc_bytes']})
        raw_bad = nr._LIB.mtl_reuse_create(ctypes.c_uint64((1 << 30) + 1))
        assert not raw_bad, 'create above limit must fail'

        # clear / reset / close lifecycle
        with nr.NativeReuse(8) as m:
            keys = [make_key(100 + i) for i in range(5)]
            vals = [m.mtlint(*k) for k in keys]
            assert len(set(vals)) == 5
            st = m.stats()
            assert st['entries'] == 5 and st['peak_entries'] == 5
            assert st['misses'] == 5 and st['inserts'] == 5
            m.clear()
            st = m.stats()
            assert st['entries'] == 0
            assert st['clears'] == 1 and st['cleared_entries'] == 5
            assert st['peak_entries'] == 5
            assert st['table_bytes'] == expect(8)
            assert st['lookups'] == 5  # clear does not zero activity
            # reuse after clear
            v0 = m.mtlint(*keys[0])
            assert v0 == vals[0]
            st = m.stats()
            assert st['entries'] == 1 and st['misses'] == 6
            assert st['hits'] == 0
            m.reset_stats()
            st = m.stats()
            assert st['entries'] == 1 and st['peak_entries'] == 1
            for fld in ('proof_calls', 'leaf_hashes', 'lookups', 'hits',
                        'misses', 'inserts', 'evictions', 'clears',
                        'cleared_entries', 'cshake_calls', 'keccak_f',
                        'errors', 'lookup_probes'):
                assert st[fld] == 0, (fld, st[fld])
            assert st['max_entries'] == 8
            assert st['table_bytes'] == expect(8)
            assert st['alloc_calls'] == 1
            assert st['alloc_bytes'] == cbytes + expect(8)
            assert st['prefix_keccak_f'] == 2
            m.close()
            m.close()  # idempotent close
            try:
                m.stats()
                raise AssertionError('stats after close must raise')
            except RuntimeError:
                pass
        # NULL-safe destroy/clear/reset and stats_get error
        nr._LIB.mtl_reuse_destroy(None)
        nr._LIB.mtl_reuse_clear(None)
        nr._LIB.mtl_reuse_reset_stats(None)
        rc = nr._LIB.mtl_reuse_stats_get(None, None)
        assert rc == -1
        with nr.NativeReuse(0) as m:
            k = make_key(999)
            fv, _, _ = frozen_mtlint(*k)
            assert m.mtlint(*k) == fv
            st = m.stats()
            assert st['lookups'] == 1 and st['misses'] == 1
            assert st['hits'] == 0 and st['inserts'] == 0
            assert st['entries'] == 0 and st['table_bytes'] == 0
            assert st['alloc_calls'] == 1 and st['alloc_bytes'] == cbytes
        return {
            'entry_bytes': entry, 'ctx_bytes': cbytes,
            'table_bytes': table_map,
            'formula': 'table(0)=0; table(n>0)=max(16,next_pow2(2n))*4 + n*108',
            'alloc_formula': 'ctx_bytes + table_bytes, one calloc',
            'per_cap': per_cap,
            'clear_reset_close_ok': True,
        }

    # ------------------------------------------------------------------
    def t_mtlint_differential():
        rng = random.Random(20261222)
        cap = 512
        items = []
        edges = [0, 1, 2, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
        for i in range(200):
            sid = rng.randbytes(32)
            li = rng.choice(edges) if i < 30 else rng.getrandbits(64)
            ri = rng.choice(edges) if i < 30 else rng.getrandbits(64)
            first = rng.randbytes(16)
            second = rng.randbytes(16)
            items.append((sid, li, ri, first, second))
        values = []
        with nr.NativeReuse(cap) as m:
            nr.reset_counters()
            c0 = nr.counters()
            assert c0['keccak_f'] == 0 and c0['cshake128'] == 0
            for it in items:
                fv, fkf, fcs = frozen_mtlint(*it)
                assert fkf == 1 and fcs == 1
                mv = m.mtlint(*it)
                assert mv == fv and len(mv) == 16
                values.append(mv)
            st = m.stats()
            assert st['lookups'] == 200
            assert st['misses'] == 200 and st['hits'] == 0
            assert st['inserts'] == 200 and st['entries'] == 200
            assert st['cshake_calls'] == 200
            assert st['keccak_f'] == 200
            assert st['leaf_hashes'] == 0 and st['proof_calls'] == 0
            assert st['lookup_probes'] >= st['lookups']
            assert st['errors'] == 0
            c1 = nr.counters()
            assert c1['cshake128'] - c0['cshake128'] == st['cshake_calls']
            assert c1['keccak_f'] - c0['keccak_f'] == st['keccak_f']
            # repeat all: every lookup is a hit, no hash work
            for it, v in zip(items, values):
                assert m.mtlint(*it) == v
            st2 = m.stats()
            assert st2['lookups'] == 400
            assert st2['hits'] == 200 and st2['misses'] == 200
            assert st2['inserts'] == 200 and st2['entries'] == 200
            assert st2['cshake_calls'] == 200 and st2['keccak_f'] == 200
            c2 = nr.counters()
            assert c2['cshake128'] == c1['cshake128']
            assert c2['keccak_f'] == c1['keccak_f']
            repeat_stats = st2

        # Same sid/li/ri, different children => distinct entries/values.
        sid = bytes(range(32))
        a = b'A' * 16
        b = b'B' * 16
        variants = [(a, b), (flip_byte(a, 0), b), (a, flip_byte(b, 0)),
                    (b, a)]
        with nr.NativeReuse(16) as m:
            vals = []
            for first, second in variants:
                fv, _, _ = frozen_mtlint(sid, 2, 3, first, second)
                mv = m.mtlint(sid, 2, 3, first, second)
                assert mv == fv
                vals.append(mv)
            assert len(set(vals)) == 4
            st = m.stats()
            assert st['lookups'] == 4 and st['misses'] == 4
            assert st['hits'] == 0 and st['entries'] == 4
            assert st['inserts'] == 4
            assert m.mtlint(sid, 2, 3, *variants[0]) == vals[0]
            st = m.stats()
            assert st['hits'] == 1 and st['entries'] == 4

        # Explicit bucket collision, exact equality required for a hit.
        cap_b = 8  # 16 buckets
        rng2 = random.Random(777)
        seen = {}
        pair = None
        for _ in range(200):
            sid = rng2.randbytes(32)
            li = rng2.getrandbits(64)
            ri = rng2.getrandbits(64)
            f = rng2.randbytes(16)
            s = rng2.randbytes(16)
            k = key80(sid, li, ri, f, s)
            bkt = nr.bucket_hash(k) & 15
            if bkt in seen and seen[bkt][0] != k:
                pair = (seen[bkt][1], (sid, li, ri, f, s), bkt)
                break
            seen.setdefault(bkt, (k, (sid, li, ri, f, s)))
        assert pair is not None, 'failed to find a bucket collision'
        (ka, kb, bkt) = pair
        assert (nr.bucket_hash(key80(*ka)) & 15) == bkt
        assert (nr.bucket_hash(key80(*kb)) & 15) == bkt
        with nr.NativeReuse(cap_b) as m:
            va, _, _ = frozen_mtlint(*ka)
            vb, _, _ = frozen_mtlint(*kb)
            p0 = m.stats()['lookup_probes']
            assert m.mtlint(*ka) == va
            p1 = m.stats()['lookup_probes']
            assert m.mtlint(*kb) == vb
            p2 = m.stats()['lookup_probes']
            st = m.stats()
            assert st['misses'] == 2 and st['inserts'] == 2
            assert st['entries'] == 2 and st['hits'] == 0
            # B's first probe inspects the colliding slot then another slot.
            assert (p2 - p1) >= 2, (p1, p2)
            assert m.mtlint(*ka) == va
            assert m.mtlint(*kb) == vb
            st = m.stats()
            assert st['hits'] == 2 and st['entries'] == 2
            collision_probes = {'A_probe_steps': p1 - p0,
                                'B_probe_steps': p2 - p1}

        # Disabled cap 0 pass-through.
        with nr.NativeReuse(0) as m0:
            nr.reset_counters()
            c0 = nr.counters()
            for it, v in zip(items, values):
                assert m0.mtlint(*it) == v
            st = m0.stats()
            assert st['lookups'] == 200 and st['hits'] == 0
            assert st['misses'] == 200 and st['inserts'] == 0
            assert st['entries'] == 0 and st['peak_entries'] == 0
            assert st['cshake_calls'] == 200 and st['keccak_f'] == 200
            assert st['table_bytes'] == 0
            assert st['alloc_calls'] == 1
            assert st['alloc_bytes'] == nr.ctx_bytes()
            c1 = nr.counters()
            assert c1['cshake128'] - c0['cshake128'] == 200
            assert c1['keccak_f'] - c0['keccak_f'] == 200
            disabled_stats = st
        return {
            'random_plaintexts': 200,
            'first_pass': {'lookups': 200, 'misses': 200, 'hits': 0,
                           'entries': 200, 'cshake_calls': 200},
            'repeat_pass': {k: repeat_stats[k] for k in (
                'lookups', 'hits', 'misses', 'inserts', 'entries',
                'cshake_calls', 'keccak_f')},
            'same_prefix_distinct_children': {
                'variants': 4, 'distinct_values': 4, 'entries': 4},
            'bucket_collision': {
                'bucket': bkt, 'probes': collision_probes,
                'distinct_entries': 2, 'both_hits_after_insert': True,
                'values': [va.hex(), vb.hex()]},
            'disabled_cap0': {k: disabled_stats[k] for k in (
                'lookups', 'misses', 'hits', 'inserts', 'entries',
                'cshake_calls', 'keccak_f', 'table_bytes')},
        }

    # ------------------------------------------------------------------
    def t_proof_root_differential():
        order = list(range(N_SYNTH))
        rng = random.Random(4242)
        order += [rng.randrange(N_SYNTH) for _ in range(64)]
        with nr.NativeReuse(4096) as m:
            nr.reset_counters()
            c0 = nr.counters()
            for i, leaf in enumerate(order):
                sid, rand16, lf, msg, rl, rr, sibs = req_tuple(reqs[leaf])
                assert lf == leaf
                frc, froot = frozen_proof(sid, rand16, lf, msg, rl, rr, sibs)
                rc, root = m.proof_root(sid, rand16, lf, msg, rl, rr, sibs)
                assert rc == 0 and frc == 0, (i, leaf, rc, frc)
                assert root == froot, (i, leaf)
                assert root == rung_roots[(rl, rr)], (i, leaf)
            st = m.stats()
            assert st['proof_calls'] == 320
            assert st['leaf_hashes'] == 320
            assert st['lookups'] == 320 * 8
            assert st['misses'] == 255, st['misses']
            assert st['hits'] == 320 * 8 - 255
            assert st['inserts'] == 255 and st['entries'] == 255
            assert st['peak_entries'] == 255 and st['evictions'] == 0
            assert st['cshake_calls'] == 320 + 255
            expected_kf = sum(expected_leaf_kf(len(reqs[i][1]))
                              for i in order) + 255
            assert st['keccak_f'] == expected_kf
            c1 = nr.counters()
            assert c1['cshake128'] - c0['cshake128'] == st['cshake_calls']
            assert c1['keccak_f'] - c0['keccak_f'] == st['keccak_f']
            full_stats = st

        # rung size 1 (nsibs = 0): root is the leaf hash.
        sid = hashlib.sha256(b'rung1').digest()
        rand16 = bytes(range(16))
        msg = b'rung1.test. 300 IN A 192.0.2.9'
        frc, froot = frozen_proof(sid, rand16, 5, msg, 5, 5, b'')
        with nr.NativeReuse(8) as m:
            rc, root = m.proof_root(sid, rand16, 5, msg, 5, 5, b'')
            assert rc == 0 and frc == 0 and root == froot
            st = m.stats()
            assert st['leaf_hashes'] == 1 and st['lookups'] == 0
            assert st['cshake_calls'] == 1
            assert st['keccak_f'] == expected_leaf_kf(len(msg))
        frc, froot = frozen_proof(sid, rand16, 5, msg, 5, 6, b'')
        with nr.NativeReuse(8) as m:
            rc, root = m.proof_root(sid, rand16, 5, msg, 5, 6, b'')
            assert frc == -4 and rc == -4 and root is None
            assert m.stats()['errors'] == 1

        # depth 16 and depth 64 (MAX_SIBS boundary), arbitrary digests.
        rng = random.Random(99)
        sid = rng.randbytes(32)
        rand16 = rng.randbytes(16)
        msg = b'depth-test.mtl.test. 300 IN A 192.0.2.77'
        sibs16 = b''.join(rng.randbytes(16) for _ in range(16))
        frc, froot = frozen_proof(sid, rand16, 12345, msg, 0, 65535, sibs16)
        with nr.NativeReuse(2048) as m:
            rc, root = m.proof_root(
                sid, rand16, 12345, msg, 0, 65535, sibs16)
            assert rc == 0 and frc == 0 and root == froot
            st = m.stats()
            assert st['lookups'] == 16 and st['misses'] == 16
            assert st['cshake_calls'] == 17
        sibs64 = b''.join(rng.randbytes(16) for _ in range(64))
        leaf64 = (1 << 63) + 123
        frc, froot = frozen_proof(
            sid, rand16, leaf64, msg, 0, (1 << 64) - 1, sibs64)
        with nr.NativeReuse(256) as m:
            rc, root = m.proof_root(
                sid, rand16, leaf64, msg, 0, (1 << 64) - 1, sibs64)
            assert rc == 0 and frc == 0 and root == froot
            assert m.stats()['lookups'] == 64
        leaf64b = (1 << 63) - 1
        frc, froot = frozen_proof(
            sid, rand16, leaf64b, msg, 0, (1 << 64) - 1, sibs64)
        with nr.NativeReuse(256) as m:
            rc, root = m.proof_root(
                sid, rand16, leaf64b, msg, 0, (1 << 64) - 1, sibs64)
            assert rc == 0 and frc == 0 and root == froot

        # Error code matrix: exact equality with frozen for each invalid case.
        bad_cases = []
        base = req_tuple(reqs[40])
        sid_b, rand_b, leaf_b, msg_b, rl_b, rr_b, sibs_b = base
        # leaf = 7, rl = 8, rr = 15 -> -2
        bad_cases.append(('leaf_below_rung',
                          (sid_b, rand_b, 7, msg_b, 8, 15,
                           b'\x00' * 48), -2))
        bad_cases.append(('leaf_above_rung',
                          (sid_b, rand_b, 16, msg_b, 8, 15,
                           b'\x00' * 48), -2))
        bad_cases.append(('rung_left_gt_right',
                          (sid_b, rand_b, 7, msg_b, 8, 7,
                           b'\x00' * 48), -2))
        bad_cases.append(('rung_mismatch_short',
                          (sid_b, rand_b, 3, msg_b, 0, 7,
                           b'\x00' * 32), -4))
        bad_cases.append(('nsibs_65',
                          (sid_b, rand_b, 1, msg_b, 0, (1 << 64) - 1,
                           b'\x00' * (65 * 16)), -3))
        bad_cases.append(('nsibs_64_rung_mismatch',
                          (sid_b, rand_b, 1, msg_b, 0, 7,
                           b'\x00' * (64 * 16)), -4))
        err_out = []
        with nr.NativeReuse(64) as m:
            err_before = m.stats()['errors']
            for label, args, exp_rc in bad_cases:
                frc, froot = frozen_proof(*args)
                rc, root = m.proof_root(*args)
                assert frc == exp_rc and rc == exp_rc, (label, frc, rc)
                assert froot is None and root is None
                err_out.append({'case': label, 'rc': rc})
            assert m.stats()['errors'] == err_before + len(bad_cases)

        # Raw NULL argument errors (frozen vs ours) + batch NULL convention.
        sid_a, sid_p = bbuf(bytes(32))
        rand_a, rand_p = bbuf(bytes(16))
        msg_a, msg_p = bbuf(b'x')
        sib_a, sib_p = bbuf(b'\x11' * 16)
        out = (ctypes.c_uint8 * 16)()
        out_p = ctypes.cast(out, LP)
        null_cases = [
            (None, rand_p, 0, msg_p, 1, 0, 0, sib_p, 1, out_p),
            (sid_p, None, 0, msg_p, 1, 0, 0, sib_p, 1, out_p),
            (sid_p, rand_p, 0, msg_p, 1, 0, 0, sib_p, 1, None),
            (sid_p, rand_p, 0, None, 1, 0, 0, sib_p, 1, out_p),
            (sid_p, rand_p, 0, msg_p, 1, 0, 0, None, 1, out_p),
        ]
        with nr.NativeReuse(4) as m:
            before = m.stats()
            for case in null_cases:
                frc = frozen.mtl_proof_root(*case)
                rc = nr._LIB.mtl_reuse_proof_root(m._ctx, *case)
                assert frc == -1 and rc == -1, (frc, rc)
            after = m.stats()
            assert after['proof_calls'] - before['proof_calls'] == 5
            assert after['errors'] - before['errors'] == 5
            assert after['leaf_hashes'] - before['leaf_hashes'] == 0
            assert after['lookups'] - before['lookups'] == 0
            frc = frozen.mtl_proof_roots_batch(None, 5, None)
            rc = nr._LIB.mtl_reuse_proof_roots_batch(m._ctx, None, 5, None)
            assert frc == -1 and rc == -1
            assert m.stats()['errors'] - after['errors'] == 1
            frc = frozen.mtl_proof_roots_batch(None, 0, None)
            rc = nr._LIB.mtl_reuse_proof_roots_batch(m._ctx, None, 0, None)
            assert frc == 0 and rc == 0
            # NULL results array is allowed for a valid descriptor.
            sid_a2, sid_p2 = bbuf(base[0])
            msg_a2, msg_p2 = bbuf(base[3])
            sib_a2, sib_p2 = bbuf(base[6])
            rand_a2, rand_p2 = bbuf(base[1])
            out2 = (ctypes.c_uint8 * 16)()
            d = nr.ProofDesc()
            d.sid32 = sid_p2
            d.rand16 = rand_p2
            d.msg = msg_p2
            d.msglen = len(base[3])
            d.sibs16 = sib_p2
            d.nsibs = len(base[6]) // 16
            d.leaf = base[2]
            d.rung_left = base[4]
            d.rung_right = base[5]
            d.out16 = ctypes.cast(out2, LP)
            rc = nr._LIB.mtl_reuse_proof_roots_batch(
                m._ctx, ctypes.byref(d), 1, None)
            frc = frozen.mtl_proof_roots_batch(ctypes.byref(d), 1, None)
            assert rc == 0 and frc == 0
        return {
            'synthetic_leaves_all': N_SYNTH,
            'random_extra': 64,
            'all_roots_match_frozen_and_ladder': True,
            'full_set_stats': {k: full_stats[k] for k in (
                'proof_calls', 'leaf_hashes', 'lookups', 'hits', 'misses',
                'inserts', 'entries', 'cshake_calls', 'keccak_f')},
            'rung_size_1_ok': True,
            'depth_16_ok': True,
            'depth_64_boundary_ok': True,
            'error_codes': err_out,
            'null_arg_cases': len(null_cases),
        }

    # ------------------------------------------------------------------
    def t_batch_equivalence():
        batch = [req_tuple(reqs[i]) for i in range(32)]
        # one empty-message valid request (still a leaf hash)
        sid0, rand0, leaf0, _, rl0, rr0, sibs0 = req_tuple(reqs[46])
        batch.append((sid0, rand0, leaf0, b'', rl0, rr0, sibs0))
        bad = []
        sid_b, rand_b, leaf_b, msg_b, rl_b, rr_b, sibs_b = req_tuple(reqs[40])
        bad.append(('leaf_out_of_range',
                    (sid_b, rand_b, 9999, msg_b, 0, 255, sibs_b), -2))
        bad.append(('rung_mismatch',
                    (sid_b, rand_b, 41, msg_b, 1, 254, sibs_b), -4))
        bad.append(('leaf_below_rung',
                    (sid_b, rand_b, 42, msg_b, 50, 255, sibs_b), -2))
        bad.append(('nsibs_65',
                    (sid_b, rand_b, 1, msg_b, 0, (1 << 64) - 1,
                     b'\x00' * (65 * 16)), -3))
        bad.append(('nsibs_0_rung_mismatch',
                    (sid_b, rand_b, 3, msg_b, 0, 7, b''), -4))
        for label, args, exp in bad:
            batch.append(args)
        # mixed dicts and tuples
        mixed = [batch[i] if i % 2 == 0 else {
            'sid': batch[i][0], 'rand16': batch[i][1], 'leaf': batch[i][2],
            'msg': batch[i][3], 'rung_left': batch[i][4],
            'rung_right': batch[i][5], 'sibs16': batch[i][6]}
            for i in range(len(batch))]
        cap = 128
        with nr.NativeReuse(cap) as mb:
            nfail, res, roots = mb.proof_roots_batch(mixed)
            st_batch = mb.stats()
        with nr.NativeReuse(cap) as ms:
            seq_res = []
            seq_roots = []
            for item in batch:
                rc, root = ms.proof_root(*norm_req(item))
                seq_res.append(rc)
                seq_roots.append(root)
            st_single = ms.stats()
        assert nfail == len(bad), (nfail, len(bad))
        assert res == seq_res
        assert sum(1 for x in res if x != 0) == len(bad)
        assert roots == seq_roots
        assert st_batch == st_single, (st_batch, st_single)
        # frozen per-item comparison
        exp_rc = [0] * (len(batch) - len(bad)) + [e for _, _, e in bad]
        # invalid items were appended at the end in bad order
        assert res[-len(bad):] == [e for _, _, e in bad]
        for i, item in enumerate(batch):
            frc, froot = frozen_proof(*norm_req(item))
            assert frc == res[i], (i, frc, res[i])
            if frc == 0:
                assert roots[i] == froot
            else:
                assert roots[i] is None and froot is None
        # frozen batch API comparison
        descs, f_results, f_outs, f_keep = build_descs(batch)
        fb_rc = frozen.mtl_proof_roots_batch(descs, len(batch), f_results)
        assert fb_rc == nfail, (fb_rc, nfail)
        frozen_results = [int(f_results[i]) for i in range(len(batch))]
        assert frozen_results == res
        for i in range(len(batch)):
            if res[i] == 0:
                assert bytes(f_outs[i]) == roots[i]
        # empty batch
        with nr.NativeReuse(8) as me:
            r = me.proof_roots_batch([])
            assert r == (0, [], [])
            st = me.stats()
            assert st['proof_calls'] == 0 and st['lookups'] == 0
        return {
            'count': len(batch),
            'valid': len(batch) - len(bad),
            'failures': nfail,
            'results': res,
            'batch_stats_equal_single_calls': True,
            'frozen_batch_equal': True,
            'empty_batch_ok': True,
        }

    # ------------------------------------------------------------------
    def t_memo_cluster_invariants():
        window = list(range(64, 72))  # aligned 8-leaf cluster in N=256
        with nr.NativeReuse(256) as m:
            nr.reset_counters()
            c0 = nr.counters()
            leaf_kf = 0
            for i in window:
                t = req_tuple(reqs[i])
                rc, root = m.proof_root(*t)
                assert rc == 0
                assert root == rung_roots[(t[4], t[5])]
                frc, froot = frozen_proof(*t)
                assert frc == 0 and froot == root
                leaf_kf += expected_leaf_kf(len(t[3]))
            st = m.stats()
            c1 = nr.counters()
        depth = 8
        csize = 8
        unique = (csize - 1) + (depth - (csize.bit_length() - 1))
        assert unique == 12
        assert st['proof_calls'] == 8
        assert st['leaf_hashes'] == 8
        assert st['lookups'] == 8 * depth
        assert st['misses'] == unique, (st['misses'], unique)
        assert st['hits'] == 8 * depth - unique
        assert st['hits'] > 0
        assert st['inserts'] == unique and st['entries'] == unique
        assert st['peak_entries'] == unique and st['evictions'] == 0
        assert st['cshake_calls'] == 8 + unique
        assert st['keccak_f'] == leaf_kf + unique
        assert c1['cshake128'] - c0['cshake128'] == st['cshake_calls']
        assert c1['keccak_f'] - c0['keccak_f'] == st['keccak_f']
        assert st['lookup_probes'] >= st['lookups']
        # same cluster at another aligned position -> identical accounting
        window2 = list(range(128, 136))
        with nr.NativeReuse(256) as m2:
            for i in window2:
                t = req_tuple(reqs[i])
                rc, root = m2.proof_root(*t)
                assert rc == 0 and root == rung_roots[(t[4], t[5])]
            st2 = m2.stats()
        assert st2['misses'] == unique and st2['hits'] == st['hits']
        assert st2['entries'] == unique and st2['cshake_calls'] == 20
        return {
            'cluster': [64, 71], 'depth': depth,
            'derivation': 'unique=(8-1 internal below cluster)+'
                          '(8-3 single covering nodes above)=12',
            'expected_unique_misses': unique,
            'stats': {k: st[k] for k in (
                'proof_calls', 'leaf_hashes', 'lookups', 'hits', 'misses',
                'inserts', 'entries', 'peak_entries', 'cshake_calls',
                'keccak_f', 'lookup_probes')},
            'second_cluster_misses': st2['misses'],
            'second_cluster_hits': st2['hits'],
        }

    # ------------------------------------------------------------------
    def t_lru_eviction_and_order():
        keys = [make_key(300 + i) for i in range(3)]
        vals = [frozen_mtlint(*k)[0] for k in keys]
        with nr.NativeReuse(2) as m:
            v = []
            for k in keys[:2]:
                v.append(m.mtlint(*k))
            assert v[0] == vals[0] and v[1] == vals[1]
            assert m.mtlint(*keys[0]) == vals[0]  # hit A, order [A,B]
            assert m.mtlint(*keys[2]) == vals[2]  # evicts B, order [C,A]
            st = m.stats()
            assert st['evictions'] == 1 and st['entries'] == 2
            assert m.mtlint(*keys[0]) == vals[0]  # hit, order [A,C]
            assert m.mtlint(*keys[1]) == vals[1]  # miss, evicts C
            assert m.mtlint(*keys[2]) == vals[2]  # miss, evicts A
            st = m.stats()
            assert st['lookups'] == 7
            assert st['hits'] == 2 and st['misses'] == 5
            assert st['inserts'] == 5 and st['evictions'] == 3
            assert st['entries'] == 2 and st['peak_entries'] == 2
            lru_stats = {k: st[k] for k in (
                'lookups', 'hits', 'misses', 'inserts', 'evictions',
                'entries', 'peak_entries')}

        # Long random stream at cap 4: exact results, evictions, fixed bytes.
        rng = random.Random(31337)
        stream = [req_tuple(reqs[rng.randrange(N_SYNTH)]) for _ in range(128)]
        tb = nr.NativeReuse.table_bytes(4)
        assert tb == 16 * 4 + 4 * 108
        with nr.NativeReuse(4) as m:
            nr.reset_counters()
            c0 = nr.counters()
            for i, t in enumerate(stream):
                frc, froot = frozen_proof(*t)
                rc, root = m.proof_root(*t)
                assert rc == 0 and frc == 0
                assert root == froot == rung_roots[(t[4], t[5])]
                if i % 16 == 0:
                    st = m.stats()
                    assert st['table_bytes'] == tb
                    assert st['entries'] <= 4
                    assert st['alloc_calls'] == 1
                    assert st['alloc_bytes'] == nr.ctx_bytes() + tb
            st = m.stats()
            c1 = nr.counters()
            # clear resets entries on a full cache
            m.clear()
            stc = m.stats()
            assert stc['entries'] == 0
            assert stc['clears'] == 1 and stc['cleared_entries'] == 4
            assert stc['table_bytes'] == tb
            m.close()
        assert st['proof_calls'] == 128 and st['leaf_hashes'] == 128
        assert st['lookups'] == 128 * 8
        assert st['evictions'] > 0
        assert st['entries'] == 4
        assert st['misses'] == st['inserts']
        assert st['evictions'] == st['misses'] - 4
        assert st['hits'] == st['lookups'] - st['misses']
        assert st['cshake_calls'] == 128 + st['misses']
        assert st['table_bytes'] == tb
        assert st['alloc_calls'] == 1
        assert st['alloc_bytes'] == nr.ctx_bytes() + tb
        assert c1['cshake128'] - c0['cshake128'] == st['cshake_calls']
        assert c1['keccak_f'] - c0['keccak_f'] == st['keccak_f']
        return {
            'lru_order_cap2': lru_stats,
            'stream_requests': 128, 'cap': 4, 'table_bytes': tb,
            'stream_stats': {k: st[k] for k in (
                'proof_calls', 'leaf_hashes', 'lookups', 'hits', 'misses',
                'inserts', 'evictions', 'entries', 'peak_entries',
                'cshake_calls', 'keccak_f', 'lookup_probes')},
            'evictions_relation_ok': st['evictions'] == st['misses'] - 4,
            'clear_after_full_entries_zero': True,
        }

    # ------------------------------------------------------------------
    def t_security_tamper():
        def authenticate(root, ladder_root):
            # A computed root is only accepted when compared against the
            # authenticated signed ladder rung root.  The memo returns a
            # candidate root; it never authenticates by itself.
            return root is not None and ladder_root is not None and root == ladder_root

        leaf = 13
        sid, rand16, lf, msg, rl, rr, sibs = req_tuple(reqs[leaf])
        ladder_root = rung_roots[(rl, rr)]
        assert authenticate(ladder_root, ladder_root)
        with nr.NativeReuse(1024) as m:
            rc, valid_root = m.proof_root(sid, rand16, lf, msg, rl, rr, sibs)
            assert rc == 0 and valid_root == ladder_root
            assert authenticate(valid_root, ladder_root)
            # 1) tamper message
            msg_t = flip_byte(msg, 5, 0x01)
            rc, root_msg = m.proof_root(
                sid, rand16, lf, msg_t, rl, rr, sibs)
            assert rc == 0 and root_msg != valid_root
            assert root_msg != ladder_root
            assert not authenticate(root_msg, ladder_root)
            frc, froot = frozen_proof(sid, rand16, lf, msg_t, rl, rr, sibs)
            assert frc == 0 and froot == root_msg
            # 2) tamper leaf index
            lf_t = lf ^ 1
            rc, root_leaf = m.proof_root(
                sid, rand16, lf_t, msg, rl, rr, sibs)
            assert rc == 0 and root_leaf != valid_root
            assert root_leaf != ladder_root
            assert not authenticate(root_leaf, ladder_root)
            frc, froot = frozen_proof(sid, rand16, lf_t, msg, rl, rr, sibs)
            assert frc == 0 and froot == root_leaf
            # 3) tamper a sibling at level 3; lower levels still hit memo
            sibs_ba = bytearray(sibs)
            sibs_ba[16 * 2 + 3] ^= 0x01
            sibs_t = bytes(sibs_ba)
            before = m.stats()
            rc, root_sib = m.proof_root(
                sid, rand16, lf, msg, rl, rr, sibs_t)
            after = m.stats()
            assert rc == 0 and root_sib != valid_root
            assert root_sib != ladder_root
            assert not authenticate(root_sib, ladder_root)
            assert after['hits'] - before['hits'] >= 2, 'expected lower-level hits'
            frc, froot = frozen_proof(sid, rand16, lf, msg, rl, rr, sibs_t)
            assert frc == 0 and froot == root_sib
            tamper_rescued = {
                'msg_tamper_root_differs': True,
                'leaf_tamper_root_differs': True,
                'sib_tamper_root_differs': True,
                'sib_tamper_memo_hits_below': after['hits'] - before['hits'],
                'frozen_equal_on_all_tampers': True,
            }
            # 4) same sid/li/ri different children never hit cached entry
            sid2 = bytes(range(32))
            A, B = b'A' * 16, b'B' * 16
            v1 = m.mtlint(sid2, 2, 3, A, B)
            st1 = m.stats()
            v2 = m.mtlint(sid2, 2, 3, flip_byte(A, 0), B)
            st2 = m.stats()
            assert v2 != v1
            assert st2['misses'] == st1['misses'] + 1
            assert st2['hits'] == st1['hits']
            assert st2['entries'] == st1['entries'] + 1
            fv2, _, _ = frozen_mtlint(sid2, 2, 3, flip_byte(A, 0), B)
            assert v2 == fv2
            v1b = m.mtlint(sid2, 2, 3, A, B)
            st3 = m.stats()
            assert v1b == v1 and st3['hits'] == st2['hits'] + 1
            # memo returns a candidate only; authenticate() is mandatory
            assert authenticate(v1, ladder_root) is False
            tamper_rescued['distinct_children_no_hit'] = True
            tamper_rescued['memo_never_authenticates'] = True
        return {
            'note': ('memo caches intermediate hashes only; every request '
                     'root must be compared with the authenticated signed '
                     'ladder rung root via authenticate()'),
            'valid_authenticated': True,
            'tamper': tamper_rescued,
        }

    # ------------------------------------------------------------------
    def t_counters_and_nocount():
        nr.reset_counters()
        c_load = nr.counters()
        assert c_load['keccak_f'] == 0 and c_load['cshake128'] == 0
        assert c_load['prefix_keccak_f'] == 2
        assert c_load['instrumentation_enabled'] == 1
        assert nr.prefix_setup_keccak_f() == 2

        with nr.NativeReuse(64) as m:
            nr.reset_counters()
            c0 = nr.counters()
            for i in range(10):
                t = req_tuple(reqs[i % 4])  # repeat to create hits
                rc, root = m.proof_root(*t)
                assert rc == 0
            for i in range(5):
                assert m.mtlint(*make_key(500 + i)) == frozen_mtlint(
                    *make_key(500 + i))[0]
            st = m.stats()
            c1 = nr.counters()
            assert st['cshake_calls'] == st['leaf_hashes'] + st['misses']
            assert c1['cshake128'] - c0['cshake128'] == st['cshake_calls']
            assert c1['keccak_f'] - c0['keccak_f'] == st['keccak_f']
            assert c1['prefix_keccak_f'] == 2
            assert st['prefix_keccak_f'] == 2
            assert st['hits'] > 0
            reconciliation = {
                'stats': {k: st[k] for k in (
                    'proof_calls', 'leaf_hashes', 'lookups', 'hits',
                    'misses', 'cshake_calls', 'keccak_f', 'errors')},
                'cshake_delta': c1['cshake128'] - c0['cshake128'],
                'keccak_delta': c1['keccak_f'] - c0['keccak_f'],
                'prefix_keccak_f': c1['prefix_keccak_f'],
            }

        # Multi-block leaf message: keccak_f formula check per length.
        length_rows = []
        lengths = [0, 56, 57, 110, 111, 167, 168, 400, 1024, 5000]
        for n in lengths:
            msg = bytes((i * 37) & 0xff for i in range(n))
            sid = hashlib.sha256(b'len-%d' % n).digest()
            rand16 = b'\x07' * 16
            with nr.NativeReuse(8) as m:
                nr.reset_counters()
                c0 = nr.counters()
                frc, froot = frozen_proof(sid, rand16, 4, msg, 4, 4, b'')
                rc, root = m.proof_root(sid, rand16, 4, msg, 4, 4, b'')
                assert frc == 0 and rc == 0 and root == froot
                st = m.stats()
                c1 = nr.counters()
            exp_kf = expected_leaf_kf(n)
            assert st['keccak_f'] == exp_kf, (n, st['keccak_f'], exp_kf)
            assert c1['keccak_f'] - c0['keccak_f'] == exp_kf
            assert c1['cshake128'] - c0['cshake128'] == 1
            assert st['cshake_calls'] == 1
            length_rows.append({'msglen': n, 'leaf_keccak_f': exp_kf})

        # nocount build: same exactness, global counters disabled.
        nocount_path = os.environ.get(
            'MTL_NATIVE_REUSE_NOCOUNT_LIB',
            os.path.join(HERE, 'libmtl_native_reuse_nocount.so'))
        nocount_info = {'path': nocount_path, 'exists': os.path.exists(nocount_path)}
        if os.path.exists(nocount_path):
            nlib = nr.load_library(nocount_path)
            assert nlib.mtl_instrumentation_enabled() == 0
            assert nlib.mtl_keccak_f_count() == 0
            assert nlib.mtl_cshake128_count() == 0
            assert nlib.mtl_prefix_setup_keccak_f() == 2
            # compare counted and nocount runs on the same sequence
            seq = [req_tuple(reqs[i % 5]) for i in range(12)]
            with nr.NativeReuse(64) as mc:
                for t in seq:
                    rc, _ = mc.proof_root(*t)
                    assert rc == 0
                sc = mc.stats()
            with nr.NativeReuse(64, lib=nlib) as mn:
                for t in seq:
                    rc, rn = mn.proof_root(*t)
                    frc, fr = frozen_proof(*t)
                    assert rc == 0 and frc == 0 and rn == fr
                sn = mn.stats()
                assert nlib.mtl_cshake128_count() == 0
                assert nlib.mtl_keccak_f_count() == 0
            assert nlib.mtl_prefix_setup_keccak_f() == 2
            assert sn['cshake_calls'] == sc['cshake_calls']
            assert sn['keccak_f'] == sc['keccak_f']
            assert sn['hits'] == sc['hits'] and sn['misses'] == sc['misses']
            assert sn['cshake_calls'] == sn['leaf_hashes'] + sn['misses']
            nocount_info.update({
                'instrumentation_enabled': 0,
                'global_cshake': 0, 'global_keccak_f': 0,
                'prefix_keccak_f': 2,
                'stats_equal_counted': True,
                'stats': {k: sn[k] for k in (
                    'proof_calls', 'leaf_hashes', 'lookups', 'hits',
                    'misses', 'cshake_calls', 'keccak_f')},
            })
        return {
            'load_counters': c_load,
            'reconciliation': reconciliation,
            'leaf_length_keccak_f': length_rows,
            'nocount_build': nocount_info,
        }

    # ------------------------------------------------------------------
    def t_micro_bench():
        # create/destroy timing (raw C and Python wrapper), 1000 each
        cd_rows = []
        for cap in (1024, 4096):
            tb = nr.NativeReuse.table_bytes(cap)
            iters = 1000
            t0 = time.perf_counter()
            for _ in range(iters):
                ctx = nr._LIB.mtl_reuse_create(ctypes.c_uint64(cap))
                assert ctx
                nr._LIB.mtl_reuse_destroy(ctx)
            raw_s = time.perf_counter() - t0
            t0 = time.perf_counter()
            for _ in range(iters):
                obj = nr.NativeReuse(cap)
                obj.close()
            py_s = time.perf_counter() - t0
            cd_rows.append({
                'max_entries': cap, 'table_bytes': tb,
                'alloc_bytes': nr.ctx_bytes() + tb,
                'iterations': iters,
                'raw_create_destroy_us_each': raw_s / iters * 1e6,
                'wrapper_create_destroy_us_each': py_s / iters * 1e6,
            })

        # hit lookup overhead vs MTLINT hash (same ctypes call path)
        keys = [make_key(700 + i) for i in range(32)]
        with nr.NativeReuse(1024) as m:
            vals = [m.mtlint(*k) for k in keys]
            assert len(set(vals)) == 32
            for k, v in zip(keys, vals):
                assert m.mtlint(*k) == v
            st_before = m.stats()
            iters = 50000
            t0 = time.perf_counter()
            for i in range(iters):
                m.mtlint(*keys[i & 31])
            hit_s = time.perf_counter() - t0
            st_after = m.stats()
            probes = st_after['lookup_probes'] - st_before['lookup_probes']
            lookups = st_after['lookups'] - st_before['lookups']
            hits = st_after['hits'] - st_before['hits']
            assert lookups == iters and hits == iters
            assert probes >= lookups
        with nr.NativeReuse(0) as m0:
            iters = 50000
            t0 = time.perf_counter()
            for i in range(iters):
                m0.mtlint(*keys[i & 31])
            hash_s = time.perf_counter() - t0
            st0 = m0.stats()
            assert st0['misses'] == iters and st0['hits'] == 0
        hit_us = hit_s / iters * 1e6
        hash_us = hash_s / iters * 1e6
        # Raw ctypes arm with prebuilt buffers: avoids per-call wrapper
        # buffer construction and shows the library's own lookup vs hash cost.
        raw_keep = []
        for (s, li, ri, f, sec) in keys:
            sa = (ctypes.c_uint8 * 32).from_buffer_copy(s)
            fa = (ctypes.c_uint8 * 16).from_buffer_copy(f)
            sea = (ctypes.c_uint8 * 16).from_buffer_copy(sec)
            raw_keep.append((ctypes.cast(sa, LP), ctypes.cast(fa, LP),
                             ctypes.cast(sea, LP), li, ri, sa, fa, sea))
        raw_out = (ctypes.c_uint8 * 16)()
        raw_out_p = ctypes.cast(raw_out, LP)
        iters_raw = 50000
        with nr.NativeReuse(1024) as m:
            for p in raw_keep:
                assert nr._LIB.mtl_reuse_mtlint(
                    m._ctx, p[0], ctypes.c_uint64(p[3]),
                    ctypes.c_uint64(p[4]), p[1], p[2], raw_out_p) == 0
            st_b = m.stats()
            t0 = time.perf_counter()
            for i in range(iters_raw):
                p = raw_keep[i & 31]
                assert nr._LIB.mtl_reuse_mtlint(
                    m._ctx, p[0], ctypes.c_uint64(p[3]),
                    ctypes.c_uint64(p[4]), p[1], p[2], raw_out_p) == 0
            raw_hit_s = time.perf_counter() - t0
            st_a = m.stats()
            assert st_a['hits'] - st_b['hits'] == iters_raw
            raw_probes = (st_a['lookup_probes'] - st_b['lookup_probes']) \
                / iters_raw
        with nr.NativeReuse(0) as m0:
            t0 = time.perf_counter()
            for i in range(iters_raw):
                p = raw_keep[i & 31]
                assert nr._LIB.mtl_reuse_mtlint(
                    m0._ctx, p[0], ctypes.c_uint64(p[3]),
                    ctypes.c_uint64(p[4]), p[1], p[2], raw_out_p) == 0
            raw_hash_s = time.perf_counter() - t0
            assert m0.stats()['misses'] == iters_raw
        raw_hit_us = raw_hit_s / iters_raw * 1e6
        raw_hash_us = raw_hash_s / iters_raw * 1e6
        return {
            'create_destroy': cd_rows,
            'lookup_vs_hash': {
                'iterations_per_arm': 50000,
                'hit_us_per_call_via_ctypes': hit_us,
                'hash_us_per_call_via_ctypes': hash_us,
                'incremental_hit_overhead_us': hit_us - hash_us,
                'hash_over_hit_speedup': (hash_us / hit_us) if hit_us else None,
                'avg_probes_per_hit': probes / lookups,
                'raw_ctypes': {
                    'iterations_per_arm': iters_raw,
                    'hit_us_per_call': raw_hit_us,
                    'hash_us_per_call': raw_hash_us,
                    'hit_minus_hash_us': raw_hit_us - raw_hash_us,
                    'hash_over_hit_speedup': (raw_hash_us / raw_hit_us),
                    'avg_probes_per_hit': raw_probes,
                },
                'note': ('wrapper arm uses the Python NativeReuse.mtlint path '
                         '(fresh buffers each call); hash arm is cap=0 '
                         'pass-through (one frozen proof_int_hash per call, '
                         '1 keccak_f). raw_ctypes arm prebuilds buffers and '
                         'calls mtl_reuse_mtlint directly; both arms include '
                         'the same ctypes call overhead.'),
            },
        }

    # ------------------------------------------------------------------
    def t_real_fixture():
        assert os.path.exists(FIXTURE), f'missing fixture {FIXTURE}'
        built = sr.build_requests_from_zone(FIXTURE)
        alg19 = [r for r in built['rrsigs'] if r['alg'] == 19]
        assert len(built['requests']) == len(alg19), (
            len(built['requests']), len(alg19))
        total_req = 0
        total_single_hashes = 0
        groups_out = []
        for sid_g, idxs in built['groups']:
            greqs = [built['requests'][i] for i in idxs]
            ladder = sr.ladder_rungs_from_first(greqs)
            rung_roots_g = ladder['rungs']
            meta0 = built['meta'][idxs[0]]
            cands = [k for k in built['keys'].get(meta0['tag'], [])
                     if k[0] == 19]
            assert cands, 'no alg19 DNSKEY for group'
            pub0 = cands[0][2]
            ok_sig, out_sig = pq.mldsa_verify(
                ladder['signed_ladder'], pub0, ladder['inner_sig'], WORKDIR)
            assert ok_sig, out_sig
            tuples = [req_tuple(r) for r in greqs]
            cap = max(4096, len(tuples) * 2)
            with nr.NativeReuse(cap) as m:
                roots = []
                for i, t in enumerate(tuples):
                    rc, root = m.proof_root(*t)
                    assert rc == 0, (i, rc)
                    exp = rung_roots_g[(t[4], t[5])]
                    assert root == exp, (i, root.hex(), exp.hex())
                    frc, froot = frozen_proof(*t)
                    assert frc == 0 and froot == root, i
                    roots.append(root)
                st_single = m.stats()
            with nr.NativeReuse(cap) as mb:
                nfail, res, broots = mb.proof_roots_batch(tuples)
                assert nfail == 0 and all(r == 0 for r in res)
                assert broots == roots
                st_batch = mb.stats()
            assert st_batch == st_single
            total_req += len(tuples)
            total_single_hashes += st_single['leaf_hashes']
            groups_out.append({
                'sid': sid_g.hex(),
                'requests': len(tuples),
                'ladder_authenticated': bool(ok_sig),
                'ladder_auth_output': out_sig,
                'roots_match_ladder_and_frozen': True,
                'batch_equal_single': True,
                'single_stats': {k: st_single[k] for k in (
                    'proof_calls', 'leaf_hashes', 'lookups', 'hits',
                    'misses', 'inserts', 'evictions', 'entries',
                    'peak_entries', 'cshake_calls', 'keccak_f',
                    'lookup_probes')},
            })
        assert total_req == len(alg19) and total_req > 0
        return {
            'zone': FIXTURE,
            'alg19_rrsigs': len(alg19),
            'requests_verified': total_req,
            'groups': groups_out,
            'parse_seconds': built['parse_seconds'],
            'build_seconds': built['build_seconds'],
            'all_alg19_verified': True,
        }

    run('table_bytes_formula_lifecycle_clear_reset_close',
        t_table_and_lifecycle)
    run('mtlint_differential_200_random_and_disabled_cap0',
        t_mtlint_differential)
    run('proof_root_differential_synthetic_errors_boundaries',
        t_proof_root_differential)
    run('batch_api_equals_single_and_frozen', t_batch_equivalence)
    run('memo_cluster_invariants_n256_aligned8', t_memo_cluster_invariants)
    run('lru_true_order_eviction_long_stream', t_lru_eviction_and_order)
    run('security_tamper_and_ladder_root_comparison', t_security_tamper)
    run('counters_reconciliation_and_nocount_build',
        t_counters_and_nocount)
    run('micro_bench_create_destroy_lookup_vs_hash', t_micro_bench)
    run('real_fixture_a19full_1024_all_alg19', t_real_fixture)

    passed = sum(1 for r in results if r['passed'])
    micro = next((r['details'] for r in results
                  if r['test'].startswith('micro_bench') and r['passed']),
                 None)
    doc = {
        'generated_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'experiment': 'B5 native bounded exact-input MTLINT branch reuse',
        'toolkit': TOOLKIT,
        'frozen_lib': FROZEN_LIB,
        'native_lib': os.environ['MTL_NATIVE_REUSE_LIB'],
        'sparse_dir': SPARSE_DIR,
        'entry_bytes': nr.entry_bytes(),
        'ctx_bytes': nr.ctx_bytes(),
        'table_bytes': table_map,
        'synthetic': {
            'N': N_SYNTH,
            'generation_seconds': ns['generation_seconds'],
            'ladder_authenticated': ns['ladder_authenticated'],
            'rung_count': len(ns['ladder']['rungs']),
        },
        'micro_bench': micro,
        'tests_passed': passed,
        'tests_total': len(results),
        'all_passed': passed == len(results),
        'results': results,
    }
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        HERE, 'tests-results.json')
    with open(out_path, 'w') as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write('\n')
    print(f'{passed}/{len(results)} tests passed -> {out_path}')
    for r in results:
        print(f"  {'PASS' if r['passed'] else 'FAIL'} {r['test']} "
              f"({r['seconds']:.3f}s)")
    return 0 if passed == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
