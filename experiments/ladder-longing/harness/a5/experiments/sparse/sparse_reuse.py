"""Exact-input intermediate branch reuse for sparse MTL draft-07 verification.

B4 experiment module (Ladder Longing).  A verifier holding an authenticated
signed ladder for one node set sees sparse subsets of leaves over time.  This
module implements and compares:

  1. independent: one native whole-proof root per request (mldsa44).
  2. bounded exact-input memo: LRU cache of internal MTLINT hashes keyed by the
     complete 80-byte cSHAKE128 plaintext
         sid32 || be64(li) || be64(ri) || left16 || right16.
     No index, SID or key tag alone is ever a reuse key.
  3. batch sharing:
       - levels: level-by-level exact-input sharing inside one operation;
       - subtrees: complete packed subtree computation for fully covered
         aligned dyadic subranges (native table builder), plus level sharing
         for the paths above the blocks, with strict sibling checks.

Every root returned by every strategy is authenticated by the caller against
the signed ladder rung root.  Leaf hashes are per-message (MTLLEAF input
includes randomizer, leaf index and the signed RRset message) and are never
shared by the intermediate-node memo; repeated identical leaf inputs are still
re-hashed per request.
"""
import bisect
import collections
import ctypes
import hashlib
import importlib.machinery
import importlib.util
import os
import random
import resource
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLKIT = os.environ.get('MTL_TOOLKIT', os.path.normpath(os.path.join(HERE, '..', '..', 'toolkit')))
if not os.path.isdir(TOOLKIT):
    TOOLKIT = HERE
if TOOLKIT not in sys.path:
    sys.path.insert(0, TOOLKIT)

import mldsa44 as pq  # noqa: E402
import mtl_strict as mts  # noqa: E402

NATIVE_LIB = os.environ.get('MTL_CSHAKE_LIB',
                            os.path.join(TOOLKIT, 'libmtlcshake.so'))
pq.configure_hash_backend('native', NATIVE_LIB)


def _load_module(name, path):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


Mint = _load_module('Mint_sparse_reuse', os.path.join(TOOLKIT, 'Mint'))
try:
    Mint.configure_hash_backend('native', NATIVE_LIB)
except Exception:
    pass

MTL_MAX_SIBS = 64


class _MtlCounts(ctypes.Structure):
    _fields_ = [('keccak_f', ctypes.c_uint64),
                ('cshake128', ctypes.c_uint64)]


def native_reset():
    funcs = pq._CSHAKE_C_FUNCS
    if funcs is not None:
        funcs['mtl_counters_reset']()


def native_read():
    funcs = pq._CSHAKE_C_FUNCS
    if funcs is None:
        return 0, 0
    return funcs['mtl_keccak_f_count'](), funcs['mtl_cshake128_count']()


def rss_kb():
    try:
        with open('/proc/self/status') as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1])
    except Exception:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def peak_rss_kb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


# ---------------------------------------------------------------------------
# Exact MTL primitives (match mldsa44._proof_root_impl / mtl_strict)
# ---------------------------------------------------------------------------

def leaf_input(sid, randomizer, leaf, msg):
    return sid + randomizer + struct.pack('>Q', leaf) + b'\x00' + msg


def mtlint_data(sid, li, ri, left16, right16):
    """Exact 80-byte cSHAKE plaintext of an interior MTLINT node."""
    return sid + struct.pack('>QQ', li, ri) + left16 + right16


def leaf_hash(sid, randomizer, leaf, msg):
    return pq.cshake128(leaf_input(sid, randomizer, leaf, msg), 16,
                        s=b'MTLLEAF')


def mtlint_hash(data80):
    return pq.cshake128(data80, 16, s=b'MTLINT')


def _span_mid(rung_left, leaf, k):
    if k == MTL_MAX_SIBS:
        return 0, (1 << 64) - 1, 1 << 63
    offset = leaf - rung_left
    size_k = 1 << k
    start = rung_left + (offset & ~(size_k - 1))
    return start, start + size_k - 1, start + (size_k >> 1)


# ---------------------------------------------------------------------------
# Bounded exact-input LRU memo
# ---------------------------------------------------------------------------

class BoundedExactMemo:
    """LRU cache keyed by the complete 80-byte MTLINT plaintext.

    capacity is a positive integer entry cap, or None for an unbounded dict.
    Keys must be the exact 80 bytes hashed by MTLINT (not indices/tags).
    """

    def __init__(self, capacity):
        if capacity is not None and (not isinstance(capacity, int) or capacity < 1):
            raise ValueError('capacity must be a positive int or None')
        self.capacity = capacity
        self._od = collections.OrderedDict() if capacity is not None else {}
        self.lookups = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.peak_entries = 0

    def get(self, key):
        self.lookups += 1
        od = self._od
        if self.capacity is None:
            val = od.get(key)
            if val is None:
                self.misses += 1
                return None
            self.hits += 1
            return val
        val = od.get(key)
        if val is None:
            self.misses += 1
            return None
        od.move_to_end(key)
        self.hits += 1
        return val

    def put(self, key, value):
        od = self._od
        if self.capacity is None:
            od[key] = value
        else:
            od[key] = value
            od.move_to_end(key)
            while len(od) > self.capacity:
                od.popitem(last=False)
                self.evictions += 1
        n = len(od)
        if n > self.peak_entries:
            self.peak_entries = n

    def accounting(self):
        od = self._od
        kv_bytes = sum(sys.getsizeof(k) + sys.getsizeof(v)
                       for k, v in od.items())
        container_bytes = sys.getsizeof(od)
        empty_container = sys.getsizeof(
            collections.OrderedDict() if self.capacity is not None else {})
        self_bytes = sys.getsizeof(self)
        total = kv_bytes + container_bytes + self_bytes
        entries = len(od)
        lookups = self.lookups
        return {
            'cache_capacity': self.capacity,
            'entries_retained': entries,
            'entries_peak': self.peak_entries,
            'lookups': lookups,
            'hits': self.hits,
            'misses': self.misses,
            'evictions': self.evictions,
            'hit_rate': (self.hits / lookups) if lookups else 0.0,
            'miss_rate': (self.misses / lookups) if lookups else 0.0,
            'key_len_bytes': 80,
            'value_len_bytes': 16,
            'key_value_bytes': kv_bytes,
            'container_bytes': container_bytes,
            'container_overhead_bytes': container_bytes - empty_container,
            'cache_object_bytes': self_bytes,
            'retained_bytes': total,
            'retained_bytes_per_entry': (total / entries) if entries else 0.0,
            'accounting_method': ('sys.getsizeof over live key/value objects '
                                  '+ dict/OrderedDict container + memo object'),
        }


# ---------------------------------------------------------------------------
# Strategy 1: independent per-proof native verification
# ---------------------------------------------------------------------------

def verify_independent(flat_reqs):
    n = len(flat_reqs)
    internal_attempts = sum(r[0]['sibs'] for r in flat_reqs)
    native_reset()
    kf0, cs0 = native_read()
    t0 = time.perf_counter()
    roots = [pq._proof_root_impl(p, m, rl, rr)
             for (p, m, rl, rr) in flat_reqs]
    wall = time.perf_counter() - t0
    kf1, cs1 = native_read()
    counts = {
        'requests': n,
        'leaf_calls': n,
        'internal_attempts': internal_attempts,
        'internal_calls': internal_attempts,
        'internal_hits': 0,
        'cshake128_calls_logical': n + internal_attempts,
        'native_keccak_f_calls': kf1 - kf0,
        'native_cshake128_calls': cs1 - cs0,
        'wall_seconds': wall,
        'cache_capacity': None,
        'entries_retained': 0,
        'retained_bytes': 0,
        'hit_rate': 0.0,
        'miss_rate': 1.0 if internal_attempts else 0.0,
        'evictions': 0,
        'peak_rss_kb': peak_rss_kb(),
        'rss_kb': rss_kb(),
    }
    return roots, counts


# ---------------------------------------------------------------------------
# Strategy 2: exact-input memo with an (optional bounded) persistent cache
# ---------------------------------------------------------------------------

def verify_memo(flat_reqs, cache):
    n = len(flat_reqs)
    internal_attempts = sum(r[0]['sibs'] for r in flat_reqs)
    native_reset()
    kf0, cs0 = native_read()
    t0 = time.perf_counter()
    roots = [None] * n
    leaf_calls = 0
    internal_misses = 0
    internal_hits = 0
    for idx, (parsed, msg, rl, rr) in enumerate(flat_reqs):
        sid = parsed['sid']
        leaf = parsed['leaf']
        if not (rl <= leaf <= rr):
            continue
        leaf_h = pq.cshake128(
            leaf_input(sid, parsed['randomizer'], leaf, msg), 16,
            s=b'MTLLEAF')
        leaf_calls += 1
        h = leaf_h
        li = ri = leaf
        sibs = parsed['siblings']
        for k in range(1, parsed['sibs'] + 1):
            sib = sibs[k - 1]
            li, ri, mid = _span_mid(rl, leaf, k)
            data = (sid + struct.pack('>QQ', li, ri) +
                    ((h + sib) if leaf < mid else (sib + h)))
            hh = cache.get(data)
            if hh is None:
                hh = pq.cshake128(data, 16, s=b'MTLINT')
                cache.put(data, hh)
                internal_misses += 1
            else:
                internal_hits += 1
            h = hh
        if (li, ri) == (rl, rr):
            roots[idx] = h
    wall = time.perf_counter() - t0
    kf1, cs1 = native_read()
    counts = {
        'requests': n,
        'leaf_calls': leaf_calls,
        'internal_attempts': internal_attempts,
        'internal_calls': internal_misses,
        'internal_hits': internal_hits,
        'cshake128_calls_logical': leaf_calls + internal_misses,
        'native_keccak_f_calls': kf1 - kf0,
        'native_cshake128_calls': cs1 - cs0,
        'wall_seconds': wall,
        'peak_rss_kb': peak_rss_kb(),
        'rss_kb': rss_kb(),
    }
    acc = cache.accounting()
    counts.update(acc)
    # Sanity: cache counters agree with the local path counts.
    counts['cache_lookup_match'] = (acc['lookups'] == internal_attempts and
                                    acc['hits'] == internal_hits and
                                    acc['misses'] == internal_misses)
    return roots, counts


# ---------------------------------------------------------------------------
# Strategy 3a: level-by-level exact-input sharing inside each operation
# ---------------------------------------------------------------------------

def verify_batch_levels(op_reqs_list):
    leaf_calls = 0
    internal_attempts = 0
    internal_calls = 0
    internal_hits = 0
    n_total = 0
    native_reset()
    kf0, cs0 = native_read()
    t0 = time.perf_counter()
    all_roots = []
    for op_reqs in op_reqs_list:
        n = len(op_reqs)
        n_total += n
        hs = [None] * n
        roots = [None] * n
        sibs_counts = [0] * n
        active = []
        for j, (parsed, msg, rl, rr) in enumerate(op_reqs):
            leaf = parsed['leaf']
            if not (rl <= leaf <= rr):
                continue
            hs[j] = pq.cshake128(
                leaf_input(parsed['sid'], parsed['randomizer'], leaf, msg),
                16, s=b'MTLLEAF')
            leaf_calls += 1
            sibs_counts[j] = parsed['sibs']
            internal_attempts += parsed['sibs']
            if parsed['sibs'] == 0:
                roots[j] = hs[j] if (rl == rr == leaf) else None
            else:
                active.append(j)
        max_sibs = max((sibs_counts[j] for j in active), default=0)
        for k in range(1, max_sibs + 1):
            active_k = [j for j in active if sibs_counts[j] >= k]
            if not active_k:
                continue
            uid = {}
            inputs = []
            pending = []
            for j in active_k:
                parsed, msg, rl, rr = op_reqs[j]
                sid = parsed['sid']
                leaf = parsed['leaf']
                sib = parsed['siblings'][k - 1]
                h = hs[j]
                li, ri, mid = _span_mid(rl, leaf, k)
                data = (sid + struct.pack('>QQ', li, ri) +
                        ((h + sib) if leaf < mid else (sib + h)))
                u = uid.get(data)
                if u is None:
                    u = len(inputs)
                    uid[data] = u
                    inputs.append(data)
                pending.append((j, u, li, ri))
            outputs = [pq.cshake128(d, 16, s=b'MTLINT') for d in inputs]
            internal_calls += len(inputs)
            internal_hits += len(active_k) - len(inputs)
            for j, u, li, ri in pending:
                parsed, msg, rl, rr = op_reqs[j]
                h = outputs[u]
                hs[j] = h
                if sibs_counts[j] == k:
                    roots[j] = h if (li, ri) == (rl, rr) else None
        all_roots.extend(roots)
    wall = time.perf_counter() - t0
    kf1, cs1 = native_read()
    counts = {
        'requests': n_total,
        'leaf_calls': leaf_calls,
        'internal_attempts': internal_attempts,
        'internal_calls': internal_calls,
        'internal_hits': internal_hits,
        'cshake128_calls_logical': leaf_calls + internal_calls,
        'native_keccak_f_calls': kf1 - kf0,
        'native_cshake128_calls': cs1 - cs0,
        'wall_seconds': wall,
        'cache_capacity': None,
        'entries_retained': 0,
        'retained_bytes': 0,
        'hit_rate': (internal_hits / internal_attempts) if internal_attempts else 0.0,
        'miss_rate': (internal_calls / internal_attempts) if internal_attempts else 0.0,
        'evictions': 0,
        'peak_rss_kb': peak_rss_kb(),
        'rss_kb': rss_kb(),
    }
    return all_roots, counts


# ---------------------------------------------------------------------------
# Strategy 3b: complete subtree computation for aligned dense subranges
# ---------------------------------------------------------------------------

def dyadic_blocks(offsets):
    """Maximal aligned complete dyadic blocks covering sorted offsets."""
    offsets = sorted(set(offsets))
    blocks = []
    i = 0
    n = len(offsets)
    while i < n:
        j = i
        while j + 1 < n and offsets[j + 1] == offsets[j] + 1:
            j += 1
        run_start = offsets[i]
        run_end = offsets[j]
        pos = run_start
        while pos <= run_end:
            remaining = run_end - pos + 1
            align = (pos & -pos) if pos else (1 << 60)
            size = align
            while size > remaining:
                size >>= 1
            blocks.append((pos, size))
            pos += size
        i = j + 1
    return blocks


def _native_tree_builder():
    fn = getattr(pq._CSHAKE_C_LIB, 'mtl_tree_build_pow2_at_counted', None)
    if fn is None:
        return None
    fn.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p,
                   ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    fn.restype = ctypes.c_int
    return fn


def verify_batch_subtrees(op_reqs_list):
    """Share fully covered aligned subtrees (native packed tables) + upper paths.

    Strict check: every proof leaf hash is compared with the block leaf hash;
    siblings below the block are compared with the block table; siblings above
    the block are compared with the block representative proof.  Any mismatch
    yields None (rejected), never the table root.
    """
    tree_fn = _native_tree_builder()
    leaf_calls = 0
    internal_attempts = 0
    internal_calls = 0
    n_total = 0
    native_reset()
    kf0, cs0 = native_read()
    t0 = time.perf_counter()
    all_roots = []
    for op_reqs in op_reqs_list:
        n = len(op_reqs)
        n_total += n
        roots = [None] * n
        # Compute one leaf hash per request (leaf hashing is per-message and
        # intentionally not deduplicated here; duplicates are still counted).
        req_leaf_h = [None] * n
        req_valid_range = [False] * n
        for j, (parsed, msg, rl, rr) in enumerate(op_reqs):
            leaf = parsed['leaf']
            if not (rl <= leaf <= rr):
                continue
            req_leaf_h[j] = pq.cshake128(
                leaf_input(parsed['sid'], parsed['randomizer'], leaf, msg),
                16, s=b'MTLLEAF')
            leaf_calls += 1
            req_valid_range[j] = True
            internal_attempts += parsed['sibs']
        # Group valid requests by exact (sid, rung_left, rung_right).
        groups = {}
        for j in range(n):
            if not req_valid_range[j]:
                continue
            parsed, msg, rl, rr = op_reqs[j]
            groups.setdefault((parsed['sid'], int(rl), int(rr)), []).append(j)
        for (sid, rl, rr), req_idxs in groups.items():
            max_sibs = max(op_reqs[j][0]['sibs'] for j in req_idxs)
            # Canonical leaf hash per leaf index (first proof for that leaf).
            canon_leaf_h = {}
            canon_leaf_j = {}
            for j in req_idxs:
                leaf = op_reqs[j][0]['leaf']
                if leaf not in canon_leaf_h:
                    canon_leaf_h[leaf] = req_leaf_h[j]
                    canon_leaf_j[leaf] = j
            offsets = [op_reqs[j][0]['leaf'] - rl for j in req_idxs]
            blocks = dyadic_blocks(offsets)
            states = []  # one per block
            leaf_to_state = {}
            for off, size in blocks:
                level = size.bit_length() - 1
                start = rl + off
                leaf_hashes_blob = b''.join(
                    canon_leaf_h[start + q] for q in range(size))
                out = ctypes.create_string_buffer((2 * size - 1) * 16)
                counts = _MtlCounts()
                rc = tree_fn(bytes(sid), int(start), leaf_hashes_blob,
                             size, out, ctypes.byref(counts))
                if rc != 0:
                    raise RuntimeError(f'native tree builder rc={rc}')
                table = out.raw
                st = {
                    'off': off,
                    'size': size,
                    'level': level,
                    'start': start,
                    'table': table,
                    'h': table[:16],
                    'rep': canon_leaf_j[start],
                    'req_idxs': [],
                }
                states.append(st)
                for leaf in range(start, start + size):
                    leaf_to_state[leaf] = st
                internal_calls += max(0, size - 1)
            # Attach requests to states.
            for j in req_idxs:
                leaf = op_reqs[j][0]['leaf']
                leaf_to_state[leaf]['req_idxs'].append(j)
            # Upper paths: level-by-level exact-input sharing across blocks.
            buckets = {}
            for st in states:
                buckets.setdefault(st['level'], []).append(st)
            for k in range(1, max_sibs + 1):
                cur = buckets.pop(k - 1, [])
                if not cur:
                    continue
                uid = {}
                inputs = []
                pending = []
                for st in cur:
                    rep_parsed, rep_msg, rl2, rr2 = op_reqs[st['rep']]
                    leaf_rep = rep_parsed['leaf']
                    sib = rep_parsed['siblings'][k - 1]
                    li, ri, mid = _span_mid(rl, leaf_rep, k)
                    h = st['h']
                    data = (sid + struct.pack('>QQ', li, ri) +
                            ((h + sib) if leaf_rep < mid else (sib + h)))
                    u = uid.get(data)
                    if u is None:
                        u = len(inputs)
                        uid[data] = u
                        inputs.append(data)
                    pending.append((st, u, li, ri))
                outputs = [pq.cshake128(d, 16, s=b'MTLINT') for d in inputs]
                internal_calls += len(inputs)
                for st, u, li, ri in pending:
                    st['h'] = outputs[u]
                    st['level'] = k
                    if k < max_sibs:
                        buckets.setdefault(k, []).append(st)
                    else:
                        st['final_root'] = outputs[u] if (li, ri) == (rl, rr) else None
                        st['final_span'] = (li, ri)
            for st in states:
                if st['level'] == max_sibs and 'final_root' not in st:
                    # A block that already spans the rung (level == max_sibs).
                    st['final_root'] = st['h'] if (rl, rr) == (rl, rr) else None
                    st['final_span'] = (rl, rr)
            # Strict per-proof checks against block tables and upper siblings.
            for st in states:
                rep_parsed = op_reqs[st['rep']][0]
                rep_sibs = rep_parsed['siblings']
                size = st['size']
                level = st['level']
                # level now equals max_sibs; original block level recover:
                block_level = size.bit_length() - 1
                table = st['table']
                for j in st['req_idxs']:
                    parsed, msg, rl2, rr2 = op_reqs[j]
                    leaf = parsed['leaf']
                    ok = True
                    # Leaf hash must equal canonical leaf hash in table.
                    if req_leaf_h[j] != st['table'][
                            (size + (leaf - st['start']) - 1) * 16:
                            (size + (leaf - st['start'])) * 16]:
                        ok = False
                    # Siblings inside block checked against block table.
                    if ok and block_level > 0:
                        hp = size + (leaf - st['start'])
                        for kk in range(1, block_level + 1):
                            sp = hp ^ 1
                            exp = table[(sp - 1) * 16:sp * 16]
                            sib = parsed['siblings'][kk - 1]
                            if sib != exp:
                                ok = False
                                break
                            hp >>= 1
                    # Siblings above block must match representative's.
                    if ok:
                        for kk in range(block_level + 1, parsed['sibs'] + 1):
                            if parsed['siblings'][kk - 1] != rep_sibs[kk - 1]:
                                ok = False
                                break
                    if ok and st.get('final_root') is not None:
                        roots[j] = st['final_root']
                    else:
                        roots[j] = None
        all_roots.extend(roots)
    wall = time.perf_counter() - t0
    kf1, cs1 = native_read()
    internal_hits = internal_attempts - internal_calls
    counts = {
        'requests': n_total,
        'leaf_calls': leaf_calls,
        'internal_attempts': internal_attempts,
        'internal_calls': internal_calls,
        'internal_hits': internal_hits,
        'cshake128_calls_logical': leaf_calls + internal_calls,
        'native_keccak_f_calls': kf1 - kf0,
        'native_cshake128_calls': cs1 - cs0,
        'wall_seconds': wall,
        'cache_capacity': None,
        'entries_retained': 0,
        'retained_bytes': 0,
        'hit_rate': (internal_hits / internal_attempts) if internal_attempts else 0.0,
        'miss_rate': (internal_calls / internal_attempts) if internal_attempts else 0.0,
        'evictions': 0,
        'peak_rss_kb': peak_rss_kb(),
        'rss_kb': rss_kb(),
    }
    return all_roots, counts


# ---------------------------------------------------------------------------
# Workload generation
# ---------------------------------------------------------------------------

class ZipfSampler:
    def __init__(self, n, s=1.0):
        cum = []
        total = 0.0
        for i in range(n):
            total += 1.0 / ((i + 1) ** s)
            cum.append(total)
        self.cum = cum
        self.total = total
        self.n = n

    def draw(self, rng):
        u = rng.random() * self.total
        r = bisect.bisect_right(self.cum, u)
        if r >= self.n:
            r = self.n - 1
        return r


def _seed(*parts):
    return int(hashlib.sha256(('|'.join(str(p) for p in parts)).encode())
               .hexdigest()[:16], 16)


def generate_workloads(n, seed_salt='b4'):
    """Deterministic sparse verification workloads for a perfect node set N."""
    out = []
    # (a) random uniform distinct leaves per trial, 8 trials per k
    for k in (16, 64, 256, 1024):
        if k > n:
            continue
        rng = random.Random(_seed(seed_salt, 'random', n, k))
        ops = [rng.sample(range(n), k) for _ in range(8)]
        out.append({
            'id': f'random_uniform-N{n}-k{k}',
            'pattern': 'random_uniform',
            'N': n, 'subset_size': k,
            'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
            'unique_leaves': len({x for o in ops for x in o}),
            'description': f'8 trials, each {k} distinct uniformly random leaves',
            'ops': ops,
        })
    # (b) clustered windows: random offsets and aligned offsets
    for mode in ('random_offset', 'aligned'):
        for k in (16, 64, 256):
            if k > n:
                continue
            rng = random.Random(_seed(seed_salt, 'cluster', mode, n, k))
            ops = []
            for _ in range(8):
                if mode == 'random_offset':
                    off = rng.randrange(0, n - k + 1)
                else:
                    off = k * rng.randrange(0, n // k)
                ops.append(list(range(off, off + k)))
            out.append({
                'id': f'cluster_{mode}-N{n}-k{k}',
                'pattern': f'cluster_{mode}',
                'N': n, 'subset_size': k,
                'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
                'unique_leaves': len({x for o in ops for x in o}),
                'description': (f'8 trials of contiguous {k}-leaf windows at '
                                f'{mode.replace("_", " ")} offsets'),
                'ops': ops,
            })
    # (b2) streaming non-overlapping 64-leaf windows over the whole node set
    k = 64
    if n >= k:
        ops = [list(range(off, min(off + k, n))) for off in range(0, n, k)]
        out.append({
            'id': f'streaming_windows_k64-N{n}',
            'pattern': 'streaming_windows',
            'N': n, 'subset_size': k,
            'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
            'unique_leaves': n,
            'description': f'{len(ops)} moving non-overlapping {k}-leaf windows covering all leaves',
            'ops': ops,
        })
    # (c) popularity-skewed: zipf s=1.0 over index and over random rank
    for mode in ('zipf_index_s1', 'zipf_random_rank_s1'):
        rng = random.Random(_seed(seed_salt, mode, n))
        sampler = ZipfSampler(n, 1.0)
        if mode == 'zipf_random_rank_s1':
            perm = list(range(n))
            rng.shuffle(perm)
            draw = lambda: perm[sampler.draw(rng)]
        else:
            draw = lambda: sampler.draw(rng)
        ops = [[draw() for _ in range(128)] for _ in range(8)]
        out.append({
            'id': f'{mode}-N{n}-M1024',
            'pattern': mode,
            'N': n, 'subset_size': 128,
            'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
            'unique_leaves': len({x for o in ops for x in o}),
            'description': ('8 trials x 128 iid draws (1024 requests) from '
                            'Zipf s=1.0; ' + ('rank = leaf index (hot low leaves)'
                                               if mode == 'zipf_index_s1' else
                                               'rank randomly permuted across leaves')),
            'ops': ops,
        })
    # (c2) 80/20 hot subset (random 20% hot)
    rng = random.Random(_seed(seed_salt, 'skew80_20', n))
    hot_n = max(1, n // 5)
    all_leaves = list(range(n))
    rng.shuffle(all_leaves)
    hot = all_leaves[:hot_n]
    cold = all_leaves[hot_n:]
    ops = []
    for _ in range(8):
        op = []
        for _ in range(128):
            if rng.random() < 0.8 or not cold:
                op.append(hot[rng.randrange(len(hot))])
            else:
                op.append(cold[rng.randrange(len(cold))])
        ops.append(op)
    out.append({
        'id': f'skew_80_20-N{n}-M1024',
        'pattern': 'skew_80_20',
        'N': n, 'subset_size': 128,
        'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
        'unique_leaves': len({x for o in ops for x in o}),
        'description': ('8 trials x 128 draws; random 20% hot leaves get 80% '
                        'requests, remaining 80% get 20%'),
        'ops': ops,
    })
    # (c3) repeated hot leaves and repeated single leaf
    hot8 = list(range(8))
    ops = [[hot8[q % 8] for q in range(32)] for _ in range(8)]
    out.append({
        'id': f'repeated_hot8-N{n}',
        'pattern': 'repeated_hot',
        'N': n, 'subset_size': 32,
        'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
        'unique_leaves': len(hot8),
        'description': '8 trials x 32 requests cycling through 8 hot leaves',
        'ops': ops,
    })
    leaf0 = 7
    ops = [[leaf0] * 16 for _ in range(8)]
    out.append({
        'id': f'repeated_single_leaf-N{n}',
        'pattern': 'repeated_single_leaf',
        'N': n, 'subset_size': 16,
        'ops_count': len(ops), 'total_requests': sum(len(o) for o in ops),
        'unique_leaves': 1,
        'description': f'8 trials x 16 repeated verifications of single leaf {leaf0}',
        'ops': ops,
    })
    return out


# ---------------------------------------------------------------------------
# Node set construction / fixture helpers
# ---------------------------------------------------------------------------

def make_synthetic_node_set(n, zsk_path, workdir, keep_sigs=False,
                            seed_salt='b4'):
    """Build a real N-leaf perfect MTL draft-07 node set + signed ladder."""
    if not os.path.isdir(workdir):
        os.makedirs(workdir, exist_ok=True)
    Mint.configure_hash_backend('native', NATIVE_LIB)
    t0 = time.perf_counter()
    key = Mint.SignerKey(zsk_path, 256, 19)
    sid = hashlib.sha256(
        f'sparse-reuse-node-set-{n}-{seed_salt}'.encode()).digest()
    msgs = [b'leaf-%08d.sparse.mtl.test. 300 IN A 192.0.2.%d' %
            (i, i % 254 + 1) for i in range(n)]
    rands = [hashlib.shake_128(
        b'sparse-R' + n.to_bytes(8, 'big') + i.to_bytes(8, 'big')).digest(16)
        for i in range(n)]
    results, rungs, ladder_len = Mint.full_mtl_signatures(
        msgs, key, workdir, sid=sid, randomizers=rands, draft='07')
    rung_roots = {(int(l), int(r)): h for l, r, h in rungs}
    reqs = []
    sigs = [] if keep_sigs else None
    for i, res in enumerate(results):
        parsed, err = pq._parse_signature(res['sig'], '07')
        if err or parsed is None:
            raise AssertionError(f'synthetic parse failed at {i}: {err}')
        reqs.append((parsed, msgs[i], parsed['rung_left'],
                     parsed['rung_right']))
        if keep_sigs:
            sigs.append(res['sig'])
    del results
    pq.clear_signature_parse_cache()
    # Parse and authenticate the one signed ladder once.
    ladder, err = pq._parse_signed_ladder(reqs[0][0]['tail'], sid)
    if err or ladder is None:
        raise AssertionError(f'ladder parse failed: {err}')
    tail0 = reqs[0][0]['tail']
    tails_same = all(r[0]['tail'] == tail0 for r in reqs)
    if not tails_same:
        raise AssertionError('synthetic node set tails differ')
    ok, out = pq.mldsa_verify(ladder['signed_ladder'], key.pub,
                              ladder['inner_sig'], workdir)
    if not ok:
        raise AssertionError(f'synthetic ladder mldsa_verify failed: {out}')
    return {
        'N': n,
        'sid': sid,
        'pubkey': key.pub,
        'key': key,
        'reqs': reqs,
        'sigs': sigs,
        'rung_roots': rung_roots,
        'ladder': ladder,
        'ladder_authenticated': True,
        'ladder_auth_output': out,
        'generation_seconds': time.perf_counter() - t0,
        'generation_method': 'Mint.full_mtl_signatures (draft 07, native cSHAKE)',
    }


def build_requests_from_zone(zone_path):
    """Parse a signed zone and build (parsed, msg, rl, rr) requests per SID."""
    t0 = time.perf_counter()
    records, rrsigs = mts.parse_signed_zone(zone_path)
    t_parse = time.perf_counter() - t0
    rrsets = {}
    for rr in records:
        key = (rr['owner'].lower(), rr['type'].upper())
        rrsets.setdefault(key, []).append(rr)
    keys = mts.dnskey_table(records)
    requests = []
    meta = []
    for rsig in rrsigs:
        if rsig['alg'] != 19:
            continue
        rrset = rrsets.get((rsig['owner'].lower(), rsig['covered'].upper()))
        if not rrset:
            continue
        msg = Mint.signed_message(rrset, rsig)
        parsed, err = pq._parse_signature(rsig['sig'], '07')
        if err or parsed is None:
            continue
        requests.append((parsed, msg, parsed['rung_left'],
                         parsed['rung_right']))
        meta.append({'rrsig': rsig, 'covered': rsig['covered'],
                     'owner': rsig['owner'], 'tag': rsig['tag']})
    groups = {}
    for idx, (parsed, msg, rl, rr) in enumerate(requests):
        groups.setdefault(parsed['sid'], []).append(idx)
    group_list = []
    for sid, idxs in groups.items():
        group_list.append((sid, sorted(idxs,
                                       key=lambda i: requests[i][0]['leaf'])))
    group_list.sort(key=lambda g: -len(g[1]))
    return {
        'requests': requests,
        'meta': meta,
        'records': records,
        'rrsigs': rrsigs,
        'keys': keys,
        'groups': group_list,
        'parse_seconds': t_parse,
        'build_seconds': time.perf_counter() - t0,
    }


def ladder_rungs_from_first(reqs):
    parsed = reqs[0][0]
    ladder, err = pq._parse_signed_ladder(parsed['tail'], parsed['sid'])
    if err or ladder is None:
        raise AssertionError(f'ladder parse: {err}')
    return ladder
