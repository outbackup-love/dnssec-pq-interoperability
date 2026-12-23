"""Strict dense shared-tree verification for MTL draft-07 algorithm-19 RRSIGs.

B3 Priority 2.  Unlike a reconstructed-root shortcut, this module retains the
complete packed Merkle node table for each dense (public key, exact signed
ladder, rung) group and checks every supplied sibling against the expected
node at its heap position, as well as each proof leaf hash against the table
leaf.  The table root must equal the signed ladder rung root.

Grouping is by exact DNSKEY public key bytes, SHA-256 of the exact signed
ladder tail bytes, and rung -- never by SID alone.  Every distinct signed
ladder required by the batch is authenticated once per (key, tail) per call
with mldsa_verify (cache hits do not skip authentication); authenticated
ladders are also stored into ladder_cache.

Dense vs sparse:
  * A group is dense iff it has exactly one entry for every leaf index
    rung_left..rung_right of a power-of-two rung.  In dense mode the full
    packed node table is built, the root is compared with the signed ladder,
    and every entry's leaf hash and every sibling level is checked against the
    retained table.
  * allow_sparse=True: any group that is not dense falls back to ordinary
    per-proof verification (mldsa44._proof_root against the signed ladder rung
    root) for its non-duplicate entries.
  * allow_sparse=False (dense-required): incomplete groups are rejected with
    an explicit missing-leaves error instead of falling back.
  * Duplicate leaf indices are always rejected explicitly (all entries claiming
    the duplicated index); a duplicate never overrides another entry.
  * Condensed signatures (no tail) resolve only against authenticated ladders
    in this batch or ladder_cache.  Under the strict policy a condensed entry
    is a member of EVERY candidate ladder group (key, tailhash, rung) whose
    authenticated ladder covers the claimed rung, not a side lookup after the
    groups are checked.  It takes part in duplicate-leaf detection, dense
    completeness, retained-table checking, sparse fallback/missing-leaf
    rejection and the competing-root rule in every candidate group.  It is
    accepted only if at least one candidate group accepts it after all strict
    checks; a duplicate in any candidate group rejects it globally and it can
    never be rescued by another identical-root candidate ladder.
  * Policy ('strict' default):
      - 'strict': dense/duplicate/competing-root/missing-leaf checks above.
      - 'ordinary': per-entry cryptographic verification with the same
        (path_ok, sig_ok) booleans as mldsa44.mtl_verify (full signatures:
        proof root equals the authenticated ladder rung root; condensed: any
        known authenticated ladder whose rung root matches).  No duplicate
        rejection, no dense requirement, no competing-root invalidation.
  * Node-set consistency auditing is separate: audit_node_set() reports
    duplicate leaves per ladder group, competing authenticated roots per
    (key, SID, rung), missing leaves per rung and inconsistent same-leaf
    proofs without affecting ordinary verification verdicts.
  * Empty inputs: verify_entries_detailed([]) returns an explicit empty
    result (empty=True, applicable=False, status='empty', results=[]);
    verify_entries([]) returns [].
"""
import base64
import ctypes
import hashlib
import importlib.machinery
import importlib.util
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLKIT = HERE
if TOOLKIT not in sys.path:
    sys.path.insert(0, TOOLKIT)

import mldsa44 as pq
import mtl_counters as _mc


def _load_module(name, path):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


Mint = _load_module('Mint_toolkit_strict', os.path.join(TOOLKIT, 'Mint'))
_rd = Mint._rdata


class _MtlCounts(ctypes.Structure):
    _fields_ = [('keccak_f', ctypes.c_uint64),
                ('cshake128', ctypes.c_uint64)]


def _native_configure():
    # Assay sets MTL_STRICT_AUTO_NATIVE=0 when --hash-backend python is
    # explicitly selected, so the strict engine respects the selected cSHAKE
    # backend instead of silently switching it to the native library.
    if os.environ.get('MTL_STRICT_AUTO_NATIVE', '1') == '0':
        return
    if pq._HASH_BACKEND == 'native' and pq._CSHAKE_C_FUNCS is not None:
        return
    path = os.environ.get('MTL_CSHAKE_LIB',
                          os.path.join(TOOLKIT, 'libmtlcshake.so'))
    if os.path.exists(path):
        try:
            pq.configure_hash_backend('native', path)
        except Exception:
            pass


_native_configure()

_TREE_FN = None
_TREE_FN_LIB = None


def _native_tree_fn():
    """Return the loaded C mtl_tree_build_pow2_at_counted or None."""
    global _TREE_FN, _TREE_FN_LIB
    _native_configure()
    lib = pq._CSHAKE_C_LIB
    if lib is None:
        return None
    if _TREE_FN_LIB is lib:
        return _TREE_FN if _TREE_FN else None
    fn = getattr(lib, 'mtl_tree_build_pow2_at_counted', None)
    if fn is not None:
        fn.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p,
                       ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        fn.restype = ctypes.c_int
    _TREE_FN = fn if fn is not None else False
    _TREE_FN_LIB = lib
    return fn


def native_tree_available():
    return _native_tree_fn() is not None


def _native_reset():
    funcs = pq._CSHAKE_C_FUNCS
    if funcs is not None:
        funcs['mtl_counters_reset']()


def _native_read():
    funcs = pq._CSHAKE_C_FUNCS
    if funcs is None:
        return 0, 0
    return funcs['mtl_keccak_f_count'](), funcs['mtl_cshake128_count']()


# ---------------------------------------------------------------------------
# Leaf and packed-table primitives
# ---------------------------------------------------------------------------

def leaf_hash(sid, randomizer, leaf, msg):
    """MTLLEAF hash: cSHAKE128(sid||rand||be64(leaf)||0x00||msg,16,s=MTLLEAF)."""
    return pq.cshake128(sid + randomizer + struct.pack('>Q', leaf) + b'\x00' + msg,
                        16, s=b'MTLLEAF')


def _check_leaf_hashes(leaf_hashes):
    n = len(leaf_hashes)
    if n < 1 or (n & (n - 1)) != 0:
        raise ValueError('leaf count must be a positive power of two')
    for i, h in enumerate(leaf_hashes):
        if not isinstance(h, (bytes, bytearray)) or len(h) != 16:
            raise ValueError(f'leaf hash {i} is not 16 bytes')
    return n


UINT64_MAX = (1 << 64) - 1
MTL_TREE_ERR_RANGE_U64 = -5


def _validate_rung_left(rung_left, n):
    """Validate rung_left against uint64 bounds before any ctypes/pack use."""
    if isinstance(rung_left, bool) or not isinstance(rung_left, int):
        raise TypeError('rung_left must be an int (not bool)')
    if rung_left < 0:
        raise ValueError(f'rung_left must be non-negative (got {rung_left})')
    if rung_left > UINT64_MAX - (n - 1):
        raise ValueError(
            f'rung_left {rung_left} plus {n - 1} exceeds uint64 leaf range')
    return rung_left


def build_table_python(sid, leaf_hashes, rung_left=0):
    """Build the complete packed node table bottom-up in Python.

    Heap layout identical to Mint.full_mtl_signatures_packed and the native
    mtl_tree_build_pow2[_at]_counted export: node hp (1..2n-1) at offset
    (hp-1)*16, leaves at heap n..2n-1, internal input
    sid || be64(l) || be64(r) || leftchild || rightchild.
    """
    if len(sid) != 32:
        raise ValueError('SID must be 32 bytes')
    n = _check_leaf_hashes(leaf_hashes)
    _validate_rung_left(rung_left, n)
    buf = bytearray((2 * n - 1) * 16)
    for j, h in enumerate(leaf_hashes):
        off = (n + j - 1) * 16
        buf[off:off + 16] = bytes(h)
    for hp in range(n - 1, 0, -1):
        t = hp.bit_length() - 1
        span = n >> t
        j = hp - (1 << t)
        l2 = rung_left + j * span
        r2 = l2 + span - 1
        lo = (2 * hp - 1) * 16
        ro = (2 * hp) * 16
        data = (sid + struct.pack('>QQ', l2, r2) +
                bytes(buf[lo:lo + 16]) + bytes(buf[ro:ro + 16]))
        h = pq.cshake128(data, 16, s=b'MTLINT')
        off = (hp - 1) * 16
        buf[off:off + 16] = h
    return bytes(buf)


def build_table_native(sid, leaf_hashes, rung_left=0):
    """Build the complete packed node table with the C export in one call."""
    fn = _native_tree_fn()
    if fn is None:
        raise RuntimeError('native packed-table export is not available')
    if len(sid) != 32:
        raise ValueError('SID must be 32 bytes')
    n = _check_leaf_hashes(leaf_hashes)
    _validate_rung_left(rung_left, n)
    blob = b''.join(bytes(h) for h in leaf_hashes)
    out = ctypes.create_string_buffer((2 * n - 1) * 16)
    counts = _MtlCounts()
    rc = fn(bytes(sid), int(rung_left), blob, n, out, ctypes.byref(counts))
    if rc != 0:
        if rc == MTL_TREE_ERR_RANGE_U64:
            raise RuntimeError(
                f'native packed-table builder failed rc={rc} '
                f'(rung_left leaf range overflows uint64)')
        raise RuntimeError(f'native packed-table builder failed rc={rc}')
    # Reconcile the C tree-builder operation counts with the Python wrapper
    # counters: the native build performs n-1 internal MTLINT prefix cSHAKE128
    # calls and their keccak-f permutations inside C, so record them in the
    # same operation counters that build_table_python gets via pq.cshake128.
    if _mc.ENABLED:
        if counts.cshake128:
            _mc.inc('cshake128_calls_total', counts.cshake128)
            _mc.inc('cshake128_calls_native', counts.cshake128)
            _mc.inc('cshake128_calls_native_prefix', counts.cshake128)
        if counts.keccak_f:
            _mc.inc('keccak_f_calls', counts.keccak_f)
            _mc.inc('keccak_f_native_calls', counts.keccak_f)
    return out.raw


def _build_table_auto(sid, leaf_hashes, rung_left, native_table=True):
    if native_table and _native_tree_fn() is not None:
        return build_table_native(sid, leaf_hashes, rung_left), True
    return build_table_python(sid, leaf_hashes, rung_left), False


# ---------------------------------------------------------------------------
# Strict proof check against a retained packed table
# ---------------------------------------------------------------------------

def check_proof_against_table(parsed, leaf_hash16, table, size, rung_left, rung_right):
    """Check one proof's leaf hash and every sibling against a packed table.

    Returns (ok, reason).  Reason is descriptive on failure.  This uses the
    retained node table at each heap sibling position, not a root recompute.
    """
    leaf = parsed['leaf']
    if not (rung_left <= leaf <= rung_right):
        return False, 'rung does not contain leaf index'
    if size <= 0 or (size & (size - 1)) != 0:
        return False, 'rung is not a power of two'
    if len(table) != (2 * size - 1) * 16:
        return False, 'dense node table size mismatch'
    if not (rung_left <= leaf <= rung_right):
        return False, f'proof claims leaf {leaf} not present in dense node table'
    idx = leaf - rung_left
    if idx < 0 or idx >= size:
        return False, f'proof claims leaf {leaf} not present in dense node table'
    depth = size.bit_length() - 1
    off = (size + idx - 1) * 16
    expected_leaf = table[off:off + 16]
    if leaf_hash16 != expected_leaf:
        return False, (f'leaf hash mismatch against dense node table at leaf {leaf} '
                       f'({leaf_hash16.hex()[:16]} != {expected_leaf.hex()[:16]})')
    if parsed['sibs'] != depth:
        return False, (f'sibling count {parsed["sibs"]} does not match dense rung '
                       f'depth {depth}')
    hp = size + idx
    for k in range(1, depth + 1):
        sp = hp ^ 1
        if sp < 1 or sp > 2 * size - 1:
            return False, f'invalid heap sibling position {sp} at level {k}'
        so = (sp - 1) * 16
        expected = table[so:so + 16]
        sib = parsed['siblings'][k - 1]
        if len(sib) != 16 or sib != expected:
            return False, (f'sibling mismatch at level {k} for leaf {leaf} '
                           f'(heap node {sp}: supplied {sib.hex()[:16]} != '
                           f'expected {expected.hex()[:16]})')
        hp >>= 1
    if hp != 1:
        return False, f'proof heap walk ended at node {hp} instead of root 1'
    return True, ''


# ---------------------------------------------------------------------------
# Entry verification
# ---------------------------------------------------------------------------

def _norm_key(key):
    if isinstance(key, bytearray):
        return bytes(key)
    return key


def _cache_ladders(ladder_cache, sid, key):
    bucket = pq._cache_bucket(ladder_cache, sid, key)
    if not bucket:
        return {}
    return {th: lad for th, lad in bucket.items()
            if isinstance(lad, dict) and 'rungs' in lad}


def _known_ladders(key, sid, ladder_cache, batch_ladders):
    out = _cache_ladders(ladder_cache, sid, key)
    extra = batch_ladders.get((key, sid))
    if extra:
        out.update(extra)
    return out


def _compute_conflicts(relevant_pairs, ladder_cache, batch_ladders):
    """Return {(key,sid,rung): set(distinct roots)} for competing roots."""
    conflicts = {}
    known_by_pair = {}
    for (key, sid) in relevant_pairs:
        known = _known_ladders(key, sid, ladder_cache, batch_ladders)
        known_by_pair[(key, sid)] = known
        roots = {}
        for lad in known.values():
            for rung, root in lad['rungs'].items():
                roots.setdefault(rung, set()).add(root)
        for rung, root_set in roots.items():
            if len(root_set) > 1:
                conflicts[(key, sid, rung)] = root_set
    return conflicts, known_by_pair


def verify_entries_detailed(entries, workdir, draft='07', ladder_cache=None,
                            allow_sparse=True, native_table=True,
                            policy='strict', preauthenticated=None,
                            prepared_ladders=None, precomputed_roots=None):
    """Batch verification returning per-entry dicts and statistics.

    Each entry is {'sig': bytes, 'msg': bytes, 'key': raw DNSKEY public key
    bytes}; an optional 'id' is echoed in the result.  Result dict fields:
    index, id, path_ok, sig_ok, out, mode.  The top-level dict has 'results'
    (aligned with entries), 'stats', 'conflicts' (count only), and the
    explicit status fields policy/empty/applicable/status.

    policy='strict' (default) applies the dense/duplicate/competing-root/
    missing-leaf checks; policy='ordinary' gives per-entry cryptographic
    (path_ok, sig_ok) verification equal to mldsa44.mtl_verify.  For an empty
    entries list the result has results=[], empty=True, applicable=False,
    status='empty'.

    Optional additive operation-prepared inputs (all default None preserves
    historical behaviour):
      * entry keys 'parsed' (immutable parsed signature mapping) and
        'tailhash' (bytes), or 'parsed'=None with 'parse_error' (str), skip
        signature re-parsing and tail re-hashing;
      * prepared_ladders: {tailhash: {'ladder': ladder, 'err': err,
        'sid': embedded_sid}} skips signed-ladder re-parsing;
      * preauthenticated: {(key_bytes, tailhash): {'ok': bool, 'out': str}}
        reuses an operation's ML-DSA ladder authentication result so each
        distinct (key, tail) is authenticated once per operation;
      * precomputed_roots: {proof_root_input_key: 16-byte root} operation-
        local proof-root map used for ordinary/sparse proof checks.
    """
    if policy not in ('strict', 'ordinary'):
        raise ValueError("policy must be 'strict' or 'ordinary'")
    _native_configure()
    t0 = time.perf_counter()
    _native_reset()
    kf0, cs0 = _native_read()
    n = len(entries)
    recs = []
    results = [None] * n
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise TypeError('entry must be a dict with sig, msg, key')
        sig = e['sig']
        msg = e['msg']
        key = _norm_key(e['key'])
        if isinstance(sig, bytearray):
            sig = bytes(sig)
        if isinstance(msg, bytearray):
            msg = bytes(msg)
        recs.append({'id': e.get('id', i), 'sig': sig, 'msg': msg, 'key': key,
                     'parsed': None, 'tailhash': None, 'ladder': None,
                     'ladder_sid': None, 'ladder_err': None,
                     'is_condensed': False})

    stats = {'entries': n, 'ladder_auth_calls': 0, 'dense_groups': 0,
             'dense_leaves': 0, 'dense_internal_calls': 0,
             'sparse_fallback_entries': 0, 'duplicate_leaf_entries': 0,
             'competing_root_groups': 0, 'missing_leaf_groups': 0,
             'native_table_groups': 0, 'condensed_entries': 0,
             'preauthenticated_pairs': 0}

    def finish(i, path_ok, sig_ok, out, mode):
        rec = recs[i]
        results[i] = {'index': i, 'id': rec['id'], 'path_ok': bool(path_ok),
                      'sig_ok': bool(sig_ok), 'out': out, 'mode': mode}

    # 1. Parse signature envelope (operation-prepared entries skip parsing).
    for i, e in enumerate(entries):
        r = recs[i]
        prepared_entry = ('parsed' in e) or ('parse_error' in e)
        if prepared_entry:
            parsed = e.get('parsed')
            err = e.get('parse_error')
            if parsed is None and not err:
                err = 'parse error'
        else:
            try:
                parsed, err = pq._parse_signature(r['sig'], draft)
            except Exception as exc:
                parsed, err = None, f'parse error: {exc}'
        if err or parsed is None:
            finish(i, False, False, err or 'parse error', 'parse_error')
            continue
        r['parsed'] = parsed
        if parsed['tail']:
            prepared_th = e.get('tailhash') if prepared_entry else None
            r['tailhash'] = (prepared_th if prepared_th is not None
                             else hashlib.sha256(parsed['tail']).digest())
        else:
            stats['condensed_entries'] += 1
        r['is_condensed'] = not parsed['tail']
    t_parse = time.perf_counter()

    # 2. Parse each distinct signed ladder once (identity = SHA-256 of tail).
    ladder_parse = {}
    for r in recs:
        p = r['parsed']
        if p is None or not p['tail']:
            continue
        th = r['tailhash']
        if th in ladder_parse:
            continue
        if prepared_ladders is not None and th in prepared_ladders:
            ladder_parse[th] = prepared_ladders[th]
            continue
        tail = p['tail']
        embedded_sid = tail[2:34] if len(tail) >= 34 else b''
        ladder, lerr = pq._parse_signed_ladder(tail, embedded_sid)
        ladder_parse[th] = {'ladder': ladder, 'err': lerr,
                            'sid': embedded_sid}
    for i, r in enumerate(recs):
        p = r['parsed']
        if p is None or not p['tail']:
            continue
        lp = ladder_parse[r['tailhash']]
        if lp['err'] or lp['ladder'] is None:
            finish(i, False, False, lp['err'] or 'invalid signed ladder',
                   'ladder_parse_error')
            r['parsed'] = None
            continue
        if p['sid'] != lp['sid']:
            finish(i, False, False, 'ladder flags/SID mismatch',
                   'ladder_sid_mismatch')
            r['parsed'] = None
            continue
        r['ladder'] = lp['ladder']
        r['ladder_sid'] = lp['sid']

    # 3. Authenticate every distinct (exact public key, exact signed ladder)
    #    once per call -- even when ladder_cache already contains it.
    pairs = set()
    for r in recs:
        if r['parsed'] is not None and r['ladder'] is not None:
            pairs.add((r['key'], r['tailhash']))
    auth = {}
    batch_ladders = {}
    for (key, th) in sorted(pairs, key=lambda kt: (kt[1], kt[0])):
        lp = ladder_parse[th]
        ladder = lp['ladder']
        if preauthenticated is not None and (key, th) in preauthenticated:
            ar = preauthenticated[(key, th)]
            ok, out = ar['ok'], ar['out']
            stats['preauthenticated_pairs'] += 1
        else:
            try:
                ok, out = pq.mldsa_verify(ladder['signed_ladder'], key,
                                          ladder['inner_sig'], workdir)
            except Exception as exc:
                ok, out = False, f'ladder verification error: {exc}'
            stats['ladder_auth_calls'] += 1
        auth[(key, th)] = {'ok': bool(ok), 'out': out}
        if ok:
            sid = lp['sid']
            batch_ladders.setdefault((key, sid), {})[th] = ladder
            if ladder_cache is not None:
                pq._store_ladder(ladder_cache, sid, key, ladder)
    t_auth = time.perf_counter()

    # 4. Competing roots over authenticated ladders (batch + retained cache).
    relevant_pairs = set()
    for r in recs:
        if r['parsed'] is not None:
            relevant_pairs.add((r['key'], r['parsed']['sid']))
    conflicts, known_by_pair = _compute_conflicts(
        relevant_pairs, ladder_cache, batch_ladders)
    stats['conflict_keys'] = len(conflicts)

    def _result():
        t_path = time.perf_counter()
        kf1, cs1 = _native_read()
        stats.update({
            'parse_seconds': t_parse - t0,
            'auth_seconds': t_auth - t_parse,
            'path_seconds': t_path - t_auth,
            'total_seconds': t_path - t0,
            'native_keccak_f_calls': kf1 - kf0,
            'native_cshake128_calls': cs1 - cs0,
            'allow_sparse': bool(allow_sparse),
        })
        if n == 0:
            applicable = False
            status = 'empty'
        else:
            applicable = True
            status = ('ok' if all(r['path_ok'] and r['sig_ok']
                                  for r in results) else 'rejected')
        return {'results': results, 'stats': stats,
                'conflicts': len(conflicts), 'policy': policy,
                'empty': (n == 0), 'applicable': applicable,
                'status': status}

    # 4b. Ordinary policy: per-entry cryptographic verification only.
    if policy == 'ordinary':
        for i, r in enumerate(recs):
            if results[i] is not None:
                continue
            p = r['parsed']
            key = r['key']
            sid = p['sid']
            rung = (p['rung_left'], p['rung_right'])
            rl, rr = rung
            if p['tail']:
                th = r['tailhash']
                ladder = r['ladder']
                root = pq.proof_root_cached(p, r['msg'], rl, rr,
                                            precomputed_roots)
                if root is None or root != ladder['rungs'].get(rung):
                    finish(i, False, False, 'Merkle path mismatch', 'ordinary')
                    continue
                ar = auth.get((key, th))
                sig_ok = bool(ar['ok']) if ar is not None else False
                out = ar['out'] if ar is not None else 'ladder authentication missing'
                finish(i, True, sig_ok, out, 'ordinary')
                continue
            if draft == '05':
                finish(i, False, False, 'signature too short for ladder',
                       'ordinary')
                continue
            known = known_by_pair.get((key, sid))
            if known is None:
                known = _known_ladders(key, sid, ladder_cache, batch_ladders)
            if not known:
                finish(i, False, False,
                       'condensed signature has no signed ladder', 'ordinary')
                continue
            root = pq.proof_root_cached(p, r['msg'], rl, rr,
                                        precomputed_roots)
            matched = False
            if root is not None:
                for lad in known.values():
                    if rung in lad['rungs'] and root == lad['rungs'][rung]:
                        matched = True
                        break
            if matched:
                finish(i, True, True,
                       'signed ladder reused for SID ' + sid.hex(), 'ordinary')
            else:
                finish(i, False, False,
                       'no signed ladder matches condensed signature',
                       'ordinary')
        return _result()

    # 5. Strict grouping: groups keyed by (key bytes, tail hash, rung).
    #    Condensed entries are members of EVERY candidate authenticated
    #    ladder group covering their rung, so they participate in duplicate,
    #    dense-completeness, retained-table, sparse and missing-leaf checks
    #    identically to full signatures.
    groups = {}
    cond_info = {}
    for i, r in enumerate(recs):
        if results[i] is not None:
            continue
        p = r['parsed']
        rung = (p['rung_left'], p['rung_right'])
        key = r['key']
        sid = p['sid']
        if p['tail']:
            groups.setdefault((key, r['tailhash'], rung), []).append(i)
            continue
        known = known_by_pair.get((key, sid))
        if known is None:
            known = _known_ladders(key, sid, ladder_cache, batch_ladders)
        if not known:
            finish(i, False, False, 'condensed signature has no signed ladder',
                   'condensed_no_ladder')
            continue
        if (key, sid, rung) in conflicts:
            finish(i, False, False,
                   f'competing authenticated ladder roots for rung '
                   f'({rung[0]},{rung[1]}) SID {sid.hex()}',
                   'competing_roots')
            stats['competing_root_groups'] += 1
            continue
        cands = [(th, lad) for th, lad in sorted(known.items())
                 if rung in lad['rungs']]
        if not cands:
            finish(i, False, False,
                   'no signed ladder matches condensed signature',
                   'condensed_no_match')
            continue
        cond_info[i] = {'cands': cands, 'multi': len(cands) > 1,
                        'outcomes': [], 'dup_reason': None,
                        'accepted': None}
        for th, _lad in cands:
            groups.setdefault((key, th, rung), []).append(i)

    # 6. Process strict dense/sparse groups.
    dup_counted = set()
    sparse_counted = set()

    def g_reject(i, out, mode):
        r = recs[i]
        if r.get('is_condensed'):
            ci = cond_info[i]
            if mode == 'duplicate_leaf' and ci['dup_reason'] is None:
                ci['dup_reason'] = (out, mode)
            ci['outcomes'].append((False, mode, out))
        else:
            finish(i, False, False, out, mode)

    def g_accept(i, path_ok, sig_ok, out, mode):
        r = recs[i]
        if r.get('is_condensed'):
            ci = cond_info[i]
            ok = bool(path_ok and sig_ok)
            ci['outcomes'].append((ok, mode, out))
            if ok and ci['accepted'] is None:
                ci['accepted'] = (out, mode)
        else:
            finish(i, path_ok, sig_ok, out, mode)

    def note_dup(i):
        if i not in dup_counted:
            dup_counted.add(i)
            stats['duplicate_leaf_entries'] += 1

    for (key, th, rung), idxs in sorted(groups.items(),
                                        key=lambda kv: (kv[0][1], kv[0][2], kv[0][0])):
        rl, rr = rung
        sid = recs[idxs[0]]['parsed']['sid']
        lp = ladder_parse.get(th)
        ladder = lp['ladder'] if lp is not None else None
        if ladder is None:
            known = known_by_pair.get((key, sid))
            if known is None:
                known = _known_ladders(key, sid, ladder_cache, batch_ladders)
            ladder = known.get(th)
        if ladder is None:
            for i in idxs:
                g_reject(i, 'signed ladder unavailable for group',
                         'ladder_missing')
            continue
        if (key, th) in auth:
            auth_res = auth[(key, th)]
        else:
            auth_res = {'ok': True, 'out': 'signed ladder reused from cache'}
        ladder_root = ladder['rungs'].get(rung)
        if (key, sid, rung) in conflicts:
            reason = (f'competing authenticated ladder roots for rung '
                      f'({rl},{rr}) SID {sid.hex()}')
            for i in idxs:
                g_reject(i, reason, 'competing_roots')
            stats['competing_root_groups'] += 1
            continue
        size = rr - rl + 1
        overflow_rung = False
        basic_ok = (rl <= rr and size > 0 and (size & (size - 1)) == 0)
        depth = size.bit_length() - 1 if basic_ok else None
        if basic_ok and rl > UINT64_MAX - (size - 1):
            basic_ok = False
            overflow_rung = True
        if not basic_ok:
            reason = ('rung exceeds uint64 leaf range' if overflow_rung
                      else 'rung is not a power of two')
            for i in idxs:
                g_reject(i, reason, 'invalid_rung')
            continue
        active = []
        for i in idxs:
            p = recs[i]['parsed']
            if p['sibs'] != depth or not (rl <= p['leaf'] <= rr):
                g_reject(i, 'proof leaf or sibling count inconsistent with rung',
                         'invalid_proof_shape')
            else:
                active.append(i)
        if not active:
            continue

        by_leaf = {}
        for i in active:
            leaf = recs[i]['parsed']['leaf']
            by_leaf.setdefault(leaf, []).append(i)
        dup_leaves = {leaf: lst for leaf, lst in by_leaf.items() if len(lst) > 1}
        dup_idxs = set()
        for leaf, lst in dup_leaves.items():
            for i in lst:
                g_reject(i,
                         f'duplicate leaf index {leaf} in group '
                         f'({len(lst)} entries; duplicate rejected)',
                         'duplicate_leaf')
                note_dup(i)
                dup_idxs.add(i)
        unique_by_leaf = {leaf: lst[0] for leaf, lst in by_leaf.items()
                          if len(lst) == 1}
        remaining = [i for i in active if i not in dup_idxs]
        present = set(unique_by_leaf.keys())
        dense_ok = (len(present) == size and all(rl <= leaf <= rr for leaf in present))
        if dense_ok:
            # Build leaf hashes in rung order from the unique leaf entries.
            leaf_hashes = []
            leaf_hash_map = {}
            for leaf in range(rl, rr + 1):
                i = unique_by_leaf[leaf]
                p = recs[i]['parsed']
                lh = leaf_hash(sid, p['randomizer'], leaf, recs[i]['msg'])
                leaf_hashes.append(lh)
                leaf_hash_map[leaf] = lh
            stats['dense_leaves'] += size
            try:
                table, used_native = _build_table_auto(
                    sid, leaf_hashes, rl, native_table=native_table)
            except Exception as exc:
                for i in remaining:
                    g_reject(i, f'dense node table build failed: {exc}',
                             'dense_error')
                continue
            if used_native:
                stats['native_table_groups'] += 1
            if size > 1:
                stats['dense_internal_calls'] += size - 1
            stats['dense_groups'] += 1
            table_root = table[0:16]
            if ladder_root is None or table_root != ladder_root:
                lr_hex = ladder_root.hex()[:16] if ladder_root is not None else 'absent'
                reason = (f'dense tree root mismatch against signed ladder rung '
                          f'({rl},{rr}): table {table_root.hex()[:16]} != ladder {lr_hex}')
                for i in remaining:
                    out = ('no signed ladder matches condensed signature'
                           if recs[i].get('is_condensed') else reason)
                    g_reject(i, out, 'dense_root_mismatch')
                continue
            for i in remaining:
                p = recs[i]['parsed']
                lh = leaf_hash_map[p['leaf']]
                ok, reason = check_proof_against_table(
                    p, lh, table, size, rl, rr)
                if not ok:
                    out = ('no signed ladder matches condensed signature'
                           if recs[i].get('is_condensed') else reason)
                    g_reject(i, out, 'dense')
                    continue
                sig_ok = auth_res['ok']
                if sig_ok:
                    out = (f'signed ladder reused for SID {sid.hex()} '
                           f'(strict dense node table, rung {rl}-{rr})')
                else:
                    out = auth_res['out']
                g_accept(i, True, sig_ok, out, 'dense')
            continue

        # Sparse/incomplete group.
        if basic_ok and size <= 1000000:
            missing = sorted(set(range(rl, rr + 1)) - present)
            missing_count = len(missing)
            examples = missing[:5]
        else:
            missing_count = size - len(present)
            examples = None
        stats['missing_leaf_groups'] += 1
        if allow_sparse:
            for i in remaining:
                if i not in sparse_counted:
                    sparse_counted.add(i)
                    stats['sparse_fallback_entries'] += 1
                p = recs[i]['parsed']
                try:
                    root = pq.proof_root_cached(p, recs[i]['msg'], rl, rr,
                                                precomputed_roots)
                except Exception:
                    root = None
                if root is None or ladder_root is None or root != ladder_root:
                    out = ('no signed ladder matches condensed signature'
                           if recs[i].get('is_condensed') else 'Merkle path mismatch')
                    g_reject(i, out, 'sparse_fallback')
                else:
                    sig_ok = auth_res['ok']
                    if sig_ok:
                        out = (f'sparse fallback verified for SID {sid.hex()} '
                               f'(rung {rl}-{rr})')
                    else:
                        out = auth_res['out']
                    g_accept(i, True, sig_ok, out, 'sparse_fallback')
        else:
            ex = (f' missing {examples}' if examples is not None else '')
            reason = (f'missing leaves in dense group rung ({rl},{rr}): '
                      f'{missing_count} of {size} leaves absent{ex}')
            for i in remaining:
                g_reject(i, reason, 'missing_leaves')

    # 7. Finalize condensed entries after every candidate group was checked.
    for i in sorted(cond_info):
        ci = cond_info[i]
        if ci['dup_reason'] is not None:
            finish(i, False, False, ci['dup_reason'][0], ci['dup_reason'][1])
        elif ci['accepted'] is not None:
            out, mode = ci['accepted']
            finish(i, True, True, out,
                   'condensed_multi' if ci['multi'] else mode)
        elif ci['multi']:
            finish(i, False, False,
                   'no signed ladder matches condensed signature',
                   'condensed_multi')
        elif ci['outcomes']:
            _ok, mode, out = ci['outcomes'][-1]
            finish(i, False, False, out, mode)
        else:
            finish(i, False, False, 'internal error: entry not evaluated',
                   'internal_error')

    for i in range(n):
        if results[i] is None:
            finish(i, False, False, 'internal error: entry not evaluated',
                   'internal_error')
    return _result()


def verify_entries(entries, workdir, draft='07', ladder_cache=None,
                   allow_sparse=True, native_table=True, policy='strict',
                   preauthenticated=None, prepared_ladders=None,
                   precomputed_roots=None):
    """Batch verification entry point.

    Returns a list aligned with entries, each (path_ok, sig_ok, out_text);
    with policy='ordinary' the (path_ok, sig_ok) booleans match
    mldsa44.mtl_verify for the same entries.  For an empty entries list an
    explicit empty list [] is returned.
    """
    detailed = verify_entries_detailed(
        entries, workdir, draft=draft, ladder_cache=ladder_cache,
        allow_sparse=allow_sparse, native_table=native_table, policy=policy,
        preauthenticated=preauthenticated, prepared_ladders=prepared_ladders,
        precomputed_roots=precomputed_roots)
    return [(r['path_ok'], r['sig_ok'], r['out']) for r in detailed['results']]


# ---------------------------------------------------------------------------
# Node-set consistency audit (independent of ordinary verification verdicts)
# ---------------------------------------------------------------------------

def audit_node_set(entries, workdir=None, draft='07', ladder_cache=None):
    """Report node-set consistency findings without gating ordinary verify.

    Parses and authenticates ladders like verify_entries_detailed(strict) but
    only reports findings: duplicate leaf indexes per ladder group (including
    condensed candidate members), competing authenticated roots per
    (key, SID, rung), missing leaves per rung, and inconsistent same-leaf
    proofs (same leaf index with differing leaf hashes or proof roots).  The
    returned dict is JSON-serialisable apart from raw input bytes being
    represented by key_sha256/tailhash/sid hex strings.  Ordinary signature
    verification is untouched; callers decide whether findings matter.
    """
    import tempfile
    if workdir is None:
        workdir = tempfile.mkdtemp(prefix='mtl-audit-')
    os.makedirs(workdir, exist_ok=True)
    recs = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise TypeError('entry must be a dict with sig, msg, key')
        sig = e['sig']
        msg = e['msg']
        key = _norm_key(e['key'])
        if isinstance(sig, bytearray):
            sig = bytes(sig)
        if isinstance(msg, bytearray):
            msg = bytes(msg)
        rec = {'id': e.get('id', i), 'sig': sig, 'msg': msg, 'key': key,
               'parsed': None, 'tailhash': None, 'ladder': None,
               'is_condensed': False, 'parse_error': None,
               'ladder_error': None}
        try:
            parsed, err = pq._parse_signature(sig, draft)
        except Exception as exc:
            parsed, err = None, f'parse error: {exc}'
        if err or parsed is None:
            rec['parse_error'] = err or 'parse error'
            recs.append(rec)
            continue
        rec['parsed'] = parsed
        rec['is_condensed'] = not parsed['tail']
        if parsed['tail']:
            rec['tailhash'] = hashlib.sha256(parsed['tail']).digest()
        recs.append(rec)

    ladder_parse = {}
    for r in recs:
        p = r['parsed']
        if p is None or not p['tail']:
            continue
        th = r['tailhash']
        if th in ladder_parse:
            continue
        tail = p['tail']
        embedded_sid = tail[2:34] if len(tail) >= 34 else b''
        ladder, lerr = pq._parse_signed_ladder(tail, embedded_sid)
        ladder_parse[th] = {'ladder': ladder, 'err': lerr,
                            'sid': embedded_sid}
    for r in recs:
        p = r['parsed']
        if p is None or not p['tail']:
            continue
        lp = ladder_parse[r['tailhash']]
        if lp['err'] or lp['ladder'] is None:
            r['ladder_error'] = lp['err'] or 'invalid signed ladder'
            r['parsed'] = None
            continue
        if p['sid'] != lp['sid']:
            r['ladder_error'] = 'ladder flags/SID mismatch'
            r['parsed'] = None
            continue
        r['ladder'] = lp['ladder']

    pairs = set()
    for r in recs:
        if r['parsed'] is not None and r['ladder'] is not None:
            pairs.add((r['key'], r['tailhash']))
    auth = {}
    batch_ladders = {}
    for (key, th) in sorted(pairs, key=lambda kt: (kt[1], kt[0])):
        ladder = ladder_parse[th]['ladder']
        try:
            ok, out = pq.mldsa_verify(ladder['signed_ladder'], key,
                                      ladder['inner_sig'], workdir)
        except Exception as exc:
            ok, out = False, f'ladder verification error: {exc}'
        auth[(key, th)] = {'ok': bool(ok), 'out': out}
        if ok:
            sid = ladder_parse[th]['sid']
            batch_ladders.setdefault((key, sid), {})[th] = ladder
            if ladder_cache is not None:
                pq._store_ladder(ladder_cache, sid, key, ladder)

    relevant_pairs = set()
    for r in recs:
        if r['parsed'] is not None:
            relevant_pairs.add((r['key'], r['parsed']['sid']))
    conflicts, known_by_pair = _compute_conflicts(
        relevant_pairs, ladder_cache, batch_ladders)

    groups = {}
    for i, r in enumerate(recs):
        p = r['parsed']
        if p is None:
            continue
        rung = (p['rung_left'], p['rung_right'])
        key = r['key']
        sid = p['sid']
        if p['tail']:
            groups.setdefault((key, r['tailhash'], rung), []).append(i)
        else:
            known = known_by_pair.get((key, sid))
            if known is None:
                known = _known_ladders(key, sid, ladder_cache, batch_ladders)
            for th, lad in sorted(known.items()):
                if rung in lad['rungs']:
                    groups.setdefault((key, th, rung), []).append(i)

    def key_id(key):
        return hashlib.sha256(key).hexdigest()

    findings = []
    group_reports = []
    duplicate_findings = []
    inconsistent_findings = []
    missing_findings = []
    for (key, th, rung), idxs in sorted(
            groups.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0])):
        rl, rr = rung
        idxs = sorted(set(idxs))
        sid = recs[idxs[0]]['parsed']['sid']
        leaves = {}
        for i in idxs:
            p = recs[i]['parsed']
            leaf = p['leaf']
            lh = leaf_hash(sid, p['randomizer'], leaf, recs[i]['msg'])
            try:
                root = pq._proof_root(p, recs[i]['msg'], rl, rr)
            except Exception:
                root = None
            leaves.setdefault(leaf, []).append({
                'index': i, 'id': recs[i]['id'],
                'condensed': bool(recs[i]['is_condensed']),
                'leaf_hash': lh.hex(),
                'proof_root': root.hex() if root is not None else None,
            })
        dup_leaves = {leaf: v for leaf, v in leaves.items() if len(v) > 1}
        for leaf, v in sorted(dup_leaves.items()):
            finding = {
                'type': 'duplicate_leaves',
                'key_sha256': key_id(key), 'sid': sid.hex(),
                'tailhash': th.hex(), 'rung': [rl, rr], 'leaf': leaf,
                'count': len(v), 'members': v,
            }
            duplicate_findings.append(finding)
            findings.append(finding)
        inconsistent = {}
        for leaf, v in sorted(leaves.items()):
            if len(v) < 2:
                continue
            hs = {m['leaf_hash'] for m in v}
            rs = {m['proof_root'] for m in v}
            if len(hs) > 1 or len(rs) > 1:
                inconsistent[leaf] = {
                    'leaf_hashes': sorted(hs),
                    'proof_roots': sorted(rs, key=lambda x: (x is None, x)),
                    'members': v,
                }
                finding = {
                    'type': 'inconsistent_same_leaf_proofs',
                    'key_sha256': key_id(key), 'sid': sid.hex(),
                    'tailhash': th.hex(), 'rung': [rl, rr], 'leaf': leaf,
                    'inconsistent': inconsistent[leaf],
                }
                inconsistent_findings.append(finding)
                findings.append(finding)
        size = rr - rl + 1
        missing = None
        dense = False
        if (rl <= rr and size > 0 and (size & (size - 1)) == 0
                and size <= 1000000):
            missing = sorted(set(range(rl, rr + 1)) - set(leaves))
            dense = (len(leaves) == size and not missing)
        if missing:
            finding = {
                'type': 'missing_leaves',
                'key_sha256': key_id(key), 'sid': sid.hex(),
                'tailhash': th.hex(), 'rung': [rl, rr],
                'missing_count': len(missing),
                'examples': missing[:20],
            }
            missing_findings.append(finding)
            findings.append(finding)
        group_reports.append({
            'key_sha256': key_id(key), 'sid': sid.hex(),
            'tailhash': th.hex(), 'rung': [rl, rr],
            'members': len(idxs), 'leaves': len(leaves),
            'dense': dense,
            'duplicate_leaves': sorted(dup_leaves),
            'inconsistent_same_leaf_leaves': sorted(inconsistent),
            'missing_count': len(missing) if missing is not None else None,
            'missing_examples': missing[:20] if missing is not None else None,
            'authenticated': bool(auth.get((key, th), {}).get('ok', True)),
        })

    competing = []
    for (key, sid, rung), roots in sorted(
            conflicts.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2])):
        known = known_by_pair.get((key, sid))
        if known is None:
            known = _known_ladders(key, sid, ladder_cache, batch_ladders)
        ladders = []
        for th, lad in sorted(known.items()):
            if rung in lad['rungs']:
                ladders.append({'tailhash': th.hex(),
                                'root': lad['rungs'][rung].hex()})
        finding = {
            'type': 'competing_authenticated_roots',
            'key_sha256': key_id(key), 'sid': sid.hex(),
            'rung': [rung[0], rung[1]],
            'roots': sorted(r.hex() for r in roots),
            'ladders': ladders,
        }
        competing.append(finding)
        findings.append(finding)

    parse_errors = [{'index': i, 'id': r['id'], 'error': r['parse_error']}
                    for i, r in enumerate(recs) if r['parse_error']]
    ladder_errors = [{'index': i, 'id': r['id'], 'error': r['ladder_error']}
                     for i, r in enumerate(recs) if r['ladder_error']]
    return {
        'entries': len(entries),
        'empty': len(entries) == 0,
        'groups': group_reports,
        'duplicate_leaves': duplicate_findings,
        'inconsistent_same_leaf_proofs': inconsistent_findings,
        'missing_leaves': missing_findings,
        'competing_roots': competing,
        'parse_errors': parse_errors,
        'ladder_errors': ladder_errors,
        'findings': findings,
        'ok': not (findings or parse_errors or ladder_errors),
    }


# ---------------------------------------------------------------------------
# Signed-zone parsing and zone harness
# ---------------------------------------------------------------------------

def _parse_zone_timestamp(s):
    if len(s) == 14 and s.isdigit():
        import datetime
        return int(datetime.datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]),
                                     int(s[8:10]), int(s[10:12]), int(s[12:14]),
                                     tzinfo=datetime.timezone.utc).timestamp())
    return int(s)


def parse_signed_zone(path):
    records = []
    rrsigs = []
    with open(path) as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith(';'):
                continue
            p = _rd.tokenize_zone_line(line)
            if not p:
                continue
            if p[0].startswith('$'):
                raise ValueError(f'{path}:{lineno}: directive not expected in signed zone')
            owner = p[0]
            ttl = int(p[1])
            if p[2].upper() != 'IN':
                raise ValueError(f'{path}:{lineno}: class is not IN')
            rtype = p[3].upper()
            if rtype == 'RRSIG':
                if len(p) != 13:
                    raise ValueError(f'{path}:{lineno}: RRSIG requires 13 fields')
                rrsigs.append({
                    'owner': owner, 'ttl': ttl, 'type': 'RRSIG',
                    'covered': p[4].upper(), 'alg': int(p[5]),
                    'labels': int(p[6]), 'ottl': int(p[7]),
                    'exp': _parse_zone_timestamp(p[8]),
                    'inc': _parse_zone_timestamp(p[9]),
                    'tag': int(p[10]), 'signer': p[11],
                    'sig': base64.b64decode(p[12], validate=True),
                })
            else:
                records.append({'owner': owner, 'ttl': ttl, 'type': rtype,
                                'rdata': p[4:]})
    return records, rrsigs


def dnskey_table(records):
    table = {}
    for rr in records:
        if rr['type'] != 'DNSKEY':
            continue
        flags, proto, alg = int(rr['rdata'][0]), int(rr['rdata'][1]), int(rr['rdata'][2])
        pub = base64.b64decode(rr['rdata'][3])
        wire = _rd.rdata_wire('DNSKEY', rr['rdata'])
        tag = Mint.key_tag(wire)
        table.setdefault(tag, []).append((alg, flags, pub))
    return table


def build_zone_entries(zone_path):
    """Build strict entries for every (alg19 RRSIG, matching alg19 key)."""
    t0 = time.perf_counter()
    records, rrsigs = parse_signed_zone(zone_path)
    t_parse = time.perf_counter() - t0
    rrsets = {}
    for rr in records:
        key = (rr['owner'].lower(), rr['type'].upper())
        rrsets.setdefault(key, []).append(rr)
    keys = dnskey_table(records)
    entries = []
    meta = []
    missing_rrset = 0
    missing_key = 0
    for ri, rsig in enumerate(rrsigs):
        if rsig['alg'] != 19:
            continue
        rrset = rrsets.get((rsig['owner'].lower(), rsig['covered'].upper()))
        if not rrset:
            missing_rrset += 1
            continue
        msg = Mint.signed_message(rrset, rsig)
        cands = [c for c in keys.get(rsig['tag'], []) if c[0] == 19]
        if not cands:
            missing_key += 1
            continue
        for ci, (alg, flags, pub) in enumerate(cands):
            meta.append({'rrsig_index': ri, 'covered': rsig['covered'],
                         'owner': rsig['owner'], 'tag': rsig['tag'],
                         'key_flags': flags, 'candidate': ci})
            entries.append({'sig': rsig['sig'], 'msg': msg, 'key': pub,
                            'id': len(meta) - 1})
    return {
        'entries': entries, 'meta': meta, 'records': records,
        'rrsigs': rrsigs, 'keys': keys,
        'parse_seconds': t_parse,
        'build_seconds': time.perf_counter() - t0,
        'missing_rrset': missing_rrset, 'missing_key': missing_key,
    }


def verify_zone(zone_path, workdir=None, allow_sparse=True,
                compare_ordinary=False, native_table=True):
    """Zone harness: strict-verify all alg19 RRSIG entries (main + DNSKEY).

    Empty/inapplicable input is an explicit failure: summary fields
    'applicable' (bool), 'status' ('ok'|'rejected'|'no_applicable_rrsigs')
    and 'all_ok' (False whenever there are zero applicable entries).  The
    harness never implies success on an empty zone; a full Assay run would
    also fail required alg19 coverage/authentication if alg19 is expected.
    """
    import tempfile
    if workdir is None:
        workdir = tempfile.mkdtemp(prefix='mtl-strict-zone-')
    os.makedirs(workdir, exist_ok=True)
    built = build_zone_entries(zone_path)
    entries = built['entries']
    meta = built['meta']
    alg19_declared = sum(1 for r in built['rrsigs'] if r['alg'] == 19)
    t0 = time.perf_counter()
    ladder_cache = {}
    detailed = verify_entries_detailed(
        entries, workdir, draft='07', ladder_cache=ladder_cache,
        allow_sparse=allow_sparse, native_table=native_table)
    strict_wall = time.perf_counter() - t0
    per_rrsig = {}
    for res, m in zip(detailed['results'], meta):
        ri = m['rrsig_index']
        per_rrsig.setdefault(ri, []).append(res)
    accepted_rrsigs = 0
    rejected_rrsigs = []
    for ri, lst in per_rrsig.items():
        if any(r['path_ok'] and r['sig_ok'] for r in lst):
            accepted_rrsigs += 1
        else:
            rejected_rrsigs.append(ri)
    if alg19_declared == 0:
        applicable = False
        status = 'no_applicable_rrsigs'
    elif not entries:
        applicable = False
        status = 'rejected'
    else:
        applicable = True
        status = ('ok' if (rejected_rrsigs == [] and built['missing_rrset'] == 0
                           and built['missing_key'] == 0) else 'rejected')
    summary = {
        'zone': os.path.abspath(zone_path),
        'applicable': applicable,
        'status': status,
        'alg19_rrsigs_declared': alg19_declared,
        'alg19_rrsigs': len(per_rrsig),
        'entries': len(entries),
        'accepted_rrsigs': accepted_rrsigs,
        'rejected_rrsigs': len(rejected_rrsigs),
        'all_ok': bool(applicable and status == 'ok'),
        'missing_rrset': built['missing_rrset'],
        'missing_key': built['missing_key'],
        'parse_seconds': built['parse_seconds'],
        'build_seconds': built['build_seconds'],
        'strict_wall_seconds': strict_wall,
        'stats': detailed['stats'],
    }
    if compare_ordinary:
        ord_cache = {}
        t1 = time.perf_counter()
        _native_reset()
        kf0, cs0 = _native_read()
        ord_results = []
        for e in entries:
            try:
                ord_results.append(pq.mtl_verify(
                    e['msg'], e['sig'], e['key'], workdir, draft='07',
                    ladder_cache=ord_cache))
            except Exception as exc:
                ord_results.append((False, False, f'error: {exc}'))
        ord_wall = time.perf_counter() - t1
        kf1, cs1 = _native_read()
        mismatches = 0
        equal_path = 0
        equal_accept = 0
        for sres, ores in zip(detailed['results'], ord_results):
            sp = bool(sres['path_ok'])
            ss = bool(sres['sig_ok'])
            op, osig = bool(ores[0]), bool(ores[1])
            if sp == op and ss == osig:
                equal_path += 1
            if (sp and ss) == (op and osig):
                equal_accept += 1
            if (sp != op) or ((sp and ss) != (op and osig)):
                mismatches += 1
        summary['ordinary'] = {
            'wall_seconds': ord_wall,
            'native_keccak_f_calls': kf1 - kf0,
            'native_cshake128_calls': cs1 - cs0,
            'path_equal': equal_path,
            'accept_equal': equal_accept,
            'mismatches': mismatches,
            'all_equal': (len(entries) > 0 and equal_path == len(entries)
                           and equal_accept == len(entries)),
        }
        summary['mismatches'] = mismatches
    return summary
