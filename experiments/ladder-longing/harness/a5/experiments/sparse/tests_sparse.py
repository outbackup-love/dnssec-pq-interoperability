"""Correctness, tamper and accounting tests for sparse_reuse.py (B4).

Run: python3 tests_sparse.py [out.json]
"""
import copy
import hashlib
import json
import os
import struct
import sys
import time
import tracemalloc

import sparse_reuse as sr
import mldsa44 as pq

ZSK = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'fixtures', 'zsk.pem'))
FIXTURE = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'fixtures', 'a19full-1024.signed'))
WORKDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'work')
N_TEST = 1024


def flip_byte(b, idx=0, mask=0x01):
    ba = bytearray(b)
    ba[idx] ^= mask
    return bytes(ba)


def tamper_sib_parsed(parsed, k_index):
    p = copy.deepcopy(parsed)
    p['siblings'][k_index] = flip_byte(p['siblings'][k_index], 3, 0x01)
    return p


def all_equal(a, b):
    return len(a) == len(b) and all(x == y for x, y in zip(a, b))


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
        except Exception as exc:
            results.append({'test': name, 'passed': False,
                            'seconds': time.perf_counter() - t0,
                            'error': repr(exc)})
            print(f'FAIL {name}: {exc!r}', flush=True)

    ns = sr.make_synthetic_node_set(N_TEST, ZSK, WORKDIR, keep_sigs=True)
    reqs = ns['reqs']
    sigs = ns['sigs']
    ladder = ns['ladder']
    rung_roots = ns['rung_roots']
    pub = ns['pubkey']
    sid = ns['sid']
    workdir = WORKDIR

    def expected(leaf):
        p, m, rl, rr = reqs[leaf]
        return rung_roots[(rl, rr)]

    # ------------------------------------------------------------------
    def t_ladder_auth():
        ok = ns['ladder_authenticated']
        assert ok is True, ns.get('ladder_auth_output')
        # wrong SID must fail ladder parse
        bad, err = pq._parse_signed_ladder(ladder['tail'], b'\x00' * 32)
        assert bad is None and err, 'wrong SID ladder parse did not fail'
        return {
            'ladder_authenticated': ok,
            'ladder_auth_output': ns['ladder_auth_output'],
            'rung_count': len(ladder['rungs']),
            'rungs': [[l, r] for l, r in sorted(ladder['rungs'])],
            'wrong_sid_rejected': True,
            'wrong_sid_err': err,
        }

    # ------------------------------------------------------------------
    def t_memo_key_full_bytes():
        s = bytes(range(32))
        li, ri = 5, 6
        hl1 = b'A' * 16
        hl2 = b'C' * 16
        hr = b'B' * 16
        d1 = sr.mtlint_data(s, li, ri, hl1, hr)
        d2 = sr.mtlint_data(s, li, ri, hl2, hr)
        d3 = sr.mtlint_data(s, li, ri, hl1, b'D' * 16)
        assert len(d1) == len(d2) == 80
        assert d1[:48] == d2[:48] == d3[:48]
        assert d1[48:] != d2[48:] and d1[48:] != d3[48:]
        h1, h2, h3 = sr.mtlint_hash(d1), sr.mtlint_hash(d2), sr.mtlint_hash(d3)
        assert len({h1, h2, h3}) == 3
        cache = sr.BoundedExactMemo(8)
        cache.put(d1, h1)
        cache.put(d2, h2)
        cache.put(d3, h3)
        assert len(cache._od) == 3
        assert cache.get(d1) == h1
        assert cache.get(d2) == h2
        assert cache.get(d3) == h3
        acc = cache.accounting()
        assert acc['lookups'] == 3 and acc['hits'] == 3 and acc['misses'] == 0
        return {
            'input_len': 80,
            'same_sid_li_ri_prefix': d1[:48].hex(),
            'distinct_child_suffixes': 3,
            'distinct_hashes': 3,
            'entries_retained': acc['entries_retained'],
            'hashes': [h1.hex(), h2.hex(), h3.hex()],
            'lookups': acc['lookups'], 'hits': acc['hits'],
            'misses': acc['misses'],
        }

    # ------------------------------------------------------------------
    def t_lru_bounded_accounting():
        cache = sr.BoundedExactMemo(4)
        keys = [bytes([i]) * 80 for i in range(10)]
        vals = [bytes([i]) * 16 for i in range(10)]
        for k, v in zip(keys, vals):
            assert cache.get(k) is None
            cache.put(k, v)
        acc = cache.accounting()
        assert acc['entries_retained'] == 4
        assert acc['lookups'] == 10
        assert acc['misses'] == 10 and acc['hits'] == 0
        assert acc['evictions'] == 6
        assert acc['evictions'] == acc['misses'] - acc['entries_retained']
        assert acc['retained_bytes'] > sum(
            sys.getsizeof(k) + sys.getsizeof(v)
            for k, v in zip(keys[-4:], vals[-4:]))
        # LRU order after inserts: keys 6,7,8,9 (6 oldest)
        assert cache.get(keys[6]) == vals[6]  # hit, now 6 newest
        cache.put(keys[0], vals[0])  # insert new -> evict key 7
        assert cache.get(keys[7]) is None  # evicted
        assert cache.get(keys[6]) == vals[6]  # retained recent
        acc2 = cache.accounting()
        assert acc2['entries_retained'] == 4
        return {
            'capacity': 4,
            'after_10_inserts': acc,
            'after_extra_lru_ops': acc2,
            'eviction_relation_ok': acc['evictions'] == acc['misses'] - 4,
            'lru_order_ok': True,
        }

    # ------------------------------------------------------------------
    def t_memo_across_ops_leaf_not_cached():
        leaf = 13
        p, m, rl, rr = reqs[leaf]
        sibs = p['sibs']
        flat = [reqs[leaf], reqs[leaf]]
        cache = sr.BoundedExactMemo(1024)
        roots, counts = sr.verify_memo(flat, cache)
        exp = expected(leaf)
        assert roots == [exp, exp]
        assert counts['leaf_calls'] == 2, 'leaf hash must be per request'
        assert counts['internal_attempts'] == 2 * sibs
        assert counts['internal_calls'] == sibs
        assert counts['internal_hits'] == sibs
        assert counts['entries_retained'] == sibs
        assert counts['cache_lookup_match']
        assert counts['native_cshake128_calls'] == 2 + sibs
        return {
            'leaf': leaf, 'sibs': sibs,
            'leaf_calls': counts['leaf_calls'],
            'internal_calls': counts['internal_calls'],
            'internal_hits': counts['internal_hits'],
            'hit_rate': counts['hit_rate'],
            'entries_retained': counts['entries_retained'],
            'retained_bytes': counts['retained_bytes'],
            'cshake128_calls_logical': counts['cshake128_calls_logical'],
            'native_cshake128_calls': counts['native_cshake128_calls'],
            'note': 'second identical proof: all internal nodes hit, leaf hash recomputed',
        }

    # ------------------------------------------------------------------
    def valid_subset_details():
        window = list(range(128, 192))  # aligned 64-leaf window
        flat = [reqs[i] for i in window]
        exp = [expected(i) for i in window]
        ind_roots, ind_c = sr.verify_independent(flat)
        assert ind_roots == exp
        memo_res = {}
        for cap in (256, None):
            cache = sr.BoundedExactMemo(cap)
            r, c = sr.verify_memo(flat, cache)
            assert r == exp and r == ind_roots
            assert c['native_cshake128_calls'] == c['cshake128_calls_logical']
            memo_res[str(cap)] = c
        lr, lc = sr.verify_batch_levels([flat])
        assert lr == exp and lr == ind_roots
        sroots, sc = sr.verify_batch_subtrees([flat])
        assert sroots == exp and sroots == ind_roots
        assert lc['native_cshake128_calls'] == lc['cshake128_calls_logical']
        assert sc['native_cshake128_calls'] == sc['cshake128_calls_logical']
        return {
            'window': [window[0], window[-1]],
            'requests': len(flat),
            'independent': {k: ind_c[k] for k in (
                'leaf_calls', 'internal_calls', 'cshake128_calls_logical',
                'native_cshake128_calls')},
            'memo_cap256': {k: memo_res['256'][k] for k in (
                'leaf_calls', 'internal_calls', 'internal_hits', 'hit_rate',
                'entries_retained', 'retained_bytes',
                'cshake128_calls_logical')},
            'batch_levels': {k: lc[k] for k in (
                'leaf_calls', 'internal_calls', 'internal_hits', 'hit_rate',
                'cshake128_calls_logical')},
            'batch_subtrees': {k: sc[k] for k in (
                'leaf_calls', 'internal_calls', 'internal_hits', 'hit_rate',
                'cshake128_calls_logical')},
        }

    def t_valid_subset():
        return valid_subset_details()

    # ------------------------------------------------------------------
    def t_tamper_sibling_not_rescued():
        leaf = 13
        p, m, rl, rr = reqs[leaf]
        valid_root = expected(leaf)
        cache = sr.BoundedExactMemo(1024)
        r_valid, c_valid = sr.verify_memo([reqs[leaf]], cache)
        assert r_valid == [valid_root]
        pre_entries = c_valid['entries_retained']
        # Tamper a deep sibling (level 3, index 2) and top sibling (last).
        out = {}
        for label, k_idx in (('deep_level3', 2), ('top_level', p['sibs'] - 1)):
            pt = tamper_sib_parsed(p, k_idx)
            tampered_req = (pt, m, rl, rr)
            ind_r, ind_c = sr.verify_independent([tampered_req])
            assert ind_r[0] is not None and ind_r[0] != valid_root
            memo_r, memo_c = sr.verify_memo([tampered_req], cache)
            lvl_r, lvl_c = sr.verify_batch_levels([[tampered_req]])
            sub_r, sub_c = sr.verify_batch_subtrees([[tampered_req]])
            assert memo_r[0] == ind_r[0]
            assert lvl_r[0] == ind_r[0]
            assert sub_r[0] == ind_r[0]
            assert memo_r[0] != valid_root and memo_r[0] != ladder['rungs'][(rl, rr)]
            assert lvl_r[0] != ladder['rungs'][(rl, rr)]
            assert sub_r[0] != ladder['rungs'][(rl, rr)]
            # Changed input must miss on every level above the tampered point.
            expected_misses = p['sibs'] - k_idx
            assert memo_c['internal_calls'] >= expected_misses, (
                memo_c['internal_calls'], expected_misses)
            # Full-signature mtl_verify rejects the flipped sibling.
            bad_sig = flip_byte(sigs[leaf], 76 + 16 * k_idx + 3, 0x01)
            ok_v, path_v, out_v = pq.mtl_verify(
                m, bad_sig, pub, workdir, draft='07', ladder_cache={})
            assert not ok_v and not path_v and 'Merkle path mismatch' in out_v
            out[label] = {
                'tampered_sibling_index': k_idx,
                'independent_root': ind_r[0].hex(),
                'valid_root': valid_root.hex(),
                'memo_root': memo_r[0].hex(),
                'batch_levels_root': lvl_r[0].hex(),
                'batch_subtrees_root': sub_r[0].hex(),
                'memo_internal_calls': memo_c['internal_calls'],
                'memo_internal_hits': memo_c['internal_hits'],
                'memo_misses_min_expected': expected_misses,
                'mtl_verify_path_ok': bool(ok_v),
                'mtl_verify_output': out_v,
            }
        # cache must have grown by distinct exact inputs, not been rescued
        acc_final = cache.accounting()
        assert acc_final['entries_retained'] > pre_entries
        out['cache_entries_before'] = pre_entries
        out['cache_entries_after'] = acc_final['entries_retained']
        out['cache_evictions'] = acc_final['evictions']
        return out

    # ------------------------------------------------------------------
    def t_tamper_leaf_not_rescued():
        leaf = 13
        p, m, rl, rr = reqs[leaf]
        valid_root = expected(leaf)
        cache = sr.BoundedExactMemo(1024)
        r0, _ = sr.verify_memo([reqs[leaf]], cache)
        assert r0 == [valid_root]
        # flip one byte of the signed RRset message (leaf input changes)
        m_bad = flip_byte(m, 0, 0x01)
        bad_req = (p, m_bad, rl, rr)
        ind_r, ind_c = sr.verify_independent([bad_req])
        memo_r, memo_c = sr.verify_memo([bad_req], cache)
        lvl_r, lvl_c = sr.verify_batch_levels([[bad_req]])
        sub_r, sub_c = sr.verify_batch_subtrees([[bad_req]])
        assert ind_r[0] != valid_root and ind_r[0] != ladder['rungs'][(rl, rr)]
        assert memo_r[0] == ind_r[0]
        assert lvl_r[0] == ind_r[0]
        assert sub_r[0] == ind_r[0]
        assert sub_r[0] != ladder['rungs'][(rl, rr)]
        # changed leaf hash changes every internal input on the path
        assert memo_c['internal_calls'] == p['sibs']
        assert memo_c['internal_hits'] == 0
        ok_v, path_v, out_v = pq.mtl_verify(
            m_bad, sigs[leaf], pub, workdir, draft='07', ladder_cache={})
        assert not ok_v and not path_v and 'Merkle path mismatch' in out_v
        return {
            'tampered': 'message byte 0 flipped',
            'valid_root': valid_root.hex(),
            'tampered_independent_root': ind_r[0].hex(),
            'tampered_memo_root': memo_r[0].hex(),
            'memo_internal_calls': memo_c['internal_calls'],
            'memo_internal_hits': memo_c['internal_hits'],
            'cache_lookup_match': memo_c['cache_lookup_match'],
            'mtl_verify_path_ok': bool(ok_v),
            'mtl_verify_output': out_v,
        }

    # ------------------------------------------------------------------
    def t_tamper_in_subtree_cluster():
        window = list(range(256, 320))  # aligned 64-leaf block
        flat = [reqs[i] for i in window]
        exp = [expected(i) for i in window]
        sub_r, sub_c = sr.verify_batch_subtrees([flat])
        assert sub_r == exp
        # Tamper a sibling inside the block for leaf 258 (not representative).
        idx_inside = window.index(258)
        p = reqs[258][0]
        m, rl, rr = reqs[258][1], reqs[258][2], reqs[258][3]
        pt_in = tamper_sib_parsed(p, 0)  # level 1, inside block
        flat_in = list(flat)
        flat_in[idx_inside] = (pt_in, m, rl, rr)
        roots_in, _ = sr.verify_batch_subtrees([flat_in])
        assert roots_in[idx_inside] is None
        assert all(roots_in[q] == exp[q] for q in range(len(flat))
                   if q != idx_inside)
        # Tamper a sibling above the block for leaf 263 (block level 6).
        idx_above = window.index(263)
        p263 = reqs[263][0]
        pt_above = tamper_sib_parsed(p263, 8)  # level 9 > block level 6
        flat_above = list(flat)
        flat_above[idx_above] = (pt_above, reqs[263][1],
                                 reqs[263][2], reqs[263][3])
        roots_above, _ = sr.verify_batch_subtrees([flat_above])
        assert roots_above[idx_above] is None
        assert all(roots_above[q] == exp[q] for q in range(len(flat))
                   if q != idx_above)
        # Memo also rejects both tampered requests.
        cache = sr.BoundedExactMemo(4096)
        rr_memo, cc_memo = sr.verify_memo([flat[0], flat_in[idx_inside],
                                           flat_above[idx_above]], cache)
        assert rr_memo[0] == exp[0]
        assert rr_memo[1] != exp[idx_inside]
        assert rr_memo[2] != exp[idx_above]
        return {
            'block': [window[0], window[-1]],
            'valid_all_match': True,
            'tamper_inside_block_leaf': 258,
            'inside_rejected': roots_in[idx_inside] is None,
            'others_still_match': True,
            'tamper_above_block_leaf': 263,
            'above_rejected': roots_above[idx_above] is None,
            'others_still_match_above': True,
            'memo_rejected_tampered': True,
        }

    # ------------------------------------------------------------------
    def t_tracemalloc_accounting():
        cache = sr.BoundedExactMemo(1024)
        sid0 = bytes(range(32))
        tracemalloc.start()
        for i in range(1024):
            data = (sid0 + struct.pack('>QQ', i, i + 1) +
                    bytes([i & 0xff]) * 16 + bytes([(i + 7) & 0xff]) * 16)
            h = sr.mtlint_hash(data)
            cache.put(data, h)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        acc = cache.accounting()
        assert acc['entries_retained'] == 1024
        assert current > 0
        return {
            'entries': 1024,
            'sys_getsizeof_retained_bytes': acc['retained_bytes'],
            'key_value_bytes': acc['key_value_bytes'],
            'container_overhead_bytes': acc['container_overhead_bytes'],
            'retained_bytes_per_entry': acc['retained_bytes_per_entry'],
            'tracemalloc_current_bytes': current,
            'tracemalloc_peak_bytes': peak,
            'ratio_tracemalloc_over_getsizeof': current / acc['retained_bytes'],
        }

    # ------------------------------------------------------------------
    def t_real_fixture():
        if not os.path.exists(FIXTURE):
            return {'skipped': f'{FIXTURE} not present'}
        built = sr.build_requests_from_zone(FIXTURE)
        out_groups = []
        for sid, idxs in built['groups']:
            greqs = [built['requests'][i] for i in idxs]
            ladder0 = sr.ladder_rungs_from_first(greqs)
            rung_roots0 = ladder0['rungs']
            meta0 = built['meta'][idxs[0]]
            cands = [k for k in built['keys'].get(meta0['tag'], [])
                     if k[0] == 19]
            pub0 = cands[0][2]
            ok_sig, out_sig = pq.mldsa_verify(
                ladder0['signed_ladder'], pub0, ladder0['inner_sig'], workdir)
            assert ok_sig, out_sig
            flat = greqs
            exp = [rung_roots0[(p['rung_left'], p['rung_right'])]
                   for (p, m, rl, rr) in flat]
            ind_r, ind_c = sr.verify_independent(flat)
            assert ind_r == exp
            cache = sr.BoundedExactMemo(256)
            memo_r, memo_c = sr.verify_memo(flat, cache)
            assert memo_r == exp and memo_r == ind_r
            lvl_r, lvl_c = sr.verify_batch_levels([flat])
            assert lvl_r == exp and lvl_r == ind_r
            sub_r, sub_c = sr.verify_batch_subtrees([flat])
            assert sub_r == exp and sub_r == ind_r
            # sample mtl_verify with real DNSKEY
            p0, m0, rl0, rr0 = flat[0]
            orig_sig = built['meta'][idxs[0]]['rrsig']['sig']
            ok_v, path_v, out_v = pq.mtl_verify(
                m0, orig_sig, pub0, workdir, draft='07', ladder_cache={})
            assert ok_v and path_v, (ok_v, path_v, out_v)
            # tamper a sibling on the first request if it has siblings
            tamper = None
            if p0['sibs'] > 0:
                pt = tamper_sib_parsed(p0, 0)
                treq = (pt, m0, rl0, rr0)
                t_ind, _ = sr.verify_independent([treq])
                assert t_ind[0] != exp[0]
                # warm cache already has valid path; tampered must miss
                tm_r, tm_c = sr.verify_memo([treq], cache)
                assert tm_r[0] == t_ind[0] and tm_r[0] != exp[0]
                bad_sig = flip_byte(orig_sig, 76 + 3, 0x01)
                ok_b, path_b, out_b = pq.mtl_verify(
                    m0, bad_sig, pub0, workdir, draft='07', ladder_cache={})
                assert not ok_b and not path_b and 'Merkle path mismatch' in out_b
                tamper = {
                    'tampered_root_differs': True,
                    'memo_root_equals_tampered_independent': True,
                    'mtl_verify_rejected': True,
                    'mtl_verify_output': out_b,
                    'memo_hits_on_tamper': tm_c['internal_hits'],
                    'memo_misses_on_tamper': tm_c['internal_calls'],
                }
            out_groups.append({
                'sid': sid.hex(), 'N': len(flat),
                'ladder_authenticated': bool(ok_sig),
                'ladder_auth_output': out_sig,
                'mtl_verify_sample_ok': bool(ok_v and path_v),
                'independent': {k: ind_c[k] for k in (
                    'leaf_calls', 'internal_calls', 'cshake128_calls_logical')},
                'memo_cap256': {k: memo_c[k] for k in (
                    'internal_calls', 'internal_hits', 'hit_rate',
                    'entries_retained', 'retained_bytes',
                    'cshake128_calls_logical')},
                'batch_levels_calls': lvl_c['cshake128_calls_logical'],
                'batch_subtrees_calls': sub_c['cshake128_calls_logical'],
                'tamper': tamper,
            })
        return {
            'zone': FIXTURE,
            'alg19_requests': len(built['requests']),
            'parse_seconds': built['parse_seconds'],
            'build_seconds': built['build_seconds'],
            'groups': out_groups,
            'all_methods_match': True,
        }

    run('ladder_authentication_once', t_ladder_auth)
    run('memo_key_is_full_80_input_bytes', t_memo_key_full_bytes)
    run('lru_bounded_cache_eviction_and_accounting', t_lru_bounded_accounting)
    run('memo_persists_across_ops_leaf_per_message',
        t_memo_across_ops_leaf_not_cached)
    run('valid_subset_all_methods_match_ladder_and_independent',
        t_valid_subset)
    run('tamper_sibling_not_rescued_by_memo_or_sharing',
        t_tamper_sibling_not_rescued)
    run('tamper_leaf_not_rescued_by_memo_or_sharing',
        t_tamper_leaf_not_rescued)
    run('tamper_inside_and_above_subtree_rejected',
        t_tamper_in_subtree_cluster)
    run('tracemalloc_cache_accounting_validation',
        t_tracemalloc_accounting)
    run('real_signed_zone_fixture_ladder_and_tamper', t_real_fixture)

    passed = sum(1 for r in results if r['passed'])
    doc = {
        'generated_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'toolkit': sr.TOOLKIT,
        'native_lib': sr.NATIVE_LIB,
        'tests_passed': passed,
        'tests_total': len(results),
        'all_passed': passed == len(results),
        'results': results,
    }
    out_path = sys.argv[1] if len(sys.argv) > 1 else 'tests-results.json'
    with open(out_path, 'w') as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write('\n')
    print(f'{passed}/{len(results)} tests passed -> {out_path}')
    for r in results:
        print(f"  {'PASS' if r['passed'] else 'FAIL'} {r['test']} "
              f"({r['seconds']:.3f}s)")
    return 0 if doc['all_passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
