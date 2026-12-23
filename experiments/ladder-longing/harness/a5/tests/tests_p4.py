"""Targeted B4 correctness regressions for mtl_strict (four findings).

Run: python3 tests_p4.py [out.json]
Prints PASS/FAIL per test and a final PASS count; exits 1 if any fail.
"""
import copy
import ctypes
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLKIT = os.path.normpath(os.path.join(HERE, '..', 'toolkit'))
if not os.path.isdir(TOOLKIT):
    TOOLKIT = os.environ.get('MTL_TOOLKIT', HERE)
if TOOLKIT not in sys.path:
    sys.path.insert(0, TOOLKIT)

import mldsa44 as pq
import mtl_strict as st

DEFAULT_ZONE = os.path.normpath(os.path.join(HERE, '..', 'fixtures', 'a19full-1024.signed'))
ZSK_PEM = os.path.normpath(os.path.join(HERE, '..', 'fixtures', 'zsk.pem'))
KSK_PEM = os.path.normpath(os.path.join(HERE, '..', 'fixtures', 'ksk.pem'))


def sig_parse(sig, draft='07'):
    return pq._parse_signature(sig, draft)


def strip_tail(entry):
    p, err = sig_parse(entry['sig'])
    assert err is None, err
    e = dict(entry)
    e['sig'] = p['condensed']
    return e


def mutate_byte(b, i, mask=0x01):
    ba = bytearray(b)
    ba[i] ^= mask
    return bytes(ba)


def main():
    out_json = (sys.argv[1] if len(sys.argv) > 1
                else os.path.join(HERE, 'results', 'tests_p4-results.json'))
    workdir = tempfile.mkdtemp(prefix='mtl-p4-tests-')
    results = []

    native_lib = os.environ.get('MTL_CSHAKE_LIB',
                                os.path.join(TOOLKIT, 'libmtlcshake.so'))
    if os.path.exists(native_lib):
        pq.configure_hash_backend('native', native_lib)

    def record(name, ok, detail):
        results.append({'test': name, 'ok': bool(ok), 'detail': detail})
        print(('PASS ' if ok else 'FAIL ') + name + ': ' + str(detail)[:500])

    zsk = st.Mint.SignerKey(ZSK_PEM, 256, 19)
    ksk = st.Mint.SignerKey(KSK_PEM, 257, 19)
    sid1 = bytes(range(32))
    rands4 = [bytes([10 + i]) * 16 for i in range(4)]
    msgs4 = [b'strict-test-msg-' + bytes([i]) * 7 for i in range(4)]
    msgs4b = [b'strict-other-msg-' + bytes([i]) * 7 for i in range(4)]
    msgs8 = [b'strict-eight-' + bytes([i]) * 7 for i in range(8)]
    rands8 = [bytes([30 + i]) * 16 for i in range(8)]

    def mk_set(msgs, rands, key, sid, deterministic=False):
        res, rungs, _ = st.Mint.full_mtl_signatures(
            msgs, key, workdir, sid=sid, randomizers=rands,
            draft='07', deterministic=deterministic)
        entries = [{'sig': r['sig'], 'msg': msgs[r['leaf']], 'key': key.pub,
                    'id': r['leaf']} for r in res]
        return entries, rungs

    entries4, rungs4 = mk_set(msgs4, rands4, zsk, sid1, deterministic=True)
    entries8, rungs8 = mk_set(msgs8, rands8, zsk, sid1, deterministic=True)
    entriesC, rungsC = mk_set(msgs4, rands4, zsk, sid1, deterministic=False)

    # ------------------------------------------------------------------ F1
    try:
        assert rungsC[0][2] == rungs4[0][2], 'expected identical rung roots'
        tailA = sig_parse(entries4[0]['sig'])[0]['tail']
        tailC = sig_parse(entriesC[0]['sig'])[0]['tail']
        distinct = tailA != tailC
        all_ok = distinct
        sub = {}

        # 1a. Condensed duplicate of leaf2 with a second identical-root tail
        # cached: must be rejected as duplicate, never rescued via tail C; the
        # duplicated full entry must also be rejected.
        cache = {}
        st.verify_entries(copy.deepcopy(entriesC), workdir, ladder_cache=cache,
                          allow_sparse=False)
        batch = copy.deepcopy(entries4) + [strip_tail(entries4[2])]
        dr = st.verify_entries_detailed(batch, workdir, ladder_cache=cache,
                                        allow_sparse=True)
        rr = dr['results']
        ok_a = (not rr[2]['path_ok'] and not rr[2]['sig_ok'] and
                rr[2]['mode'] == 'duplicate_leaf' and
                not rr[4]['path_ok'] and not rr[4]['sig_ok'] and
                rr[4]['mode'] == 'duplicate_leaf' and
                'duplicate leaf index 2' in rr[4]['out'] and
                all(rr[i]['path_ok'] and rr[i]['sig_ok'] and
                    rr[i]['mode'] == 'sparse_fallback' for i in (0, 1, 3)))
        sub['1a_duplicate_not_rescued'] = {
            'ok': ok_a, 'leaf2_full': rr[2], 'condensed': rr[4],
            'others': [(i, rr[i]['mode']) for i in (0, 1, 3)]}

        # 1b. Dense-required incomplete group: condensed member may not bypass
        # missing-leaf rejection through fallback to a candidate tail.
        cache_b = {}
        st.verify_entries(copy.deepcopy(entriesC), workdir, ladder_cache=cache_b,
                          allow_sparse=False)
        batch_b = [copy.deepcopy(entries4[0]), copy.deepcopy(entries4[1]),
                   strip_tail(entries4[2])]
        dr_b = st.verify_entries_detailed(batch_b, workdir, ladder_cache=cache_b,
                                          allow_sparse=False)
        rb = dr_b['results']
        ok_b = all(not r['path_ok'] and not r['sig_ok'] for r in rb)
        sub['1b_missing_not_bypassed'] = {
            'ok': ok_b, 'results': [(r['mode'], r['out']) for r in rb]}

        # 1c. Dense completeness must count a condensed member: 3 full + 1
        # condensed leaf completes the 4-leaf rung and is checked against the
        # retained dense node table.
        cache_c = {}
        st.verify_entries(copy.deepcopy(entriesC), workdir, ladder_cache=cache_c,
                          allow_sparse=False)
        batch_c = [copy.deepcopy(entries4[0]), copy.deepcopy(entries4[1]),
                   strip_tail(entries4[2]), copy.deepcopy(entries4[3])]
        dr_c = st.verify_entries_detailed(batch_c, workdir, ladder_cache=cache_c,
                                          allow_sparse=False)
        rc = dr_c['results']
        ok_c = (all(r['path_ok'] and r['sig_ok'] for r in rc) and
                dr_c['stats']['dense_groups'] == 1 and
                dr_c['stats']['dense_leaves'] == 4 and
                dr_c['stats']['native_table_groups'] == 1 and
                all(rc[i]['mode'] == 'dense' for i in (0, 1, 3)) and
                rc[2]['mode'] == 'condensed_multi')
        sub['1c_dense_counts_condensed'] = {
            'ok': ok_c, 'modes': [r['mode'] for r in rc],
            'stats': {k: dr_c['stats'][k] for k in
                      ('dense_groups', 'dense_leaves', 'native_table_groups')}}

        # 1d. Condensed entry duplicate in candidate tail C, acceptable in
        # candidate tail A: duplicate in any group rejects it globally and
        # duplicates are detected against full+condensed membership in C.
        batch_d = (copy.deepcopy(entriesC) +
                   [copy.deepcopy(entries4[i]) for i in (0, 1, 3)] +
                   [strip_tail(entries4[2])])
        dr_d = st.verify_entries_detailed(batch_d, workdir,
                                          allow_sparse=True)
        rd = dr_d['results']
        # C full leaves 0..3 indices 0..3; A full 0,1,3 indices 4..6;
        # condensed index 7.
        ok_d = (not rd[7]['path_ok'] and not rd[7]['sig_ok'] and
                rd[7]['mode'] == 'duplicate_leaf' and
                not rd[2]['path_ok'] and not rd[2]['sig_ok'] and
                rd[2]['mode'] == 'duplicate_leaf' and
                all(rd[i]['path_ok'] and rd[i]['sig_ok']
                    for i in (0, 1, 3, 4, 5, 6)))
        sub['1d_dup_in_candidate_rejects_global'] = {
            'ok': ok_d, 'condensed': rd[7], 'C_leaf2': rd[2],
            'A_full': [(i, rd[i]['mode']) for i in (4, 5, 6)]}
        all_ok = all_ok and ok_a and ok_b and ok_c and ok_d
        record('finding1_condensed_grouping_strict', all_ok, sub)
    except Exception:
        record('finding1_condensed_grouping_strict', False,
               traceback.format_exc())

    # ------------------------------------------------------------------ F2a
    try:
        entriesB, rungsB = mk_set(msgs4b, rands4, zsk, sid1, deterministic=True)
        assert rungsB[0][2] != rungs4[0][2], 'expected different roots'
        batch = copy.deepcopy(entries4) + copy.deepcopy(entriesB)

        det_ord = st.verify_entries_detailed(
            batch, workdir, allow_sparse=False, policy='ordinary')
        ord_res = det_ord['results']
        ord_ok = (all(r['path_ok'] and r['sig_ok'] for r in ord_res) and
                  det_ord['policy'] == 'ordinary' and
                  det_ord['status'] == 'ok' and
                  det_ord['conflicts'] == 1)
        oc = {}
        ref = [pq.mtl_verify(e['msg'], e['sig'], e['key'], workdir,
                             draft='07', ladder_cache=oc) for e in batch]
        equal = all((bool(r['path_ok']), bool(r['sig_ok'])) ==
                    (bool(p), bool(q)) for r, (p, q, _o) in zip(ord_res, ref))
        ord_ok = ord_ok and equal and all(p and q for p, q, _o in ref)
        v_ord = st.verify_entries(batch, workdir, policy='ordinary')
        ord_ok = ord_ok and all(p and q for p, q, _o in v_ord)

        det_strict = st.verify_entries_detailed(
            batch, workdir, allow_sparse=False)
        strict_ok = (all(not r['path_ok'] and not r['sig_ok'] and
                         r['mode'] == 'competing_roots' and
                         'competing authenticated ladder roots' in r['out']
                         for r in det_strict['results']) and
                     det_strict['conflicts'] == 1)
        aud = st.audit_node_set(batch, workdir)
        aud_ok = (not aud['ok'] and len(aud['competing_roots']) == 1 and
                  len(aud['competing_roots'][0]['roots']) == 2 and
                  len(aud['competing_roots'][0]['ladders']) >= 2 and
                  any(f['type'] == 'competing_authenticated_roots'
                      for f in aud['findings']))
        bad_policy = False
        try:
            st.verify_entries(batch, workdir, policy='bogus')
        except ValueError:
            bad_policy = True
        record('finding2_ordinary_vs_strict_vs_audit',
               ord_ok and strict_ok and aud_ok and bad_policy, {
                   'ordinary_all_ok': all(r['path_ok'] and r['sig_ok']
                                          for r in ord_res),
                   'ordinary_equals_mtl_verify': equal,
                   'strict_modes': sorted(set(r['mode'] for r in det_strict['results'])),
                   'conflicts': det_strict['conflicts'],
                   'audit_competing': aud['competing_roots'],
                   'invalid_policy_raises': bad_policy})
    except Exception:
        record('finding2_ordinary_vs_strict_vs_audit', False,
               traceback.format_exc())

    # ------------------------------------------------------------------ F2b
    try:
        # Ordinary policy has no duplicate rejection and equals mtl_verify;
        # audit reports duplicate + inconsistent same-leaf proofs + missing.
        bad = copy.deepcopy(entries4[1])
        bad['msg'] = mutate_byte(bad['msg'], 0)
        dup_batch = copy.deepcopy(entries4) + [bad]
        det_ord = st.verify_entries_detailed(
            dup_batch, workdir, allow_sparse=True, policy='ordinary')
        oc = {}
        ref = [pq.mtl_verify(e['msg'], e['sig'], e['key'], workdir,
                             draft='07', ladder_cache=oc) for e in dup_batch]
        ord_equal = all(
            (bool(r['path_ok']), bool(r['sig_ok'])) == (bool(p), bool(q))
            for r, (p, q, _o) in zip(det_ord['results'], ref))
        ord_ok = (ord_equal and det_ord['results'][1]['path_ok'] and
                  det_ord['results'][1]['sig_ok'] and
                  not (det_ord['results'][4]['path_ok'] and
                       det_ord['results'][4]['sig_ok']))
        det_strict = st.verify_entries_detailed(
            dup_batch, workdir, allow_sparse=True)
        strict_dup = (not det_strict['results'][1]['path_ok'] and
                      not det_strict['results'][4]['path_ok'] and
                      det_strict['results'][1]['mode'] == 'duplicate_leaf')
        aud = st.audit_node_set(dup_batch, workdir)
        dup_found = any(f['type'] == 'duplicate_leaves' and f['leaf'] == 1
                        for f in aud['findings'])
        inc_found = any(f['type'] == 'inconsistent_same_leaf_proofs' and
                        f['leaf'] == 1 for f in aud['findings'])
        partial = [copy.deepcopy(entries8[i]) for i in (0, 2, 3, 4, 6, 7)]
        aud_part = st.audit_node_set(partial, workdir)
        miss_found = any(f['type'] == 'missing_leaves' and
                         f['missing_count'] == 2 and
                         f['examples'] == [1, 5]
                         for f in aud_part['findings'])
        # Ordinary condensed with cached ladder matches mtl_verify.
        cache = {}
        st.verify_entries(copy.deepcopy(entries4), workdir, ladder_cache=cache,
                          allow_sparse=False)
        cond = [strip_tail(entries4[2])]
        det_c = st.verify_entries_detailed(cond, workdir, ladder_cache=cache,
                                           allow_sparse=True, policy='ordinary')
        ref_c = pq.mtl_verify(cond[0]['msg'], cond[0]['sig'], cond[0]['key'],
                              workdir, draft='07', ladder_cache=cache)
        cond_ok = (det_c['results'][0]['path_ok'] == ref_c[0] and
                   det_c['results'][0]['sig_ok'] == ref_c[1] and
                   det_c['results'][0]['path_ok'] and det_c['results'][0]['sig_ok'])
        record('finding2_audit_and_ordinary_no_duplicate_rejection',
               ord_ok and strict_dup and dup_found and inc_found and
               miss_found and cond_ok and not aud['ok'] and not aud_part['ok'], {
                   'ordinary_matches': ord_equal,
                   'ordinary_good_dup': det_ord['results'][1],
                   'ordinary_bad_dup': det_ord['results'][4],
                   'strict_dup': det_strict['results'][1],
                   'audit_types': sorted(set(f['type'] for f in aud['findings'])),
                   'audit_partial_missing': [f for f in aud_part['findings']
                                             if f['type'] == 'missing_leaves'],
                   'ordinary_condensed': det_c['results'][0],
                   'ordinary_condensed_ref': ref_c})
    except Exception:
        record('finding2_audit_and_ordinary_no_duplicate_rejection', False,
               traceback.format_exc())

    # ------------------------------------------------------------------ F3
    try:
        d_empty = st.verify_entries_detailed([], workdir)
        e_ok = (d_empty['results'] == [] and d_empty['empty'] is True and
                d_empty['applicable'] is False and d_empty['status'] == 'empty' and
                d_empty['stats']['entries'] == 0 and
                st.verify_entries([], workdir) == [])
        d_empty_ord = st.verify_entries_detailed([], workdir, policy='ordinary')
        e_ok = e_ok and d_empty_ord['empty'] and d_empty_ord['status'] == 'empty'

        alg18_zone = os.path.join(workdir, 'alg18-empty.zone')
        alg18_signed = os.path.join(workdir, 'alg18.signed')
        with open(alg18_zone, 'w') as f:
            f.write('$ORIGIN alg18.test.\n$TTL 300\n')
            f.write('@ IN SOA ns1.alg18.test. hostmaster.alg18.test. '
                    '1 300 60 86400 300\n')
            f.write('@ IN NS ns1.alg18.test.\n')
            f.write('@ IN A 192.0.2.10\n')
            f.write('ns1 IN A 192.0.2.53\n')
            f.write('www IN A 192.0.2.1\n')
        mint = os.path.join(TOOLKIT, 'Mint')
        cp = subprocess.run(
            [sys.executable, mint, '--algorithm', '18',
             '--ksk', KSK_PEM, '--zsk', ZSK_PEM, '-o', alg18_signed,
             alg18_zone],
            capture_output=True, text=True, cwd=TOOLKIT)
        assert cp.returncode == 0, cp.stderr[-500:]
        _recs18, sigs18 = st.parse_signed_zone(alg18_signed)
        assert sigs18 and all(sg['alg'] == 18 for sg in sigs18), \
            sorted({sg['alg'] for sg in sigs18})
        zsum = st.verify_zone(alg18_signed, workdir=workdir)
        z_ok = (zsum['applicable'] is False and zsum['all_ok'] is False and
                zsum['status'] == 'no_applicable_rrsigs' and
                zsum['alg19_rrsigs'] == 0 and zsum['entries'] == 0 and
                zsum['accepted_rrsigs'] == 0 and
                zsum['alg19_rrsigs_declared'] == 0)
        record('finding3_empty_inapplicable', e_ok and z_ok, {
            'empty_detailed': {k: d_empty[k] for k in
                               ('results', 'empty', 'applicable', 'status')},
            'empty_verify_entries': st.verify_entries([], workdir),
            'alg18_zone_summary': {k: zsum[k] for k in
                                   ('applicable', 'status', 'all_ok',
                                    'alg19_rrsigs', 'entries',
                                    'accepted_rrsigs',
                                    'alg19_rrsigs_declared')}})
    except Exception:
        record('finding3_empty_inapplicable', False, traceback.format_exc())

    # ------------------------------------------------------------------ F4
    try:
        ok = True
        detail = {}
        lhs4 = [bytes([(i * 7 + 4) & 0xff]) * 16 for i in range(4)]
        # negative and non-int rejected by both wrappers
        for fn in (st.build_table_python, st.build_table_native):
            for bad in (-1, -(1 << 63)):
                try:
                    fn(sid1, lhs4, bad)
                    ok = False
                except ValueError:
                    pass
            try:
                fn(sid1, lhs4, True)
                ok = False
            except TypeError:
                pass
            # 2**64 - 2 + 3 exceeds uint64
            try:
                fn(sid1, lhs4, (1 << 64) - 2)
                ok = False
            except ValueError:
                pass
        detail['neg_and_overflow_rejected'] = ok
        # Boundary accepted, leaf positions and root computed with be64 max
        rl_max = (1 << 64) - 4
        t_py = st.build_table_python(sid1, lhs4, rl_max)
        t_nat = st.build_table_native(sid1, lhs4, rl_max)
        leaves_ok = all(
            t_nat[(4 + j - 1) * 16:(4 + j) * 16] == lhs4[j]
            for j in range(4))
        def ih(l, r, left, right):
            return pq.cshake128(sid1 + struct.pack('>QQ', l, r) + left + right,
                                16, s=b'MTLINT')
        h01 = ih(rl_max, rl_max + 1, lhs4[0], lhs4[1])
        h23 = ih(rl_max + 2, rl_max + 3, lhs4[2], lhs4[3])
        expect_root = ih(rl_max, rl_max + 3, h01, h23)
        boundary_ok = (t_py == t_nat and leaves_ok and
                       t_nat[0:16] == expect_root and len(t_nat) == 7 * 16)
        # n=2 and n=1 boundary cases
        lhs2 = [bytes([0x55]) * 16, bytes([0x66]) * 16]
        rl2 = (1 << 64) - 2
        t2 = st.build_table_native(sid1, lhs2, rl2)
        t2p = st.build_table_python(sid1, lhs2, rl2)
        n2_ok = (t2 == t2p and t2[0:16] == ih(rl2, rl2 + 1, lhs2[0], lhs2[1]))
        t1 = st.build_table_native(sid1, [b'\xaa' * 16], (1 << 64) - 1)
        n1_ok = t1 == b'\xaa' * 16
        detail['boundary'] = {'ok': boundary_ok and n2_ok and n1_ok,
                              'leaves_ok': leaves_ok,
                              'root': t_nat[0:16].hex()}
        ok = ok and boundary_ok and n2_ok and n1_ok
        # Direct C call with overflowing rung_left must return -5, no wrap/crash
        fn_c = st._native_tree_fn()
        assert fn_c is not None, 'native tree export unavailable'
        blob = b''.join(lhs4)
        out = ctypes.create_string_buffer(7 * 16)
        counts = st._MtlCounts()
        rc_over = fn_c(bytes(sid1), ctypes.c_uint64((1 << 64) - 2), blob, 4,
                       out, ctypes.byref(counts))
        out2 = ctypes.create_string_buffer(7 * 16)
        rc_ok = fn_c(bytes(sid1), ctypes.c_uint64(rl_max), blob, 4, out2,
                     ctypes.byref(counts))
        c_direct_ok = (rc_over == st.MTL_TREE_ERR_RANGE_U64 and
                       rc_over != 0 and rc_ok == 0 and out2.raw == t_nat)
        detail['c_direct'] = {'rc_over': rc_over, 'rc_boundary': rc_ok,
                              'ok': c_direct_ok}
        ok = ok and c_direct_ok
        # build_table_native rc reporting of new code (bypass Python guard)
        orig_validate = st._validate_rung_left
        rc_reported = False
        try:
            st._validate_rung_left = lambda rl, n: rl
            try:
                st.build_table_native(sid1, lhs4, (1 << 64) - 2)
            except RuntimeError as exc:
                rc_reported = ('rc=-5' in str(exc) and 'uint64' in str(exc))
        finally:
            st._validate_rung_left = orig_validate
        detail['native_rc_reported'] = rc_reported
        ok = ok and rc_reported
        # Malformed huge rung_left in a parsed signature: rejected explicitly
        sig = entries4[0]['sig']
        sig_bad = (sig[:58] + struct.pack('>QQ', (1 << 64) - 2, 1) +
                   struct.pack('>H', 2) + sig[76:])
        # keep condensed bytes consistent length: sibs=2 needs 32 bytes which
        # original entries4 signature already has; replaced fields only.
        res_bad = st.verify_entries_detailed(
            [{'sig': sig_bad, 'msg': entries4[0]['msg'], 'key': zsk.pub}],
            workdir)
        rbad = res_bad['results'][0]
        malformed_ok = (not rbad['path_ok'] and not rbad['sig_ok'] and
                        rbad['mode'] == 'parse_error' and
                        rbad['out'] == 'rung size does not match sibling count')
        detail['malformed_huge_rung'] = rbad
        ok = ok and malformed_ok
        record('finding4_uint64_range', ok, detail)
    except Exception:
        record('finding4_uint64_range', False, traceback.format_exc())

    passed = sum(1 for r in results if r['ok'])
    failed = len(results) - passed
    print(f'PASS {passed}/{len(results)} FAIL {failed}')
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, 'w') as f:
        json.dump({'passed': passed, 'failed': failed, 'tests': results},
                  f, indent=2)
    shutil.rmtree(workdir, ignore_errors=True)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
