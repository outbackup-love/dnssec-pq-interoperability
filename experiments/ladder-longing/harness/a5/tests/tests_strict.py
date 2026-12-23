"""Negative and differential tests for mtl_strict (B3 Priority 2).

Run: python3 tests_strict.py [zone.signed] [out.json]
Prints PASS/FAIL per test and a final PASS count; exits 1 if any fail.
"""
import copy
import json
import os
import shutil
import struct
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
    zone = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ZONE
    out_json = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, 'results', 'tests-results.json')
    workdir = tempfile.mkdtemp(prefix='mtl-strict-tests-')
    results = []

    def record(name, ok, detail):
        results.append({'test': name, 'ok': bool(ok), 'detail': detail})
        print(('PASS ' if ok else 'FAIL ') + name + ': ' + str(detail)[:400])

    # Shared synthetic signer material.
    zsk = st.Mint.SignerKey(ZSK_PEM, 256, 19)
    ksk = st.Mint.SignerKey(KSK_PEM, 257, 19)
    zsk_pub = zsk.pub
    ksk_pub = ksk.pub
    sid1 = bytes(range(32))
    rands4 = [bytes([10 + i]) * 16 for i in range(4)]
    rands8 = [bytes([30 + i]) * 16 for i in range(8)]
    msgs4 = [b'strict-test-msg-' + bytes([i]) * 7 for i in range(4)]
    msgs4b = [b'strict-other-msg-' + bytes([i]) * 7 for i in range(4)]
    msgs8 = [b'strict-eight-' + bytes([i]) * 7 for i in range(8)]

    def mk_set(msgs, rands, key, sid, deterministic=False):
        res, rungs, _ = st.Mint.full_mtl_signatures(
            msgs, key, workdir, sid=sid, randomizers=rands,
            draft='07', deterministic=deterministic)
        entries = [{'sig': r['sig'], 'msg': msgs[r['leaf']], 'key': key.pub,
                    'id': r['leaf']} for r in res]
        return entries, rungs

    entries4, rungs4 = mk_set(msgs4, rands4, zsk, sid1, deterministic=True)
    entries8, rungs8 = mk_set(msgs8, rands8, zsk, sid1, deterministic=True)

    # ------------------------------------------------------------------ 1
    try:
        s = st.verify_zone(zone, workdir=workdir, allow_sparse=False,
                           compare_ordinary=True)
        det = (s['all_ok'] and s.get('mismatches') == 0 and
               s['ordinary']['all_equal'] and
               s['stats']['dense_groups'] >= 2 and
               s['stats']['sparse_fallback_entries'] == 0 and
               s['stats']['native_table_groups'] == s['stats']['dense_groups'])
        record('dense_differential_fixture_dense_required', det, {
            'alg19_rrsigs': s['alg19_rrsigs'], 'entries': s['entries'],
            'accepted': s['accepted_rrsigs'], 'all_ok': s['all_ok'],
            'mismatches': s.get('mismatches'),
            'ordinary': s.get('ordinary'),
            'stats': s['stats']})
    except Exception:
        record('dense_differential_fixture_dense_required', False,
               traceback.format_exc())

    # ------------------------------------------------------------------ 2
    try:
        ok = True
        detail = []
        for n, rl in ((1, 0), (2, 0), (4, 17), (8, 1), (16, 100), (1024, 0)):
            lhs = [bytes([(i * 7 + n) & 0xff]) * 16 for i in range(n)]
            py = st.build_table_python(sid1, lhs, rl)
            nat = st.build_table_native(sid1, lhs, rl)
            same = py == nat and len(py) == (2 * n - 1) * 16
            detail.append((n, rl, same, py[0:4].hex()))
            ok = ok and same
        # n=1 table is the leaf itself, root = leaf.
        if st.build_table_native(sid1, [b'\xaa' * 16], 0) != b'\xaa' * 16:
            ok = False
        # non-power-of-two rejected by both wrappers
        for fn in (st.build_table_python, st.build_table_native):
            try:
                fn(sid1, [b'\x00' * 16] * 3, 0)
                ok = False
            except ValueError:
                pass
        record('native_python_table_build_equal', ok, detail)
    except Exception:
        record('native_python_table_build_equal', False, traceback.format_exc())

    # ------------------------------------------------------------------ 3
    try:
        detail = st.verify_entries_detailed(entries4, workdir,
                                            allow_sparse=False)
        res = detail['results']
        ok = (all(r['path_ok'] and r['sig_ok'] and r['mode'] == 'dense' for r in res)
              and detail['stats']['dense_groups'] == 1
              and detail['stats']['dense_leaves'] == 4
              and detail['stats']['dense_internal_calls'] == 3
              and detail['stats']['ladder_auth_calls'] == 1)
        # ordinary differential
        oc = {}
        ores = [pq.mtl_verify(e['msg'], e['sig'], e['key'], workdir,
                              draft='07', ladder_cache=oc) for e in entries4]
        ok = ok and all(p and q for p, q, _ in ores)
        record('dense_valid_synthetic_and_stats', ok, {
            'modes': [r['mode'] for r in res],
            'stats': detail['stats'],
            'ordinary_ok': [p and q for p, q, _ in ores]})
    except Exception:
        record('dense_valid_synthetic_and_stats', False, traceback.format_exc())

    # ------------------------------------------------------------------ 4
    try:
        # Tamper one entry's sibling at each level in an 8-leaf dense group;
        # only that entry must fail, others must still pass (retained table).
        ok = True
        reasons = []
        for leaf in (0, 3, 7):
            p, _ = sig_parse(entries8[leaf]['sig'])
            depth = p['sibs']
            for k in range(1, depth + 1):
                e = copy.deepcopy(entries8)
                sig = e[leaf]['sig']
                p0, _ = sig_parse(sig)
                cond_len = len(p0['condensed'])
                pos = cond_len - 16 * (depth - k + 1)
                e[leaf]['sig'] = mutate_byte(sig, pos)
                dr = st.verify_entries_detailed(e, workdir, allow_sparse=False)
                rr = dr['results']
                bad = rr[leaf]
                others_ok = all(r['path_ok'] and r['sig_ok'] and r['mode'] == 'dense'
                                for i, r in enumerate(rr) if i != leaf)
                exp = f'sibling mismatch at level {k} for leaf {leaf}'
                this_ok = (not bad['path_ok'] and not bad['sig_ok']
                           and exp in bad['out'] and others_ok)
                ok = ok and this_ok
                reasons.append({'leaf': leaf, 'level': k,
                                'reason': bad['out'], 'others_ok': others_ok})
        record('tamper_sibling_one_entry_only', ok, reasons[:4])
    except Exception:
        record('tamper_sibling_one_entry_only', False, traceback.format_exc())

    # ------------------------------------------------------------------ 5
    try:
        # Tampered message in dense group: table root check rejects group;
        # in sparse single-entry fallback ordinary rejects it too.
        e = copy.deepcopy(entries4)
        e[1]['msg'] = mutate_byte(e[1]['msg'], 0)
        dr = st.verify_entries_detailed(e, workdir, allow_sparse=False)
        dense_reason = dr['results'][1]['out']
        dense_ok = (all(not r['path_ok'] and not r['sig_ok'] for r in dr['results'])
                    and 'dense tree root mismatch' in dense_reason)
        e1 = copy.deepcopy(entries4[1])
        e1['msg'] = mutate_byte(e1['msg'], 0)
        res1 = st.verify_entries([e1], workdir, allow_sparse=True)
        ord1 = pq.mtl_verify(e1['msg'], e1['sig'], e1['key'], workdir,
                             draft='07', ladder_cache={})
        sparse_ok = ((not res1[0][0] and not res1[0][1]
                      and res1[0][2] == 'Merkle path mismatch')
                     and not (ord1[0] and ord1[1]))
        record('tamper_message_rejected', dense_ok and sparse_ok, {
            'dense_reason': dense_reason,
            'dense_all_rejected': dense_ok,
            'sparse_reason': res1[0][2],
            'ordinary_sparse': ord1})
    except Exception:
        record('tamper_message_rejected', False, traceback.format_exc())

    # ------------------------------------------------------------------ 6
    try:
        base = entries4[0]['sig']
        p, _ = sig_parse(base)
        sibs = p['sibs']
        cases = []
        cases.append(('empty', b'', 'empty signature'))
        cases.append(('too_short', base[:40], 'signature too short'))
        cases.append(('flags', b'\x00\x01' + base[2:], 'condensed flags not zero'))
        # sibs=65: bytes 74:76 = 0x00 0x41
        sig65 = base[:74] + struct.pack('>H', 65) + base[76:]
        cases.append(('sibs_gt_64', sig65, 'sibling hash count too large'))
        sig3 = base[:74] + struct.pack('>H', 3) + base[76:]
        cases.append(('rung_size_mismatch', sig3, 'rung size does not match sibling count'))
        sigleaf = base[:50] + struct.pack('>Q', 99) + base[58:]
        cases.append(('leaf_outside_rung', sigleaf, 'rung does not contain leaf index'))
        cases.append(('truncated_condensed', base[:76 + 16 * sibs - 1],
                      'truncated condensed signature'))
        # malformed ladders on a valid proof
        tail_off = len(p['condensed'])
        tail = base[tail_off:]
        sig_rc0 = base[:tail_off] + tail[:34] + struct.pack('>H', 0) + tail[36:]
        cases.append(('empty_ladder', sig_rc0, 'empty ladder'))
        sig_short_tail = base[:tail_off] + tail[:20]
        cases.append(('short_ladder', sig_short_tail, 'signature too short for ladder'))
        # mutate embedded ladder SID only -> ladder flags/SID mismatch on parse
        # (tail bytes changed; auth is not reached because expected SID embedded
        # is the mutated one; entry SID differs -> explicit mismatch)
        sig_lsid = base[:tail_off + 2] + mutate_byte(base[tail_off + 2:tail_off + 34], 0) + base[tail_off + 34:]
        cases.append(('ladder_sid', sig_lsid, 'ladder flags/SID mismatch'))
        all_ok = True
        out = []
        for name, sig, expected in cases:
            ent = [{'sig': sig, 'msg': entries4[0]['msg'], 'key': zsk_pub}]
            sres = st.verify_entries(ent, workdir, allow_sparse=True)[0]
            ores = pq.mtl_verify(ent[0]['msg'], sig, zsk_pub, workdir,
                                 draft='07', ladder_cache={})
            rejected = (not sres[0] and not sres[1] and not (ores[0] and ores[1]))
            exp_ok = expected is None or sres[2] == expected
            # for cases whose expected is exact, ordinary out should match too
            same_err = (expected is None or ores[2] == expected)
            ok = rejected and exp_ok and same_err
            all_ok = all_ok and ok
            out.append({'case': name, 'strict': sres, 'ordinary': ores,
                        'expected': expected, 'ok': ok})
        record('malformed_signature_rejections', all_ok, out)
    except Exception:
        record('malformed_signature_rejections', False, traceback.format_exc())

    # ------------------------------------------------------------------ 7
    try:
        # Duplicate leaf index in dense group: duplicates always rejected and
        # never override; remaining leaves fall back or are missing-rejected.
        e = copy.deepcopy(entries4) + [copy.deepcopy(entries4[2])]
        dr = st.verify_entries_detailed(e, workdir, allow_sparse=True)
        rr = dr['results']
        dup_reason = rr[2]['out']
        ok = (not dr['results'][2]['path_ok'] and
              not dr['results'][4]['path_ok'] and
              dr['results'][2]['mode'] == 'duplicate_leaf' and
              dr['results'][4]['mode'] == 'duplicate_leaf' and
              'duplicate leaf index 2' in dup_reason and
              all(rr[i]['path_ok'] and rr[i]['sig_ok'] and
                  rr[i]['mode'] == 'sparse_fallback' for i in (0, 1, 3)))
        dr2 = st.verify_entries_detailed(e, workdir, allow_sparse=False)
        ok = ok and all(not r['path_ok'] and not r['sig_ok'] for r in dr2['results'])
        # remove leaf 1 and duplicate leaf 2 in its place
        e2 = [copy.deepcopy(entries4[0]), copy.deepcopy(entries4[2]),
              copy.deepcopy(entries4[3]), copy.deepcopy(entries4[2])]
        dr3 = st.verify_entries_detailed(e2, workdir, allow_sparse=True)
        r3 = dr3['results']
        ok = ok and (not r3[1]['path_ok'] and not r3[3]['path_ok'] and
                     r3[0]['path_ok'] and r3[2]['path_ok'])
        dr4 = st.verify_entries_detailed(e2, workdir, allow_sparse=False)
        ok = ok and all((not r['path_ok']) for r in dr4['results'])
        record('duplicate_leaf_index_rejected', ok, {
            'dup_reason': dup_reason,
            'sparse_others': [(i, rr[i]['mode']) for i in (0, 1, 3)],
            'dense_required_modes': [r['mode'] for r in dr2['results']],
            'missing_plus_dup_dense_required': [r['out'] for r in dr4['results']]})
    except Exception:
        record('duplicate_leaf_index_rejected', False, traceback.format_exc())

    # ------------------------------------------------------------------ 8
    try:
        # Two entries for the same leaf with different msg/sibling (one valid,
        # one tampered). At least one must fail; our duplicate rule rejects both.
        good = copy.deepcopy(entries4[1])
        bad = copy.deepcopy(entries4[1])
        bad['msg'] = mutate_byte(bad['msg'], 0)
        p, _ = sig_parse(bad['sig'])
        bad['sig'] = mutate_byte(bad['sig'], len(p['condensed']) - 16)
        batch = copy.deepcopy(entries4) + [bad]
        res = st.verify_entries(batch, workdir, allow_sparse=True)
        ok = (not res[1][0] and not res[4][0] and
              res[1][2].find('duplicate leaf index 1') >= 0 and
              res[4][2].find('duplicate leaf index 1') >= 0 and
              (res[1][0] and res[1][1]) is False and
              (res[4][0] and res[4][1]) is False)
        record('inconsistent_same_leaf_proofs', ok, {
            'leaf1_original': res[1], 'leaf1_inconsistent': res[4],
            'other_leaves': [res[i] for i in (0, 2, 3)]})
    except Exception:
        record('inconsistent_same_leaf_proofs', False, traceback.format_exc())

    # ------------------------------------------------------------------ 9
    try:
        # Missing leaves: allow_sparse fallback vs dense-required rejection.
        partial = [copy.deepcopy(entries8[i]) for i in (0, 2, 3, 4, 6, 7)]
        dr = st.verify_entries_detailed(partial, workdir, allow_sparse=True)
        modes = [r['mode'] for r in dr['results']]
        ok = (all(r['path_ok'] and r['sig_ok'] for r in dr['results'])
              and modes == ['sparse_fallback'] * 6
              and dr['stats']['sparse_fallback_entries'] == 6
              and dr['stats']['dense_groups'] == 0)
        oc = {}
        ores = [pq.mtl_verify(e['msg'], e['sig'], e['key'], workdir, draft='07',
                              ladder_cache=oc) for e in partial]
        ok = ok and all(p and q for p, q, _ in ores)
        dr2 = st.verify_entries_detailed(partial, workdir, allow_sparse=False)
        reasons = [r['out'] for r in dr2['results']]
        missing_reason = reasons[0]
        ok = ok and all((not r['path_ok'] and r['mode'] == 'missing_leaves')
                        for r in dr2['results'])
        ok = ok and ('missing leaves in dense group rung (0,7): 2 of 8 leaves absent'
                     in missing_reason) and ('missing [1, 5]' in missing_reason)
        # single entry sparse fallback matches ordinary
        res1 = st.verify_entries([entries8[5]], workdir, allow_sparse=True)
        ores1 = pq.mtl_verify(entries8[5]['msg'], entries8[5]['sig'],
                              entries8[5]['key'], workdir, draft='07',
                              ladder_cache={})
        ok = ok and res1[0][0] and res1[0][1] and ores1[0] and ores1[1]
        record('missing_leaves_sparse_vs_dense_required', ok, {
            'sparse_modes': modes,
            'sparse_stats': dr['stats'],
            'dense_required_reason': missing_reason,
            'single_sparse': res1[0]})
    except Exception:
        record('missing_leaves_sparse_vs_dense_required', False, traceback.format_exc())

    # ------------------------------------------------------------------ 10
    try:
        # Proof claiming leaf index outside rung -> parse rejection; and a
        # proof mutated to claim a leaf already held -> duplicate rejection.
        p, _ = sig_parse(entries4[0]['sig'])
        sig_bad_leaf = (entries4[0]['sig'][:50] +
                        struct.pack('>Q', 99) +
                        entries4[0]['sig'][58:])
        res_leaf = st.verify_entries([{'sig': sig_bad_leaf,
                                       'msg': entries4[0]['msg'],
                                       'key': zsk_pub}], workdir)[0]
        ok = (not res_leaf[0] and not res_leaf[1] and
              res_leaf[2] == 'rung does not contain leaf index')
        # helper directly: proof leaf outside table
        parsed = dict(p)
        parsed['leaf'] = 99
        lh = st.leaf_hash(p['sid'], p['randomizer'], p['leaf'], entries4[0]['msg'])
        hok, hreason = st.check_proof_against_table(
            parsed, lh, bytes(2 * 16 - 1), 2, 0, 1)
        ok = ok and (not hok and 'rung does not contain leaf index' in hreason)
        # mutate leaf 0's leaf field to 2 (already present) in dense batch
        e = copy.deepcopy(entries4)
        sig = e[0]['sig']
        e[0]['sig'] = sig[:50] + struct.pack('>Q', 2) + sig[58:]
        dr = st.verify_entries_detailed(e, workdir, allow_sparse=False)
        rr = dr['results']
        ok = (ok and not rr[0]['path_ok'] and not rr[2]['path_ok']
              and rr[0]['mode'] == 'duplicate_leaf' and
              rr[2]['mode'] == 'duplicate_leaf' and
              all(not r['path_ok'] for r in rr))
        record('proof_leaf_not_in_dense_table', ok, {
            'outside_rung': res_leaf,
            'helper': (hok, hreason),
            'duplicate_claim_modes': [r['mode'] for r in rr]})
    except Exception:
        record('proof_leaf_not_in_dense_table', False, traceback.format_exc())

    # ------------------------------------------------------------------ 11
    try:
        # Competing roots: two authenticated ladders same key/sid/rung differ.
        entriesB, rungsB = mk_set(msgs4b, rands4, zsk, sid1, deterministic=True)
        assert rungs4[0][2] != rungsB[0][2], 'expected different roots'
        entriesA, _ = mk_set(msgs4, rands4, zsk, sid1, deterministic=True)
        # deterministic=True gives same signature as entries4; use it
        cache = {}
        batch = copy.deepcopy(entriesA) + copy.deepcopy(entriesB)
        dr = st.verify_entries_detailed(batch, workdir, ladder_cache=cache,
                                        allow_sparse=False)
        ok = (all((not r['path_ok'] and not r['sig_ok'] and
                   r['mode'] == 'competing_roots' and
                   'competing authenticated ladder roots for rung (0,3)' in r['out'])
                  for r in dr['results'])
              and dr['stats']['ladder_auth_calls'] == 2
              and dr['conflicts'] == 1)
        # Ordinary accepts both sets in one call (each proof matches its ladder)
        oc = {}
        ores = [pq.mtl_verify(e['msg'], e['sig'], e['key'], workdir,
                              draft='07', ladder_cache=oc) for e in batch]
        ord_accepts = sum(1 for p, q, _ in ores if p and q)
        ok = ok and ord_accepts == 8
        # sequential cache conflict: B rejected when A already cached
        c2 = {}
        r1 = st.verify_entries(copy.deepcopy(entriesA), workdir,
                               ladder_cache=c2, allow_sparse=False)
        r2d = st.verify_entries_detailed(copy.deepcopy(entriesB), workdir,
                                        ladder_cache=c2, allow_sparse=False)
        ok = ok and all(p and q for p, q, _ in r1)
        ok = ok and all((not r['path_ok'] and r['mode'] == 'competing_roots')
                        for r in r2d['results'])
        # non-conflicting distinct ladders (different tails, same roots):
        # sign same messages/sid/randoms non-deterministically twice
        entriesC, rungsC = mk_set(msgs4, rands4, zsk, sid1, deterministic=False)
        assert rungsC[0][2] == rungs4[0][2]
        tailA = sig_parse(entriesA[0]['sig'])[0]['tail']
        tailC = sig_parse(entriesC[0]['sig'])[0]['tail']
        distinct_tails = tailA != tailC
        batch2 = copy.deepcopy(entriesC) + copy.deepcopy(entriesA)
        dr3 = st.verify_entries_detailed(batch2, workdir, allow_sparse=False)
        ok = ok and distinct_tails and all(
            r['path_ok'] and r['sig_ok'] and r['mode'] == 'dense'
            for r in dr3['results'])
        ok = ok and dr3['stats']['ladder_auth_calls'] == 2
        record('competing_roots_and_ladder_identity_grouping', ok, {
            'competing_modes': sorted(set(r['mode'] for r in dr['results'])),
            'competing_reason': dr['results'][0]['out'],
            'ordinary_accepts_both': ord_accepts,
            'sequential_conflict_mode': r2d['results'][0]['mode'],
            'distinct_tails_same_root': distinct_tails,
            'same_root_modes': sorted(set(r['mode'] for r in dr3['results'])),
            'same_root_auth_calls': dr3['stats']['ladder_auth_calls']})
    except Exception:
        record('competing_roots_and_ladder_identity_grouping', False,
               traceback.format_exc())

    # ------------------------------------------------------------------ 12
    try:
        # SID mismatch around ladder identity.
        sig = entries4[0]['sig']
        p, _ = sig_parse(sig)
        tail_off = len(p['condensed'])
        # flip SID in envelope only (tail unchanged)
        bad = mutate_byte(sig, 2)
        ent = [{'sig': bad, 'msg': entries4[0]['msg'], 'key': zsk_pub}]
        sres = st.verify_entries(ent, workdir)[0]
        ores = pq.mtl_verify(ent[0]['msg'], bad, zsk_pub, workdir,
                             draft='07', ladder_cache={})
        ok = (not sres[0] and not sres[1]
              and sres[2] == 'ladder flags/SID mismatch'
              and not (ores[0] and ores[1]))
        # flip embedded ladder SID only -> entry SID != ladder SID
        bad2 = (sig[:tail_off + 2] +
                mutate_byte(sig[tail_off + 2:tail_off + 34], 0) +
                sig[tail_off + 34:])
        ent2 = [{'sig': bad2, 'msg': entries4[0]['msg'], 'key': zsk_pub}]
        sres2 = st.verify_entries(ent2, workdir)[0]
        ores2 = pq.mtl_verify(ent2[0]['msg'], bad2, zsk_pub, workdir,
                              draft='07', ladder_cache={})
        ok = ok and (not sres2[0] and not sres2[1]
                     and sres2[2] == 'ladder flags/SID mismatch'
                     and not (ores2[0] and ores2[1]))
        record('ladder_sid_mismatch_rejected', ok, {
            'envelope_sid': sres, 'ordinary_env': ores,
            'ladder_sid': sres2, 'ordinary_ladder': ores2})
    except Exception:
        record('ladder_sid_mismatch_rejected', False, traceback.format_exc())

    # ------------------------------------------------------------------ 13
    try:
        # Wrong key / tampered ladder inner signature: path can be true while
        # sig_ok is false, matching ordinary mtl_verify booleans.
        dr_wrong = st.verify_entries_detailed(
            copy.deepcopy(entries4), workdir, ladder_cache=None,
            allow_sparse=False)
        # now verify with ksk public key (wrong key)
        wrong = [dict(e, key=ksk_pub) for e in entries4]
        dr_w = st.verify_entries_detailed(wrong, workdir, allow_sparse=False)
        rw = dr_w['results']
        oc = {}
        ow = [pq.mtl_verify(e['msg'], e['sig'], e['key'], workdir,
                            draft='07', ladder_cache=oc) for e in wrong]
        ok = (all(r['path_ok'] and not r['sig_ok'] for r in rw)
              and all((p and not q) for p, q, _ in ow))
        # tamper inner signature byte (last byte of tail)
        sig_inner = mutate_byte(entries4[0]['sig'], -1)
        ent = [dict(copy.deepcopy(e)) for e in entries4]
        ent[0]['sig'] = sig_inner
        # use sparse single-entry batch so ordinary path/auth semantics align
        dr_i = st.verify_entries_detailed([ent[0]], workdir, allow_sparse=True)
        ri = dr_i['results'][0]
        oi = pq.mtl_verify(ent[0]['msg'], sig_inner, zsk_pub, workdir,
                           draft='07', ladder_cache={})
        ok = ok and ri['path_ok'] and not ri['sig_ok'] and oi[0] and not oi[1]
        # tamper byte in signed ladder rung root -> ladder root mismatch dense
        e_root = []
        for e in entries4:
            p, _ = sig_parse(e['sig'])
            tail_off = len(p['condensed'])
            e_root.append(dict(e, sig=mutate_byte(e['sig'], tail_off + 52)))
        dr_r = st.verify_entries_detailed(e_root, workdir, allow_sparse=False)
        ok = ok and all((not r['path_ok'] and not r['sig_ok'] and
                         r['mode'] == 'dense_root_mismatch')
                        for r in dr_r['results'])
        record('wrong_key_and_ladder_tamper_semantics', ok, {
            'wrong_key_modes': sorted(set(r['mode'] for r in rw)),
            'wrong_key_path_sig': sorted(set((r['path_ok'], r['sig_ok']) for r in rw)),
            'inner_tamper': (ri, oi),
            'root_tamper_mode': sorted(set(r['mode'] for r in dr_r['results'])),
            'root_tamper_reason': dr_r['results'][0]['out']})
    except Exception:
        record('wrong_key_and_ladder_tamper_semantics', False,
               traceback.format_exc())

    # ------------------------------------------------------------------ 14
    try:
        # Condensed signatures: batch resolution, cache resolution, no ladder,
        # wrong key isolation, tampered proof.
        e_batch = copy.deepcopy(entries4)
        e_batch[1] = strip_tail(e_batch[1])
        dr = st.verify_entries_detailed(e_batch, workdir, ladder_cache=None,
                                        allow_sparse=False)
        ok = (all(r['path_ok'] and r['sig_ok'] and r['mode'] == 'dense'
                  for r in dr['results'])
              and dr['stats']['condensed_entries'] == 1
              and dr['stats']['ladder_auth_calls'] == 1)
        # condensed alone, empty cache
        r_nolad = st.verify_entries([e_batch[1]], workdir, ladder_cache={})[0]
        o_nolad = pq.mtl_verify(e_batch[1]['msg'], e_batch[1]['sig'], zsk_pub,
                                workdir, draft='07', ladder_cache={})
        ok = ok and (r_nolad[2] == 'condensed signature has no signed ladder'
                     and not r_nolad[0] and not r_nolad[1]
                     and o_nolad[2] == 'condensed signature has no signed ladder')
        # prior cache authenticated by a full entry, then condensed leaf2
        cache = {}
        r_pre = st.verify_entries([copy.deepcopy(entries4[0])], workdir,
                                  ladder_cache=cache, allow_sparse=True)
        r_cond = st.verify_entries([strip_tail(entries4[2])], workdir,
                                   ladder_cache=cache, allow_sparse=True)
        o_cond = pq.mtl_verify(entries4[2]['msg'], strip_tail(entries4[2])['sig'],
                               zsk_pub, workdir, draft='07', ladder_cache=cache)
        ok = (ok and r_pre[0][0] and r_pre[0][1] and r_cond[0][0] and r_cond[0][1]
              and o_cond[0] and o_cond[1] and r_cond[0][2].startswith('sparse fallback'))
        # wrong key with cache from zsk: no bucket for ksk -> no ladder
        r_key = st.verify_entries([dict(strip_tail(entries4[2]), key=ksk_pub)],
                                  workdir, ladder_cache=cache, allow_sparse=True)[0]
        ok = ok and (r_key[2] == 'condensed signature has no signed ladder')
        # tampered condensed sibling with cache (single entry -> sparse):
        sig_c = strip_tail(entries4[2])['sig']
        p, _ = sig_parse(sig_c)
        bad_c = mutate_byte(sig_c, len(p['condensed']) - 16)
        ent_bad = [{'sig': bad_c, 'msg': entries4[2]['msg'], 'key': zsk_pub}]
        r_bad = st.verify_entries(ent_bad, workdir, ladder_cache=cache,
                                  allow_sparse=True)[0]
        o_bad = pq.mtl_verify(ent_bad[0]['msg'], bad_c, zsk_pub, workdir,
                              draft='07', ladder_cache=cache)
        ok = ok and (r_bad[2] == 'no signed ladder matches condensed signature'
                     and o_bad[2] == 'no signed ladder matches condensed signature'
                     and not r_bad[0] and not o_bad[0])
        # condensed with two authenticated ladders same root/same rung
        entriesC, _ = mk_set(msgs4, rands4, zsk, sid1, deterministic=False)
        cache2 = {}
        st.verify_entries([copy.deepcopy(entries4[0])], workdir,
                          ladder_cache=cache2, allow_sparse=True)
        st.verify_entries([copy.deepcopy(entriesC[0])], workdir,
                          ladder_cache=cache2, allow_sparse=True)
        cond2 = [strip_tail(entries4[1])]
        dr_multi = st.verify_entries_detailed(cond2, workdir,
                                              ladder_cache=cache2, allow_sparse=True)
        ok = ok and dr_multi['results'][0]['path_ok'] and dr_multi['results'][0]['sig_ok'] and dr_multi['results'][0]['mode'] == 'condensed_multi'
        record('condensed_signature_resolution', ok, {
            'batch_modes': [r['mode'] for r in dr['results']],
            'no_ladder': r_nolad,
            'cache_condensed': r_cond[0],
            'wrong_key': r_key,
            'tampered': (r_bad, o_bad),
            'multi': dr_multi['results'][0]})
    except Exception:
        record('condensed_signature_resolution', False, traceback.format_exc())

    # ------------------------------------------------------------------ 15
    try:
        # Grouping by exact key: same SID/msgs signed by zsk and ksk both pass
        # with their own keys; cross-key pairing fails sig_ok only.
        e_k, rungs_k = mk_set(msgs4, rands4, ksk, sid1, deterministic=True)
        assert rungs_k[0][2] == rungs4[0][2]
        batch = copy.deepcopy(entries4) + copy.deepcopy(e_k)
        dr = st.verify_entries_detailed(batch, workdir, allow_sparse=False)
        ok = (all(r['path_ok'] and r['sig_ok'] and r['mode'] == 'dense'
                  for r in dr['results'])
              and dr['stats']['ladder_auth_calls'] == 2
              and dr['conflicts'] == 0)
        cross = [dict(copy.deepcopy(e), key=ksk_pub) for e in entries4]
        dr_c = st.verify_entries_detailed(cross, workdir, allow_sparse=False)
        ok = ok and all(r['path_ok'] and not r['sig_ok'] for r in dr_c['results'])
        # cache ladder under zsk does not authenticate ksk entries
        cache = {}
        st.verify_entries_detailed(copy.deepcopy(entries4), workdir,
                                   ladder_cache=cache, allow_sparse=False)
        dr_wrong = st.verify_entries_detailed(
            [dict(copy.deepcopy(e), key=ksk_pub) for e in entries4],
            workdir, ladder_cache=cache, allow_sparse=False)
        ok = ok and all(r['path_ok'] and not r['sig_ok']
                        for r in dr_wrong['results'])
        # ladder auth is not skipped on cache hit
        dr_again = st.verify_entries_detailed(copy.deepcopy(entries4), workdir,
                                              ladder_cache=cache,
                                              allow_sparse=False)
        ok = ok and dr_again['stats']['ladder_auth_calls'] == 1
        record('key_grouping_and_auth_not_skipped', ok, {
            'both_keys_modes': sorted(set(r['mode'] for r in dr['results'])),
            'both_keys_auth_calls': dr['stats']['ladder_auth_calls'],
            'cross_key_sig': sorted(set((r['path_ok'], r['sig_ok']) for r in dr_c['results'])),
            'cached_still_authenticated': dr_again['stats']['ladder_auth_calls']})
    except Exception:
        record('key_grouping_and_auth_not_skipped', False, traceback.format_exc())

    # ------------------------------------------------------------------ 16
    try:
        # Differential on deterministic signature mutations (single entry,
        # sparse fallback) against ordinary mtl_verify acceptance booleans.
        base = entries4[1]
        mutations = []
        for pos in (0, 2, 10, 34, 50, 57, 74, 76, 80, 100):
            mutations.append((f'flip_{pos}', mutate_byte(base['sig'], pos)))
        mutations.append(('truncate_10', base['sig'][:-10]))
        mutations.append(('truncate_tail_half', base['sig'][:len(base['sig']) - 1200]))
        mismatches = []
        out = []
        for name, sig in mutations:
            e = [{'sig': sig, 'msg': base['msg'], 'key': zsk_pub}]
            sr = st.verify_entries(e, workdir, allow_sparse=True)[0]
            orr = pq.mtl_verify(base['msg'], sig, zsk_pub, workdir,
                                draft='07', ladder_cache={})
            same = ((bool(sr[0]), bool(sr[1])) ==
                    (bool(orr[0]), bool(orr[1])))
            if not same:
                mismatches.append((name, sr, orr))
            out.append({'mutation': name, 'strict': sr, 'ordinary': orr,
                        'equal': same})
        record('differential_mutation_acceptance', not mismatches, {
            'cases': len(mutations), 'mismatches': mismatches,
            'sample': out[:4]})
    except Exception:
        record('differential_mutation_acceptance', False, traceback.format_exc())

    # ------------------------------------------------------------------ 17
    try:
        # Allow-sparse=False on a truly complete single-leaf rung (DNSKEY
        # size 1) goes through dense path with N=1, 0 internal calls.
        one = {'sig': None, 'msg': b'single-leaf-msg', 'key': zsk_pub}
        res1, rungs1, _ = st.Mint.full_mtl_signatures(
            [one['msg']], zsk, workdir, sid=sid1,
            randomizers=[b'\x77' * 16], draft='07', deterministic=True)
        one['sig'] = res1[0]['sig']
        dr = st.verify_entries_detailed([one], workdir, allow_sparse=False)
        r = dr['results'][0]
        ok = (r['path_ok'] and r['sig_ok'] and r['mode'] == 'dense'
              and dr['stats']['dense_leaves'] == 1
              and dr['stats']['dense_internal_calls'] == 0
              and dr['stats']['dense_groups'] == 1)
        record('single_leaf_rung_dense', ok, {
            'result': r, 'stats': dr['stats']})
    except Exception:
        record('single_leaf_rung_dense', False, traceback.format_exc())

    passed = sum(1 for r in results if r['ok'])
    failed = len(results) - passed
    print(f'PASS {passed}/{len(results)} FAIL {failed}')
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, 'w') as f:
        json.dump({'zone': zone, 'passed': passed, 'failed': failed,
                   'tests': results}, f, indent=2)
    shutil.rmtree(workdir, ignore_errors=True)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
