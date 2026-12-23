#!/usr/bin/env python3
"""A5 release regressions: incremental generation state, counters, runner exit.

Run: python3 tests/tests_a5.py [out.json]
Uses the sibling toolkit/ or MTL_TOOLKIT.  Prints PASS/FAIL per test and exits
nonzero if any regression fails.
"""
import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..'))
TOOLKIT = os.path.normpath(os.path.join(HERE, '..', 'toolkit'))
if not os.path.isdir(TOOLKIT):
    TOOLKIT = os.environ.get('MTL_TOOLKIT', HERE)
if TOOLKIT not in sys.path:
    sys.path.insert(0, TOOLKIT)

import mldsa44 as pq
import mtl_strict as st
if os.path.join(TOOLKIT, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(TOOLKIT, 'tools'))
import mtl_incremental as incmod

ZSK_PEM = os.path.join(ROOT, 'fixtures', 'zsk.pem')
KSK_PEM = os.path.join(ROOT, 'fixtures', 'ksk.pem')
NATIVE_LIB = os.environ.get('MTL_CSHAKE_LIB',
                            os.path.join(TOOLKIT, 'libmtlcshake.so'))


def redigest(data):
    body = {k: v for k, v in data.items() if k != 'state_digest'}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def main():
    out_json = (sys.argv[1] if len(sys.argv) > 1
                else os.path.join(HERE, 'results', 'tests_a5-results.json'))
    workdir = tempfile.mkdtemp(prefix='mtl-a5-tests-')
    results = []
    if os.path.exists(NATIVE_LIB):
        pq.configure_hash_backend('native', NATIVE_LIB)
    try:
        pq.configure_mldsa_backend('inproc')
    except Exception:
        pass
    mint = st.Mint
    try:
        mint.configure_mldsa_backend('inproc')
    except Exception:
        pass

    def record(name, ok, detail):
        results.append({'test': name, 'ok': bool(ok), 'detail': detail})
        print(('PASS ' if ok else 'FAIL ') + name + ': ' + str(detail)[:500])

    key = mint.SignerKey(ZSK_PEM, 256, 19)
    other_key = mint.SignerKey(KSK_PEM, 257, 19)
    pub = key.pub
    pub_other = other_key.pub
    hash_fn = mint.cshake128

    def msgs_for(n, tag):
        return [f'a5 {tag} message {i:03d}'.encode() for i in range(n)]

    def rnds_for(n, tag):
        return [hashlib.shake_128(b'a5-rnd-' + tag + bytes([i % 256])).digest(16)
                for i in range(n)]

    # ------------------------------------------------------------------
    # 1. Authenticated generation/ladder state in the incremental planner
    # ------------------------------------------------------------------
    try:
        sid = hashlib.shake_128(b'a5-incremental-state').digest(32)
        msgs = msgs_for(6, b'state')
        rnds = rnds_for(6, b'state')
        inc = incmod.IncrementalNodeSet(sid, hash_fn, key=key, workdir=workdir,
                                        deterministic=True, retain_nodes=True)
        for i in range(4):
            inc.append(msgs[i], rnds[i])
        g4 = inc.seal()
        full4_leaves = [0, 1, 2, 3]
        full4 = [inc.proof_for_leaf(i, generation=g4, with_ladder=True)
                 for i in full4_leaves]
        cap_cur = inc.classify_condensed(msgs[0], full4[0], pub, workdir,
                                         ladder_cache={})
        check_current = (cap_cur['status'] == incmod.VALID_CURRENT
                         and cap_cur.get('generation_id') == g4['generation_id']
                         and cap_cur.get('current_compatible') is True)
        for i in range(4, 6):
            inc.append(msgs[i], rnds[i])
        g6 = inc.seal()
        checks = {'current_before_append': cap_cur}
        all_hist = True
        hist_details = []
        for leaf in (0, 3):
            r = inc.classify_condensed(msgs[leaf], full4[leaf], pub, workdir,
                                       ladder_cache={})
            hist_details.append({'leaf': leaf, 'result': r})
            if not (r['status'] == incmod.VALID_HISTORICAL
                    and r['status'] != incmod.VALID_CURRENT
                    and r.get('generation_id') == g4['generation_id']
                    and r.get('current_generation_id') == g6['generation_id']
                    and r.get('current_compatible') is False):
                all_hist = False
        # A valid full signature whose signed tail is outside recorded history
        # must be VALID_FULL_SIGNATURE, never current or historical.
        sid_b = sid
        rnds_other = list(rnds[:4])
        rnds_other[0] = bytes([0xA5]) * 16
        other = incmod.IncrementalNodeSet(sid_b, hash_fn, key=key,
                                          workdir=workdir, deterministic=True,
                                          retain_nodes=True)
        for i in range(4):
            other.append(msgs[i], rnds_other[i])
        g_other = other.seal()
        full_other = other.proof_for_leaf(0, generation=g_other, with_ladder=True)
        unr = inc.classify_condensed(msgs[0], full_other, pub, workdir,
                                     ladder_cache={})
        # Valid full signature from a different key must be INVALID here.
        wrong = incmod.IncrementalNodeSet(sid_b, hash_fn, key=other_key,
                                          workdir=workdir, deterministic=True,
                                          retain_nodes=True)
        for i in range(4):
            wrong.append(msgs[i], rnds_other[i])
        g_wrong = wrong.seal()
        full_wrong = wrong.proof_for_leaf(0, generation=g_wrong, with_ladder=True)
        wres = inc.classify_condensed(msgs[0], full_wrong, pub, workdir,
                                      ladder_cache={})
        # Tampered full signature is invalid.
        bad = bytearray(full4[0])
        bad[-1] ^= 0x01
        badres = inc.classify_condensed(msgs[0], bytes(bad), pub, workdir,
                                        ladder_cache={})
        # Evicting a historical generation must not turn an old full
        # signature into current; its own signed ladder still verifies.
        evicted = inc.evict_ladder_keep_history(g4['generation_id'])
        r_evict = inc.classify_condensed(msgs[0], full4[0], pub, workdir,
                                         ladder_cache={})
        ok_full, sig_full, out_full = pq.mtl_verify(
            msgs[0], full4[0], pub, workdir, draft='07', ladder_cache={})
        ok = (check_current and all_hist and evicted
              and unr['status'] == incmod.VALID_FULL_SIGNATURE
              and unr.get('current_compatible') is False
              and unr.get('known_generation') is False
              and wres['status'] == incmod.INVALID
              and badres['status'] == incmod.INVALID
              and r_evict['status'] == incmod.VALID_HISTORICAL
              and r_evict.get('generation_retained') is False
              and r_evict['status'] != incmod.VALID_CURRENT
              and ok_full and sig_full)
        record('incremental_full_signature_generation_state', ok, {
            'current_before_append': cap_cur,
            'historical': hist_details,
            'unrecorded_full': unr,
            'wrong_key_full': wres,
            'tampered_full': badres,
            'after_evict': r_evict,
            'mtl_verify_after_evict': [ok_full, sig_full, out_full]})
    except Exception:
        record('incremental_full_signature_generation_state', False,
               traceback.format_exc())

    # ------------------------------------------------------------------
    # 1b. Mixed deterministic/randomised resealing of unchanged leaves
    # ------------------------------------------------------------------
    try:
        sid = hashlib.shake_128(b'a5-mixed-reseal').digest(32)
        msgs = msgs_for(4, b'reseal')
        rnds = rnds_for(4, b'reseal')
        inc = incmod.IncrementalNodeSet(sid, hash_fn, key=key, workdir=workdir,
                                        deterministic=True, retain_nodes=True)
        for i in range(4):
            inc.append(msgs[i], rnds[i])
        g1 = inc.seal(deterministic=True)
        seq1 = g1['sequence']
        digest1 = inc.state_digest()
        g2 = inc.seal(deterministic=False)
        seq2 = g2['sequence']
        distinct = g1['generation_id'] != g2['generation_id']
        current_after_random = inc.current_generation is g2
        valid_after_random = inc.validate() is True
        digest_after_random = inc.state_digest()
        g3 = inc.seal(deterministic=True)
        current_is_reactivated = inc.current_generation is g3
        history_intact = (len(inc.generation_history) == 2
                          and inc.generation_history[0] is g1
                          and inc.generation_history[1] is g2
                          and g1['sequence'] == seq1 == 1
                          and g2['sequence'] == seq2 == 2)
        id_same = g3 is g1 and g3['generation_id'] == g1['generation_id']
        valid_after_reactivate = inc.validate() is True
        digest_after_reactivate = inc.state_digest()
        state_changed = digest_after_reactivate != digest_after_random
        digest_before_repeat = digest_after_reactivate
        g4 = inc.seal(deterministic=True)
        repeat_idempotent = (g4 is g1
                             and inc.state_digest() == digest_before_repeat
                             and len(inc.generation_history) == 2
                             and inc.current_generation is g1)
        default_proof = inc.proof_for_leaf(0, with_ladder=True)
        g1_proof = inc.proof_for_leaf(0, generation=g1, with_ladder=True)
        g2_proof = inc.proof_for_leaf(0, generation=g2, with_ladder=True)
        default_is_reactivated = default_proof == g1_proof
        cls1 = inc.classify_condensed(msgs[0], g1_proof, pub, workdir,
                                      ladder_cache={})
        cls2 = inc.classify_condensed(msgs[0], g2_proof, pub, workdir,
                                      ladder_cache={})
        class_ok = (cls1['status'] == incmod.VALID_CURRENT
                    and cls1.get('generation_id') == g1['generation_id']
                    and cls2['status'] == incmod.VALID_HISTORICAL
                    and cls2.get('generation_id') == g2['generation_id'])
        path = os.path.join(workdir, 'a5-mixed-reseal.json')
        inc.save(path)
        loaded = incmod.IncrementalNodeSet.load(
            path, hash_fn, key=key, workdir=workdir, retain_nodes=True)
        loaded_ok = (loaded.validate() is True
                     and loaded.current_generation is not None
                     and loaded.current_generation['generation_id'] == g1['generation_id']
                     and loaded.state_digest() == digest_after_reactivate
                     and loaded.generation_history[0]['sequence'] == 1
                     and loaded.generation_history[1]['sequence'] == 2
                     and loaded.proof_for_leaf(0, with_ladder=True) == g1_proof)
        loaded_g = loaded.seal(deterministic=True)
        loaded_idem = (loaded_g['generation_id'] == g1['generation_id']
                       and len(loaded.generation_history) == 2
                       and loaded.state_digest() == digest_after_reactivate)
        ok = (seq1 == 1 and seq2 == 2 and distinct
              and current_after_random and valid_after_random
              and current_is_reactivated and history_intact and id_same
              and valid_after_reactivate and state_changed
              and repeat_idempotent and default_is_reactivated
              and class_ok and loaded_ok and loaded_idem)
        record('incremental_mixed_deterministic_randomised_sealing', ok, {
            'sequence_numbers': [g1['sequence'], g2['sequence'], g3['sequence']],
            'generation_ids_distinct': distinct,
            'current_after_random_is_g2': current_after_random,
            'reactivated_generation_is_g1': id_same,
            'current_after_deterministic_is_g1': current_is_reactivated,
            'history_sequences_unchanged': history_intact,
            'validate_after_each_step': [valid_after_random,
                                         valid_after_reactivate],
            'state_digest_changed_on_reactivation': state_changed,
            'repeat_deterministic_idempotent': repeat_idempotent,
            'default_proof_uses_reactivated_generation': default_is_reactivated,
            'classification': [cls1, cls2],
            'save_load_preserves_current': loaded_ok,
            'post_load_deterministic_idempotent': loaded_idem,
            'state_digest_after_first': digest1,
            'state_digest_after_random': digest_after_random,
            'state_digest_after_reactivate': digest_after_reactivate,
        })
    except Exception:
        record('incremental_mixed_deterministic_randomised_sealing', False,
               traceback.format_exc())

    # ------------------------------------------------------------------
    # 2. Proof regeneration accepts recorded authenticated generations only
    # ------------------------------------------------------------------
    try:
        sid = hashlib.shake_128(b'a5-proof-recorded').digest(32)
        msgs = msgs_for(4, b'proof')
        rnds = rnds_for(4, b'proof')
        inc = incmod.IncrementalNodeSet(sid, hash_fn, key=key, workdir=workdir,
                                        deterministic=True, retain_nodes=True)
        for i in range(4):
            inc.append(msgs[i], rnds[i])
        g = inc.seal()
        forged_id = copy.deepcopy(g)
        forged_id['generation_id'] = '0' * 64
        rejected_unknown = False
        try:
            inc.proof_for_leaf(0, generation=forged_id)
        except incmod.IncrementalError:
            rejected_unknown = True
        forged_bytes = copy.deepcopy(g)
        tampered_ladder = bytearray(g['signed_ladder'])
        tampered_ladder[-1] ^= 0x01
        forged_bytes['signed_ladder'] = bytes(tampered_ladder)
        rejected_mismatch = False
        try:
            inc.proof_for_leaf(0, generation=forged_bytes)
        except incmod.IncrementalError:
            rejected_mismatch = True
        # A separate valid signed ladder is not a recorded generation here.
        other = incmod.IncrementalNodeSet(sid, hash_fn, key=key,
                                          workdir=workdir, deterministic=True,
                                          retain_nodes=True)
        for i in range(4):
            other.append(msgs[i], rnds[i])
        g_other_dict = other.seal()
        # Give it a different tail so it is a different generation identity.
        different = incmod.IncrementalNodeSet(sid, hash_fn, key=key,
                                              workdir=workdir, deterministic=False,
                                              retain_nodes=True)
        for i in range(4):
            different.append(msgs[i], rnds[i])
        g_diff = different.seal()
        rejected_unrecorded = False
        try:
            inc.proof_for_leaf(0, generation=g_diff)
        except incmod.IncrementalError:
            rejected_unrecorded = True
        recorded_ok = inc.proof_for_leaf(0, generation=g)
        ok = (rejected_unknown and rejected_mismatch and rejected_unrecorded
              and isinstance(recorded_ok, bytes) and len(recorded_ok) > 76)
        record('incremental_proof_generation_recorded_only', ok, {
            'rejected_unknown_id': rejected_unknown,
            'rejected_mismatched_signed_ladder': rejected_mismatch,
            'rejected_unrecorded_generation': rejected_unrecorded,
            'recorded_proof_len': len(recorded_ok)})
    except Exception:
        record('incremental_proof_generation_recorded_only', False,
               traceback.format_exc())

    # ------------------------------------------------------------------
    # 3. Persisted state: current leaf-count invariant and authenticated ladders
    # ------------------------------------------------------------------
    try:
        # 3a. current_generation must cover the maximum recorded leaf count;
        # a historical generation from an earlier leaf count cannot be current.
        sid = hashlib.shake_128(b'a5-persist-current').digest(32)
        msgs = msgs_for(5, b'persist')
        rnds = rnds_for(5, b'persist')
        inc = incmod.IncrementalNodeSet(sid, hash_fn, key=key, workdir=workdir,
                                        deterministic=True, retain_nodes=True)
        for i in range(4):
            inc.append(msgs[i], rnds[i])
        g_lower = inc.seal()
        inc.append(msgs[4], rnds[4])
        g_higher = inc.seal()
        if g_higher['generation_id'] == g_lower['generation_id']:
            raise AssertionError('expected distinct generations across append')
        state = inc.to_dict()
        tampered_cur = copy.deepcopy(state)
        tampered_cur['current_generation'] = g_lower['generation_id']
        tampered_cur['state_digest'] = redigest(tampered_cur)
        rejected_old_current = False
        try:
            incmod.IncrementalNodeSet.from_dict(
                tampered_cur, hash_fn, key=key, workdir=workdir,
                retain_nodes=True)
        except incmod.IncrementalError:
            rejected_old_current = True
        # 3b. A retained signed ladder with a broken inner signature cannot
        # load as an authenticated generation state, even with a recomputed
        # state digest and matching generation id.
        inc2 = incmod.IncrementalNodeSet(
            hashlib.shake_128(b'a5-persist-auth').digest(32), hash_fn, key=key,
            workdir=workdir, deterministic=True, retain_nodes=True)
        msgs2 = msgs_for(5, b'auth')
        rnds2 = rnds_for(5, b'auth')
        for i in range(5):
            inc2.append(msgs2[i], rnds2[i])
        g = inc2.seal()
        state2 = inc2.to_dict()
        tampered = copy.deepcopy(state2)
        rec = tampered['generations'][0]
        signed = bytearray(base64.b64decode(rec['signed_ladder']))
        signed[-1] ^= 0x01
        new_signed = bytes(signed)
        new_tailhash = hashlib.sha256(new_signed).hexdigest()
        new_inner = new_signed[-2420:]
        rec['signed_ladder'] = base64.b64encode(new_signed).decode()
        rec['generation_id'] = new_tailhash
        rec['inner_signature_sha256'] = hashlib.sha256(new_inner).hexdigest()
        tampered['current_generation'] = new_tailhash
        tampered['state_digest'] = redigest(tampered)
        rejected_bad_inner = False
        try:
            incmod.IncrementalNodeSet.from_dict(
                tampered, hash_fn, key=key, workdir=workdir, retain_nodes=True)
        except incmod.IncrementalError:
            rejected_bad_inner = True
        # Loading a genuinely signed state with the wrong key is rejected by
        # ladder authentication.
        rejected_wrong_key = False
        try:
            incmod.IncrementalNodeSet.from_dict(
                state2, hash_fn, key=other_key, workdir=workdir,
                retain_nodes=True)
        except incmod.IncrementalError:
            rejected_wrong_key = True
        normal = incmod.IncrementalNodeSet.from_dict(
            state2, hash_fn, key=key, workdir=workdir, retain_nodes=True)
        ok = (rejected_old_current and rejected_bad_inner
              and rejected_wrong_key and normal.validate() is True
              and normal.current_generation['generation_id'] == g['generation_id'])
        record('incremental_persisted_generation_authentication', ok, {
            'rejected_current_lower_leaf_count': rejected_old_current,
            'rejected_broken_inner_signature': rejected_bad_inner,
            'rejected_wrong_key_load': rejected_wrong_key,
            'normal_load_valid': normal.validate()})
    except Exception:
        record('incremental_persisted_generation_authentication', False,
               traceback.format_exc())

    # ------------------------------------------------------------------
    # 4. Native/Python cSHAKE counters including native tree construction
    # ------------------------------------------------------------------
    try:
        probe = r'''
import hashlib, json, os, sys
TOOLKIT = sys.argv[1]
LIB = sys.argv[2]
WORK = sys.argv[3]
sys.path.insert(0, TOOLKIT)
import mldsa44 as pq
import mtl_counters as mc
import mtl_strict as st
out = {'table': {}, 'strict': {}}
def snap():
    return dict(mc.counters)
def delta(a, b, *keys):
    return {k: b.get(k, 0) - a.get(k, 0) for k in keys}
KEYS = ('cshake128_calls_total', 'cshake128_calls_native',
        'cshake128_calls_native_prefix', 'cshake128_calls_native_generic',
        'cshake128_calls_keccak_pure', 'cshake128_calls_hashlib_fast',
        'keccak_f_calls', 'keccak_f_native_calls')
pq.configure_mldsa_backend('inproc')
sid = bytes(range(32))
for n in (1, 2, 4, 8, 16):
    lhs = [hashlib.sha256(b'a5-leaf' + bytes([n]) + bytes([i])).digest()[:16]
           for i in range(n)]
    pq.configure_hash_backend('native', LIB)
    a = snap(); tn = st.build_table_native(sid, lhs, 0); b = snap()
    dn = delta(a, b, *KEYS)
    a = snap(); tp_nat = st.build_table_python(sid, lhs, 0); b = snap()
    dp_nat = delta(a, b, *KEYS)
    pq.configure_hash_backend('python')
    a = snap(); tp_py = st.build_table_python(sid, lhs, 0); b = snap()
    dp_py = delta(a, b, *KEYS)
    out['table'][str(n)] = {
        'equal_tables': tn == tp_nat == tp_py,
        'native_table': dn, 'python_table_native_backend': dp_nat,
        'python_table_python_backend': dp_py}
# Strict verification counter parity on an 8-leaf dense full node set.
pq.configure_hash_backend('native', LIB)
mint = st.Mint
mint.configure_mldsa_backend('inproc')
key = mint.SignerKey(os.path.join(os.path.dirname(TOOLKIT), 'fixtures', 'zsk.pem'), 256, 19)
msgs = [f'a5 strict counter msg {i}'.encode() for i in range(8)]
rnds = [bytes([0x30 + i]) * 16 for i in range(8)]
res, rungs, _ = mint.full_mtl_signatures_packed(
    msgs, key, WORK, sid=sid, randomizers=rnds, deterministic=True,
    draft='07', dedup=False)
entries = [{'sig': r['sig'], 'msg': msgs[r['leaf']], 'key': key.pub,
            'id': r['leaf']} for r in res]
# Python reference cSHAKE backend, Python packed-table builder.
pq.configure_hash_backend('python')
a = snap()
dpy = st.verify_entries_detailed(
    entries, WORK, draft='07', allow_sparse=False, native_table=False,
    policy='strict')
b = snap()
cpy = delta(a, b, *KEYS)
# Native backend, native C packed-table builder (internal tree calls).
pq.configure_hash_backend('native', LIB)
a = snap()
dnat = st.verify_entries_detailed(
    entries, WORK, draft='07', allow_sparse=False, native_table=True,
    policy='strict')
b = snap()
cnat = delta(a, b, *KEYS)
out['strict'] = {
    'python_ok': all(r['path_ok'] and r['sig_ok'] for r in dpy['results']),
    'native_ok': all(r['path_ok'] and r['sig_ok'] for r in dnat['results']),
    'python_stats': {k: dpy['stats'].get(k) for k in
                     ('entries', 'dense_groups', 'dense_leaves',
                      'dense_internal_calls', 'native_table_groups')},
    'native_stats': {k: dnat['stats'].get(k) for k in
                     ('entries', 'dense_groups', 'dense_leaves',
                      'dense_internal_calls', 'native_table_groups')},
    'python_counters': cpy, 'native_counters': cnat}
print(json.dumps(out, sort_keys=True))
'''
        probe_path = os.path.join(workdir, 'a5_counter_probe.py')
        with open(probe_path, 'w') as f:
            f.write(probe)
        counter_out = os.path.join(workdir, 'a5-counter-probe.json')
        env = dict(os.environ)
        env['MTL_COUNTERS_OUT'] = counter_out
        env['MTL_CSHAKE_LIB'] = NATIVE_LIB
        env['MTL_STRICT_AUTO_NATIVE'] = '0'
        p = subprocess.run([sys.executable, probe_path, TOOLKIT, NATIVE_LIB,
                            workdir], env=env, capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'counter probe failed rc={p.returncode}: '
                                 f'{p.stderr[-1000:]}')
        data = json.loads(p.stdout.strip().splitlines()[-1])
        table_ok = True
        table_detail = {}
        for n_s, row in data['table'].items():
            n = int(n_s)
            exp = max(0, n - 1)
            dn = row['native_table']
            dpn = row['python_table_native_backend']
            dpp = row['python_table_python_backend']
            ok_row = (
                row['equal_tables']
                and dn['cshake128_calls_total'] == exp
                and dn['cshake128_calls_native'] == exp
                and dn['cshake128_calls_native_prefix'] == exp
                and dn['cshake128_calls_native_generic'] == 0
                and dn['keccak_f_calls'] == exp
                and dn['keccak_f_native_calls'] == exp
                and dpn['cshake128_calls_total'] == exp
                and dpn['cshake128_calls_native'] == exp
                and dpn['cshake128_calls_native_prefix'] == exp
                and dpn['keccak_f_calls'] == exp
                and dpn['keccak_f_native_calls'] == exp
                and dpp['cshake128_calls_total'] == exp
                and dpp['cshake128_calls_keccak_pure'] == exp
                and dpp['cshake128_calls_native'] == 0
                and dpp['keccak_f_calls'] == 2 * exp)
            table_detail[n_s] = {'row_ok': ok_row, 'native': dn,
                                 'python_native_backend': dpn,
                                 'python_pure_backend': dpp}
            table_ok = table_ok and ok_row
        record('counter_table_builder_reconciliation', table_ok, table_detail)
        srow = data['strict']
        # 8 leaves: 8 leaf hashes + 7 internal tree hashes = 15 cSHAKE calls.
        # Native prefix precomputation uses 15 keccak-f; Python pure uses 30.
        pyc = srow['python_counters']
        natc = srow['native_counters']
        shared_stats = ('entries', 'dense_groups', 'dense_leaves',
                        'dense_internal_calls')
        strict_ok = (
            srow['python_ok'] and srow['native_ok']
            and all(srow['python_stats'][k] == srow['native_stats'][k]
                    for k in shared_stats)
            and srow['python_stats']['native_table_groups'] == 0
            and srow['native_stats']['dense_groups'] == 1
            and srow['native_stats']['dense_leaves'] == 8
            and srow['native_stats']['dense_internal_calls'] == 7
            and srow['native_stats']['native_table_groups'] == 1
            and pyc['cshake128_calls_total'] == 15
            and pyc['cshake128_calls_keccak_pure'] == 15
            and pyc['cshake128_calls_native'] == 0
            and pyc['keccak_f_calls'] == 30
            and natc['cshake128_calls_total'] == 15
            and natc['cshake128_calls_native'] == 15
            and natc['cshake128_calls_native_prefix'] == 15
            and natc['cshake128_calls_native_generic'] == 0
            and natc['cshake128_calls_keccak_pure'] == 0
            and natc['keccak_f_calls'] == 15
            and natc['keccak_f_native_calls'] == 15)
        record('counter_strict_tree_reconciliation', strict_ok, srow)
    except Exception:
        record('counter_table_builder_reconciliation', False,
               traceback.format_exc())
        record('counter_strict_tree_reconciliation', False,
               traceback.format_exc())

    # ------------------------------------------------------------------
    # 5. Test-runner exit-status propagation (including Assay smoke)
    # ------------------------------------------------------------------
    try:
        runner_src = os.path.join(ROOT, 'scripts', 'run_all_tests.sh')
        fake_root = os.path.join(workdir, 'runner-fake-root')
        for d in ('scripts', 'toolkit', 'tests', 'experiments/sparse',
                  'fixtures', 'bin'):
            os.makedirs(os.path.join(fake_root, d), exist_ok=True)
        shutil.copy2(runner_src, os.path.join(fake_root, 'scripts',
                                              'run_all_tests.sh'))
        fake_py = os.path.join(fake_root, 'bin', 'python3')
        with open(fake_py, 'w') as f:
            f.write('''#!/bin/sh
args=" $* "
fail="${FAKE_FAIL:-}"
case "$fail" in
  "") ;;
  offline) case "$args" in *"tests/test-dsdigest.py"*) exit 3;; esac;;
  vectors) case "$args" in *"verify-vectors.py"*) exit 4;; esac;;
  p4) case "$args" in *"tests_p4.py"*) exit 5;; esac;;
  operation) case "$args" in *"tests_operation.py"*) exit 6;; esac;;
  strict) case "$args" in *"tests_strict.py"*) exit 7;; esac;;
  sparse) case "$args" in *"tests_sparse.py"*) exit 8;; esac;;
  a5) case "$args" in *"tests_a5.py"*) exit 11;; esac;;
  smoke_ordinary) case "$args" in *"toolkit/Assay"*)
      case "$args" in *"--mtl-engine strict"*) ;; *) exit 9;; esac;; esac;;
  smoke_strict) case "$args" in *"toolkit/Assay"*"--mtl-engine strict"*) exit 10;; esac;;
esac
echo "PASS fake"
exit 0
''')
        os.chmod(fake_py, 0o755)
        base_env = {
            'PATH': os.path.join(fake_root, 'bin') + ':/usr/bin:/bin',
        }
        run_details = {}
        all_ok = True
        cases = ['', 'offline', 'vectors', 'p4', 'operation', 'strict',
                 'sparse', 'a5', 'smoke_ordinary', 'smoke_strict']
        for case in cases:
            env = dict(base_env)
            tmp = os.path.join(workdir, 'runner-tmp-' + (case or 'pass'))
            os.makedirs(tmp, exist_ok=True)
            env['TMPDIR'] = tmp
            if case:
                env['FAKE_FAIL'] = case
            p = subprocess.run(
                ['bash', os.path.join(fake_root, 'scripts', 'run_all_tests.sh')],
                env=env, capture_output=True, text=True)
            ok_case = (p.returncode == 0) if not case else (p.returncode != 0)
            # Smoke cases must report the failing child's rc on their line.
            if case == 'smoke_ordinary' and 'assay a19full-1024 rc=9' not in p.stdout:
                ok_case = False
            if case == 'smoke_strict' and 'assay strict rc=10' not in p.stdout:
                ok_case = False
            run_details[case or 'pass'] = {
                'returncode': p.returncode,
                'ok': ok_case,
                'tail': p.stdout.strip().splitlines()[-3:]}
            all_ok = all_ok and ok_case
        record('runner_exit_status_propagation', all_ok, run_details)
    except Exception:
        record('runner_exit_status_propagation', False,
               traceback.format_exc())

    passed = sum(1 for r in results if r['ok'])
    failed = len(results) - passed
    doc = {
        'checks': len(results),
        'passed': passed,
        'failed': failed,
        'results': results,
        'work_dir': workdir,
    }
    outdir = os.path.dirname(out_json)
    if outdir:
        os.makedirs(outdir, exist_ok=True)
    with open(out_json, 'w') as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write('\n')
    print(f'PASS {passed}/{len(results)} FAIL {failed}')
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
