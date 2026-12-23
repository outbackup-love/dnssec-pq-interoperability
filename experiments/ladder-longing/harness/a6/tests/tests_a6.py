#!/usr/bin/env python3
"""A6 placement library regression tests."""
import argparse, json, math, os, sys, tempfile, traceback
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
import a6lib as L
import a6_run as R


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=os.path.join(ROOT, 'results', 'tests_a6-results.json'))
    ap.add_argument('--a5-root', default=L.A5_DEFAULT)
    args = ap.parse_args()
    results = []
    work = tempfile.mkdtemp(prefix='a6-tests-', dir=os.path.join(ROOT, 'work'))

    def record(name, ok, detail):
        results.append({'test': name, 'ok': bool(ok), 'detail': detail})
        print(('PASS ' if ok else 'FAIL ') + name + ': ' + str(detail)[:500])

    try:
        # zone data-message count formula
        counts = {}
        ok = True
        tk = L.load_toolkit(args.a5_root)
        ksk, zsk = L.ensure_keys(os.path.join(ROOT, 'fixtures'))
        for n in (31, 63, 64, 127, 128, 255, 256):
            zone_text = L.build_zone_text(n)
            # direct count of owner/type groups matching Mint: parse via Mint
            path = os.path.join(work, f'z-{n}.zone')
            open(path, 'w').write(zone_text)
            sk = L.skeleton_for_zone(tk, path, ksk, zsk, os.path.join(work, f'sk-{n}'))
            counts[str(n)] = sk['item_count']
            if sk['item_count'] != n:
                ok = False
            if n == 256 and sk['zone_sha256'] != L.A4_ZONE_SHA:
                ok = False
        record('zone_data_message_counts', ok, counts)
    except Exception:
        record('zone_data_message_counts', False, traceback.format_exc())

    try:
        # frequency placement minimises weighted depth (rearrangement)
        n = 7
        wraw = [0.05, 0.02, 0.20, 0.01, 0.12, 0.30, 0.10]
        sw = sum(wraw)
        w = [x / sw for x in wraw]
        batches = L.assign_frequency([n], w)
        depths = [L.batch_leaf_info(n, pos)[0] for pos in range(n)]
        assignment = batches[0]
        got = sum(w[i] * depths[pos] for pos, i in enumerate(assignment))
        expected = sum(q * d for q, d in zip(sorted(w, reverse=True), sorted(depths)))
        m = L.metrics_for_assignment(batches, w, [[0, 1], [2, 3, 4]])
        ok = (abs(got - expected) < 1e-12 and abs(m['weighted_depth_mean'] - expected) < 1e-9
              and abs(m['weighted_proof_work_10k'] - 10000 * expected) < 1e-6)
        # power of two: depth identical, W invariant
        n2 = 8
        w2 = [0.5] + [0.5 / 7] * 7
        can = L.assignment_canonical([n2])
        fr = L.assign_frequency([n2], w2)
        mcan = L.metrics_for_assignment(can, w2, [[0, 1]], T=1000)
        mfr = L.metrics_for_assignment(fr, w2, [[0, 1]], T=1000)
        ok = ok and abs(mcan['weighted_depth_mean'] - 3.0) < 1e-12 and abs(mfr['weighted_depth_mean'] - 3.0) < 1e-12
        record('frequency_placement_optimality', ok, {
            'got': got, 'expected': expected, 'depths': depths,
            'power_of_two_canonical': mcan['weighted_depth_mean'],
            'power_of_two_frequency': mfr['weighted_depth_mean']})
    except Exception:
        record('frequency_placement_optimality', False, traceback.format_exc())

    try:
        # exact branch-reuse model on a 4-leaf power-of-two node set
        batches = [[0, 1, 2, 3]]
        weights = [0.25] * 4
        m = L.metrics_for_assignment(batches, weights, [[0, 1]], T=1000)
        # leaf0 and leaf1 share parent (0,1) and root (0,3): 2 distinct nodes,
        # independent internal paths 2+2=4.
        ok = (m['window_reuse_internal_hashes_mean'] == 2.0
              and m['window_independent_internal_hashes_mean'] == 4.0
              and m['window_internal_hash_reduction_fraction'] == 0.5)
        # clustered random workload: cooccurrence grouping reduces distinct
        # internal hashes relative to canonical at 64 leaves
        wl = L.make_workload(64, 'clustered_random', 20261222)
        can = L.assignment_canonical([64])
        coo = L.assign_cooccurrence([64], wl['train_windows'])
        mcan = L.metrics_for_assignment(can, wl['weights'], wl['test_windows'])
        mcoo = L.metrics_for_assignment(coo, wl['weights'], wl['test_windows'])
        ok2 = mcoo['window_reuse_internal_hashes_mean'] < 0.6 * mcan['window_reuse_internal_hashes_mean']
        record('branch_reuse_model_and_cooccurrence_grouping', ok and ok2, {
            'manual_4leaf': m,
            'clustered_random_canonical_reuse': mcan['window_reuse_internal_hashes_mean'],
            'clustered_random_cooccurrence_reuse': mcoo['window_reuse_internal_hashes_mean']})
    except Exception:
        record('branch_reuse_model_and_cooccurrence_grouping', False, traceback.format_exc())

    try:
        # workloads deterministic and valid; clustered_canonical favours canonical
        ok = True
        det = {}
        for prof in L.WORKLOAD_PROFILES:
            wl1 = L.make_workload(64, prof, 20261222)
            wl2 = L.make_workload(64, prof, 20261222)
            ok = ok and wl1['weights'] == wl2['weights'] and wl1['test_windows'] == wl2['test_windows']
            ok = ok and abs(sum(wl1['weights']) - 1.0) < 1e-12
            ok = ok and all(0 <= i < 64 for w in wl1['test_windows'] for i in w)
            ok = ok and all(len(w) == len(set(w)) for w in wl1['test_windows'])
            det[prof] = {'first_window': wl1['test_windows'][0],
                         'weight_sum': sum(wl1['weights'])}
        wlc = L.make_workload(64, 'clustered_canonical', 20261222)
        can = L.assignment_canonical([64])
        rnd = L.assignment_random([64], 20261222, tag='test')
        mc = L.metrics_for_assignment(can, wlc['weights'], wlc['test_windows'])
        mr = L.metrics_for_assignment(rnd, wlc['weights'], wlc['test_windows'])
        ok = ok and mc['window_reuse_internal_hashes_mean'] < 0.6 * mr['window_reuse_internal_hashes_mean']
        record('workload_models_deterministic_and_canonical_alignment', ok, {
            'deterministic': det,
            'clustered_canonical_canonical_reuse': mc['window_reuse_internal_hashes_mean'],
            'clustered_canonical_random_reuse': mr['window_reuse_internal_hashes_mean']})
    except Exception:
        record('workload_models_deterministic_and_canonical_alignment', False, traceback.format_exc())

    try:
        # custom signed zones: reorder, sign full/dedup, Assay verifies both
        n = 31
        zone, sha = L.write_zone_for_n(os.path.join(ROOT, 'fixtures'), n)
        wd = os.path.join(work, 'sign-31')
        sk = L.skeleton_for_zone(tk, zone, ksk, zsk, wd)
        wl = L.make_workload(n, 'mixed_hot_cold', 20261222)
        batches = L.assign_frequency([n], wl['weights'])
        assays = {}
        payloads = {}
        for dedup in (False, True):
            mode = 'dedup' if dedup else 'full'
            path = os.path.join(wd, f'{mode}.signed')
            sr = L.sign_assignment(tk, sk, batches, dedup, path, wd,
                                   measure_update_volatile=list(range(31)))
            av = L.assay_verify(tk, path, os.path.join(wd, 'assay-' + mode))
            assays[mode] = av['ok']
            payloads[mode] = (sr['actual_signature_payload_bytes'],
                              sr['planner_model_payload_bytes'],
                              sr['payload_model_matches'])
        ok = all(assays.values()) and all(x[2] for x in payloads.values())
        # Different placement should produce different signature bytes but
        # same exact payload and remain valid.
        batches2 = L.assignment_canonical([n])
        path2 = os.path.join(wd, 'full-canonical.signed')
        sr2 = L.sign_assignment(tk, sk, batches2, False, path2, wd)
        av2 = L.assay_verify(tk, path2, os.path.join(wd, 'assay-canon2'))
        ok = ok and av2['ok'] and sr2['signed_sha256'] != sr['signed_sha256']
        # payload for n=31 is placement-independent exact model
        ok = ok and payloads['full'][0] == 85144 and payloads['dedup'][0] == 6544
        record('custom_signed_zone_and_assay_verification', ok, {
            'assay': assays, 'payloads': payloads,
            'canonical_assay_ok': av2['ok']})
    except Exception:
        record('custom_signed_zone_and_assay_verification', False, traceback.format_exc())

    try:
        # complete-zone plan policies: permutation, static separation and update cost
        plans = R.load_plans(os.path.join(ROOT, 'results', 'plans.json'))
        n = 256
        wl = L.make_workload(n, 'mixed_hot_cold', 20261222)
        vol = L.volatile_set_for(n, 20261222, v=31)
        out = {}
        ok = True
        for pol in R.COMPLETE_POLICIES:
            batches, label = R.complete_policy_assignment(pol, n, plans[n], wl, vol)
            flat = sorted(i for b in batches for i in b)
            if flat != list(range(n)):
                ok = False
            met = L.metrics_for_assignment(batches, wl['weights'], wl['test_windows'])
            upd = L.update_cost_for_batches(batches, vol)
            out[pol] = {'plan': label, 'sets': len(batches),
                        'W': met['weighted_depth_mean'],
                        'reuse': met['window_reuse_internal_hashes_mean'],
                        'touched': upd['touched_node_sets'],
                        'upd_hash': upd['update_hash_calls_full_rebuild']}
        # static separation puts all volatile records in one batch
        sb, _ = R.complete_policy_assignment('static_separated', n, plans[n], wl, vol)
        vol_set = set(vol)
        hits = [bi for bi, b in enumerate(sb) if vol_set & set(b)]
        ok = ok and hits == [0] and len(sb[0]) == 31
        # frequency reduces weighted depth relative to canonical at 256
        ok = ok and out['frequency_adaptive']['W'] < out['canonical_adaptive']['W']
        # static separation reduces touched update node sets relative to baseline
        ok = ok and out['static_separated']['touched'] == 1
        ok = ok and out['canonical_adaptive']['touched'] > 1
        record('complete_zone_policy_constraints_and_update_cost', ok, out)
    except Exception:
        record('complete_zone_policy_constraints_and_update_cost', False, traceback.format_exc())

    passed = sum(1 for r in results if r['ok'])
    failed = len(results) - passed
    doc = {'checks': len(results), 'passed': passed, 'failed': failed,
           'results': results, 'work_dir': work}
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    json.dump(doc, open(args.out, 'w'), indent=2, sort_keys=True)
    open(args.out, 'a').write('\n')
    print(f'PASS {passed}/{len(results)} FAIL {failed}')
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
