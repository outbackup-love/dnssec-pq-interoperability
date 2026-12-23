#!/usr/bin/env python3
"""Run A6 node-set placement experiments and record exact metrics."""
import argparse
import collections
import hashlib
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import a6lib as L

NODE_POLICIES = ['canonical', 'random', 'frequency', 'cooccurrence',
                 'frequency_cooccurrence']
COMPLETE_POLICIES = ['canonical_adaptive', 'random_adaptive',
                     'frequency_adaptive', 'cooccurrence_adaptive',
                     'frequency_cooccurrence_adaptive',
                     'split31_frequency_control', 'hot_isolated',
                     'static_separated']


def assignment_key(batches):
    h = hashlib.sha256()
    for b in batches:
        h.update(len(b).to_bytes(4, 'big'))
        for x in b:
            h.update(int(x).to_bytes(4, 'big'))
    return h.hexdigest()


def run_node_sweep(tk, args):
    fixtures = os.path.join(ROOT, 'fixtures')
    ksk, zsk = L.ensure_keys(fixtures)
    out = {
        'experiment': 'A6 node-set size placement sweep',
        'sizes': L.SIZE_SWEEP,
        'workload_profiles': L.WORKLOAD_PROFILES,
        'policies': NODE_POLICIES,
        'seed': args.seed,
        'window_size_cap': L.WINDOW_SIZE,
        'train_windows': L.TRAIN_WINDOWS,
        'test_windows': L.TEST_WINDOWS,
        'weight_epoch': L.WEIGHT_EPOCH,
        'rows': [],
        'sign_cache': {},
    }
    sign_cache = {}
    for n in L.SIZE_SWEEP:
        zone, zone_sha = L.write_zone_for_n(fixtures, n)
        wd = os.path.join(args.work_dir, f'node-{n}')
        os.makedirs(wd, exist_ok=True)
        sk = L.skeleton_for_zone(tk, zone, ksk, zsk, wd)
        if sk['item_count'] != n:
            raise AssertionError(f'node sweep n={n}: {sk["item_count"]} data items')
        if n == 256 and zone_sha != L.A4_ZONE_SHA:
            raise AssertionError(f'n=256 zone sha {zone_sha} != A4 zone sha')
        workloads = {prof: L.make_workload(n, prof, args.seed)
                     for prof in L.WORKLOAD_PROFILES}
        volatile = L.volatile_set_for(n, args.seed, v=min(31, n))
        update_single = L.update_cost_for_batches([list(range(n))], volatile)
        update_single['volatile_count'] = len(volatile)
        update_single['node_set_size'] = n
        update_single['hash_calls_full_rebuild'] = 2 * n - n.bit_count()
        update_single['inner_ml_dsa_signs'] = 1
        for prof in L.WORKLOAD_PROFILES:
            wl = workloads[prof]
            for policy in NODE_POLICIES:
                t0 = time.perf_counter()
                batches = L.assignment_policy([n], wl['weights'], wl['train_windows'],
                                              policy, seed=args.seed,
                                              tag=f'node-{n}')
                metrics = L.metrics_for_assignment(batches, wl['weights'],
                                                   wl['test_windows'])
                order_seconds = time.perf_counter() - t0
                ak = assignment_key(batches)
                signing = {}
                for dedup in (False, True):
                    mode = 'dedup' if dedup else 'full'
                    ck = (n, ak, mode)
                    if ck not in sign_cache:
                        outdir = os.path.join(args.signed_dir, f'node-{n}',
                                              f'{mode}-{ak[:12]}')
                        os.makedirs(outdir, exist_ok=True)
                        signed = os.path.join(outdir, 'zone.signed')
                        sr = L.sign_assignment(tk, sk, batches, dedup, signed, wd,
                                               measure_update_volatile=volatile)
                        av = L.assay_verify(tk, signed, os.path.join(wd, 'assay'))
                        if not av['ok']:
                            raise RuntimeError(f'Assay failed node {n} {mode} {policy}: {av}')
                        rec = {
                            'signed_sha256': sr['signed_sha256'],
                            'signed_bytes': sr['signed_bytes'],
                            'planner_model_payload_bytes': sr['planner_model_payload_bytes'],
                            'actual_signature_payload_bytes': sr['actual_signature_payload_bytes'],
                            'payload_model_matches': sr['payload_model_matches'],
                            'sign_wall_seconds': sr['sign_wall_seconds'],
                            'sign_cpu_seconds': sr['sign_cpu_seconds'],
                            'signature_count': sr['signature_count'],
                            'full_count': sr['full_count'],
                            'condensed_count': sr['condensed_count'],
                            'node_sets': sr['node_sets'],
                            'batch_sizes': sr['batch_sizes'],
                            'planner_metrics': sr['planner_metrics'],
                            'update_measurement': sr['update_measurement'],
                            'assay': av,
                        }
                        sign_cache[ck] = rec
                        out['sign_cache'][f'{n}:{mode}:{ak}'] = rec
                        if not args.keep_signed:
                            try:
                                os.remove(signed)
                            except OSError:
                                pass
                    signing[mode] = sign_cache[ck]
                row = {
                    'n': n, 'workload': prof, 'policy': policy,
                    'assignment_key': ak,
                    'ordering_seconds': round(order_seconds, 6),
                    'metrics': metrics,
                    'signing': signing,
                    'update_cost_single_node_set': update_single,
                }
                out['rows'].append(row)
                print(f'NODE n={n} wl={prof} pol={policy} W={metrics["weighted_depth_mean"]:.4f} '
                      f'reuse_int={metrics["window_reuse_internal_hashes_mean"]:.2f} '
                      f'indep_int={metrics["window_independent_internal_hashes_mean"]:.2f} '
                      f'full={signing["full"]["actual_signature_payload_bytes"]} '
                      f'dedup={signing["dedup"]["actual_signature_payload_bytes"]} '
                      f'assay={signing["full"]["assay"]["ok"]}/{signing["dedup"]["assay"]["ok"]}',
                      flush=True)
    return out


def load_plans(path):
    d = json.load(open(path))
    plans = {}
    for n in L.COMPLETE_SIZES:
        ad = list(d['plans'][f'{n}:full']['batch_sizes'])
        split = [31] + list(d['plans'][f'{n}:split31_static']['batch_sizes'])
        if sum(ad) != n or sum(split) != n:
            raise AssertionError(f'plan sum mismatch for {n}: {sum(ad)} {sum(split)}')
        plans[n] = {'adaptive': ad, 'split31': split,
                    'adaptive_meta': d['plans'][f'{n}:full'],
                    'split31_meta': d['plans'][f'{n}:split31_static']}
    return plans


def complete_policy_assignment(policy, n, plan, wl, volatile):
    if policy == 'canonical_adaptive':
        return L.assignment_canonical(plan['adaptive']), 'adaptive'
    if policy == 'random_adaptive':
        return (L.assignment_random(plan['adaptive'], seed=20261222,
                                    tag=f'complete-{n}'), 'adaptive')
    if policy == 'frequency_adaptive':
        return (L.assign_frequency(plan['adaptive'], wl['weights']), 'adaptive')
    if policy == 'cooccurrence_adaptive':
        return (L.assign_cooccurrence(plan['adaptive'], wl['train_windows']), 'adaptive')
    if policy == 'frequency_cooccurrence_adaptive':
        return (L.assign_frequency_cooccurrence(
            plan['adaptive'], wl['weights'], wl['train_windows']), 'adaptive')
    if policy == 'split31_frequency_control':
        return (L.assign_frequency_cooccurrence(
            plan['split31'], wl['weights'], wl['train_windows']), 'split31')
    if policy == 'hot_isolated':
        rest_plan = plan['split31'][1:]
        batches, info = L.hot_isolated_assignment(
            n, wl['weights'], wl['train_windows'], rest_plan, h=31)
        return batches, 'split31'
    if policy == 'static_separated':
        rest_plan = plan['split31'][1:]
        batches = L.static_separated_assignment(
            n, wl['weights'], wl['train_windows'], rest_plan,
            volatile, v=31)
        return batches, 'split31'
    raise ValueError(policy)


def add_pareto(rows, fields):
    # rows with metrics at top-level fields; mark non-dominated min-direction
    vals = [tuple(r[f] for f in fields) for r in rows]
    for i, r in enumerate(rows):
        a = vals[i]
        dominated = False
        for j, b in enumerate(vals):
            if i == j:
                continue
            if all(bb <= aa for aa, bb in zip(a, b)) and any(bb < aa for aa, bb in zip(a, b)):
                dominated = True
                break
        r['pareto_non_dominated'] = not dominated


def run_complete(tk, args):
    fixtures = os.path.join(ROOT, 'fixtures')
    ksk, zsk = L.ensure_keys(fixtures)
    plans_path = os.path.join(ROOT, 'results', 'plans.json')
    if not os.path.exists(plans_path):
        raise RuntimeError(f'missing plans cache {plans_path}; run scripts/a6_plans.py')
    plans = load_plans(plans_path)
    out = {
        'experiment': 'A6 complete-zone placement experiment',
        'sizes': L.COMPLETE_SIZES,
        'workload_profile': 'mixed_hot_cold',
        'policies': COMPLETE_POLICIES,
        'seed': args.seed,
        'plans_source': plans_path,
        'rows': [],
    }
    for n in L.COMPLETE_SIZES:
        zone, zone_sha = L.write_zone_for_n(fixtures, n)
        wd = os.path.join(args.work_dir, f'complete-{n}')
        os.makedirs(wd, exist_ok=True)
        sk = L.skeleton_for_zone(tk, zone, ksk, zsk, wd)
        if sk['item_count'] != n:
            raise AssertionError(f'complete n={n}: {sk["item_count"]} items')
        wl = L.make_workload(n, 'mixed_hot_cold', args.seed)
        volatile = L.volatile_set_for(n, args.seed, v=31)
        plan_meta = plans[n]
        for policy in COMPLETE_POLICIES:
            t0 = time.perf_counter()
            batches, plan_label = complete_policy_assignment(
                policy, n, plan_meta, wl, volatile)
            order_seconds = time.perf_counter() - t0
            metrics = L.metrics_for_assignment(batches, wl['weights'],
                                               wl['test_windows'])
            update_struct = L.update_cost_for_batches(batches, volatile)
            signing = {}
            for dedup in (False, True):
                mode = 'dedup' if dedup else 'full'
                outdir = os.path.join(args.signed_dir, f'complete-{n}',
                                      f'{policy}-{mode}')
                os.makedirs(outdir, exist_ok=True)
                signed = os.path.join(outdir, 'zone.signed')
                sr = L.sign_assignment(
                    tk, sk, batches, dedup, signed, wd,
                    measure_update_volatile=volatile)
                av = L.assay_verify(tk, signed, os.path.join(wd, 'assay'))
                if not av['ok']:
                    raise RuntimeError(
                        f'Assay failed complete {n} {policy} {mode}: {av}')
                extra = {}
                if policy == 'canonical_adaptive' and mode == 'full':
                    extra['assay_strict'] = L.assay_verify(
                        tk, signed, os.path.join(wd, 'assay-strict'),
                        engine='strict')
                    if not extra['assay_strict']['ok']:
                        raise RuntimeError(f'strict Assay failed {n}: {extra}')
                rec = {
                    'signed_sha256': sr['signed_sha256'],
                    'signed_bytes': sr['signed_bytes'],
                    'planner_model_payload_bytes': sr['planner_model_payload_bytes'],
                    'actual_signature_payload_bytes': sr['actual_signature_payload_bytes'],
                    'payload_model_matches': sr['payload_model_matches'],
                    'sign_wall_seconds': sr['sign_wall_seconds'],
                    'sign_cpu_seconds': sr['sign_cpu_seconds'],
                    'signature_count': sr['signature_count'],
                    'full_count': sr['full_count'],
                    'condensed_count': sr['condensed_count'],
                    'node_sets': sr['node_sets'],
                    'batch_sizes': sr['batch_sizes'],
                    'planner_metrics': sr['planner_metrics'],
                    'update_measurement': sr['update_measurement'],
                    'assay': av,
                }
                rec.update(extra)
                signing[mode] = rec
                if not args.keep_signed:
                    try:
                        os.remove(signed)
                    except OSError:
                        pass
            row = {
                'n': n, 'workload': 'mixed_hot_cold', 'policy': policy,
                'plan_label': plan_label,
                'plan_batch_sizes': [len(b) for b in batches],
                'ordering_seconds': round(order_seconds, 6),
                'metrics': metrics,
                'volatile_set': volatile,
                'update_cost': update_struct,
                'signing': signing,
            }
            out['rows'].append(row)
            print(f'COMPLETE n={n} pol={policy} sets={len(batches)} '
                  f'W={metrics["weighted_depth_mean"]:.4f} '
                  f'reuse_int={metrics["window_reuse_internal_hashes_mean"]:.2f} '
                  f'full={signing["full"]["actual_signature_payload_bytes"]} '
                  f'dedup={signing["dedup"]["actual_signature_payload_bytes"]} '
                  f'upd_sets={update_struct["touched_node_sets"]} '
                  f'upd_hash={update_struct["update_hash_calls_full_rebuild"]} '
                  f'assay={signing["full"]["assay"]["ok"]}/{signing["dedup"]["assay"]["ok"]}',
                  flush=True)
        # Pareto over policies for this zone:
        za = [r for r in out['rows'] if r['n'] == n]
        for r in za:
            r['pareto_metrics'] = {
                'full_payload_bytes': r['signing']['full']['actual_signature_payload_bytes'],
                'dedup_payload_bytes': r['signing']['dedup']['actual_signature_payload_bytes'],
                'weighted_depth_mean': r['metrics']['weighted_depth_mean'],
                'window_reuse_internal_hashes_mean':
                    r['metrics']['window_reuse_internal_hashes_mean'],
                'update_hash_calls_full_rebuild':
                    r['update_cost']['update_hash_calls_full_rebuild'],
                'update_touched_node_sets': r['update_cost']['touched_node_sets'],
            }
        for fields in (
            ['full_payload_bytes', 'weighted_depth_mean'],
            ['dedup_payload_bytes', 'weighted_depth_mean'],
            ['dedup_payload_bytes', 'weighted_depth_mean',
             'update_hash_calls_full_rebuild'],
            ['dedup_payload_bytes', 'weighted_depth_mean',
             'window_reuse_internal_hashes_mean', 'update_hash_calls_full_rebuild'],
        ):
            sub = [r['pareto_metrics'] for r in za]
            add_pareto(sub, fields)
            key = '+'.join(fields)
            for r in za:
                r.setdefault('pareto_fronts', {})[key] = r['pareto_metrics']['pareto_non_dominated']
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--part', choices=('node', 'complete', 'all'), default='all')
    ap.add_argument('--out-dir', default=os.path.join(ROOT, 'results'))
    ap.add_argument('--work-dir', default=os.path.join(ROOT, 'work', 'run'))
    ap.add_argument('--signed-dir', default=os.path.join(ROOT, 'work', 'signed'))
    ap.add_argument('--seed', type=int, default=20261222)
    ap.add_argument('--keep-signed', action='store_true')
    ap.add_argument('--a5-root', default=L.A5_DEFAULT)
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(args.signed_dir, exist_ok=True)
    tk = L.load_toolkit(args.a5_root)
    if args.part in ('node', 'all'):
        t0 = time.perf_counter()
        res = run_node_sweep(tk, args)
        res['seconds'] = round(time.perf_counter() - t0, 3)
        path = os.path.join(args.out_dir, 'node-sweep.json')
        json.dump(res, open(path, 'w'), indent=2, sort_keys=True)
        open(path, 'a').write('\n')
        print('wrote', path, 'rows', len(res['rows']), 'seconds', res['seconds'], flush=True)
    if args.part in ('complete', 'all'):
        t0 = time.perf_counter()
        res = run_complete(tk, args)
        res['seconds'] = round(time.perf_counter() - t0, 3)
        path = os.path.join(args.out_dir, 'complete-zones.json')
        json.dump(res, open(path, 'w'), indent=2, sort_keys=True)
        open(path, 'a').write('\n')
        print('wrote', path, 'rows', len(res['rows']), 'seconds', res['seconds'], flush=True)


if __name__ == '__main__':
    main()
