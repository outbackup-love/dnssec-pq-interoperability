#!/usr/bin/env python3
"""Draft-07 algorithm-19 node-set planner (A5 reference implementation).

Plans a partition of N messages into MTL draft-07 algorithm-19 node sets and
reports exact size/hash/count predictions plus an optional calibrated compute
estimate.  The wire format and canonical rung construction are unchanged.

Modes:
  fixed   one fixed batch size plus a final remainder batch
  equal   K batches split as evenly as possible
  scan    scan fixed batch sizes in a range (optionally powers/non-powers only)
  dp      exact arbitrary partition under additive objective cost over allowed
          batch sizes (all sizes up to --max-batch, powers of two, or a CSV)

Objectives:
  dedup   minimum deduplicated signature payload bytes
  full    minimum full-signature payload bytes
  compute minimum calibrated signing cost
  memory  minimum aggregate retained packed-node-table bytes
  update  minimum expected compute cost of rebuilding the batch touched by one
          changed message
  adaptive weighted normalised combination of the additive objectives

The compute model uses calibration constants from profile
r710-b3-merged-native-cshake-inproc-mldsa (measured on the R710 with prepared
canonical RRsets, native cSHAKE128 and in-process ML-DSA-44; override with
--calibration JSON).  Payload, hash-call, depth and table-byte predictions are
exact structural models independent of calibration.
"""
import argparse
import json
import math
import sys
from collections import Counter

MLDSA44_SIG_BYTES = 2420
ALG18_SIG_BYTES = 2420
CONDENSED_BASE_BYTES = 76
LADDER_BASE_BYTES = 36 + 4 + MLDSA44_SIG_BYTES  # 2460
LADDER_PER_RUNG_BYTES = 32
HASH_BYTES = 16

OBJECTIVE_ALIASES = {
    'dedup': 'dedup',
    'deduplicated-payload': 'dedup',
    'dedup-payload': 'dedup',
    'deduplicated_payload': 'dedup',
    'full': 'full',
    'full-payload': 'full',
    'full_payload': 'full',
    'compute': 'compute',
    'memory': 'memory',
    'update': 'update',
    'adaptive': 'adaptive',
}
OBJECTIVE_FIELDS = {
    'dedup': 'dedup_payload_bytes',
    'full': 'full_payload_bytes',
    'compute': 'estimated_compute_seconds',
    'memory': 'packed_table_raw_bytes_sum',
    'update': 'estimated_single_message_update_seconds',
}
CANDIDATE_FIELDS = (
    'messages', 'node_sets', 'ml_dsa_inner_signs', 'hash_calls_total',
    'proof_depth_sum', 'condensed_bytes_total', 'ladder_bytes_sum',
    'full_payload_bytes', 'dedup_payload_bytes', 'alg18_payload_bytes',
    'full_reduction_vs_alg18', 'dedup_reduction_vs_alg18',
    'packed_table_raw_bytes_sum', 'packed_table_raw_bytes_peak',
    'estimated_compute_seconds', 'estimated_compute_seconds_per_message',
    'estimated_single_message_update_seconds',
)

EXACT_STRUCTURAL_FIELDS = (
    'messages', 'node_sets', 'ml_dsa_inner_signs', 'hash_calls_leaf',
    'hash_calls_internal', 'hash_calls_total', 'proof_depth_sum',
    'proof_depth_min', 'proof_depth_max', 'condensed_bytes_total',
    'ladder_bytes_sum', 'full_payload_bytes', 'dedup_payload_bytes',
    'packed_table_raw_bytes_sum', 'packed_table_raw_bytes_peak',
)
ESTIMATED_MODEL_FIELDS = (
    'estimated_compute_seconds', 'estimated_compute_seconds_per_message',
    'estimated_single_message_update_seconds',
)
MEASUREMENT_CLASSES = {
    'exact_payload_and_structure': list(EXACT_STRUCTURAL_FIELDS),
    'estimated_costs_from_calibration': list(ESTIMATED_MODEL_FIELDS),
    'measured_operational_costs': (
        'separate from planner predictions: actual builder and Mint CLI wall '
        'times recorded by measurement scripts/fixture manifests; preflight '
        'does not measure runtime'
    ),
}


def normalize_objective(name):
    n = str(name).strip().lower()
    if n not in OBJECTIVE_ALIASES:
        raise ValueError(f'unknown objective {name!r}')
    return OBJECTIVE_ALIASES[n]

# Default calibration: recalibrated 2026-12-22 with B3's integrated
# cryptographic backend (merged tree: prepared canonical RRsets, strict
# shared-tree verification, in-process ML-DSA and native cSHAKE128).
# Coefficients are fitted from measured component timings in
# a4_calibration.py; payload/hash/depth/table fields remain exact structural
# calculations and estimated_* fields use this linear cost model.
DEFAULT_CALIBRATION = {
    'profile': 'r710-b3-merged-native-cshake-inproc-mldsa',
    'source': 'a4_calibration.py measured operational component medians',
    'hash_backend': 'native',
    'mldsa_backend': 'inproc',
    'leaf_hash_seconds': 13.373468816708286e-6,
    'internal_hash_seconds': 17.90354177234055e-6,
    'inner_sign_seconds': 0.0007423979695886374,
    'proof_seconds_per_leaf': 0.24523649650154958e-6,
    'proof_seconds_per_depth': 1.0825469713982043e-6,
}


def rungs_for(n):
    out = []
    left = 0
    for bit in range(n.bit_length() - 1, -1, -1):
        if n & (1 << bit):
            right = left + (1 << bit) - 1
            out.append((left, right))
            left = right + 1
    return out


def _depth_sum(n):
    """Sum over leaves of the canonical rung proof depth for n leaves."""
    total = 0
    bit = 0
    m = n
    while m:
        if m & 1:
            total += bit * (1 << bit)
        m >>= 1
        bit += 1
    return total


def payload_model(n):
    """Exact draft-07 per-node-set payload and structural-work model."""
    if n < 1:
        raise ValueError('message count must be positive')
    r = n.bit_count()
    dsum = _depth_sum(n)
    ladder = LADDER_BASE_BYTES + LADDER_PER_RUNG_BYTES * r
    condensed = CONDENSED_BASE_BYTES * n + HASH_BYTES * dsum
    full = condensed + n * ladder
    dedup = condensed + ladder
    return {
        'leaves': n,
        'rungs': r,
        'rung_sizes': [rr - ll + 1 for ll, rr in rungs_for(n)],
        'ladder_bytes': ladder,
        'proof_depth_sum': dsum,
        # Canonical rungs are the set bits of n; the smallest rung is the
        # least-significant set bit, so its depth is trailing-zero count.
        # Multi-rung sets without a singleton rung therefore have nonzero min.
        'proof_depth_min': (n & -n).bit_length() - 1,
        'proof_depth_max': n.bit_length() - 1,
        'proof_depth_mean': dsum / n,
        'total_condensed_bytes': condensed,
        'full_total_bytes': full,
        'dedup_total_bytes': dedup,
        'alg18_total_bytes': n * ALG18_SIG_BYTES,
        'hash_calls_leaf': n,
        'hash_calls_internal': n - r,
        'hash_calls_total': 2 * n - r,
        'ml_dsa_inner_signs': 1,
        'packed_table_raw_bytes': HASH_BYTES * (2 * n - r),
        'full_reduction_vs_alg18': 1.0 - full / (n * ALG18_SIG_BYTES),
        'dedup_reduction_vs_alg18': 1.0 - dedup / (n * ALG18_SIG_BYTES),
    }


def compute_seconds(model, calibration=None):
    """Predicted per-node-set signing seconds under the calibration."""
    c = calibration or DEFAULT_CALIBRATION
    return (model['hash_calls_leaf'] * c['leaf_hash_seconds']
            + model['hash_calls_internal'] * c['internal_hash_seconds']
            + model['ml_dsa_inner_signs'] * c['inner_sign_seconds']
            + model['leaves'] * c['proof_seconds_per_leaf']
            + model['proof_depth_sum'] * c['proof_seconds_per_depth'])


def _batch_record(b, calibration):
    m = payload_model(b)
    m['estimated_compute_seconds'] = compute_seconds(m, calibration)
    m['update_cost_numerator'] = b * m['estimated_compute_seconds']
    return m


def plan_metrics(batch_sizes, calibration=None, objective=None, reference=None):
    """Aggregate exact payload/work metrics for a list of batch sizes."""
    if not batch_sizes or any(b < 1 for b in batch_sizes):
        raise ValueError('batch sizes must be positive')
    cal = calibration or DEFAULT_CALIBRATION
    models = [payload_model(b) for b in batch_sizes]
    compute = [compute_seconds(m, cal) for m in models]
    n = sum(batch_sizes)
    full = sum(m['full_total_bytes'] for m in models)
    dedup = sum(m['dedup_total_bytes'] for m in models)
    condensed = sum(m['total_condensed_bytes'] for m in models)
    ladder_total = sum(m['ladder_bytes'] for m in models)
    hashes = sum(m['hash_calls_total'] for m in models)
    table_sum = sum(m['packed_table_raw_bytes'] for m in models)
    table_peak = max(m['packed_table_raw_bytes'] for m in models)
    comp = sum(compute)
    update_num = sum(b * c for b, c in zip(batch_sizes, compute))
    out = {
        'messages': n,
        'node_sets': len(batch_sizes),
        'batch_sizes': list(batch_sizes),
        'batch_size_counts': {str(k): v for k, v in sorted(Counter(batch_sizes).items())},
        'ml_dsa_inner_signs': len(batch_sizes),
        'hash_calls_leaf': n,
        'hash_calls_internal': sum(m['hash_calls_internal'] for m in models),
        'hash_calls_total': hashes,
        'proof_depth_sum': sum(m['proof_depth_sum'] for m in models),
        'condensed_bytes_total': condensed,
        'ladder_bytes_sum': ladder_total,
        'full_payload_bytes': full,
        'dedup_payload_bytes': dedup,
        'alg18_payload_bytes': n * ALG18_SIG_BYTES,
        'full_payload_ratio_vs_alg18': full / (n * ALG18_SIG_BYTES),
        'dedup_payload_ratio_vs_alg18': dedup / (n * ALG18_SIG_BYTES),
        'full_reduction_vs_alg18': 1.0 - full / (n * ALG18_SIG_BYTES),
        'dedup_reduction_vs_alg18': 1.0 - dedup / (n * ALG18_SIG_BYTES),
        'packed_table_raw_bytes_sum': table_sum,
        'packed_table_raw_bytes_peak': table_peak,
        # Linear packed-table estimate: raw bytes plus per-rung Python object
        # overhead measured in Leaf Laboratory (about 1.5 KiB at one rung).
        'packed_table_estimated_retained_peak_bytes':
            table_peak + 1024 + 256 * max(1, Counter(batch_sizes).most_common(1)[0][0].bit_count()),
        'estimated_compute_seconds': comp,
        'estimated_compute_seconds_per_message': comp / n,
        'estimated_single_message_update_seconds': update_num / n,
        'calibration': cal,
    }
    if objective == 'adaptive':
        # reference is plan_metrics([n]) or supplied; caller handles cost
        pass
    if reference is not None:
        out['adaptive_objective_value'] = reference
    return out


def _objective_metric(name):
    if name == 'dedup':
        return lambda m: m['dedup_total_bytes']
    if name == 'full':
        return lambda m: m['full_total_bytes']
    if name == 'compute':
        return lambda m: m['estimated_compute_seconds']
    if name == 'memory':
        return lambda m: m['packed_table_raw_bytes']
    if name == 'update':
        return lambda m: m['update_cost_numerator']
    raise ValueError(f'unknown objective {name!r}')


def _adaptive_metrics(weights):
    metrics = {}
    for name, w in weights.items():
        if name not in ('dedup', 'full', 'compute', 'memory', 'update'):
            raise ValueError(f'unknown adaptive metric {name!r}')
        metrics[name] = (w, _objective_metric(name))
    return metrics


def _parse_weights(spec):
    if not spec:
        return {'dedup': 1.0, 'full': 1.0, 'compute': 1.0,
                'memory': 1.0, 'update': 1.0}
    out = {}
    for item in spec.split(','):
        if not item.strip():
            continue
        k, v = item.split('=', 1)
        out[normalize_objective(k.strip())] = float(v)
    if not out:
        raise ValueError('empty weights')
    return out


def _cost_function(n, objective, calibration, weights, max_batch):
    if objective == 'adaptive':
        # Normalise each additive metric by its single-node-set value so the
        # weighted terms are comparable ratios of the whole-zone baseline.
        baseline = plan_metrics([n], calibration)
        ref = {
            'dedup': max(1, baseline['dedup_payload_bytes']),
            'full': max(1, baseline['full_payload_bytes']),
            'compute': max(1e-12, baseline['estimated_compute_seconds']),
            'memory': max(1, baseline['packed_table_raw_bytes_sum']),
            'update': max(1e-12, baseline['estimated_single_message_update_seconds']),
        }
        wm = _adaptive_metrics(weights)

        def cost(b):
            m = _batch_record(b, calibration)
            vals = {'dedup': m['dedup_total_bytes'],
                    'full': m['full_total_bytes'],
                    'compute': m['estimated_compute_seconds'],
                    'memory': m['packed_table_raw_bytes'],
                    'update': m['update_cost_numerator'] / n}
            total = 0.0
            for name, (w, _) in wm.items():
                total += w * vals[name] / ref[name]
            return total
        return cost
    fn = _objective_metric(objective)

    def cost(b):
        m = _batch_record(b, calibration)
        if objective == 'update':
            return m['update_cost_numerator']
        return fn(m)
    return cost


def optimize_dp(n, objective, allowed, calibration, weights):
    allowed = sorted(set(b for b in allowed if 1 <= b <= n))
    if not allowed:
        raise ValueError('no allowed batch sizes')
    cost_fn = _cost_function(n, objective, calibration, weights, max(allowed))
    costs = [0.0] * (n + 1)
    for b in allowed:
        costs[b] = cost_fn(b)
    INF = float('inf')
    best = [INF] * (n + 1)
    choice = [None] * (n + 1)
    best[0] = 0.0
    best_local = best
    allowed_local = allowed
    costs_local = costs
    for s in range(1, n + 1):
        bs = INF
        bc = None
        for b in allowed_local:
            if b > s:
                break
            prev = best_local[s - b]
            if prev == INF:
                continue
            v = prev + costs_local[b]
            if v < bs - 1e-12:
                bs = v
                bc = b
        best_local[s] = bs
        choice[s] = bc
    if choice[n] is None:
        raise ValueError(f'{n} cannot be represented by allowed batch sizes')
    plan = []
    s = n
    while s > 0:
        b = choice[s]
        plan.append(b)
        s -= b
    return plan, cost_fn


def allowed_sizes(n, spec, max_batch):
    if spec == 'all':
        return list(range(1, min(n, max_batch) + 1))
    if spec == 'power':
        out = []
        b = 1
        while b <= n:
            out.append(b)
            b <<= 1
        return out
    if spec == 'nonpower':
        return [b for b in range(1, min(n, max_batch) + 1)
                if b == 1 or (b & (b - 1)) != 0]
    if spec == 'boundary':
        out = {1}
        b = 2
        while b <= n:
            out.add(b)
            out.add(b - 1)
            out.add(b + 1 if b + 1 <= n else n)
            b <<= 1
        return sorted(x for x in out if 1 <= x <= n)
    vals = []
    for part in spec.split(','):
        p = part.strip()
        if not p:
            continue
        if '-' in p:
            a, b = p.split('-', 1)
            vals.extend(range(int(a), int(b) + 1))
        else:
            vals.append(int(p))
    return sorted(set(b for b in vals if 1 <= b <= n))


def fixed_plan(n, batch_size):
    if batch_size < 1:
        raise ValueError('batch size must be positive')
    full, rem = divmod(n, batch_size)
    plan = [batch_size] * full
    if rem:
        plan.append(rem)
    return plan


def equal_plan(n, batches):
    if batches < 1 or batches > n:
        raise ValueError('batches must be between 1 and N')
    q, rem = divmod(n, batches)
    return [q + 1] * rem + [q] * (batches - rem)


def make_plan(args):
    n = args.messages
    cal = DEFAULT_CALIBRATION
    if args.calibration:
        if isinstance(args.calibration, dict):
            cal = args.calibration
        else:
            with open(args.calibration) as f:
                cal = json.load(f)
    weights = _parse_weights(args.weights)
    objective = normalize_objective(args.objective)
    if args.policy:
        policy = args.policy
        if policy == 'compact':
            objective = 'dedup'
        elif policy == 'power':
            # Predictable small-ladder policy: constrain arbitrary DP to
            # perfect-power batch sizes; objective remains as requested.
            if args.mode == 'dp' and args.allowed == 'all':
                args.allowed = 'power'
        elif policy == 'compute':
            objective = 'compute'
        elif policy == 'update':
            objective = 'update'
        elif policy == 'adaptive':
            objective = 'adaptive'
        else:
            raise ValueError(f'unknown policy {policy!r}')
    if objective not in ('dedup', 'full', 'compute', 'memory', 'update', 'adaptive'):
        raise ValueError(f'unknown objective {objective!r}')

    if args.mode == 'fixed':
        if args.batch_size is None:
            raise ValueError('fixed mode requires --batch-size')
        plan = fixed_plan(n, args.batch_size)
        meta = {'mode': 'fixed', 'batch_size': args.batch_size}
    elif args.mode == 'equal':
        if args.batches is None:
            raise ValueError('equal mode requires --batches')
        plan = equal_plan(n, args.batches)
        meta = {'mode': 'equal', 'batches': args.batches}
    elif args.mode == 'scan':
        lo = args.batch_min or 1
        hi = args.batch_max_scan or n
        best = None
        for b in range(lo, hi + 1):
            if args.batch_restrict == 'power' and b != 1 and (b & (b - 1)):
                continue
            if args.batch_restrict == 'nonpower' and b > 1 and (b & (b - 1)) == 0:
                continue
            cand = fixed_plan(n, b)
            met = plan_metrics(cand, cal)
            if objective == 'adaptive':
                cost = met['adaptive_objective_value'] if 'adaptive_objective_value' in met else None
                if cost is None:
                    # Evaluate the weighted normalised sum using plan metrics.
                    base = plan_metrics([n], cal)
                    refs = {
                        'dedup': max(1, base['dedup_payload_bytes']),
                        'full': max(1, base['full_payload_bytes']),
                        'compute': max(1e-12, base['estimated_compute_seconds']),
                        'memory': max(1, base['packed_table_raw_bytes_sum']),
                        'update': max(1e-12, base['estimated_single_message_update_seconds']),
                    }
                    vals = {'dedup': met['dedup_payload_bytes'],
                            'full': met['full_payload_bytes'],
                            'compute': met['estimated_compute_seconds'],
                            'memory': met['packed_table_raw_bytes_sum'],
                            'update': met['estimated_single_message_update_seconds']}
                    cost = sum(w * vals[k] / refs[k] for k, w in weights.items())
            else:
                vals = {
                    'dedup': met['dedup_payload_bytes'],
                    'full': met['full_payload_bytes'],
                    'compute': met['estimated_compute_seconds'],
                    'memory': met['packed_table_raw_bytes_sum'],
                    'update': met['estimated_single_message_update_seconds'],
                }
                cost = vals[objective]
            key = (cost, len(cand))
            if best is None or key < best[0]:
                best = (key, b, cand, met)
        _, b, plan, met = best
        meta = {'mode': 'scan', 'batch_size': b,
                'scan_range': [lo, hi], 'batch_restrict': args.batch_restrict,
                'objective_value': best[0][0]}
    elif args.mode == 'dp':
        max_b = args.max_batch if args.max_batch else n
        al = allowed_sizes(n, args.allowed, max_b)
        plan, cost_fn = optimize_dp(n, objective, al, cal, weights)
        # Verify that DP actually achieved the reported additive objective.
        meta = {'mode': 'dp', 'allowed': args.allowed,
                'allowed_count': len(al), 'max_batch': max_b,
                'objective_cost': cost_fn(n) if False else None}
        if objective != 'adaptive':
            fn = (lambda m: m['packed_table_raw_bytes']) if objective == 'memory' else None
            if objective == 'update':
                val = plan_metrics(plan, cal)['estimated_single_message_update_seconds']
                val = val * n  # additive numerator
                # cost_fn returns per-batch numerator; reconstruct sum
                val = sum(cost_fn(b) for b in plan)
            else:
                met = plan_metrics(plan, cal)
                mapping = {'dedup': 'dedup_payload_bytes',
                           'full': 'full_payload_bytes',
                           'compute': 'estimated_compute_seconds',
                           'memory': 'packed_table_raw_bytes_sum'}
                val = met[mapping[objective]]
            meta['objective_cost'] = val
        else:
            meta['objective_cost'] = sum(cost_fn(b) for b in plan)
        meta['plan_order'] = 'contiguous chunks in list order'
    else:
        raise ValueError(f'unknown mode {args.mode!r}')

    met = plan_metrics(plan, cal)
    if objective == 'adaptive':
        base = plan_metrics([n], cal)
        refs = {
            'dedup': max(1, base['dedup_payload_bytes']),
            'full': max(1, base['full_payload_bytes']),
            'compute': max(1e-12, base['estimated_compute_seconds']),
            'memory': max(1, base['packed_table_raw_bytes_sum']),
            'update': max(1e-12, base['estimated_single_message_update_seconds']),
        }
        vals = {'dedup': met['dedup_payload_bytes'],
                'full': met['full_payload_bytes'],
                'compute': met['estimated_compute_seconds'],
                'memory': met['packed_table_raw_bytes_sum'],
                'update': met['estimated_single_message_update_seconds']}
        met['adaptive_objective_value'] = sum(
            weights.get(k, 0.0) * vals[k] / refs[k]
            for k in ('dedup', 'full', 'compute', 'memory', 'update'))
        met['adaptive_normalisation'] = refs
    met['requested'] = {
        'objective': objective,
        'policy': args.policy,
        'weights': weights if objective == 'adaptive' else None,
        'mode': args.mode,
    }
    met['plan_meta'] = meta
    return met


def plan_for_count(n, objective='dedup', mode='dp', policy=None, batch_size=None,
                   batches=None, batch_min=None, batch_max_scan=None,
                   batch_restrict='all', allowed='all', max_batch=None,
                   weights=None, calibration=None):
    """Convenience wrapper used by Mint preflight/batch signing."""
    ns = argparse.Namespace(
        messages=int(n), objective=normalize_objective(objective), policy=policy,
        mode=mode, batch_size=batch_size, batches=batches, batch_min=batch_min,
        batch_max_scan=batch_max_scan, batch_restrict=batch_restrict,
        allowed=allowed, max_batch=max_batch, weights=weights,
        calibration=calibration, out=None)
    return make_plan(ns)


def _candidate_row(row_id, kind, plan, met, calibration, extra=None):
    row = {'id': row_id, 'kind': kind}
    if extra:
        row.update(extra)
    for field in CANDIDATE_FIELDS:
        if field in met:
            row[field] = met[field]
    row['batch_size_counts'] = met.get('batch_size_counts', {})
    if len(plan) <= 128:
        row['batch_sizes'] = list(plan)
    return row


def _dominates(a, b):
    fields = [OBJECTIVE_FIELDS[k] for k in ('dedup', 'full', 'compute', 'memory', 'update')]
    le = all(a[f] <= b[f] + 1e-12 for f in fields)
    lt = any(a[f] < b[f] - 1e-12 for f in fields)
    return le and lt


def mark_non_dominated(rows):
    """Mark Pareto-non-dominated rows over dedup/full/compute/memory/update."""
    fields = [OBJECTIVE_FIELDS[k] for k in ('dedup', 'full', 'compute', 'memory', 'update')]
    vals = [tuple(r[f] for f in fields) for r in rows]
    order = sorted(range(len(rows)), key=lambda i: vals[i])
    front = []
    tol = 1e-12
    for i in order:
        a = vals[i]
        dominated = False
        for j in front:
            b = vals[j]
            if (b[0] <= a[0] + tol and b[1] <= a[1] + tol
                    and b[2] <= a[2] + tol and b[3] <= a[3] + tol
                    and b[4] <= a[4] + tol):
                if (b[0] < a[0] - tol or b[1] < a[1] - tol
                        or b[2] < a[2] - tol or b[3] < a[3] - tol
                        or b[4] < a[4] - tol):
                    dominated = True
                    break
        if dominated:
            rows[i]['non_dominated'] = False
        else:
            rows[i]['non_dominated'] = True
            front.append(i)
    return [r['id'] for r in rows if r.get('non_dominated')]


def fixed_candidate_rows(n, calibration=None, min_batch=1, max_batch=None):
    """All fixed-size candidate plans B=min_batch..max_batch with measurements."""
    cal = calibration or DEFAULT_CALIBRATION
    hi = min(n, max_batch if max_batch is not None else n)
    rows = []
    for b in range(max(1, min_batch), hi + 1):
        plan = fixed_plan(n, b)
        met = plan_metrics(plan, cal)
        rem = n % b
        rows.append(_candidate_row(
            f'fixed-{b}', 'fixed', plan, met, cal,
            {'batch_size': b, 'remainder': rem if rem else None}))
    return rows


def preflight_report(n, objective='dedup', mode='dp', policy=None,
                     batch_size=None, batches=None, batch_min=None,
                     batch_max_scan=None, batch_restrict='all', allowed='all',
                     max_batch=None, weights=None, calibration=None,
                     batch_sizes=None, candidate_batch_max=None,
                     include_dp_candidates=False):
    """Preflight report retaining all candidates and non-dominated plans."""
    cal = calibration or DEFAULT_CALIBRATION
    if isinstance(cal, str):
        with open(cal) as f:
            cal = json.load(f)
    n = int(n)
    objective_norm = normalize_objective(objective)
    selected_row = None
    selected_plan = None
    requested_objective = objective_norm
    if batch_sizes is not None:
        requested_objective = 'explicit'
        selected_plan = [int(x) for x in batch_sizes]
        if any(b < 1 for b in selected_plan) or sum(selected_plan) != n:
            raise ValueError(f'explicit batch_sizes must be positive and sum to {n}')
        met = plan_metrics(selected_plan, cal)
        selected_row = _candidate_row(
            'selected-explicit', 'explicit', selected_plan, met, cal,
            {'requested_objective': 'explicit'})
        selected_meta = {'mode': 'explicit', 'batch_sizes': selected_plan,
                         'objective': 'explicit'}
    else:
        res = plan_for_count(
            n, objective=objective_norm, mode=mode, policy=policy,
            batch_size=batch_size, batches=batches, batch_min=batch_min,
            batch_max_scan=batch_max_scan, batch_restrict=batch_restrict,
            allowed=allowed, max_batch=max_batch, weights=weights,
            calibration=cal)
        selected_plan = list(res['batch_sizes'])
        selected_row = _candidate_row(
            'selected-' + objective_norm, 'selected', selected_plan, res, cal,
            {'requested_objective': objective_norm,
             'policy': policy, 'requested_mode': mode,
             'adaptive_objective_value': res.get('adaptive_objective_value')})
        selected_meta = dict(res.get('plan_meta', {}))
        selected_meta['objective'] = objective_norm
        selected_meta['batch_sizes'] = selected_plan
    rows = fixed_candidate_rows(n, cal, 1, candidate_batch_max)
    # Add selected plan and optional DP optimum candidates (if not exact
    # duplicate measurements/plan already represented as fixed candidates).
    rows.append(selected_row)
    if include_dp_candidates and batch_sizes is None:
        for obj in ('dedup', 'full', 'compute', 'memory', 'update'):
            res = plan_for_count(
                n, objective=obj, mode='dp', allowed=allowed, max_batch=max_batch,
                weights=weights, calibration=cal)
            rows.append(_candidate_row(
                f'dp-{obj}', 'dp', res['batch_sizes'], res, cal,
                {'requested_objective': obj,
                 'adaptive_objective_value': res.get('adaptive_objective_value')}))
    non_dom = mark_non_dominated(rows)
    # Retain selected row's full metrics and adaptive value even if compacted.
    selected_full = {k: v for k, v in selected_row.items() if k != 'calibration'}
    return {
        'version': 1,
        'experimental': True,
        'mtl_draft': '07',
        'message_count': n,
        'requested': {
            'objective': requested_objective,
            'mode': selected_meta.get('mode', mode),
            'policy': policy,
            'batch_sizes': selected_plan,
            'weights': _parse_weights(weights) if objective_norm == 'adaptive' or weights else None,
        },
        'objectives': {
            'full-payload': OBJECTIVE_FIELDS['full'],
            'deduplicated-payload': OBJECTIVE_FIELDS['dedup'],
            'compute': OBJECTIVE_FIELDS['compute'],
            'memory': OBJECTIVE_FIELDS['memory'],
            'update': OBJECTIVE_FIELDS['update'],
            'adaptive': 'weighted normalised dedup/full/compute/memory/update',
        },
        'calibration': cal,
        'measurement_classes': MEASUREMENT_CLASSES,
        'selected_plan': selected_full,
        'plan_meta': selected_meta,
        'candidate_count': len(rows),
        'candidates': rows,
        'non_dominated_ids': non_dom,
        'non_dominated': [r for r in rows if r.get('non_dominated')],
    }



def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--messages', type=int, required=True, help='number of messages to partition')
    ap.add_argument('--objective', default='dedup',
                    choices=('dedup', 'full', 'compute', 'memory', 'update', 'adaptive',
                             'deduplicated-payload', 'dedup-payload',
                             'full-payload'))
    ap.add_argument('--policy', choices=('compact', 'power', 'compute', 'update', 'adaptive'))
    ap.add_argument('--mode', default='dp', choices=('fixed', 'equal', 'scan', 'dp'))
    ap.add_argument('--batch-size', type=int)
    ap.add_argument('--batches', type=int)
    ap.add_argument('--batch-min', type=int)
    ap.add_argument('--batch-max-scan', type=int)
    ap.add_argument('--batch-restrict', default='all', choices=('all', 'power', 'nonpower'))
    ap.add_argument('--allowed', default='all',
                    help='all | power | nonpower | boundary | comma list/ranges')
    ap.add_argument('--max-batch', type=int,
                    help='maximum batch size for allowed=all (default N)')
    ap.add_argument('--weights', help='adaptive weights, e.g. dedup=1,compute=2')
    ap.add_argument('--calibration', help='JSON calibration file')
    ap.add_argument('--preflight', action='store_true',
                    help='include all fixed-size candidate measurements and '
                         'non-dominated alternatives in the output')
    ap.add_argument('--candidate-batch-max', type=int,
                    help='maximum fixed batch size retained in preflight candidates')
    ap.add_argument('--include-dp-candidates', action='store_true',
                    help='also evaluate DP optima for all five additive objectives')
    ap.add_argument('--out', help='write JSON result')
    args = ap.parse_args(argv)
    if args.preflight:
        result = preflight_report(
            args.messages, objective=args.objective, mode=args.mode,
            policy=args.policy, batch_size=args.batch_size, batches=args.batches,
            batch_min=args.batch_min, batch_max_scan=args.batch_max_scan,
            batch_restrict=args.batch_restrict, allowed=args.allowed,
            max_batch=args.max_batch, weights=args.weights,
            calibration=args.calibration,
            candidate_batch_max=args.candidate_batch_max,
            include_dp_candidates=args.include_dp_candidates)
    else:
        result = make_plan(args)
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text + '\n')
    print(text)


if __name__ == '__main__':
    main()
