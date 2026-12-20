#!/usr/bin/env python3
"""Combine all five instrumented sweeps (run1..run5) read-only.

Sources:
  ../instrumented/raw/records.jsonl
  ../instrumented-run2/raw/records.jsonl
  ../instrumented-run3/raw/records.jsonl
  ../instrumented-run4/raw/records.jsonl
  ../instrumented-run5/raw/records.jsonl

Writes only under ../instrumented-all5:
  raw/records.jsonl, raw/sources.json
  summary.json, summary.md, combined.json
"""
import datetime
import hashlib
import json
import os
import statistics

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(SCRIPT_DIR)
BASE = os.path.dirname(OUT)

RUNS = (
    ('run1', 'instrumented'),
    ('run2', 'instrumented-run2'),
    ('run3', 'instrumented-run3'),
    ('run4', 'instrumented-run4'),
    ('run5', 'instrumented-run5'),
)
PROCS = ('Mint', 'Assay', 'ZonedUp')

BASIC_FIELDS = (
    'sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
    'verify_peak_rss_kib', 'signed_zone_bytes', 'unsigned_zone_bytes',
    'total_rrsig_payload_bytes', 'min_rrsig_bytes', 'max_rrsig_bytes',
    'rrsig_count', 'full_rrsig_count', 'condensed_rrsig_count',
    'unique_signed_ladders', 'ml_dsa_sign_ops_model', 'verify_ml_dsa_ops_model',
)

KEY_METRICS = (
    'sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
    'verify_peak_rss_kib',
    'signed_zone_bytes', 'total_rrsig_payload_bytes',
    'rrsig_count', 'full_rrsig_count', 'condensed_rrsig_count',
    'unique_signed_ladders',
    'ml_dsa_sign_ops_model', 'verify_ml_dsa_ops_model',
    'mint_ml_dsa_sign_calls_total', 'mint_openssl_sign_subprocess_launches',
    'mint_cshake128_calls_total', 'mint_cshake128_seconds',
    'assay_mldsa_verify_calls', 'assay_mldsa_pkey_convert_calls',
    'assay_mldsa_pkeyutl_verify_calls',
    'assay_cshake128_calls_total', 'assay_keccak_f_calls', 'assay_cshake128_seconds',
    'assay_proof_root_calls', 'assay_proof_root_seconds',
    'assay_mtl_verify_calls', 'assay_mtl_verify_seconds',
    'assay_mtl_preverify_calls', 'assay_parse_signature_calls',
    'assay_parse_signed_ladder_calls', 'assay_parse_signed_ladder_seconds',
    'assay_mldsa_verify_seconds', 'assay_assay_parse_zone_seconds',
    'assay_signed_message_seconds',
    'assay_ladder_cache_hits', 'assay_ladder_cache_misses',
    'assay_ladder_cache_entries_retained',
    'assay_condensed_candidate_ladders_examined',
    'assay_parse_signature_full_calls', 'assay_parse_signature_condensed_calls',
    'zonedup_zonedup_parse_zone_calls', 'zonedup_zonedup_parse_zone_seconds',
)

WALL_METRICS = {
    'sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
    'verify_peak_rss_kib',
}


def flatten(rec):
    m = {k: rec.get(k) for k in BASIC_FIELDS}
    m['verify_ok'] = bool(rec.get('verify_ok'))
    m['zonemd_ok'] = bool(rec.get('zonemd_ok'))
    for proc in PROCS:
        doc = rec.get('counters', {}).get(proc, {})
        for k, v in doc.get('counters', {}).items():
            m[f'{proc.lower()}_{k}'] = v
        for k, v in doc.get('timers_seconds', {}).items():
            m[f'{proc.lower()}_{k}'] = v
    return m


def stats(values):
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    n = len(vals)
    return {
        'n': n,
        'median': statistics.median(vals),
        'min': min(vals),
        'max': max(vals),
        'mean': statistics.mean(vals),
        'stdev': statistics.stdev(vals) if n > 1 else 0.0,
    }


def cget(rec, proc, name):
    return rec['counters'][proc]['counters'].get(name)


def counter_tuple(rec):
    return tuple(
        (proc, tuple(sorted(rec['counters'][proc]['counters'].items())))
        for proc in PROCS)


def expected_checks(rec):
    """Counter expectations copied from instrumented-run2/scripts/build_summary.py."""
    alg = rec['algorithm']
    variant = rec['variant']
    count = rec['count']
    rrsig = rec['rrsig_count']
    full = rec['full_rrsig_count']
    cond = rec['condensed_rrsig_count']
    ladders = rec['unique_signed_ladders']
    out = []

    def add(name, expected, actual):
        out.append((name, expected, actual))

    add('mldsa_verify_calls_eq_op_model',
        rrsig if alg == 18 else ladders,
        cget(rec, 'Assay', 'mldsa_verify_calls'))
    add('mldsa_sign_calls_total_eq_op_model', rrsig if alg == 18 else ladders,
        cget(rec, 'Mint', 'ml_dsa_sign_calls_total'))
    add('openssl_sign_subprocess_launches_eq_sign_calls',
        cget(rec, 'Mint', 'ml_dsa_sign_calls_total'),
        cget(rec, 'Mint', 'openssl_sign_subprocess_launches'))
    add('mldsa_pkey_convert_calls_eq_verify_calls',
        cget(rec, 'Assay', 'mldsa_verify_calls'),
        cget(rec, 'Assay', 'mldsa_pkey_convert_calls'))
    add('mldsa_pkeyutl_verify_calls_eq_verify_calls',
        cget(rec, 'Assay', 'mldsa_verify_calls'),
        cget(rec, 'Assay', 'mldsa_pkeyutl_verify_calls'))
    add('signed_message_calls_eq_rrsig_count', rrsig,
        cget(rec, 'Assay', 'signed_message_calls'))
    add('assay_parse_zone_calls_eq_1', 1,
        cget(rec, 'Assay', 'assay_parse_zone_calls'))
    add('zonedup_parse_zone_calls_eq_1', 1,
        cget(rec, 'ZonedUp', 'zonedup_parse_zone_calls'))

    if alg == 18:
        add('proof_root_calls_eq_0', 0, cget(rec, 'Assay', 'proof_root_calls') or 0)
        add('mtl_verify_calls_eq_0', 0, cget(rec, 'Assay', 'mtl_verify_calls') or 0)
        add('mtl_preverify_calls_eq_0', 0,
            cget(rec, 'Assay', 'mtl_preverify_calls') or 0)
        add('cshake128_calls_total_eq_0', 0,
            cget(rec, 'Assay', 'cshake128_calls_total') or 0)
        add('parse_signature_calls_eq_0', 0,
            cget(rec, 'Assay', 'parse_signature_calls') or 0)
        add('full_rrsig_count_eq_rrsig_count', rrsig, full)
        add('condensed_rrsig_count_eq_0', 0, cond)
    else:
        add('proof_root_calls_eq_rrsig_count', rrsig,
            cget(rec, 'Assay', 'proof_root_calls'))
        add('mtl_preverify_calls_eq_rrsig_count', rrsig,
            cget(rec, 'Assay', 'mtl_preverify_calls'))
        add('mtl_verify_calls_eq_rrsig_count', rrsig,
            cget(rec, 'Assay', 'mtl_verify_calls'))
        add('parse_signature_calls_eq_preverify_plus_verify',
            2 * rrsig, cget(rec, 'Assay', 'parse_signature_calls'))
        add('ladder_cache_entries_retained_eq_unique_ladders', ladders,
            cget(rec, 'Assay', 'ladder_cache_entries_retained'))
        add('ladder_cache_store_calls_eq_unique_ladders', ladders,
            cget(rec, 'Assay', 'ladder_cache_store_calls'))
        if count == 256:
            add('cshake128_calls_256_expected_5138', 5138,
                cget(rec, 'Assay', 'cshake128_calls_total'))
            add('mldsa_verify_calls_256_expected_520_or_3',
                520 if alg == 18 else 3,
                cget(rec, 'Assay', 'mldsa_verify_calls'))
            add('proof_root_calls_256_expected_520', 520,
                cget(rec, 'Assay', 'proof_root_calls'))
        if variant == 'alg19-full':
            add('rrsig_full_verifications_eq_rrsig_count', rrsig,
                cget(rec, 'Assay', 'rrsig_full_verifications'))
            add('rrsig_condensed_verifications_eq_0', 0,
                cget(rec, 'Assay', 'rrsig_condensed_verifications') or 0)
            add('parse_signature_full_calls_eq_2x_rrsig', 2 * rrsig,
                cget(rec, 'Assay', 'parse_signature_full_calls'))
            add('parse_signature_condensed_calls_eq_0', 0,
                cget(rec, 'Assay', 'parse_signature_condensed_calls') or 0)
            add('parse_signed_ladder_calls_eq_2x_rrsig', 2 * rrsig,
                cget(rec, 'Assay', 'parse_signed_ladder_calls'))
            add('ladder_cache_lookups_eq_2x_rrsig', 2 * rrsig,
                cget(rec, 'Assay', 'ladder_cache_lookups'))
            add('ladder_cache_hits_eq_lookups_minus_misses',
                2 * rrsig - ladders, cget(rec, 'Assay', 'ladder_cache_hits'))
            add('ladder_cache_misses_eq_unique_ladders', ladders,
                cget(rec, 'Assay', 'ladder_cache_misses'))
            add('condensed_candidate_ladders_examined_eq_0', 0,
                cget(rec, 'Assay', 'condensed_candidate_ladders_examined') or 0)
        else:
            add('rrsig_full_verifications_eq_full_rrsig_count', full,
                cget(rec, 'Assay', 'rrsig_full_verifications'))
            add('rrsig_condensed_verifications_eq_condensed_rrsig_count',
                cond, cget(rec, 'Assay', 'rrsig_condensed_verifications'))
            add('parse_signature_full_calls_eq_2x_full', 2 * full,
                cget(rec, 'Assay', 'parse_signature_full_calls'))
            add('parse_signature_condensed_calls_eq_2x_condensed', 2 * cond,
                cget(rec, 'Assay', 'parse_signature_condensed_calls'))
            add('parse_signed_ladder_calls_eq_2x_full', 2 * full,
                cget(rec, 'Assay', 'parse_signed_ladder_calls'))
            add('ladder_cache_lookups_eq_2x_full', 2 * full,
                cget(rec, 'Assay', 'ladder_cache_lookups'))
            add('ladder_cache_hits_eq_full', full,
                cget(rec, 'Assay', 'ladder_cache_hits'))
            add('ladder_cache_misses_eq_unique_ladders', ladders,
                cget(rec, 'Assay', 'ladder_cache_misses'))
            add('condensed_candidate_ladders_examined_eq_condensed', cond,
                cget(rec, 'Assay', 'condensed_candidate_ladders_examined'))
            add('ladder_cache_condensed_bucket_lookups_eq_condensed', cond,
                cget(rec, 'Assay', 'ladder_cache_condensed_bucket_lookups'))
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def fmt_stat_row(st, nd):
    return (f"{st['median']:.{nd}f} | {st['min']:.{nd}f} | {st['max']:.{nd}f} | "
            f"{st['mean']:.{nd}f} | {st['stdev']:.{nd}f} | {st['n']}")


def nd_for(metric):
    if metric in (
        'verify_peak_rss_kib', 'signed_zone_bytes', 'total_rrsig_payload_bytes',
        'rrsig_count', 'full_rrsig_count', 'condensed_rrsig_count',
        'unique_signed_ladders', 'ml_dsa_sign_ops_model',
        'verify_ml_dsa_ops_model', 'mint_ml_dsa_sign_calls_total',
        'mint_openssl_sign_subprocess_launches', 'mint_cshake128_calls_total',
        'assay_mldsa_verify_calls', 'assay_mldsa_pkey_convert_calls',
        'assay_mldsa_pkeyutl_verify_calls', 'assay_cshake128_calls_total',
        'assay_keccak_f_calls', 'assay_proof_root_calls',
        'assay_mtl_verify_calls', 'assay_mtl_preverify_calls',
        'assay_parse_signature_calls', 'assay_parse_signed_ladder_calls',
        'assay_ladder_cache_hits', 'assay_ladder_cache_misses',
        'assay_ladder_cache_entries_retained',
        'assay_condensed_candidate_ladders_examined',
        'assay_parse_signature_full_calls',
        'assay_parse_signature_condensed_calls',
        'zonedup_zonedup_parse_zone_calls'):
        return 0
    return 4


def main():
    os.makedirs(os.path.join(OUT, 'raw'), exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    runs_meta = {}
    all_records = []
    sources = []
    run_invariants = {}
    per_run_groups = {}
    expected_counts = {1: 5, 16: 5, 64: 5, 256: 5, 512: 3}
    variants_order = ('alg18', 'alg19-full', 'alg19-dedup')

    for sweep, dirname in RUNS:
        d = os.path.join(BASE, dirname)
        rec_path = os.path.join(d, 'raw', 'records.jsonl')
        meta_path = os.path.join(d, 'raw', 'sweep_meta.json')
        sum_path = os.path.join(d, 'summary.json')
        with open(rec_path) as f:
            records = [json.loads(line) for line in f if line.strip()]
        meta = json.load(open(meta_path))
        summary = json.load(open(sum_path))
        for r in records:
            r = dict(r)
            r['sweep'] = sweep
            r['sweep_dir'] = d
            all_records.append(r)
        runs_meta[sweep] = {
            'dir': d,
            'records_path': rec_path,
            'records_sha256': sha256_file(rec_path),
            'records': len(records),
            'master_seed': meta['master_seed'],
            'generated_utc': meta['generated_utc'],
            'counts': meta['counts'],
            'variants': meta['variants'],
            'repeats': meta['repeats'],
            'repeats_512': meta['repeats_512'],
            'at_time': meta['at_time'],
            'profile': meta['profile'],
            'mtl_draft_alg19': meta['mtl_draft_alg19'],
            'summary_invariants_all_ok': summary['invariants']['all_ok'],
            'summary_invariants_mismatches': len(summary['invariants']['mismatches']),
            'summary_all_runs_ok': summary['invariants']['all_runs_ok'],
            'all_verify_ok': all(r['verify_ok'] for r in records),
            'all_zonemd_ok': all(r['zonemd_ok'] for r in records),
            'all_sign_ok': all(r['sign_ok'] for r in records),
        }
        sources.append({
            'sweep': sweep,
            'source_records': rec_path,
            'source_sha256': runs_meta[sweep]['records_sha256'],
            'records': len(records),
            'master_seed': meta['master_seed'],
        })
        g = {}
        for r in records:
            g.setdefault((r['count'], r['variant']), []).append(r)
        per_run_groups[sweep] = g
        run_invariants[sweep] = {
            'all_ok': summary['invariants']['all_ok'],
            'all_runs_ok': summary['invariants']['all_runs_ok'],
            'all_counters_identical_across_repeats':
                summary['invariants']['all_counters_identical_across_repeats'],
            'mismatch_count': len(summary['invariants']['mismatches']),
            'mismatches': summary['invariants']['mismatches'],
        }
        # Independent invariant evaluation on every record.
        mismatch_count = 0
        for r in records:
            for name, exp, act in expected_checks(r):
                if exp != act:
                    mismatch_count += 1
        run_invariants[sweep]['independent_check_mismatches'] = mismatch_count

    # Shape validation.
    shape_errors = []
    for sweep, g in per_run_groups.items():
        for count, reps in expected_counts.items():
            for variant in variants_order:
                recs = g.get((count, variant), [])
                if len(recs) != reps:
                    shape_errors.append(
                        f'{sweep} {count}/{variant}: {len(recs)} records, expected {reps}')
    if shape_errors:
        raise RuntimeError('shape errors: ' + '; '.join(shape_errors))

    all_sign_ok = all(r['sign_ok'] for r in all_records)
    all_verify_ok = all(r['verify_ok'] for r in all_records)
    all_zonemd_ok = all(r['zonemd_ok'] for r in all_records)

    # Independent counter invariants over every record.
    mismatches = []
    checks_seen = {}
    for r in all_records:
        for name, exp, act in expected_checks(r):
            checks_seen[name] = checks_seen.get(name, 0) + 1
            if exp != act:
                mismatches.append({
                    'sweep': r['sweep'], 'count': r['count'],
                    'variant': r['variant'], 'run_id': r['run_id'],
                    'check': name, 'expected': exp, 'actual': act,
                })
    per_run_summary_ok = all(
        v['all_ok'] and not v['mismatches'] and v['independent_check_mismatches'] == 0
        for v in run_invariants.values())
    per_run_ok_bools = all(
        runs_meta[s]['all_verify_ok'] and runs_meta[s]['all_zonemd_ok'] and
        runs_meta[s]['all_sign_ok'] for s in runs_meta)

    # Counter equality per count/variant within each run and across all five.
    groups = {}
    for r in all_records:
        groups.setdefault((r['count'], r['variant']), []).append(r)
    counts = sorted({r['count'] for r in all_records})
    variants = [v for v in variants_order if any(r['variant'] == v for r in all_records)]

    counter_agreement = {}
    counters_within_runs_ok = True
    counters_across_all_ok = True
    for count in counts:
        for variant in variants:
            key = f'{count}/{variant}'
            per_run = {}
            all_tuples = set()
            for sweep, _dirname in RUNS:
                recs = per_run_groups[sweep].get((count, variant), [])
                tuples = {counter_tuple(r) for r in recs}
                if len(tuples) != 1:
                    counters_within_runs_ok = False
                per_run[sweep] = {
                    'runs': len(recs),
                    'distinct_counter_sets': len(tuples),
                    'counters_identical': len(tuples) == 1,
                }
                all_tuples.update(tuples)
            agree = len(all_tuples) == 1
            if not agree:
                counters_across_all_ok = False
            counter_agreement[key] = {
                'per_run': per_run,
                'distinct_counter_sets_across_all_runs': len(all_tuples),
                'counters_agree_across_all_runs': agree,
            }

    # Combined stats and per-run stats.
    combined_derived = {}
    per_run_stats = {}
    cross_run = {}
    for count in counts:
        combined_derived[str(count)] = {}
        per_run_stats[str(count)] = {}
        for variant in variants:
            recs = groups[(count, variant)]
            flat_all = [flatten(r) for r in recs]
            all_keys = sorted({k for f in flat_all for k in f})
            cstats = {}
            for k in all_keys:
                st = stats([f.get(k) for f in flat_all])
                if st is not None:
                    cstats[k] = st
            combined_derived[str(count)][variant] = cstats

            per_run_stats[str(count)][variant] = {}
            for sweep, _dirname in RUNS:
                rr = per_run_groups[sweep][(count, variant)]
                f_rr = [flatten(r) for r in rr]
                rstats = {}
                for k in all_keys:
                    st = stats([f.get(k) for f in f_rr])
                    if st is not None:
                        rstats[k] = st
                per_run_stats[str(count)][variant][sweep] = rstats

            key = f'{count}/{variant}'
            mspread = {}
            per_run_medians = {}
            for metric in KEY_METRICS:
                cst = cstats.get(metric)
                if cst is None:
                    continue
                medians = {}
                for sweep, _dirname in RUNS:
                    rst = per_run_stats[str(count)][variant][sweep].get(metric)
                    if rst is None:
                        continue
                    medians[sweep] = rst['median']
                if not medians:
                    continue
                per_run_medians[metric] = medians
                vals = list(medians.values())
                spread = max(vals) - min(vals)
                med = cst['median']
                rel_spread = (spread / abs(med)) if med else 0.0
                is_timing = (metric in WALL_METRICS or
                             metric.endswith('_seconds'))
                if is_timing:
                    within_5pct = all(
                        abs(v - med) <= 0.05 * abs(med)
                        for v in vals) if med else all(v == med for v in vals)
                    exact = False
                else:
                    within_5pct = len(set(vals)) == 1
                    exact = len(set(vals)) == 1
                mspread[metric] = {
                    'per_run_medians': medians,
                    'min_run_median': min(vals),
                    'max_run_median': max(vals),
                    'median_spread': spread,
                    'relative_spread': rel_spread,
                    'combined_median': med,
                    'timing_or_wall_metric': is_timing,
                    'all_run_medians_within_5pct': within_5pct,
                    'exact_equal_across_runs': exact,
                }
            cross_run[key] = {
                'count': count,
                'variant': variant,
                'counters_agree_across_all_runs':
                    counter_agreement[key]['counters_agree_across_all_runs'],
                'per_run_medians': per_run_medians,
                'median_spread': mspread,
            }

    all_invariants_ok = (
        all_verify_ok and all_zonemd_ok and all_sign_ok and
        per_run_summary_ok and per_run_ok_bools and
        len(mismatches) == 0 and
        counters_within_runs_ok and counters_across_all_ok)

    # Write merged raw records (tagged, sources untouched) and sources index.
    merged_path = os.path.join(OUT, 'raw', 'records.jsonl')
    with open(merged_path, 'w') as f:
        for r in all_records:
            f.write(json.dumps(r, sort_keys=True) + '\n')
    sources_doc = {
        'generated_utc': now,
        'merged_records': merged_path,
        'merged_records_sha256': sha256_file(merged_path),
        'merged_record_count': len(all_records),
        'tagged_with': ['sweep', 'sweep_dir'],
        'sources': sources,
    }
    with open(os.path.join(OUT, 'raw', 'sources.json'), 'w') as f:
        json.dump(sources_doc, f, indent=2, sort_keys=True)
        f.write('\n')

    checks = {
        'all_sign_ok': all_sign_ok,
        'all_verify_ok': all_verify_ok,
        'all_zonemd_ok': all_zonemd_ok,
        'per_run_summary_invariants_all_ok': per_run_summary_ok,
        'per_run_ok_bools': per_run_ok_bools,
        'all_counter_invariants_ok': len(mismatches) == 0,
        'counter_expected_checks_evaluated': sum(checks_seen.values()),
        'mismatch_count': len(mismatches),
        'mismatches': mismatches,
        'counters_identical_within_runs': counters_within_runs_ok,
        'counters_agree_across_all_five_runs': counters_across_all_ok,
        'all_ok': all_invariants_ok,
        'shape_errors': shape_errors,
    }

    summary = {
        'meta': {
            'tool': 'build_all5',
            'generated_utc': now,
            'sweeps': [s for s, _ in RUNS],
            'sweep_dirs': {s: os.path.join(BASE, d) for s, d in RUNS},
            'counts': counts,
            'variants': variants,
            'repeats_per_sweep': {'1': 5, '16': 5, '64': 5, '256': 5, '512': 3},
            'n_per_count_combined': {str(k): v * len(RUNS)
                                     for k, v in expected_counts.items()},
            'key_metrics': list(KEY_METRICS),
            'wall_metrics': sorted(WALL_METRICS),
        },
        'runs': runs_meta,
        'run_invariants': run_invariants,
        'checks': checks,
        'counter_agreement': counter_agreement,
        'combined_derived_stats': combined_derived,
        'per_run_derived_stats': per_run_stats,
        'cross_run_consistency': {
            'relative_spread_definition': 'median_spread / combined_median',
            'timing_wall_within_5pct_flag': True,
            'non_timing_exact_equal_flag': True,
            'by_count_variant': cross_run,
        },
        'raw_merged': {
            'records': merged_path,
            'sources': os.path.join(OUT, 'raw', 'sources.json'),
            'sha256': sources_doc['merged_records_sha256'],
            'record_count': len(all_records),
        },
        'notes': [
            'All five sweeps use the instrumented toolkit copy and sweep script; source run directories are read-only.',
            'Combined statistics pool recorded repeats only (warm-ups excluded): 25 per count/variant for 1,16,64,256 and 15 for 512.',
            'Counters must be exactly equal within and across all five runs; timing/RSS medians are reported with per-run spread.',
            'Merged raw records are tagged with sweep and sweep_dir; source manifest and SHA-256 hashes are in raw/sources.json.',
        ],
    }
    with open(os.path.join(OUT, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')

    # Small machine-readable combined.json for page consumption.
    combined_json = {
        'schema': 'dedup-designs-all5-combined-v1',
        'generated_utc': now,
        'counts': counts,
        'variants': variants,
        'repeats_per_sweep': {'1': 5, '16': 5, '64': 5, '256': 5, '512': 3},
        'n_per_count': {str(k): v * len(RUNS)
                        for k, v in expected_counts.items()},
        'sweeps': {
            s: {
                'dir': runs_meta[s]['dir'],
                'master_seed': runs_meta[s]['master_seed'],
                'records': runs_meta[s]['records'],
                'all_verify_ok': runs_meta[s]['all_verify_ok'],
                'all_zonemd_ok': runs_meta[s]['all_zonemd_ok'],
                'invariants_all_ok': (
                    run_invariants[s]['all_ok'] and
                    run_invariants[s]['independent_check_mismatches'] == 0),
            } for s, _ in RUNS
        },
        'checks': {
            'all_sign_ok': all_sign_ok,
            'all_verify_ok': all_verify_ok,
            'all_zonemd_ok': all_zonemd_ok,
            'all_counter_invariants_ok': len(mismatches) == 0,
            'counters_identical_within_runs': counters_within_runs_ok,
            'counters_agree_across_all_five_runs': counters_across_all_ok,
            'all_ok': all_invariants_ok,
        },
        'metrics': {},
        'cross_run': {},
    }
    for count in counts:
        cs = str(count)
        combined_json['metrics'][cs] = {}
        for variant in variants:
            cstats = combined_derived[cs][variant]
            combined_json['metrics'][cs][variant] = {
                m: cstats[m] for m in KEY_METRICS if m in cstats}
    for count in counts:
        for variant in variants:
            key = f'{count}/{variant}'
            cr = cross_run[key]
            combined_json['cross_run'][key] = {
                'counters_agree_across_all_runs': cr['counters_agree_across_all_runs'],
                'median_spread': {
                    m: {
                        'per_run_medians': entry['per_run_medians'],
                        'min': entry['min_run_median'],
                        'max': entry['max_run_median'],
                        'spread': entry['median_spread'],
                        'relative_spread': entry['relative_spread'],
                        'combined_median': entry['combined_median'],
                    } for m, entry in cr['median_spread'].items()
                },
            }
    with open(os.path.join(OUT, 'combined.json'), 'w') as f:
        json.dump(combined_json, f, indent=2, sort_keys=True)
        f.write('\n')

    # Summary markdown.
    md = []
    md.append('# Dedup Designs instrumented sweeps: combined five-run statistics')
    md.append('')
    md.append(f"Generated {now}. Pools recorded repeats from all five sweeps read-only: "
              f"`instrumented/` (run1), `instrumented-run2/`, `instrumented-run3/`, "
              f"`instrumented-run4/`, `instrumented-run5/`. Counts 1, 16, 64, 256, 512; "
              f"variants alg18, alg19-full, alg19-dedup; one unrecorded warm-up per "
              f"count/variant; 5 recorded repeats per sweep for counts <=256 and 3 for 512. "
              f"Combined n = 25 for 1/16/64/256 and 15 for 512.")
    md.append('')
    md.append('## Checks across all five sweeps')
    md.append('')
    md.append(f"- All sign_ok / verify_ok / zonemd_ok: **{'PASS' if (all_sign_ok and all_verify_ok and all_zonemd_ok) else 'FAIL'}**")
    md.append(f"- All counter invariants (independent evaluation across {sum(checks_seen.values())} checks, {len(mismatches)} mismatches): **{'PASS' if len(mismatches) == 0 else 'FAIL'}**")
    md.append(f"- Counters identical across repeats within every run: **{'PASS' if counters_within_runs_ok else 'FAIL'}**")
    md.append(f"- Counters agree across all five runs for every count/variant: **{'PASS' if counters_across_all_ok else 'FAIL'}**")
    md.append(f"- All five per-run summary invariant sets pass: **{'PASS' if per_run_summary_ok else 'FAIL'}**")
    md.append('')
    md.append('| Sweep | Source dir | Master seed | Records | sign/verify/zonemd ok | Invariants ok | Independent mismatches |')
    md.append('|---|---|---:|---:|---|---|---:|')
    for sweep, dirname in RUNS:
        rm = runs_meta[sweep]
        md.append(f"| {sweep} | `{rm['dir']}` | {rm['master_seed']} | {rm['records']} | "
                  f"{rm['all_sign_ok']}/{rm['all_verify_ok']}/{rm['all_zonemd_ok']} | "
                  f"{run_invariants[sweep]['all_ok']} | "
                  f"{run_invariants[sweep]['independent_check_mismatches']} |")
    md.append('')
    md.append('Per-count/variant counter equality across the five sweeps: '
              f"**{'ALL AGREE' if counters_across_all_ok else 'MISMATCH'}** "
              '(raw counter dictionaries are identical across every recorded repeat in every run).')
    md.append('')

    md.append('## Combined 256 and 512 medians and ranges')
    md.append('')
    md.append('Columns: median | min | max | mean | stdev | n.')
    md.append('')
    md.append('| Count | Variant | Metric | Median | Min | Max | Mean | Stdev | n |')
    md.append('|---:|---|---|---:|---:|---:|---:|---:|---:|')
    focus_metrics = (
        'sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
        'verify_peak_rss_kib', 'signed_zone_bytes',
        'total_rrsig_payload_bytes', 'rrsig_count',
        'full_rrsig_count', 'condensed_rrsig_count',
        'unique_signed_ladders', 'ml_dsa_sign_ops_model',
        'verify_ml_dsa_ops_model',
        'mint_ml_dsa_sign_calls_total', 'mint_openssl_sign_subprocess_launches',
        'assay_mldsa_verify_calls', 'assay_cshake128_calls_total',
        'assay_proof_root_calls', 'assay_proof_root_seconds',
        'assay_mtl_verify_calls', 'assay_mtl_verify_seconds',
        'assay_parse_signed_ladder_calls', 'assay_parse_signed_ladder_seconds',
        'assay_mldsa_verify_seconds', 'assay_assay_parse_zone_seconds',
        'assay_signed_message_seconds',
    )
    for count in (256, 512):
        for variant in variants:
            cstats = combined_derived[str(count)][variant]
            for metric in focus_metrics:
                st = cstats.get(metric)
                if not st:
                    continue
                nd = nd_for(metric)
                md.append(
                    f"| {count} | {variant} | {metric} | {st['median']:.{nd}f} | "
                    f"{st['min']:.{nd}f} | {st['max']:.{nd}f} | "
                    f"{st['mean']:.{nd}f} | {st['stdev']:.{nd}f} | {st['n']} |")
    md.append('')

    md.append('## Combined all-count wall/RSS summary')
    md.append('')
    md.append('| Count | Variant | n | Sign median (range) s | Verify median (range) s | ZONEMD median (range) s | Peak RSS median (range) KiB |')
    md.append('|---:|---|---:|---|---|---|---|')
    for count in counts:
        for variant in variants:
            cstats = combined_derived[str(count)][variant]
            cells = []
            for metric, nd in (('sign_wall_seconds', 4),
                               ('verify_wall_seconds', 4),
                               ('zonemd_wall_seconds', 4),
                               ('verify_peak_rss_kib', 0)):
                st = cstats[metric]
                cells.append(
                    f"{st['median']:.{nd}f} ({st['min']:.{nd}f}-{st['max']:.{nd}f})")
            n = cstats['sign_wall_seconds']['n']
            md.append(f"| {count} | {variant} | {n} | " + ' | '.join(cells) + ' |')
    md.append('')

    md.append('## Cross-run consistency at 256 and 512')
    md.append('')
    md.append('Per-run medians for each sweep, combined median, spread (max per-run median - '
              'min per-run median), relative spread (spread / combined median), and flags. '
              'Timing/RSS metrics are flagged when every run median is within 5% of the '
              'combined median; counters/deterministic fields are flagged only when exactly equal.')
    md.append('')
    md.append('| Count | Variant | Metric | run1 | run2 | run3 | run4 | run5 | Combined | Spread | Rel spread | Within 5% / exact |')
    md.append('|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|')
    for count in (256, 512):
        for variant in variants:
            cr = cross_run[f'{count}/{variant}']
            for metric in KEY_METRICS:
                entry = cr['median_spread'].get(metric)
                if not entry:
                    continue
                nd = nd_for(metric)
                meds = entry['per_run_medians']
                md.append(
                    f"| {count} | {variant} | {metric} | "
                    + ' | '.join(
                        f"{meds[s]:.{nd}f}" if s in meds else '' for s, _ in RUNS)
                    + f" | {entry['combined_median']:.{nd}f} | "
                    f"{entry['median_spread']:.{nd}f} | "
                    f"{entry['relative_spread'] * 100:.2f}% | "
                    f"{entry['all_run_medians_within_5pct']} |")
    md.append('')

    md.append('## Per-run counter/operation medians at 256 and 512')
    md.append('')
    md.append('Counters are identical across all five runs; table shows combined value and exact equality.')
    md.append('')
    counter_metrics = (
        'mint_ml_dsa_sign_calls_total', 'mint_openssl_sign_subprocess_launches',
        'mint_cshake128_calls_total', 'assay_mldsa_verify_calls',
        'assay_mldsa_pkey_convert_calls', 'assay_mldsa_pkeyutl_verify_calls',
        'assay_cshake128_calls_total', 'assay_keccak_f_calls',
        'assay_proof_root_calls', 'assay_mtl_verify_calls',
        'assay_mtl_preverify_calls', 'assay_parse_signature_calls',
        'assay_parse_signed_ladder_calls', 'assay_ladder_cache_hits',
        'assay_ladder_cache_misses', 'assay_ladder_cache_entries_retained',
        'assay_condensed_candidate_ladders_examined',
        'assay_parse_signature_full_calls',
        'assay_parse_signature_condensed_calls',
        'zonedup_zonedup_parse_zone_calls',
    )
    md.append('| Count | Variant | ' + ' | '.join(m for m in counter_metrics) + ' | Counters across runs |')
    md.append('|---:|---|' + '---:|' * len(counter_metrics) + '---|')
    for count in (256, 512):
        for variant in variants:
            cstats = combined_derived[str(count)][variant]
            vals = []
            for m in counter_metrics:
                st = cstats.get(m)
                vals.append(f"{st['median']:.0f}" if st else 'n/a')
            agree = cross_run[f'{count}/{variant}']['counters_agree_across_all_runs']
            md.append(f"| {count} | {variant} | " + ' | '.join(vals) + f" | {agree} |")
    md.append('')

    md.append('## Combined statistics coverage')
    md.append('')
    md.append('`summary.json` contains combined median/min/max/mean/stdev/n for every flattened metric '
              'at every count/variant, plus per-run derived stats, per-run medians and spread for '
              'every key metric, invariant evaluations and counter agreement. `combined.json` is the '
              'compact page-facing file with combined stats for the key metrics at every count/variant '
              'and cross-run median spreads. `raw/records.jsonl` holds all 345 tagged raw records; '
              '`raw/sources.json` records source paths and SHA-256 hashes (sources were read-only).')
    md.append('')
    md.append('## Notes')
    md.append('')
    for n in summary['notes']:
        md.append(f'- {n}')
    md.append('')
    with open(os.path.join(OUT, 'summary.md'), 'w') as f:
        f.write('\n'.join(md))

    print(json.dumps({
        'all_ok': all_invariants_ok,
        'records': len(all_records),
        'counters_across_all_ok': counters_across_all_ok,
        'mismatches': len(mismatches),
        'combined_256': {
            v: {m: combined_derived['256'][v][m]['median']
                for m in ('sign_wall_seconds', 'verify_wall_seconds',
                          'zonemd_wall_seconds', 'verify_peak_rss_kib')}
            for v in variants},
        'combined_512': {
            v: {m: combined_derived['512'][v][m]['median']
                for m in ('sign_wall_seconds', 'verify_wall_seconds',
                          'zonemd_wall_seconds', 'verify_peak_rss_kib')}
            for v in variants},
    }, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
