#!/usr/bin/env python3
"""Build summary.json and summary.md from instrumented sweep raw records."""
import json
import os
import statistics
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(SCRIPT_DIR)
RAW = os.path.join(OUT, 'raw')

BASIC_FIELDS = (
    'sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
    'verify_peak_rss_kib', 'signed_zone_bytes', 'unsigned_zone_bytes',
    'total_rrsig_payload_bytes', 'min_rrsig_bytes', 'max_rrsig_bytes',
    'rrsig_count', 'full_rrsig_count', 'condensed_rrsig_count',
    'unique_signed_ladders', 'ml_dsa_sign_ops_model', 'verify_ml_dsa_ops_model',
)

PROCS = ('Mint', 'Assay', 'ZonedUp')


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
    out = {
        'n': n,
        'median': statistics.median(vals),
        'min': min(vals),
        'max': max(vals),
        'mean': statistics.mean(vals),
    }
    out['stdev'] = statistics.stdev(vals) if n > 1 else 0.0
    return out


def cget(rec, proc, name):
    return rec['counters'][proc]['counters'].get(name)


def tget(rec, proc, name):
    return rec['counters'][proc]['timers_seconds'].get(name)


def expected_checks(rec):
    """Return list of (name, expected, actual) for one recorded run."""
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


def median_metric(recs, getter):
    vals = [getter(r) for r in recs]
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else 0.0


def main():
    records = [json.loads(line) for line in open(os.path.join(RAW, 'records.jsonl'))]
    meta = json.load(open(os.path.join(RAW, 'sweep_meta.json')))
    order = json.load(open(os.path.join(RAW, 'order.json')))

    groups = {}
    for r in records:
        groups.setdefault((r['count'], r['variant']), []).append(r)
    counts = sorted({r['count'] for r in records})
    variants = [v for v in ('alg18', 'alg19-full', 'alg19-dedup')
                if any(r['variant'] == v for r in records)]

    # Derived stats per count/variant/metric.
    derived = {}
    for count in counts:
        derived[str(count)] = {}
        for variant in variants:
            recs = groups.get((count, variant), [])
            if not recs:
                continue
            flat = [flatten(r) for r in recs]
            keys = sorted({k for f in flat for k in f})
            mstats = {}
            for k in keys:
                vals = [f.get(k) for f in flat]
                st = stats(vals)
                if st is not None:
                    mstats[k] = st
            derived[str(count)][variant] = mstats

    # Invariant checks, grouped by count/variant/name.
    inv = {}
    mismatches = []
    all_counters_identical = True
    for (count, variant), recs in sorted(groups.items()):
        # Counter dicts must be identical across repeats.
        counter_sets = []
        for r in recs:
            counter_sets.append(tuple(
                (proc, tuple(sorted(r['counters'][proc]['counters'].items())))
                for proc in PROCS))
        identical = len(set(counter_sets)) == 1
        if not identical:
            all_counters_identical = False
        key = f'{count}/{variant}'
        inv[key] = {}
        raw_checks = [expected_checks(r) for r in recs]
        names = []
        for checks in raw_checks:
            for name, _e, _a in checks:
                if name not in names:
                    names.append(name)
        for name in names:
            exp_vals = []
            act_vals = []
            for checks in raw_checks:
                for n, e, a in checks:
                    if n == name:
                        exp_vals.append(e)
                        act_vals.append(a)
            exp_set = sorted(set(exp_vals), key=lambda x: (str(type(x)), x))
            act_set = sorted(set(act_vals), key=lambda x: (str(type(x)), x))
            ok = all(e == a for e, a in zip(exp_vals, act_vals))
            entry = {
                'expected': exp_vals[0] if len(exp_set) == 1 else exp_set,
                'actual': act_vals[0] if len(act_set) == 1 else act_set,
                'ok': ok,
                'runs': len(exp_vals),
            }
            inv[key][name] = entry
            if not ok:
                mismatches.append({'count': count, 'variant': variant,
                                   'check': name, **entry})
        inv[key]['counters_identical_across_repeats'] = {
            'expected': True, 'actual': identical, 'ok': identical, 'runs': len(recs)}

    # Verify all ok/zonemd ok.
    all_runs_ok = all(r['verify_ok'] and r['zonemd_ok'] and r['sign_ok'] for r in records)
    inv_all_ok = (not mismatches) and all_counters_identical and all_runs_ok

    # 256 accounting from medians.
    accounting = {}
    for variant in variants:
        recs = groups.get((256, variant), [])
        if not recs:
            continue
        verify_wall = median_metric(recs, lambda r: r['verify_wall_seconds'])
        parse_zone = median_metric(recs, lambda r: tget(r, 'Assay', 'assay_parse_zone_seconds'))
        canon = median_metric(recs, lambda r: tget(r, 'Assay', 'signed_message_seconds'))
        ladder = median_metric(recs, lambda r: tget(r, 'Assay', 'parse_signed_ladder_seconds'))
        mldsa = median_metric(recs, lambda r: tget(r, 'Assay', 'mldsa_verify_seconds'))
        pkey = median_metric(recs, lambda r: tget(r, 'Assay', 'mldsa_pkey_convert_seconds'))
        pkeyutl = median_metric(recs, lambda r: tget(r, 'Assay', 'mldsa_pkeyutl_verify_seconds'))
        proof = median_metric(recs, lambda r: tget(r, 'Assay', 'proof_root_seconds'))
        cshake = median_metric(recs, lambda r: tget(r, 'Assay', 'cshake128_seconds'))
        mtl_verify = median_metric(recs, lambda r: tget(r, 'Assay', 'mtl_verify_seconds'))
        measured = parse_zone + canon + ladder + mldsa + proof
        other = verify_wall - measured
        accounting[variant] = {
            'based_on_runs': len(recs),
            'verify_wall_seconds_measured_external': verify_wall,
            'zone_parse_seconds_measured': parse_zone,
            'canonicalise_signed_message_seconds_measured': canon,
            'ladder_parse_seconds_measured': ladder,
            'mldsa_verify_seconds_measured': mldsa,
            'mldsa_pkey_convert_seconds_measured_subset': pkey,
            'mldsa_pkeyutl_verify_seconds_measured_subset': pkeyutl,
            'mldsa_verify_file_temp_residual_seconds_residual':
                mldsa - pkey - pkeyutl,
            'proof_root_seconds_measured': proof,
            'cshake128_seconds_measured_subset': cshake,
            'proof_root_arithmetic_residual_seconds_residual': proof - cshake,
            'mtl_verify_seconds_measured_overlapping_reference': mtl_verify,
            'measured_additive_sum_seconds':
                measured,
            'other_process_startup_unmeasured_residual_seconds_residual':
                other,
        }

    summary = {
        'meta': meta,
        'order': order,
        'derived_stats': derived,
        'invariants': {
            'all_ok': inv_all_ok,
            'all_runs_ok': all_runs_ok,
            'all_counters_identical_across_repeats': all_counters_identical,
            'mismatches': mismatches,
            'checks_by_count_variant': inv,
        },
        'accounting_256': accounting,
        'notes': [
            'All counters are instrumented inside the copied toolkit; raw counter JSON is embedded in each raw record.',
            'Timers use time.perf_counter; nested timers overlap and are marked measured subset or residual.',
            'Accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code.',
            'verify_peak_rss_kib is Assay peak RSS from /usr/bin/time -f %M, matching tools/measure-mtl.py.',
        ],
    }
    with open(os.path.join(OUT, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')

    # Markdown summary.
    md = []
    md.append('# Instrumented algorithm 18/19 MTL sweep')
    md.append('')
    md.append(f"Toolkit: alg19-public-clone HEAD commit 2a4c617 (Release 0.3.25), instrumented copies only; "
              f"generated {meta['generated_utc']}; Python {meta['python']}; {meta['openssl']}.")
    md.append('')
    md.append(f"Counts: {', '.join(str(c) for c in counts)}; variants: {', '.join(variants)}. "
              f"Each count/variant ran one unrecorded warm-up then {meta['repeats']} recorded repeats "
              f"({meta['repeats_512']} for 512). Variant order was shuffled per repeat with seeded "
              f"random.Random; order seeds and orders are in `raw/order.json` and every raw record. "
              f"Master seed {meta['master_seed']}. at-time {meta['at_time']}, draft 07 for algorithm 19, "
              f"profile complete, dual ZONEMD SHA-384+SHA-512.")
    md.append('')
    md.append('## Medians per count/variant')
    md.append('')
    md.append('| Count | Variant | Runs | Sign s | Verify s | ZONEMD s | Peak RSS KiB | Zone bytes | RRSIG payload bytes | RRSIGs | Full/Cond | Unique ladders | Sign ops | Verify ops | Verify ok | ZONEMD ok |')
    md.append('|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|')
    for count in counts:
        for variant in variants:
            recs = groups.get((count, variant), [])
            if not recs:
                continue
            m = lambda k: statistics.median([r[k] for r in recs])
            md.append(
                f"| {count} | {variant} | {len(recs)} | {m('sign_wall_seconds'):.4f} | "
                f"{m('verify_wall_seconds'):.4f} | {m('zonemd_wall_seconds'):.4f} | "
                f"{m('verify_peak_rss_kib'):.0f} | {m('signed_zone_bytes'):.0f} | "
                f"{m('total_rrsig_payload_bytes'):.0f} | {m('rrsig_count'):.0f} | "
                f"{m('full_rrsig_count'):.0f}/{m('condensed_rrsig_count'):.0f} | "
                f"{m('unique_signed_ladders'):.0f} | {m('ml_dsa_sign_ops_model'):.0f} | "
                f"{m('verify_ml_dsa_ops_model'):.0f} | "
                f"{all(r['verify_ok'] for r in recs)} | {all(r['zonemd_ok'] for r in recs)} |")
    md.append('')
    md.append('## Invariants at 256 and 512')
    md.append('')
    md.append(f"All invariants across all counts: **{'PASS' if inv_all_ok else 'FAIL'}** "
              f"(mismatches: {len(mismatches)}; counters identical across repeats: {all_counters_identical}; "
              f"all runs ok: {all_runs_ok}).")
    md.append('')
    key_checks = (
        'mldsa_verify_calls_eq_op_model',
        'mldsa_sign_calls_total_eq_op_model',
        'proof_root_calls_eq_rrsig_count',
        'mtl_preverify_calls_eq_rrsig_count',
        'mtl_verify_calls_eq_rrsig_count',
        'cshake128_calls_256_expected_5138',
        'parse_signature_calls_eq_preverify_plus_verify',
        'parse_signed_ladder_calls_eq_2x_rrsig',
        'ladder_cache_lookups_eq_2x_rrsig',
        'ladder_cache_hits_eq_lookups_minus_misses',
        'ladder_cache_misses_eq_unique_ladders',
        'ladder_cache_entries_retained_eq_unique_ladders',
        'condensed_candidate_ladders_examined_eq_condensed',
        'condensed_candidate_ladders_examined_eq_0',
        'parse_signed_ladder_calls_eq_2x_full',
        'ladder_cache_lookups_eq_2x_full',
        'rrsig_full_verifications_eq_rrsig_count',
        'rrsig_condensed_verifications_eq_condensed_rrsig_count',
    )
    md.append('| Count | Variant | Check | Expected | Actual | OK |')
    md.append('|---:|---|---|---:|---:|---|')
    for count in (256, 512):
        for variant in variants:
            key = f'{count}/{variant}'
            if key not in inv:
                continue
            for cname in key_checks:
                if cname not in inv[key]:
                    continue
                e = inv[key][cname]
                md.append(f"| {count} | {variant} | {cname} | {e['expected']} | "
                          f"{e['actual']} | {e['ok']} |")
    md.append('')
    if mismatches:
        md.append('Mismatches:')
        for mm in mismatches:
            md.append(f"- {mm}")
        md.append('')
    md.append('No counter differed from the stated expectations.' if not mismatches
              else 'See mismatches above.')
    md.append('')
    md.append('## 256-RRset accounting (median seconds)')
    md.append('')
    md.append('Exclusive additive categories; all are measured `perf_counter` timers except the residual column.')
    md.append('')
    md.append('| Variant | Verify wall (measured external) | Zone parse (measured) | Canonicalise `signed_message` (measured) | Ladder parse (measured) | ML-DSA verify total (measured) | `proof_root` total (measured) | Measured additive sum | Other residual (process/startup, parse_signature, cache, harness, coverage, output) |')
    md.append('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    for variant in variants:
        a = accounting.get(variant)
        if not a:
            continue
        md.append(
            f"| {variant} | {a['verify_wall_seconds_measured_external']:.4f} | "
            f"{a['zone_parse_seconds_measured']:.4f} | "
            f"{a['canonicalise_signed_message_seconds_measured']:.4f} | "
            f"{a['ladder_parse_seconds_measured']:.4f} | "
            f"{a['mldsa_verify_seconds_measured']:.4f} | "
            f"{a['proof_root_seconds_measured']:.4f} | "
            f"{a['measured_additive_sum_seconds']:.4f} | "
            f"{a['other_process_startup_unmeasured_residual_seconds_residual']:.4f} |")
    md.append('')
    md.append('Nested measured components and residuals (do not add subsets to the exclusive sum above):')
    md.append('')
    md.append('| Variant | ML-DSA verify total (measured) | pkey DER→PEM (measured subset) | pkeyutl verify (measured subset) | ML-DSA file/temp residual | `proof_root` total (measured) | cSHAKE128 (measured subset) | proof arithmetic residual | `mtl_verify` total (measured, overlapping reference) |')
    md.append('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    for variant in variants:
        a = accounting.get(variant)
        if not a:
            continue
        md.append(
            f"| {variant} | {a['mldsa_verify_seconds_measured']:.4f} | "
            f"{a['mldsa_pkey_convert_seconds_measured_subset']:.4f} | "
            f"{a['mldsa_pkeyutl_verify_seconds_measured_subset']:.4f} | "
            f"{a['mldsa_verify_file_temp_residual_seconds_residual']:.4f} | "
            f"{a['proof_root_seconds_measured']:.4f} | "
            f"{a['cshake128_seconds_measured_subset']:.4f} | "
            f"{a['proof_root_arithmetic_residual_seconds_residual']:.4f} | "
            f"{a['mtl_verify_seconds_measured_overlapping_reference']:.4f} |")
    md.append('')
    md.append('`mtl_verify` overlaps ladder parse, proof_root and any in-verify ML-DSA verify; at 256 algorithm 19 ML-DSA verification occurs in the preverify pass, so its time is outside `mtl_verify` and inside ML-DSA verify total.')
    md.append('')
    md.append('## 256/512 measured counter/timer medians')
    md.append('')
    md.append('| Count | Variant | Mint sign calls | OpenSSL sign launches | Mint cSHAKE | Mint cSHAKE s | Assay verify calls | pkey convert | pkeyutl verify | Assay cSHAKE | Assay keccak_f | Assay cSHAKE s | Ladder parse calls | Ladder parse s | Proof calls | Proof s | `mtl_verify` calls | `mtl_verify` s | Ladder hits/misses/retained | Candidates | Parse full/cond | Zone parse s | Canon s |')
    md.append('|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|')
    for count in (256, 512):
        for variant in variants:
            recs = groups.get((count, variant), [])
            if not recs:
                continue
            ci = lambda proc, name: median_metric(recs, lambda r: cget(r, proc, name))
            ti = lambda proc, name: median_metric(recs, lambda r: tget(r, proc, name))
            md.append(
                f"| {count} | {variant} | {ci('Mint','ml_dsa_sign_calls_total'):.0f} | "
                f"{ci('Mint','openssl_sign_subprocess_launches'):.0f} | "
                f"{ci('Mint','cshake128_calls_total'):.0f} | "
                f"{ti('Mint','cshake128_seconds'):.4f} | "
                f"{ci('Assay','mldsa_verify_calls'):.0f} | "
                f"{ci('Assay','mldsa_pkey_convert_calls'):.0f} | "
                f"{ci('Assay','mldsa_pkeyutl_verify_calls'):.0f} | "
                f"{ci('Assay','cshake128_calls_total'):.0f} | "
                f"{ci('Assay','keccak_f_calls'):.0f} | "
                f"{ti('Assay','cshake128_seconds'):.4f} | "
                f"{ci('Assay','parse_signed_ladder_calls'):.0f} | "
                f"{ti('Assay','parse_signed_ladder_seconds'):.4f} | "
                f"{ci('Assay','proof_root_calls'):.0f} | "
                f"{ti('Assay','proof_root_seconds'):.4f} | "
                f"{ci('Assay','mtl_verify_calls'):.0f} | "
                f"{ti('Assay','mtl_verify_seconds'):.4f} | "
                f"{ci('Assay','ladder_cache_hits'):.0f}/{ci('Assay','ladder_cache_misses'):.0f}/{ci('Assay','ladder_cache_entries_retained'):.0f} | "
                f"{ci('Assay','condensed_candidate_ladders_examined'):.0f} | "
                f"{ci('Assay','parse_signature_full_calls'):.0f}/{ci('Assay','parse_signature_condensed_calls'):.0f} | "
                f"{ti('Assay','assay_parse_zone_seconds'):.4f} | "
                f"{ti('Assay','signed_message_seconds'):.4f} |")
    md.append('')
    md.append('## Derived statistics coverage')
    md.append('')
    md.append('`summary.json` contains min/max/mean/stdev/median/n per count/variant for every basic metric, instrumented counter and timer. Key 256/512 wall-time statistics:')
    md.append('')
    md.append('| Count | Variant | Metric | Median | Min | Max | Mean | Stdev |')
    md.append('|---:|---|---|---:|---:|---:|---:|---:|')
    for count in (256, 512):
        for variant in variants:
            ds = derived.get(str(count), {}).get(variant, {})
            for metric in ('sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
                           'verify_peak_rss_kib'):
                st = ds.get(metric)
                if not st:
                    continue
                md.append(f"| {count} | {variant} | {metric} | {st['median']:.4f} | "
                          f"{st['min']:.4f} | {st['max']:.4f} | {st['mean']:.4f} | "
                          f"{st['stdev']:.4f} |")
    md.append('')
    md.append('## Notes')
    md.append('')
    for n in summary['notes']:
        md.append(f'- {n}')
    md.append('')
    with open(os.path.join(OUT, 'summary.md'), 'w') as f:
        f.write('\n'.join(md))


if __name__ == '__main__':
    sys.exit(main())
