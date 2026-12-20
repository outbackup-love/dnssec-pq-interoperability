#!/usr/bin/env python3
"""Build summary.json and summary.md for the cSHAKE128 C-swap diagnostic proof.

Reads raw/cshake_differential.json and raw/records-{256,512}.jsonl.
LOCAL DIAGNOSTIC ONLY; not an upstream toolkit change.
"""
import datetime
import glob
import json
import os
import platform
import statistics
import subprocess
import sys

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(OUT, 'raw')
TOOLKIT = '<workdir>/instrumented/instrumented-toolkit'

METRIC_LABELS = [
    ('verify_wall_seconds', 'Verify wall (external timer)'),
    ('verify_peak_rss_kib', 'Peak RSS (KiB, /usr/bin/time %M)'),
    ('zone_parse_seconds', 'Zone parse (Assay parse_zone)'),
    ('canonicalise_signed_message_seconds', 'Canonicalise signed_message'),
    ('ladder_parse_seconds', 'Ladder parse (parse_signed_ladder)'),
    ('mldsa_verify_seconds', 'ML-DSA verify total'),
    ('mldsa_pkey_convert_seconds', 'ML-DSA pkey DER->PEM subset'),
    ('mldsa_pkeyutl_verify_seconds', 'ML-DSA pkeyutl verify subset'),
    ('proof_root_seconds', 'proof_root total'),
    ('cshake128_seconds', 'cSHAKE128 (inside proof_root)'),
    ('proof_root_arithmetic_residual_seconds', 'proof_root arithmetic residual'),
    ('mldsa_file_temp_residual_seconds', 'ML-DSA file/temp residual'),
    ('mtl_verify_seconds', 'mtl_verify total (overlapping reference)'),
    ('measured_additive_sum_seconds', 'Measured additive sum'),
    ('residual_seconds', 'Other process/startup residual'),
]

COUNTER_LABELS = [
    ('cshake128_calls_total', 'cSHAKE128 calls'),
    ('keccak_f_calls', 'Keccak-f permutations (equivalent count)'),
    ('proof_root_calls', 'proof_root calls'),
    ('mldsa_verify_calls', 'ML-DSA verify calls'),
    ('mtl_preverify_calls', 'mtl_preverify calls'),
    ('mtl_verify_calls', 'mtl_verify calls'),
    ('parse_signature_calls', 'parse_signature calls'),
    ('parse_signed_ladder_calls', 'parse_signed_ladder calls'),
    ('ladder_cache_lookups', 'ladder cache lookups'),
    ('ladder_cache_hits', 'ladder cache hits'),
    ('ladder_cache_misses', 'ladder cache misses'),
    ('signed_message_calls', 'signed_message calls'),
    ('rrsig_full_verifications', 'full RRSIG verifications'),
    ('rrsig_condensed_verifications', 'condensed RRSIG verifications'),
    ('condensed_candidate_ladders_examined', 'condensed candidate ladders examined'),
    ('assay_parse_zone_calls', 'parse_zone calls'),
]

MODE_SPECIFIC_COUNTERS = {
    'cshake128_calls_keccak_pure', 'cshake128_calls_hashlib_fast',
    'cshake128_calls_c', 'keccak_f_c_calls',
}

EXPECTED = {
    '256': {'rrsig_count': 520, 'cshake_calls': 5138,
            'keccak_f_calls': 10294, 'proof_root_calls': 520},
    '512': {'rrsig_count': 1032, 'cshake_calls': 11282,
            'keccak_f_calls': 22582, 'proof_root_calls': 1032},
}


def tget(rec, name):
    return rec.get('timers_seconds', {}).get(name, 0.0)


def cget(rec, name):
    return rec.get('counters', {}).get(name, 0)


def metric_values(rec):
    parse = tget(rec, 'assay_parse_zone_seconds')
    canon = tget(rec, 'signed_message_seconds')
    ladder = tget(rec, 'parse_signed_ladder_seconds')
    mldsa = tget(rec, 'mldsa_verify_seconds')
    pkey = tget(rec, 'mldsa_pkey_convert_seconds')
    pkeyutl = tget(rec, 'mldsa_pkeyutl_verify_seconds')
    proof = tget(rec, 'proof_root_seconds')
    cshake = tget(rec, 'cshake128_seconds')
    mtl = tget(rec, 'mtl_verify_seconds')
    measured = parse + canon + ladder + mldsa + proof
    return {
        'verify_wall_seconds': rec['verify_wall_seconds'],
        'verify_peak_rss_kib': rec['verify_peak_rss_kib'],
        'zone_parse_seconds': parse,
        'canonicalise_signed_message_seconds': canon,
        'ladder_parse_seconds': ladder,
        'mldsa_verify_seconds': mldsa,
        'mldsa_pkey_convert_seconds': pkey,
        'mldsa_pkeyutl_verify_seconds': pkeyutl,
        'proof_root_seconds': proof,
        'cshake128_seconds': cshake,
        'proof_root_arithmetic_residual_seconds': proof - cshake,
        'mldsa_file_temp_residual_seconds': mldsa - pkey - pkeyutl,
        'mtl_verify_seconds': mtl,
        'measured_additive_sum_seconds': measured,
        'residual_seconds': rec['verify_wall_seconds'] - measured,
    }


def stats(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return {'n': 0, 'median': None, 'min': None, 'max': None,
                'stdev': None, 'mean': None}
    return {
        'n': len(vals),
        'median': statistics.median(vals),
        'min': min(vals),
        'max': max(vals),
        'stdev': statistics.stdev(vals) if len(vals) > 1 else None,
        'mean': statistics.fmean(vals),
    }


def load_records():
    all_records = []
    for path in sorted(glob.glob(os.path.join(RAW, 'records-*.jsonl'))):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    all_records.append(json.loads(line))
    return all_records


def main():
    with open(os.path.join(RAW, 'cshake_differential.json')) as f:
        diff = json.load(f)
    records = load_records()

    suites = {}
    all_suite_invariants_ok = True
    for suite in ('256', '512'):
        suite_recs = [r for r in records if r.get('suite') == suite]
        if not suite_recs:
            continue
        rec_all = [r for r in suite_recs if r.get('phase') == 'recorded']
        suite_variants = sorted({r['variant'] for r in rec_all})
        complete = bool(rec_all) and all(
            sum(1 for r in rec_all if r['variant'] == v and r['mode'] == m) >= 5
            for v in suite_variants for m in ('python', 'c'))
        if not complete:
            continue
        expected = EXPECTED[suite]
        variants = sorted({r['variant'] for r in suite_recs})
        suite_out = {
            'expected': expected,
            'variants': {},
            'invariants': {},
        }
        suite_inv_ok = True
        for variant in variants:
            vrecs = [r for r in suite_recs if r['variant'] == variant]
            rec = [r for r in vrecs if r['phase'] == 'recorded']
            warm = [r for r in vrecs if r['phase'] == 'warmup']
            modes_out = {}
            mode_metrics = {}
            mode_counters = {}
            for mode in ('python', 'c'):
                mrecs = [r for r in rec if r['mode'] == mode]
                if not mrecs:
                    continue
                metrics = {}
                vals_by_name = {}
                for name, _ in METRIC_LABELS:
                    vals = [metric_values(r)[name] for r in mrecs]
                    vals_by_name[name] = vals
                    metrics[name] = stats(vals)
                counters = {}
                for name, _ in COUNTER_LABELS:
                    counters[name] = stats([cget(r, name) for r in mrecs])
                modes_out[mode] = {
                    'recorded_runs': len(mrecs),
                    'warmup_runs': len([r for r in warm if r['mode'] == mode]),
                    'metrics': metrics,
                    'counters': counters,
                    'raw_counter_keys': sorted(mrecs[0].get('counters', {}).keys()),
                    'mode_specific_counters': {
                        k: v for k, v in mrecs[0].get('counters', {}).items()
                        if k in MODE_SPECIFIC_COUNTERS},
                    'verify_ok_all': all(r['verify_ok'] for r in mrecs),
                    'returncode_zero_all': all(r['returncode'] == 0 for r in mrecs),
                    'assay_results_identical': len({
                        json.dumps(r['assay_result'], sort_keys=True) for r in mrecs}) == 1,
                    'counters_identical_across_repeats': len({
                        json.dumps(r['counters'], sort_keys=True) for r in mrecs}) == 1,
                    'recorded_order_sequence': [
                        {'repeat': r['repeat'], 'order': r['order'],
                         'position_in_order': r['position_in_order']}
                        for r in sorted(mrecs, key=lambda x: (x['repeat'], x['position_in_order']))
                    ],
                }
                mode_metrics[mode] = metrics
                mode_counters[mode] = mrecs

            # Differences and common-counter equality between modes.
            diffs = {}
            if 'python' in modes_out and 'c' in modes_out:
                for name, _ in METRIC_LABELS:
                    py_med = modes_out['python']['metrics'][name]['median']
                    c_med = modes_out['c']['metrics'][name]['median']
                    entry = {'c_minus_python_median': c_med - py_med}
                    if py_med:
                        entry['ratio_c_over_python_median'] = c_med / py_med
                    diffs[name] = entry
                py_counts = {
                    k: v for k, v in mode_counters['python'][0]['counters'].items()
                    if k not in MODE_SPECIFIC_COUNTERS}
                c_counts = {
                    k: v for k, v in mode_counters['c'][0]['counters'].items()
                    if k not in MODE_SPECIFIC_COUNTERS}
                common_equal = py_counts == c_counts
                assay_equal = (modes_out['python']['assay_results_identical'] and
                               modes_out['c']['assay_results_identical'] and
                               json.dumps(mode_counters['python'][0]['assay_result'],
                                          sort_keys=True) ==
                               json.dumps(mode_counters['c'][0]['assay_result'],
                                          sort_keys=True))
            else:
                common_equal = False
                assay_equal = False
            modes_out['difference_c_minus_python'] = diffs

            inv = {}
            inv['verify_ok_true_all_runs'] = all(
                r['verify_ok'] for r in vrecs if r['phase'] == 'recorded')
            inv['returncode_zero_all_runs'] = all(
                r['returncode'] == 0 for r in vrecs if r['phase'] == 'recorded')
            inv['assay_json_identical_python_vs_c'] = assay_equal
            inv['common_counters_identical_python_vs_c'] = common_equal
            inv['cshake128_calls_total_eq_expected'] = all(
                cget(r, 'cshake128_calls_total') == expected['cshake_calls']
                for r in rec)
            inv['keccak_f_calls_eq_expected'] = all(
                cget(r, 'keccak_f_calls') == expected['keccak_f_calls']
                for r in rec)
            inv['proof_root_calls_eq_expected'] = all(
                cget(r, 'proof_root_calls') == expected['proof_root_calls']
                for r in rec)
            inv['counters_identical_across_repeats_per_mode'] = all(
                modes_out[m]['counters_identical_across_repeats']
                for m in ('python', 'c') if m in modes_out)
            py_seq = modes_out.get('python', {}).get('recorded_order_sequence', [])
            c_seq = modes_out.get('c', {}).get('recorded_order_sequence', [])
            py_orders = {r['repeat']: r['order'] for r in py_seq}
            c_orders = {r['repeat']: r['order'] for r in c_seq}
            expected_orders = {n: (['python', 'c'] if n % 2 == 1 else ['c', 'python'])
                               for n in range(1, 6)}
            inv['alternating_mode_order_recorded'] = (
                len(py_seq) == 5 and len(c_seq) == 5 and
                py_orders == c_orders and py_orders == expected_orders)
            inv_ok = all(inv.values())
            suite_inv_ok = suite_inv_ok and inv_ok
            suite_out['variants'][variant] = {
                'modes': modes_out,
                'invariants': inv,
                'invariants_ok': inv_ok,
                'zone_path': rec[0]['zone_path'] if rec else None,
                'recorded_runs': len(rec),
                'warmup_runs': len(warm),
                'expected': expected,
            }
        suite_out['invariants'] = {
            'all_ok': suite_inv_ok,
            'checks': {v: d['invariants'] for v, d in suite_out['variants'].items()},
        }
        all_suite_invariants_ok = all_suite_invariants_ok and suite_inv_ok
        suites[suite] = suite_out

    meta = {
        'generated_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'platform': platform.platform(),
        'python': sys.version.split()[0],
        'gcc': subprocess.run(['gcc', '--version'], capture_output=True, text=True).stdout.splitlines()[0],
        'openssl': subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip(),
        'toolkit_version': '0.3.25 (alg19-public-clone HEAD 2a4c617; instrumented copy)',
        'base_instrumented_toolkit_readonly': TOOLKIT,
        'diagnostic_toolkit_copy': os.path.join(OUT, 'toolkit'),
        'c_source': os.path.join(OUT, 'csrc', 'mtlcshake.c'),
        'shared_library': os.path.join(OUT, 'toolkit', 'libmtlcshake.so'),
        'compile_command': 'gcc -O2 -shared -fPIC -Wall -Wextra -o toolkit/libmtlcshake.so csrc/mtlcshake.c',
        'assay_command': 'python3 toolkit/Assay <zone> --profile complete --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07',
        'modes': {
            'python': 'MTL_CSHAKE_C unset (pure-Python mldsa44.cshake128 path unchanged)',
            'c': 'MTL_CSHAKE_C=1 (mldsa44.cshake128 dispatches to libmtlcshake.so via ctypes)',
        },
        'warmup': 'One warm-up run per mode/variant stored as phase=warmup in records files and excluded from statistics',
        'recorded_repeats': 5,
        'alternation': 'mode order alternates per repeat (odd repeat: python then c; even repeat: c then python); variant order flips on even repeats',
        'timers': 'Assay mtl_counters time.perf_counter timers; verify wall external perf_counter; peak RSS /usr/bin/time -f %M',
    }

    labels = [
        'LOCAL DIAGNOSTIC ONLY.',
        'Not an upstream toolkit change (base instrumented toolkit treated read-only; diagnostic copy only under cshake-proof/toolkit).',
        'C helper is not shippable production code unless merged and reviewed.',
        'Proof scope: identical hashes and successful verification with only the cSHAKE128 primitive moved to C change the verification time as measured below.',
    ]

    findings = []
    findings.append(
        f"Differential: {diff['total_primitive_cases']} primitive cases across "
        f"{len(diff['categories'])} categories, {diff['total_mismatches']} mismatches; "
        f"{len(diff['zones'])} signed zones, {diff['total_cshake_calls_compared']} real-RRSIG cSHAKE128 calls compared, "
        f"{sum(z['mismatches'] for z in diff['zones'].values())} proof-root mismatches.")
    findings.append(
        'Zone proof-root differential: ' + '; '.join(
            f"{z}: {d['proof_roots_compared']} roots / {d['total_cshake_calls']} cSHAKE calls / "
            f"{d['mismatches']} mismatches"
            for z, d in diff['zones'].items()) + '.')
    for suite in ('256', '512'):
        if suite not in suites:
            continue
        s = suites[suite]
        for variant, vd in s['variants'].items():
            py = vd['modes'].get('python', {}).get('metrics', {}).get('verify_wall_seconds')
            cc = vd['modes'].get('c', {}).get('metrics', {}).get('verify_wall_seconds')
            csh_py = vd['modes'].get('python', {}).get('metrics', {}).get('cshake128_seconds')
            csh_c = vd['modes'].get('c', {}).get('metrics', {}).get('cshake128_seconds')
            if py and cc:
                findings.append(
                    f"Timing {variant}: Python cSHAKE median verify wall {py['median']:.4f}s, "
                    f"C cSHAKE median verify wall {cc['median']:.4f}s, difference (C - Python) "
                    f"{cc['median'] - py['median']:+.4f}s; cSHAKE128 timer median "
                    f"{csh_py['median']:.4f}s (Python) and {csh_c['median']:.4f}s (C).")
    findings.append(
        f"Invariants: {'PASS' if all_suite_invariants_ok else 'FAIL'} for all suites; "
        "recorded runs verify_ok true, expected call counts preserved per suite, "
        "common counters and Assay JSON identical between modes.")

    summary = {
        'title': 'cSHAKE128 pure-Python and compiled-C diagnostic proof for algorithm 19 verification cost',
        'labels': labels,
        'meta': meta,
        'findings': findings,
        'differential': diff,
        'timing': suites,
        'invariants_ok': all_suite_invariants_ok,
    }
    with open(os.path.join(OUT, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')

    def fmt_metric(st, is_int=False, is_rss=False):
        if st['median'] is None:
            return 'n/a'
        if is_rss:
            return f"{st['median']:.0f} / {st['min']:.0f} / {st['max']:.0f} / {st['stdev']:.1f}" if st['stdev'] is not None else f"{st['median']:.0f}"
        fmt = '{:.0f}' if is_int else '{:.4f}'
        if st['stdev'] is None:
            return fmt.format(st['median'])
        return (fmt.format(st['median']) + ' / ' + fmt.format(st['min']) + ' / ' +
                fmt.format(st['max']) + ' / ' + fmt.format(st['stdev']))

    md = []
    md.append('# cSHAKE128 pure-Python and compiled-C diagnostic proof (algorithm 19)')
    md.append('')
    md.append('> **LOCAL DIAGNOSTIC ONLY.** Not an upstream toolkit change. '
              'C helper is not shippable production code unless merged. '
              'Scope: identical hashes and successful verification with only the '
              'cSHAKE128 primitive moved to C change the verification time as measured below.')
    md.append('')
    md.append(f"Generated {meta['generated_utc']}; Python {meta['python']}; OpenSSL {meta['openssl']}; {meta['gcc']}; platform {meta['platform']}.")
    md.append('')
    md.append('## Scope and method')
    md.append('')
    md.append(f"- Base read-only instrumented toolkit: `{meta['base_instrumented_toolkit_readonly']}`")
    md.append(f"- Diagnostic toolkit copy: `{meta['diagnostic_toolkit_copy']}`")
    md.append(f"- C source: `{meta['c_source']}`; shared library: `{meta['shared_library']}`")
    md.append(f"- Compile: `{meta['compile_command']}`")
    md.append(f"- Assay command: `{meta['assay_command']}`")
    md.append("- Mode `python`: `MTL_CSHAKE_C` unset; `mldsa44.cshake128` unchanged pure-Python/hashlib path.")
    md.append("- Mode `c`: `MTL_CSHAKE_C=1`; `mldsa44.cshake128` calls `libmtlcshake.so` through ctypes and adds the C Keccak-f permutation count into the instrumented `keccak_f_calls` counter.")
    md.append("- One warm-up per mode/variant, then 5 recorded repeats; mode order alternates per repeat (odd repeat Python then C, even repeat C then Python); variant order flips on even repeats.")
    md.append("- Timers are Assay `mtl_counters` `time.perf_counter` timers; verify wall is an external `time.perf_counter` around the subprocess; peak RSS is `/usr/bin/time -f %M`. Nested timers are labelled subsets or residuals. Accounting residual = verify wall - (zone parse + canonicalise + ladder parse + ML-DSA verify + proof_root total).")
    md.append('')
    md.append('## Differential proof (identical outputs)')
    md.append('')
    md.append(f"Primitive differential: **{diff['total_primitive_cases']} cases, {diff['total_mismatches']} mismatches**; real-RRSIG proof roots: **{sum(z['proof_roots_compared'] for z in diff['zones'].values())} roots / {diff['total_cshake_calls_compared']} cSHAKE128 calls, {sum(z['mismatches'] for z in diff['zones'].values())} mismatches**.")
    md.append('')
    md.append('| Category | Cases | Mismatches |')
    md.append('|---|---:|---:|')
    for cat, d in sorted(diff['categories'].items()):
        md.append(f"| {cat} | {d['cases']} | {d['mismatches']} |")
    md.append('')
    md.append('| Signed zone | Alg19 RRSIGs | Proof roots | Leaf hash calls | Internal hash calls | Total cSHAKE calls | Mismatches |')
    md.append('|---|---:|---:|---:|---:|---:|---:|')
    for zname, d in diff['zones'].items():
        md.append(f"| {zname} | {d['alg19_rrsigs']} | {d['proof_roots_compared']} | {d['leaf_hash_calls']} | {d['internal_hash_calls']} | {d['total_cshake_calls']} | {d['mismatches']} |")
    md.append('')
    md.append('## Timed Assay results (medians, seconds; format median / min / max / stdev)')
    md.append('')
    for suite in ('256', '512'):
        if suite not in suites:
            continue
        s = suites[suite]
        md.append(f"### Suite {suite}")
        md.append('')
        md.append('| Variant | Mode | Verify wall s | Peak RSS KiB | Zone parse s | Canonicalise s | Ladder parse s | ML-DSA s | proof_root s | cSHAKE s | proof residual s | ML-DSA temp residual s | Additive sum s | Other residual s |')
        md.append('|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
        for variant, vd in sorted(s['variants'].items()):
            for mode in ('python', 'c'):
                if mode not in vd['modes']:
                    continue
                m = vd['modes'][mode]['metrics']
                def f(name, is_int=False, is_rss=False):
                    return fmt_metric(m[name], is_int=is_int, is_rss=is_rss)
                md.append(
                    f"| {variant} | {mode} | {f('verify_wall_seconds')} | "
                    f"{f('verify_peak_rss_kib', is_rss=True)} | "
                    f"{f('zone_parse_seconds')} | {f('canonicalise_signed_message_seconds')} | "
                    f"{f('ladder_parse_seconds')} | {f('mldsa_verify_seconds')} | "
                    f"{f('proof_root_seconds')} | {f('cshake128_seconds')} | "
                    f"{f('proof_root_arithmetic_residual_seconds')} | "
                    f"{f('mldsa_file_temp_residual_seconds')} | "
                    f"{f('measured_additive_sum_seconds')} | {f('residual_seconds')} |")
        md.append('')
        md.append('Mode difference (C median minus Python median):')
        md.append('')
        md.append('| Variant | Verify wall diff s | Verify wall ratio (C/Python) | cSHAKE diff s | cSHAKE ratio (C/Python) | proof_root diff s |')
        md.append('|---|---:|---:|---:|---:|---:|')
        for variant, vd in sorted(s['variants'].items()):
            d = vd['modes'].get('difference_c_minus_python', {})
            if not d:
                continue
            def g(name, key='c_minus_python_median'):
                v = d.get(name, {}).get(key)
                return 'n/a' if v is None else f"{v:+.4f}" if key.endswith('median') and not name.endswith('ratio') else f"{v:.4f}"
            wall_ratio = d.get('verify_wall_seconds', {}).get('ratio_c_over_python_median')
            csh_ratio = d.get('cshake128_seconds', {}).get('ratio_c_over_python_median')
            md.append(
                f"| {variant} | {d['verify_wall_seconds']['c_minus_python_median']:+.4f} | "
                f"{wall_ratio:.4f} | "
                f"{d['cshake128_seconds']['c_minus_python_median']:+.4f} | "
                f"{csh_ratio:.4f} | "
                f"{d['proof_root_seconds']['c_minus_python_median']:+.4f} |")
        md.append('')
        md.append('Counters (identical across recorded repeats in each mode):')
        md.append('')
        md.append('| Variant | Mode | cSHAKE calls | Keccak-f equivalent | proof_root calls | ML-DSA verify calls | ladder cache hits/misses |')
        md.append('|---|---|---:|---:|---:|---:|---:|')
        for variant, vd in sorted(s['variants'].items()):
            for mode in ('python', 'c'):
                if mode not in vd['modes']:
                    continue
                c = vd['modes'][mode]['counters']
                md.append(
                    f"| {variant} | {mode} | {c['cshake128_calls_total']['median']:.0f} | "
                    f"{c['keccak_f_calls']['median']:.0f} | {c['proof_root_calls']['median']:.0f} | "
                    f"{c['mldsa_verify_calls']['median']:.0f} | "
                    f"{c['ladder_cache_hits']['median']:.0f}/{c['ladder_cache_misses']['median']:.0f} |")
        md.append('')
        md.append(f"Suite {suite} invariants: **{'PASS' if s['invariants']['all_ok'] else 'FAIL'}**")
        md.append('')
        md.append('| Variant | Check | Actual | OK |')
        md.append('|---|---|---|---|')
        for variant, vd in sorted(s['variants'].items()):
            for k, ok in vd['invariants'].items():
                actual = ok if isinstance(ok, bool) else 'see raw records'
                md.append(f"| {variant} | {k} | {actual} | {ok} |")
        md.append('')
    md.append('## Findings')
    md.append('')
    for f in findings:
        md.append(f'- {f}')
    md.append('')
    md.append('## Files')
    md.append('')
    md.append('- `csrc/mtlcshake.c` - SP 800-185 cSHAKE128 / Keccak-f[1600] C helper with counters.')
    md.append('- `toolkit/libmtlcshake.so` - compiled shared library; `toolkit/` - diagnostic toolkit copy with patched `mldsa44.py`; other toolkit files copied unchanged.')
    md.append('- `patch-mldsa44-cshake-c.diff` - diff of `mldsa44.py` against the read-only instrumented toolkit.')
    md.append('- `scripts/diff_cshake.py` - differential primitive and real-RRSIG proof-root test.')
    md.append('- `scripts/timing_proof.py` - timed Assay runs, warmups, alternating repeats, counters/RSS capture.')
    md.append('- `scripts/build_summary.py` - summary and invariant builder.')
    md.append('- `raw/cshake_differential.json` - primitive and zone differential results.')
    md.append('- `raw/records-256.jsonl`, `raw/records-512.jsonl` - every warm-up and recorded run with counters/timers/paths.')
    md.append('- `raw/timing-counters/`, `raw/timing-rss/`, `logs/timing/` - raw per-run counter JSON, RSS files, stdout/stderr.')
    md.append('- `summary.json`, `summary.md` - this summary.')
    md.append('')
    md.append('Notes: Timers overlap; `proof_root` contains `cSHAKE128`; `mtl_verify` is an overlapping reference. The accounting residual includes process startup/import, parse_signature, cache checks, preverify wrapper, Assay coverage/output work and other unmeasured code. `cshake128_calls_keccak_pure` exists only in Python mode; `cshake128_calls_c` and `keccak_f_c_calls` exist only in C mode; the common counters (including `cshake128_calls_total`, `keccak_f_calls`, `proof_root_calls`) match between modes.')
    md.append('')
    with open(os.path.join(OUT, 'summary.md'), 'w') as f:
        f.write('\n'.join(md) + '\n')
    print(f"wrote {os.path.join(OUT, 'summary.json')} and {os.path.join(OUT, 'summary.md')}; invariants_ok={all_suite_invariants_ok}")
    return 0 if all_suite_invariants_ok else 1


if __name__ == '__main__':
    sys.exit(main())
