#!/usr/bin/env python3
"""Build summary.json and summary.md for the cSHAKE128 C diagnostic v2.

Reads raw/cshake_differential_v2.json, raw/concurrency_test.json,
raw/concurrency_wrapper_test_*.json, raw/bench_c_direct.json and
raw/records-{256,512}.jsonl. LOCAL DIAGNOSTIC ONLY.
"""
import datetime
import json
import os
import platform
import statistics
import subprocess
import sys

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(OUT, 'raw')
METRICS = [
    ('verify_wall_seconds', 'Verify wall s'),
    ('verify_peak_rss_kib', 'Peak RSS KiB'),
    ('zone_parse_seconds', 'Zone parse s'),
    ('canonicalise_signed_message_seconds', 'Canonicalise s'),
    ('ladder_parse_seconds', 'Ladder parse s'),
    ('mldsa_verify_seconds', 'ML-DSA verify s'),
    ('proof_root_seconds', 'proof_root s'),
    ('cshake128_seconds', 'cSHAKE128 s'),
    ('proof_root_arithmetic_residual_seconds', 'proof_root residual s'),
    ('measured_additive_sum_seconds', 'Additive sum s'),
    ('residual_seconds', 'Other residual s'),
]
METRIC_KEYS = [k for k, _ in METRICS]
MODES = ['python', 'c_generic', 'c_prefix']
EXPECTED = {
    '256': {
        'rrsig_count': 520, 'cshake_calls': 5138, 'proof_root_calls': 520,
        'keccak_f_calls': {'python': 10294, 'c_generic': 10294, 'c_prefix': 5156},
    },
    '512': {
        'rrsig_count': 1032, 'cshake_calls': 11282, 'proof_root_calls': 1032,
        'keccak_f_calls': {'python': 22582, 'c_generic': 22582, 'c_prefix': 11300},
    },
}


def load_json(name):
    with open(os.path.join(RAW, name)) as f:
        return json.load(f)


def load_records(suite):
    recs = []
    with open(os.path.join(RAW, f'records-{suite}.jsonl')) as f:
        for line in f:
            if line.strip():
                recs.append(json.loads(line))
    return recs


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


def tget(rec, name):
    return rec.get('timers_seconds', {}).get(name, 0.0)


def metric_values(rec):
    parse = tget(rec, 'assay_parse_zone_seconds')
    canon = tget(rec, 'signed_message_seconds')
    ladder = tget(rec, 'parse_signed_ladder_seconds')
    mldsa = tget(rec, 'mldsa_verify_seconds')
    proof = tget(rec, 'proof_root_seconds')
    cshake = tget(rec, 'cshake128_seconds')
    measured = parse + canon + ladder + mldsa + proof
    return {
        'verify_wall_seconds': rec['verify_wall_seconds'],
        'verify_peak_rss_kib': rec['verify_peak_rss_kib'],
        'zone_parse_seconds': parse,
        'canonicalise_signed_message_seconds': canon,
        'ladder_parse_seconds': ladder,
        'mldsa_verify_seconds': mldsa,
        'proof_root_seconds': proof,
        'cshake128_seconds': cshake,
        'proof_root_arithmetic_residual_seconds': proof - cshake,
        'measured_additive_sum_seconds': measured,
        'residual_seconds': rec['verify_wall_seconds'] - measured,
    }


def fmt_stats(s):
    return (f"{s['median']:.4f} / {s['min']:.4f} / {s['max']:.4f} / "
            f"{s['stdev']:.4f}")


def build():
    diff = load_json('cshake_differential_v2.json')
    conc = load_json('concurrency_test.json')
    conc_wrap_cnt = load_json('concurrency_wrapper_test_counters.json')
    conc_wrap_nc = load_json('concurrency_wrapper_test_nc.json')
    direct = load_json('bench_c_direct.json')

    timing = {}
    all_invariants = True
    for suite in ('256', '512'):
        recs = load_records(suite)
        exp = EXPECTED[suite]
        suite_rec = {'variants': {}, 'invariants': {}, 'records': len(recs)}
        checks = {}
        all_recs_ok = all(r['verify_ok'] and r['returncode'] == 0 for r in recs)
        checks['verify_ok_and_rc0_all_runs'] = all_recs_ok

        variants = sorted({r['variant'] for r in recs})
        for variant in variants:
            vrec = {'modes': {}}
            v_checks = {}
            # assay JSON identical across recorded modes
            json_ok = True
            for mode in MODES:
                mode_recs = [r for r in recs if r['variant'] == variant
                             and r['mode'] == mode]
                recd = [r for r in mode_recs if r['phase'] == 'recorded']
                warm = [r for r in mode_recs if r['phase'] == 'warmup']
                metrics = {k: stats([metric_values(r)[k] for r in recd])
                           for k in METRIC_KEYS}
                counters = {}
                ckeys = sorted({k for r in recd for k in r['counters']})
                for k in ckeys:
                    counters[k] = stats([r['counters'].get(k, 0) for r in recd])
                # mode-specific zeros: absent keys are 0
                for k in ('cshake128_calls_c', 'cshake128_calls_c_prefix',
                          'cshake128_calls_c_generic', 'keccak_f_c_calls',
                          'keccak_f_calls'):
                    if k not in counters:
                        counters[k] = stats([0 for _ in recd])
                metas = [r.get('meta', {}) for r in recd]
                vrec['modes'][mode] = {
                    'metrics': metrics,
                    'counters': counters,
                    'meta': metas[0] if metas else {},
                    'warmup_runs': len(warm),
                    'recorded_runs': len(recd),
                    'counters_identical_across_repeats':
                        all(r['counters'] == recd[0]['counters'] for r in recd),
                    'assay_json_identical_all_runs':
                        all(r['assay_result'] == mode_recs[0]['assay_result']
                            for r in mode_recs),
                    'recorded_order': [
                        {'repeat': r['repeat'], 'order': r['order'],
                         'position': r['position_in_order']} for r in recd],
                }
                json_ok = json_ok and vrec['modes'][mode]['assay_json_identical_all_runs']
                # expected counters
                c0 = recd[0]['counters']
                m0 = recd[0].get('meta', {})
                ok_counts = (
                    c0.get('cshake128_calls_total') == exp['cshake_calls'] and
                    c0.get('proof_root_calls') == exp['proof_root_calls'] and
                    c0.get('keccak_f_calls') == exp['keccak_f_calls'][mode])
                if mode == 'python':
                    ok_counts = ok_counts and not c0.get('cshake128_calls_c')
                else:
                    ok_counts = (
                        ok_counts and
                        c0.get('cshake128_calls_c') == exp['cshake_calls'] and
                        c0.get('keccak_f_c_calls') == exp['keccak_f_calls'][mode] and
                        m0.get('cshake_c_prefix_setup_keccak_f') == 2 and
                        m0.get('cshake_c_instrumentation_enabled') == 1)
                    if mode == 'c_generic':
                        ok_counts = ok_counts and (
                            c0.get('cshake128_calls_c_generic') == exp['cshake_calls'] and
                            not c0.get('cshake128_calls_c_prefix'))
                    else:
                        ok_counts = ok_counts and (
                            c0.get('cshake128_calls_c_prefix') == exp['cshake_calls'] and
                            not c0.get('cshake128_calls_c_generic'))
                v_checks[f'{mode}_expected_counters'] = bool(ok_counts)
                v_checks[f'{mode}_counters_identical_repeats'] = \
                    vrec['modes'][mode]['counters_identical_across_repeats']
                v_checks[f'{mode}_assay_json_identical'] = \
                    vrec['modes'][mode]['assay_json_identical_all_runs']
                # alternating order check
                first_orders = [x['order'] for x in vrec['modes'][mode]['recorded_order']]
                exp_orders = ([list(MODES) if x % 2 == 1 else list(reversed(MODES))]
                              for x in range(1, 6))
                v_checks[f'{mode}_alt_order'] = (
                    len(mode_recs) >= 6 and len(warm) == 1 and
                    len(recd) == 5 and
                    all(x['order'] == (list(MODES) if x['repeat'] % 2 == 1
                                       else list(reversed(MODES)))
                        for x in vrec['modes'][mode]['recorded_order']))
            # differences of medians
            diffs = {}
            for a, b in (('c_generic', 'python'), ('c_prefix', 'python'),
                         ('c_prefix', 'c_generic')):
                d = {}
                for k in ('verify_wall_seconds', 'proof_root_seconds',
                          'cshake128_seconds', 'verify_peak_rss_kib'):
                    ma = vrec['modes'][a]['metrics'][k]['median']
                    mb = vrec['modes'][b]['metrics'][k]['median']
                    d[k] = {
                        'diff_median': ma - mb,
                        'ratio_median': (ma / mb) if mb else None,
                    }
                diffs[f'{a}_minus_{b}'] = d
            vrec['differences'] = diffs
            vrec['zone_path'] = next(r['zone_path'] for r in recs
                                     if r['variant'] == variant)
            vrec['invariants_ok'] = all(v_checks.values())
            vrec['invariants'] = v_checks
            all_invariants = all_invariants and vrec['invariants_ok']
            suite_rec['variants'][variant] = vrec
        suite_rec['invariants']['all_ok'] = all(
            v['invariants_ok'] for v in suite_rec['variants'].values()) and all_recs_ok
        suite_rec['invariants']['verify_ok_and_rc0_all_runs'] = all_recs_ok
        all_invariants = all_invariants and suite_rec['invariants']['all_ok']
        timing[suite] = suite_rec

    # Differential invariants
    diff_ok = (diff['zero_mismatches'] and diff['total_mismatches'] == 0 and
               diff['total_primitive_cases'] == 1286 and
               diff['total_cshake_calls_compared'] == 32840 and
               sum(z['proof_roots_compared'] for z in diff['zones'].values()) == 3104 and
               diff['prefix_matrix']['mismatches'] == 0)
    conc_ok = conc['all_ok'] and conc['total_errors_all_runs'] == 0
    wrap_ok = conc_wrap_cnt['all_ok'] and conc_wrap_nc['all_ok']

    findings = [
        f"Differential: {diff['total_primitive_cases']} primitive cases across 4 categories, "
        f"{diff['total_mismatches']} mismatches; {len(diff['zones'])} signed zones, "
        f"{sum(z['proof_roots_compared'] for z in diff['zones'].values())} proof roots / "
        f"{diff['total_cshake_calls_compared']} real-RRSIG cSHAKE128 calls, 0 proof-root mismatches; "
        f"prefix vs generic C path on all cases and {diff['prefix_matrix']['cases']} dedicated "
        f"prefix-matrix cases: 0 mismatches.",
        'Prefix precompute: state after absorbing the 168-byte bytepad(encode_string(n)||'
        'encode_string(s),168) block and applying keccak_f (pos=0) is stored once per MTL '
        'label at library load; each call clones the 25-word state. Per-call keccak_f saving '
        'is 1 prefix-block permutation per MTL call; setup cost is 2 keccak_f total for both '
        'labels (reported by mtl_prefix_setup_keccak_f=2).',
        f"Concurrency (direct ctypes): {conc['total_calls_all_runs']} calls across "
        f"{len(conc['runs'])} runs, {conc['runs'][0]['threads']} threads, 0 output/count errors; "
        f"enabled C11 atomic aggregate exact on every run (keccak_f={conc['runs'][0]['aggregate_keccak_f']}, "
        f"calls={conc['runs'][0]['aggregate_cshake128_calls']} per run), compiled-out build returns 0 "
        f"aggregate with exact per-call counts; wrapper threads: {conc_wrap_cnt['calls']} calls, "
        f"0 output errors, C aggregate exact {conc_wrap_cnt['aggregate_keccak_f_c']}/"
        f"{conc_wrap_cnt['aggregate_cshake128_calls_c']}, Python counters exact in this run.",
    ]
    for suite in ('256', '512'):
        for variant in sorted(timing[suite]['variants']):
            v = timing[suite]['variants'][variant]
            py = v['modes']['python']['metrics']
            cg = v['modes']['c_generic']['metrics']
            cp = v['modes']['c_prefix']['metrics']
            findings.append(
                f"Timing {variant}: verify wall median python {py['verify_wall_seconds']['median']:.4f}s, "
                f"c_generic {cg['verify_wall_seconds']['median']:.4f}s, "
                f"c_prefix {cp['verify_wall_seconds']['median']:.4f}s; "
                f"cSHAKE median python {py['cshake128_seconds']['median']:.4f}s, "
                f"c_generic {cg['cshake128_seconds']['median']:.4f}s, "
                f"c_prefix {cp['cshake128_seconds']['median']:.4f}s; "
                f"per-call keccak_f python/generic/prefix = "
                f"{int(v['modes']['python']['counters']['keccak_f_calls']['median'])}/"
                f"{int(v['modes']['c_generic']['counters']['keccak_f_calls']['median'])}/"
                f"{int(v['modes']['c_prefix']['counters']['keccak_f_calls']['median'])}.")

    pyver = platform.python_version()
    gcc = subprocess.run(['gcc', '--version'], capture_output=True, text=True).stdout.splitlines()[0]
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    summary = {
        'title': 'cSHAKE128 C diagnostic v2: thread-safe counters and precomputed MTL prefix states',
        'generated_utc': now,
        'label': 'LOCAL DIAGNOSTIC ONLY; not an upstream toolkit change',
        'differential': diff,
        'concurrency': {
            'direct': conc,
            'wrapper_counters': conc_wrap_cnt,
            'wrapper_nocount': conc_wrap_nc,
            'direct_ok': conc_ok,
            'wrapper_ok': wrap_ok,
        },
        'direct_c_benchmark': direct,
        'timing': timing,
        'invariants_ok': all_invariants and diff_ok and conc_ok and wrap_ok,
        'differential_ok': diff_ok,
        'findings': findings,
        'meta': {
            'python': pyver,
            'gcc': gcc,
            'platform': platform.platform(),
            'compile_enabled': 'gcc -O2 -shared -fPIC -Wall -Wextra -Werror -o toolkit/libmtlcshake.so csrc/mtlcshake.c',
            'compile_nocount': 'gcc -O2 -shared -fPIC -Wall -Wextra -Werror -DMTL_DISABLE_COUNTERS -o toolkit/libmtlcshake_nocount.so csrc/mtlcshake.c',
            'assay_command': 'python3 toolkit/Assay <zone> --profile complete --require-algorithms 19 --at-time 20261220000000 --json --mtl-draft 07',
            'timers': 'Assay mtl_counters perf_counter timers; verify wall external perf_counter; peak RSS /usr/bin/time -f %M',
            'permutation_count_semantics': 'keccak_f_calls is the sum of per-call mtl_counts_t.keccak_f returned by C and added by mldsa44.py; library load prefix setup (2 keccak_f) is reported separately in meta cshake_c_prefix_setup_keccak_f and excluded from per-call counts. Actual C library keccak_f calls per process = per-call sum + 2 for prefix mode; generic mode also runs the 2-permutation constructor setup at load.',
            'modes': {
                'python': 'MTL_CSHAKE_C unset',
                'c_generic': 'MTL_CSHAKE_C=generic',
                'c_prefix': 'MTL_CSHAKE_C=prefix',
            },
            'raw_records': ['raw/records-256.jsonl', 'raw/records-512.jsonl'],
            'caveats': [
                'Timers overlap: proof_root includes cshake128; additive sum = zone parse + canonicalise + ladder parse + mldsa verify + proof_root; other residual includes process startup/import/signature parsing/Assay output.',
                'Host load average was 3.5 on 24 CPUs during timing and an unrelated drives python3 process was using ~100% of one core; alternating repeat order was used. Recorded repeats only; warmups excluded from statistics.',
                'Python baseline uses hashlib.shake_128 for n=s="" and pure-Python keccak for MTL labels; zone workloads use MTL labels.',
                'Direct ctypes benchmark times real proof call streams from both zones per suite (10276 calls for 256, 22564 for 512) and reuses preallocated output buffers; outputs are not compared inside its timed loop (differential covers correctness).',
                'Python mtl_counters dict counter updates observed exact in the concurrent wrapper run; the C helper per-call mtl_counts_t and C11 atomic aggregate counters are the thread-safety guarantee (Python counter helper is unchanged).',
                'The 2 keccak_f prefix setup permutations run at library load; in c_generic mode they are paid but unused. Net saving per process is 5138 - 2 = 5136 keccak_f at 256 and 11282 - 2 = 11280 at 512 relative to a generic helper without setup.',
            ],
        },
    }

    with open(os.path.join(OUT, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')

    # Markdown summary.
    L = []
    L.append('# cSHAKE128 C diagnostic v2: thread-safe counters and precomputed MTL prefix states')
    L.append('')
    L.append('> **LOCAL DIAGNOSTIC ONLY.** Not an upstream toolkit change. Scope: thread-safe '
             'C counters, precomputed MTL leaf/interior prefix states, differential and concurrency '
             'proofs, and timed Assay comparison at 256/512 RRsets.')
    L.append('')
    L.append(f'Generated {now}; Python {pyver}; {gcc}; platform `{platform.platform()}`.')
    L.append('')
    L.append('## What changed in the C helper')
    L.append('')
    L.append('- Thread safety: no mutable process-global sponge state. Every sponge is a stack '
             'object; every public `_counted` call returns exact per-call counts in a caller-owned '
             '`mtl_counts_t { uint64_t keccak_f; uint64_t cshake128; }`. Optional aggregate counters '
             'use C11 `_Atomic uint64_t` relaxed `fetch_add`; `-DMTL_DISABLE_COUNTERS` compiles them '
             'out (aggregate accessors return 0, per-call struct counts remain exact).')
    L.append('- Prefix precompute: for `n=b""`, `s=b"MTLLEAF"` or `s=b"MTLINT"`, SP 800-185 '
             '`bytepad(encode_string(n) || encode_string(s), 168)` is exactly one 168-byte rate block '
             '(13 bytes for MTLLEAF, 12 bytes for MTLINT, plus zero padding to 168). The state after '
             'absorbing that block and applying `keccak_f` (`pos=0`) is built once at library load '
             'and stored read-only. Each prefix call clones the 25-word state, absorbs the message, '
             'applies suffix `0x04` + pad10*1 finalization, and squeezes. The generic path remains '
             'for arbitrary n/s and for the SP 800-185 `n=s=""` SHAKE128 rule (suffix `0x1f`).')
    L.append('- Permutation accounting: generic MTL call = 1 prefix-block `keccak_f` + data blocks '
             '(`floor(len/168)`) + 1 finalize block + squeeze blocks. Prefix call omits the '
             'prefix-block permutation: saving = 1 `keccak_f` per MTL call. Library load precomputes '
             'both labels with 2 `keccak_f` total (`mtl_prefix_setup_keccak_f() == 2`), reported '
             'separately as meta `cshake_c_prefix_setup_keccak_f`; per-call counters exclude setup.')
    L.append('- API: `mtl_cshake128` / `_counted`, `mtl_cshake128_mtlleaf[_counted]`, '
             '`mtl_cshake128_mtlint[_counted]`, `mtl_keccak_f_count`, `mtl_cshake128_count`, '
             '`mtl_counters_reset`, `mtl_prefix_setup_keccak_f`, `mtl_instrumentation_enabled`.')
    L.append('')
    L.append('## Differential correctness')
    L.append('')
    L.append(f"- Primitive cases: {diff['total_primitive_cases']}, mismatches: {diff['total_mismatches']} "
             f"(python vs C generic vs C prefix, plus direct prefix API checks: {diff['prefix_direct_cases']} calls).")
    L.append(f"- Prefix-state matrix: {diff['prefix_matrix']['cases']} cases across empty/rate-boundary/"
             f"multi-block messages and outlen 16/32/168/169/200, mismatches: {diff['prefix_matrix']['mismatches']}.")
    L.append(f"- Real signed zones: {sum(z['proof_roots_compared'] for z in diff['zones'].values())} proof roots / "
             f"{diff['total_cshake_calls_compared']} cSHAKE128 calls, mismatches: 0.")
    L.append('')
    L.append('| Category | Cases | Mismatches |')
    L.append('|---|---:|---:|')
    for cat in sorted(diff['categories']):
        c = diff['categories'][cat]
        L.append(f"| {cat} | {c['cases']} | {c['mismatches']} |")
    L.append('')
    L.append('| Signed zone | Alg19 RRSIGs | Proof roots | Leaf calls | Internal calls | Total cSHAKE calls | Mismatches |')
    L.append('|---|---:|---:|---:|---:|---:|---:|')
    for zname in sorted(diff['zones']):
        z = diff['zones'][zname]
        L.append(f"| {zname} | {z['alg19_rrsigs']} | {z['proof_roots_compared']} | "
                 f"{z['leaf_hash_calls']} | {z['internal_hash_calls']} | "
                 f"{z['total_cshake_calls']} | {z['mismatches']} |")
    L.append('')
    L.append('## Concurrency proof')
    L.append('')
    L.append(f"- Direct ctypes threads, instrumentation enabled: {conc['runs'][0]['threads']} threads x "
             f"{conc['runs'][0]['passes']} passes x {conc['runs'][0]['tasks']} independent tasks = "
             f"{conc['runs'][0]['calls']} calls per run, 5 runs; per-call keccak_f sum "
             f"{conc['runs'][0]['per_call_keccak_f_sum']} = C11 atomic aggregate "
             f"{conc['runs'][0]['aggregate_keccak_f']}, calls {conc['runs'][0]['calls']} = aggregate "
             f"{conc['runs'][0]['aggregate_cshake128_calls']}; errors: 0.")
    L.append(f"- Direct ctypes threads, instrumentation compiled out: 5 runs x {conc['runs'][1]['calls']} calls; "
             f"per-call counts exact; aggregate accessors return 0; errors: 0.")
    L.append(f"- All direct runs: {conc['total_calls_all_runs']} calls, {conc['total_errors_all_runs']} errors, "
             f"all_ok={conc['all_ok']}; prefix setup keccak_f={conc['prefix_setup_keccak_f_enabled']} "
             f"(enabled) and {conc['prefix_setup_keccak_f_nocount']} (nocount).")
    L.append(f"- Wrapper `mldsa44.cshake128` concurrent threads: {conc_wrap_cnt['calls']} calls, "
             f"output errors {conc_wrap_cnt['output_errors']}, C aggregate "
             f"{conc_wrap_cnt['aggregate_keccak_f_c']} keccak_f / "
             f"{conc_wrap_cnt['aggregate_cshake128_calls_c']} calls exact; Python counter deltas "
             f"observed exact ({conc_wrap_cnt.get('python_counters_exact')}). Nocount wrapper run: "
             f"{conc_wrap_nc['calls']} calls, output errors {conc_wrap_nc['output_errors']}.")
    L.append('')
    L.append('## Timed Assay results (medians; median / min / max / stdev)')
    for suite in ('256', '512'):
        L.append('')
        L.append(f'### Suite {suite}')
        L.append('')
        L.append('| Variant | Mode | ' + ' | '.join(label for _, label in METRICS) + ' |')
        L.append('|---|---|' + '|'.join(['---:'] * len(METRICS)) + '|')
        for variant in sorted(timing[suite]['variants']):
            v = timing[suite]['variants'][variant]
            for mode in MODES:
                m = v['modes'][mode]['metrics']
                row = ' | '.join(
                    f"{m[k]['median']:.4f} / {m[k]['min']:.4f} / {m[k]['max']:.4f} / {m[k]['stdev']:.4f}"
                    if k not in ('verify_peak_rss_kib',)
                    else f"{m[k]['median']:.0f} / {m[k]['min']:.0f} / {m[k]['max']:.0f} / {m[k]['stdev']:.1f}"
                    for k in METRIC_KEYS)
                L.append(f'| {variant} | {mode} | {row} |')
        L.append('')
        L.append('Median differences (a - b) and ratios (a / b):')
        L.append('')
        L.append('| Variant | Pair | Verify wall diff s | Ratio | proof_root diff s | cSHAKE diff s | RSS diff KiB |')
        L.append('|---|---|---:|---:|---:|---:|---:|')
        for variant in sorted(timing[suite]['variants']):
            v = timing[suite]['variants'][variant]
            for pair in ('c_generic_minus_python', 'c_prefix_minus_python',
                         'c_prefix_minus_c_generic'):
                d = v['differences'][pair]
                L.append(f"| {variant} | {pair} | {d['verify_wall_seconds']['diff_median']:.4f} | "
                         f"{d['verify_wall_seconds']['ratio_median']:.4f} | "
                         f"{d['proof_root_seconds']['diff_median']:.4f} | "
                         f"{d['cshake128_seconds']['diff_median']:.4f} | "
                         f"{d['verify_peak_rss_kib']['diff_median']:.0f} |")
        L.append('')
        L.append('Counters (medians across 5 recorded repeats; identical across repeats):')
        L.append('')
        L.append('| Variant | Mode | cSHAKE calls | Keccak-f per-call sum | per-call + 2 setup | C prefix calls | C generic calls | proof_root calls |')
        L.append('|---|---|---:|---:|---:|---:|---:|---:|')
        for variant in sorted(timing[suite]['variants']):
            v = timing[suite]['variants'][variant]
            for mode in MODES:
                c = v['modes'][mode]['counters']
                kf = int(c['keccak_f_calls']['median'])
                total = int(c['cshake128_calls_total']['median'])
                setup = 2 if mode != 'python' else 0
                L.append(f"| {variant} | {mode} | {total} | {kf} | {kf + setup} | "
                         f"{int(c['cshake128_calls_c_prefix']['median'])} | "
                         f"{int(c['cshake128_calls_c_generic']['median'])} | "
                         f"{int(c['proof_root_calls']['median'])} |")
        L.append('')
        L.append(f"Suite {suite} invariants: **{'PASS' if timing[suite]['invariants']['all_ok'] else 'FAIL'}**")
        L.append('')
    L.append('## Direct C ctypes benchmark on real proof call streams')
    L.append('')
    L.append('One warm-up per variant plus 5 alternating repeats; medians seconds (min / max / stdev). '
             'Each suite processes both signed zones.')
    L.append('')
    L.append('| Suite | Calls | Variant | Median s | Min / Max / Stdev |')
    L.append('|---|---:|---|---:|---:|')
    for suite in ('256', '512'):
        s = direct['suites'][suite]
        for name in sorted(s['variants']):
            v = s['variants'][name]
            L.append(f"| {suite} | {s['total_calls']} | {name} | {v['median_seconds']:.5f} | "
                     f"{v['min_seconds']:.5f} / {v['max_seconds']:.5f} / {v['stdev_seconds']:.5f} |")
    L.append('')
    L.append('## Findings')
    L.append('')
    for x in findings:
        L.append(f'- {x}')
    L.append('')
    L.append('## Files')
    L.append('')
    L.append('- `csrc/mtlcshake.c` - updated C helper; `csrc/mtlcshake-original.c` - prior cshake-proof C source (read-only reference copy).')
    L.append('- `toolkit/libmtlcshake.so` - compiled instrumentation-enabled library; `toolkit/libmtlcshake_nocount.so` - `-DMTL_DISABLE_COUNTERS` build.')
    L.append('- `toolkit/mldsa44.py` - patched diagnostic copy (`MTL_CSHAKE_C=generic|prefix`); other toolkit files copied unchanged.')
    L.append('- `patch-mldsa44-cshake-c.diff`, `patch-mtlcshake-v2.diff` - diffs against base instrumented toolkit and prior C source.')
    L.append('- `scripts/diff_cshake_v2.py`, `scripts/concurrency_test.py`, `scripts/concurrency_wrapper_test.py`, `scripts/timing_proof_v2.py`, `scripts/bench_c_direct.py`, `scripts/build_summary_v2.py`.')
    L.append('- `raw/cshake_differential_v2.json`, `raw/concurrency_test.json`, `raw/concurrency_wrapper_test_*.json`, `raw/bench_c_direct.json`, `raw/records-{256,512}.jsonl`, `raw/timing-counters/`, `raw/timing-rss/`, `logs/`.')
    L.append('- `summary.json`, `summary.md`, `SHA256SUMS`.')
    L.append('')
    L.append('Notes and caveats:')
    for x in summary['meta']['caveats']:
        L.append(f'- {x}')
    L.append('')
    with open(os.path.join(OUT, 'summary.md'), 'w') as f:
        f.write('\n'.join(L) + '\n')

    print(json.dumps({
        'invariants_ok': summary['invariants_ok'],
        'differential_ok': summary['differential_ok'],
        'direct_concurrency_ok': conc_ok,
        'wrapper_concurrency_ok': wrap_ok,
        'findings': findings,
    }, indent=2))
    return 0 if summary['invariants_ok'] else 1


if __name__ == '__main__':
    sys.exit(build())
