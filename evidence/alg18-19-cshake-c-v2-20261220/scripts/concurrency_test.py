#!/usr/bin/env python3
"""Thread-safety / concurrency test for the v2 diagnostic cSHAKE128 C helper.

Python threads call the C shared library through ctypes.CDLL (which releases
the GIL during the foreign call) concurrently with independent inputs across
generic and precomputed-prefix paths. Checks:
  - outputs match Python cSHAKE128 for every call
  - per-call mtl_counts_t keccak_f and cshake128 are exact for every call
  - C11 atomic aggregate counters (instrumentation enabled build) equal the
    exact sum of per-call counts with no loss or races
  - instrumentation-disabled build returns exact per-call counts and 0
    aggregate counters (compiled out)
  - one-time prefix setup reports 2 keccak_f permutations
All results stay under cshake-proof-v2/.
"""
import ctypes
import importlib.machinery
import importlib.util
import json
import os
import sys
import threading
import time

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLKIT = os.path.join(OUT, 'toolkit')
NOCount_LIB = os.path.join(TOOLKIT, 'libmtlcshake_nocount.so')


def load_mod(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def fill_pattern(length, mul, add):
    return bytes((i * mul + add) & 0xFF for i in range(length))


def main():
    for key in ('MTL_CSHAKE_C', 'MTL_CSHAKE_C_MODE', 'MTL_COUNTERS_OUT',
                'MTL_PROCESS_TAG'):
        os.environ.pop(key, None)
    py_mod = load_mod('mldsa44_pyref_conc', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ['MTL_CSHAKE_C'] = 'prefix'
    pref_mod = load_mod('mldsa44_cpref_conc', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ['MTL_CSHAKE_C'] = NOCount_LIB
    os.environ['MTL_CSHAKE_C_MODE'] = 'prefix'
    nc_mod = load_mod('mldsa44_cnc_conc', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ.pop('MTL_CSHAKE_C', None)
    os.environ.pop('MTL_CSHAKE_C_MODE', None)

    en_lib, en_mode, en_funcs = pref_mod._cshake_c_load()
    nc_lib, nc_mode, nc_funcs = nc_mod._cshake_c_load()
    assert en_mode == 'prefix' and nc_mode == 'prefix'
    Counts = pref_mod._MtlCounts

    # Build an independent task matrix covering prefix and generic paths.
    tasks = []
    labels = (b'MTLLEAF', b'MTLINT')
    for s in labels:
        for dlen in (0, 1, 13, 136, 167, 168, 169, 200, 335, 336, 500):
            tasks.append({'kind': 'leaf' if s == b'MTLLEAF' else 'int',
                          'data': fill_pattern(dlen, 11, 3), 'n': b'', 's': s,
                          'outlen': 16})
        for dlen, outlen in ((0, 32), (168, 200), (169, 168), (335, 16)):
            tasks.append({'kind': 'leaf' if s == b'MTLLEAF' else 'int',
                          'data': fill_pattern(dlen, 17, 9), 'n': b'', 's': s,
                          'outlen': outlen})
    generic_specs = [
        (b'', b'', 0, 16), (b'', b'', 1, 32), (b'', b'', 168, 16),
        (b'', b'', 169, 200), (b'', b'', 336, 168),
        (b'X', b'MTLLEAF', 0, 16), (b'X', b'MTLLEAF', 167, 32),
        (b'N', b'Email Signature', 168, 32),
        (b'X' * 7, b'MTLINT', 169, 16),
        (b'', b'A' * 129, 0, 16), (b'', b'A' * 400, 168, 200),
        (b'longn', fill_pattern(300, 29, 7), 335, 16),
        (b'context', b'', 1, 24),
    ]
    for n, s, dlen, outlen in generic_specs:
        tasks.append({'kind': 'generic', 'data': fill_pattern(dlen, 23, 5),
                      'n': n, 's': s, 'outlen': outlen})

    # Precompute expected outputs (Python) and exact per-call permutation counts.
    for t in tasks:
        t['expected'] = py_mod.cshake128(t['data'], t['outlen'],
                                         n=t['n'], s=t['s'])
        squeeze = (t['outlen'] - 1) // 168 if t['outlen'] > 0 else 0
        if t['kind'] == 'generic':
            if not t['n'] and not t['s']:
                blocks = 0
            else:
                prefix = py_mod.bytepad(
                    py_mod.encode_string(t['n']) + py_mod.encode_string(t['s']),
                    168)
                blocks = len(prefix) // 168
            t['expected_kf'] = blocks + len(t['data']) // 168 + 1 + squeeze
        else:
            t['expected_kf'] = len(t['data']) // 168 + 1 + squeeze

    def call_task(funcs, t):
        out = ctypes.create_string_buffer(t['outlen']) if t['outlen'] else None
        counts = Counts()
        if t['kind'] == 'generic':
            funcs['mtl_cshake128_counted'](
                t['data'], len(t['data']), t['n'], len(t['n']),
                t['s'], len(t['s']), t['outlen'], out, ctypes.byref(counts))
        else:
            name = ('mtl_cshake128_mtlleaf_counted' if t['kind'] == 'leaf'
                    else 'mtl_cshake128_mtlint_counted')
            funcs[name](t['data'], len(t['data']), t['outlen'], out,
                        ctypes.byref(counts))
        return (out.raw if out is not None else b''), counts.keccak_f, counts.cshake128

    def run_concurrent(funcs, threads, passes, repeat_label):
        # Reset atomic aggregate counters after library load/setup.
        funcs['mtl_counters_reset']()
        assert funcs['mtl_keccak_f_count']() == 0
        assert funcs['mtl_cshake128_count']() == 0
        barrier = threading.Barrier(threads)
        per_thread = [None] * threads
        errors = []

        def worker(tid):
            local_err = []
            local_kf = 0
            local_calls = 0
            barrier.wait()
            for p in range(passes):
                for j in range(len(tasks)):
                    t = tasks[(j + tid * 5 + p * 3) % len(tasks)]
                    out, kf, cs = call_task(funcs, t)
                    local_kf += kf
                    local_calls += cs
                    if out != t['expected']:
                        local_err.append({
                            'thread': tid, 'pass': p, 'kind': t['kind'],
                            'outlen': t['outlen'], 'data_len': len(t['data']),
                            'err': 'output_mismatch'})
                    if kf != t['expected_kf']:
                        local_err.append({
                            'thread': tid, 'pass': p, 'kind': t['kind'],
                            'expected_kf': t['expected_kf'], 'actual_kf': kf,
                            'err': 'per_call_kf_mismatch'})
                    if cs != 1:
                        local_err.append({
                            'thread': tid, 'pass': p, 'cs': cs,
                            'err': 'per_call_cshake_mismatch'})
            per_thread[tid] = {'keccak_f': local_kf, 'calls': local_calls,
                               'errors': local_err}

        start = time.perf_counter()
        ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
        for th in ts:
            th.start()
        for th in ts:
            th.join()
        elapsed = time.perf_counter() - start
        total_seen_kf = sum(x['keccak_f'] for x in per_thread)
        total_seen_calls = sum(x['calls'] for x in per_thread)
        total_errors = sum(len(x['errors']) for x in per_thread)
        agg_kf = funcs['mtl_keccak_f_count']()
        agg_calls = funcs['mtl_cshake128_count']()
        instrumented = funcs['mtl_instrumentation_enabled']() == 1
        if instrumented:
            agg_ok = (agg_kf == total_seen_kf and
                      agg_calls == total_seen_calls)
        else:
            agg_ok = (agg_kf == 0 and agg_calls == 0)
        ok = (total_errors == 0 and agg_ok and
              total_seen_calls == threads * passes * len(tasks))
        return {
            'label': repeat_label,
            'threads': threads,
            'passes': passes,
            'tasks': len(tasks),
            'calls': total_seen_calls,
            'per_call_keccak_f_sum': total_seen_kf,
            'aggregate_keccak_f': agg_kf,
            'aggregate_cshake128_calls': agg_calls,
            'errors': total_errors,
            'error_examples': [e for x in per_thread for e in x['errors']][:5],
            'wall_seconds': elapsed,
            'ok': ok,
        }

    results = {
        'description': 'concurrent ctypes threads against libmtlcshake v2',
        'library_enabled': os.path.join(TOOLKIT, 'libmtlcshake.so'),
        'library_nocount': NOCount_LIB,
        'instrumentation_enabled': en_funcs['mtl_instrumentation_enabled'](),
        'instrumentation_nocount': nc_funcs['mtl_instrumentation_enabled'](),
        'prefix_setup_keccak_f_enabled': en_funcs['mtl_prefix_setup_keccak_f'](),
        'prefix_setup_keccak_f_nocount': nc_funcs['mtl_prefix_setup_keccak_f'](),
        'total_tasks': len(tasks),
        'runs': [],
    }
    assert results['instrumentation_enabled'] == 1
    assert results['instrumentation_nocount'] == 0
    assert results['prefix_setup_keccak_f_enabled'] == 2
    assert results['prefix_setup_keccak_f_nocount'] == 2

    threads = 16
    passes = 20  # 16 * 20 * len(tasks) calls per run
    for repeat in range(1, 6):
        # Alternate order: enabled first on odd, nocount first on even.
        if repeat % 2 == 1:
            order = [('enabled', en_funcs), ('nocount', nc_funcs)]
        else:
            order = [('nocount', nc_funcs), ('enabled', en_funcs)]
        for name, funcs in order:
            r = run_concurrent(funcs, threads, passes, f'{name}_r{repeat}')
            if name == 'nocount':
                # Aggregate accessors are compiled out and return 0.
                r['nocount_aggregate_returns_zero'] = (
                    funcs['mtl_keccak_f_count']() == 0 and
                    funcs['mtl_cshake128_count']() == 0)
                r['ok'] = r['ok'] and r['nocount_aggregate_returns_zero']
            r['variant'] = name
            r['repeat'] = repeat
            results['runs'].append(r)

    results['all_ok'] = all(r['ok'] for r in results['runs'])
    results['total_calls_all_runs'] = sum(r['calls'] for r in results['runs'])
    results['total_errors_all_runs'] = sum(r['errors'] for r in results['runs'])

    out_path = os.path.join(OUT, 'raw', 'concurrency_test.json')
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w') as f:
        json.dump(results, f, indent=2, sort_keys=True)
        f.write('\n')
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0 if results['all_ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
