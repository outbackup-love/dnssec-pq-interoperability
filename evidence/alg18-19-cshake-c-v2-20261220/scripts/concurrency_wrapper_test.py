#!/usr/bin/env python3
"""Concurrent Python-thread test through the patched mldsa44.py wrapper.

Run with MTL_CSHAKE_C=prefix and optionally MTL_COUNTERS_OUT=<path>.
Verifies wrapper outputs match Python, C aggregate counters are exact, and
reports whether the toolkit's Python mtl_counters dict deltas are exact under
concurrent updates (the toolkit Python counter helper is unchanged).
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


def load_mod(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def fill_pattern(length, mul, add):
    return bytes((i * mul + add) & 0xFF for i in range(length))


def main():
    mode = os.environ.get('MTL_CSHAKE_C', '')
    py_env = mode
    os.environ.pop('MTL_CSHAKE_C', None)
    py_mod = load_mod('mldsa44_pyref_wrap', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ['MTL_CSHAKE_C'] = py_env or 'prefix'
    pref_mod = load_mod('mldsa44_cpref_wrap', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ.pop('MTL_CSHAKE_C', None)
    lib, c_mode, funcs = pref_mod._cshake_c_load()
    mc = pref_mod._mc

    tasks = []
    for s, kind in ((b'MTLLEAF', 'leaf'), (b'MTLINT', 'int')):
        for dlen in (0, 1, 136, 167, 168, 169, 335, 500):
            tasks.append({'data': fill_pattern(dlen, 11, 3), 'n': b'', 's': s,
                          'outlen': 16, 'kind': kind})
    for n, s, dlen, outlen in (
        (b'', b'', 0, 16), (b'', b'', 168, 16), (b'', b'', 169, 200),
        (b'X', b'MTLLEAF', 167, 32), (b'N', b'Email Signature', 200, 32),
        (b'long', fill_pattern(400, 29, 7), 168, 16),
    ):
        tasks.append({'data': fill_pattern(dlen, 23, 5), 'n': n, 's': s,
                      'outlen': outlen, 'kind': 'generic'})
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
            t['kf'] = blocks + len(t['data']) // 168 + 1 + squeeze
        else:
            t['kf'] = len(t['data']) // 168 + 1 + squeeze

    threads = 12
    passes = 20
    # Snapshot/reset after expected computation and library setup.
    funcs['mtl_counters_reset']()
    before_py = dict(mc.counters) if mc.ENABLED else {}
    barrier = threading.Barrier(threads)
    per_thread = [None] * threads

    def worker(tid):
        errs = []
        barrier.wait()
        for p in range(passes):
            for j in range(len(tasks)):
                t = tasks[(j + tid * 5 + p * 3) % len(tasks)]
                out = pref_mod.cshake128(t['data'], t['outlen'],
                                         n=t['n'], s=t['s'])
                if out != t['expected']:
                    errs.append({'thread': tid, 'pass': p, 'kind': t['kind']})
        per_thread[tid] = errs

    start = time.perf_counter()
    ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for th in ts:
        th.start()
    for th in ts:
        th.join()
    elapsed = time.perf_counter() - start
    total_calls = threads * passes * len(tasks)
    total_kf_expected = sum(t['kf'] for _ in range(threads * passes)
                            for t in tasks)
    errors = sum(len(x) for x in per_thread)
    agg_kf = funcs['mtl_keccak_f_count']()
    agg_calls = funcs['mtl_cshake128_count']()
    result = {
        'description': 'concurrent mldsa44.cshake128 wrapper threads',
        'wrapper_mode': c_mode,
        'instrumentation_enabled_c': funcs['mtl_instrumentation_enabled'](),
        'mtl_counters_enabled_python': mc.ENABLED,
        'threads': threads,
        'passes': passes,
        'tasks': len(tasks),
        'calls': total_calls,
        'output_errors': errors,
        'expected_keccak_f_sum': total_kf_expected,
        'aggregate_keccak_f_c': agg_kf,
        'aggregate_cshake128_calls_c': agg_calls,
        'c_aggregate_exact': (agg_kf == total_kf_expected and
                              agg_calls == total_calls),
        'wall_seconds': elapsed,
    }
    if mc.ENABLED:
        after_py = dict(mc.counters)
        delta = {k: after_py.get(k, 0) - before_py.get(k, 0)
                 for k in sorted(set(after_py) | set(before_py))}
        result['python_counter_deltas'] = {
            k: v for k, v in delta.items()
            if k in ('cshake128_calls_total', 'cshake128_calls_c',
                     'cshake128_calls_c_prefix', 'cshake128_calls_c_generic',
                     'keccak_f_calls', 'keccak_f_c_calls')
        }
        result['python_counters_exact'] = (
            delta.get('cshake128_calls_total') == total_calls and
            delta.get('cshake128_calls_c') == total_calls and
            delta.get('keccak_f_calls') == total_kf_expected and
            delta.get('keccak_f_c_calls') == total_kf_expected)
    result['all_ok'] = (errors == 0 and result['c_aggregate_exact'])
    out_path = os.path.join(OUT, 'raw',
                            'concurrency_wrapper_test_' +
                            ('counters' if mc.ENABLED else 'nc') + '.json')
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write('\n')
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['all_ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
