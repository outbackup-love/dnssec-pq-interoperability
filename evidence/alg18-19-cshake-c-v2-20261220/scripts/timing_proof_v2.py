#!/usr/bin/env python3
"""Timed Assay comparison v2: Python cSHAKE128 vs C generic vs C prefix-cache.

LOCAL DIAGNOSTIC ONLY. Runs the same Assay command on the same signed zones
with only the cSHAKE128 primitive mode toggling:
  python:     MTL_CSHAKE_C unset (pure-Python / hashlib path unchanged)
  c_generic:  MTL_CSHAKE_C=generic (C generic path for all inputs)
  c_prefix:   MTL_CSHAKE_C=prefix (C precomputed MTL prefix states)

One warm-up per mode/variant, then N recorded repeats alternating mode order.
All work directories, counters, logs and RSS files stay under this output dir.
"""
import argparse
import datetime
import json
import os
import statistics
import subprocess
import sys
import time

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLKIT = os.path.join(OUT, 'toolkit')
ASSAY = os.path.join(TOOLKIT, 'Assay')
ZONES = '<workdir>/zones'
ZONES_EXTRA = '<workdir>/bind/zones-extra'
EVAL_TIME = '20261220000000'
MODES = ['python', 'c_generic', 'c_prefix']

SUITES = {
    '256': {
        'zones': [
            ('alg19-full-256', os.path.join(ZONES, 'alg19-full-256.signed')),
            ('alg19-dedup-256', os.path.join(ZONES, 'alg19-dedup-256.signed')),
        ],
        'expected': {'rrsig_count': 520, 'cshake_calls': 5138,
                     'keccak_f_calls_python': 10294,
                     'keccak_f_calls_generic': 10294,
                     'keccak_f_calls_prefix': 5156,
                     'proof_root_calls': 520},
    },
    '512': {
        'zones': [
            ('alg19-full-512', os.path.join(ZONES_EXTRA, 'alg19-full-512.signed')),
            ('alg19-dedup-512', os.path.join(ZONES_EXTRA, 'alg19-dedup-512.signed')),
        ],
        'expected': {'rrsig_count': 1032, 'cshake_calls': 11282,
                     'keccak_f_calls_python': 22582,
                     'keccak_f_calls_generic': 22582,
                     'keccak_f_calls_prefix': 11300,
                     'proof_root_calls': 1032},
    },
}


def clean_env():
    env = dict(os.environ)
    for key in ('MTL_CSHAKE_C', 'MTL_CSHAKE_C_MODE', 'MTL_COUNTERS_OUT',
                'MTL_PROCESS_TAG', 'ASSAY_WORK'):
        env.pop(key, None)
    return env


def assay_json(stdout):
    for line in reversed(stdout.strip().splitlines()):
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and 'ok' in obj:
            return obj
    return None


def timed(cmd, env, memory_file):
    start = time.perf_counter()
    p = subprocess.run(['/usr/bin/time', '-f', '%M', '-o', memory_file] + cmd,
                       capture_output=True, text=True, env=env)
    elapsed = time.perf_counter() - start
    rss_kib = None
    if os.path.exists(memory_file):
        try:
            rss_kib = int(open(memory_file).read().strip().splitlines()[-1])
        except (ValueError, OSError):
            rss_kib = None
    return p, elapsed, rss_kib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--suite', choices=('256', '512'), default='256')
    ap.add_argument('--repeats', type=int, default=5)
    args = ap.parse_args()
    suite = args.suite
    cfg = SUITES[suite]
    expected = cfg['expected']

    raw_dir = os.path.join(OUT, 'raw')
    logs_dir = os.path.join(OUT, 'logs')
    timing_logs = os.path.join(logs_dir, 'timing')
    counters_dir = os.path.join(raw_dir, 'timing-counters')
    rss_dir = os.path.join(raw_dir, 'timing-rss')
    work_dir = os.path.join(OUT, 'work', 'timing')
    for d in (raw_dir, timing_logs, counters_dir, rss_dir, work_dir):
        os.makedirs(d, exist_ok=True)
    records_path = os.path.join(raw_dir, f'records-{suite}.jsonl')
    log_path = os.path.join(logs_dir, f'timing-{suite}.log')

    logf = open(log_path, 'a')
    recf = open(records_path, 'w')

    def log(msg):
        line = (f'{datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")} '
                f'[suite={suite}] {msg}')
        print(line, flush=True)
        logf.write(line + '\n')
        logf.flush()

    log(f'start suite={suite} repeats={args.repeats} modes={MODES} zones={[z[0] for z in cfg["zones"]]}')

    def run_one(variant, zone_path, mode, phase, repeat, order, position):
        tag = 'warmup' if phase == 'warmup' else f'r{repeat}'
        run_id = f'{variant}__{mode}__{tag}'
        run_work = os.path.join(work_dir, run_id)
        os.makedirs(run_work, exist_ok=True)
        counters_path = os.path.join(counters_dir, run_id + '.json')
        if os.path.exists(counters_path):
            os.unlink(counters_path)
        mem_file = os.path.join(rss_dir, run_id + '.rss')
        if os.path.exists(mem_file):
            os.unlink(mem_file)
        env = clean_env()
        env['ASSAY_WORK'] = run_work
        env['MTL_COUNTERS_OUT'] = counters_path
        env['MTL_PROCESS_TAG'] = 'Assay'
        if mode == 'python':
            env.pop('MTL_CSHAKE_C', None)
        elif mode == 'c_generic':
            env['MTL_CSHAKE_C'] = 'generic'
        elif mode == 'c_prefix':
            env['MTL_CSHAKE_C'] = 'prefix'
        else:
            raise ValueError(mode)
        cmd = [sys.executable, ASSAY, zone_path, '--profile', 'complete',
               '--require-algorithms', '19', '--at-time', EVAL_TIME,
               '--json', '--mtl-draft', '07']
        p, wall, rss = timed(cmd, env, mem_file)
        obj = assay_json(p.stdout)
        verify_ok = bool(obj and obj.get('ok') and p.returncode == 0)
        counters_doc = {}
        if os.path.exists(counters_path):
            with open(counters_path) as f:
                counters_doc = json.load(f)
        out_path = os.path.join(timing_logs, run_id + '.out')
        err_path = os.path.join(timing_logs, run_id + '.err')
        with open(out_path, 'w') as f:
            f.write(p.stdout)
        with open(err_path, 'w') as f:
            f.write(p.stderr)
        counters = counters_doc.get('counters', {})
        timers = counters_doc.get('timers_seconds', {})
        record = {
            'run_id': run_id,
            'suite': suite,
            'variant': variant,
            'zone_path': zone_path,
            'mode': mode,
            'phase': phase,
            'repeat': repeat,
            'order': order,
            'position_in_order': position,
            'returncode': p.returncode,
            'verify_ok': verify_ok,
            'assay_result': obj,
            'verify_wall_seconds': wall,
            'verify_peak_rss_kib': rss,
            'counters': counters,
            'timers_seconds': timers,
            'meta': counters_doc.get('meta', {}),
            'counters_path': counters_path,
            'stdout_path': out_path,
            'stderr_path': err_path,
            'expected': expected,
        }
        recf.write(json.dumps(record, sort_keys=True) + '\n')
        recf.flush()
        log(f'{run_id} order_pos={position} wall={wall:.4f}s rss={rss}KiB '
            f'ok={verify_ok} cshake={timers.get("cshake128_seconds")} '
            f'proof={timers.get("proof_root_seconds")} '
            f'kf={counters.get("keccak_f_calls")}')
        return record

    # Warm-up: one per mode/variant.
    for variant, zone_path in cfg['zones']:
        for mode in MODES:
            run_one(variant, zone_path, mode, 'warmup', None, MODES, MODES.index(mode))

    # Recorded repeats: alternate mode order each repeat; flip variant order too.
    for repeat in range(1, args.repeats + 1):
        variants = list(cfg['zones'])
        if repeat % 2 == 0:
            variants.reverse()
        mode_order = list(MODES) if repeat % 2 == 1 else list(reversed(MODES))
        for variant, zone_path in variants:
            for pos, mode in enumerate(mode_order):
                run_one(variant, zone_path, mode, 'recorded', repeat, mode_order, pos)

    recf.close()
    log(f'done suite={suite} records={records_path}')
    logf.close()


if __name__ == '__main__':
    main()
