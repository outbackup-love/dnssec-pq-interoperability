#!/usr/bin/env python3
"""Run Assay verification on signed zones and record wall time + counters.

Prototype measurement harness. All output stays under parse-perf/.
"""
import argparse
import datetime
import json
import os
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZONES = {
    '256-dedup': '<workdir>/zones/alg19-dedup-256.signed',
    '256-full': '<workdir>/zones/alg19-full-256.signed',
    '512-dedup': '<workdir>/bind/zones-extra/alg19-dedup-512.signed',
    '512-full': '<workdir>/bind/zones-extra/alg19-full-512.signed',
}
EVAL_TIME = '20261220000000'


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--toolkit', required=True)
    ap.add_argument('--label', required=True)
    ap.add_argument('--zones', default='256-dedup,256-full,512-dedup,512-full')
    ap.add_argument('--mode', default='c_prefix', choices=('python', 'c_generic', 'c_prefix'))
    ap.add_argument('--repeats', type=int, default=5)
    ap.add_argument('--warmups', type=int, default=1)
    ap.add_argument('--outdir', default=None)
    args = ap.parse_args()

    assay = os.path.join(args.toolkit, 'Assay')
    zone_names = [z for z in args.zones.split(',') if z]
    outdir = args.outdir or os.path.join(ROOT, 'raw', args.label)
    os.makedirs(outdir, exist_ok=True)
    records_path = os.path.join(outdir, 'records.jsonl')
    recf = open(records_path, 'w')

    def run_one(zone_name, phase, repeat, position):
        tag = 'warmup' if phase == 'warmup' else f'r{repeat}'
        run_id = f'{zone_name}__{args.mode}__{tag}'
        run_work = os.path.join(ROOT, 'work', args.label, run_id)
        os.makedirs(run_work, exist_ok=True)
        counters_path = os.path.join(outdir, f'{run_id}.counters.json')
        if os.path.exists(counters_path):
            os.unlink(counters_path)
        env = clean_env()
        env['ASSAY_WORK'] = run_work
        env['MTL_COUNTERS_OUT'] = counters_path
        env['MTL_PROCESS_TAG'] = 'Assay'
        if args.mode == 'python':
            env.pop('MTL_CSHAKE_C', None)
        elif args.mode == 'c_prefix':
            env['MTL_CSHAKE_C'] = 'prefix'
        elif args.mode == 'c_generic':
            env['MTL_CSHAKE_C'] = 'generic'
        cmd = [sys.executable, assay, ZONES[zone_name], '--profile', 'complete',
               '--require-algorithms', '19', '--at-time', EVAL_TIME,
               '--json', '--mtl-draft', '07']
        t0 = time.perf_counter()
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        wall = time.perf_counter() - t0
        obj = assay_json(p.stdout)
        ok = bool(obj and obj.get('ok') and p.returncode == 0)
        counters_doc = {}
        if os.path.exists(counters_path):
            with open(counters_path) as f:
                counters_doc = json.load(f)
        with open(os.path.join(outdir, run_id + '.out'), 'w') as f:
            f.write(p.stdout)
        with open(os.path.join(outdir, run_id + '.err'), 'w') as f:
            f.write(p.stderr)
        rec = {
            'label': args.label,
            'zone': zone_name,
            'mode': args.mode,
            'phase': phase,
            'repeat': repeat,
            'position': position,
            'wall_seconds': wall,
            'returncode': p.returncode,
            'verify_ok': ok,
            'assay_result': obj,
            'counters': counters_doc.get('counters', {}),
            'timers_seconds': counters_doc.get('timers_seconds', {}),
            'meta': counters_doc.get('meta', {}),
        }
        recf.write(json.dumps(rec, sort_keys=True) + '\n')
        recf.flush()
        print(f'{run_id} wall={wall:.4f}s ok={ok} '
              f'parse={rec["timers_seconds"].get("assay_parse_zone_seconds")} '
              f'signed_msg={rec["timers_seconds"].get("signed_message_seconds")} '
              f'proof={rec["timers_seconds"].get("proof_root_seconds")} '
              f'ladder_parse={rec["timers_seconds"].get("parse_signed_ladder_seconds")} '
              f'mldsa={rec["timers_seconds"].get("mldsa_verify_seconds")}',
              flush=True)
        return rec

    for w in range(args.warmups):
        for z in zone_names:
            run_one(z, 'warmup', None, 0)
    for r in range(1, args.repeats + 1):
        order = list(zone_names) if r % 2 else list(reversed(zone_names))
        for pos, z in enumerate(order):
            run_one(z, 'recorded', r, pos)
    recf.close()

    # summary
    rows = {}
    with open(records_path) as f:
        for line in f:
            rec = json.loads(line)
            if rec['phase'] != 'recorded':
                continue
            rows.setdefault(rec['zone'], []).append(rec)
    summary = {}
    for z, recs in rows.items():
        walls = [r['wall_seconds'] for r in recs]
        timers = {}
        for r in recs:
            for k, v in r['timers_seconds'].items():
                timers.setdefault(k, []).append(v)
        counters = {}
        for r in recs:
            for k, v in r['counters'].items():
                counters.setdefault(k, []).append(v)
        summary[z] = {
            'n': len(recs),
            'all_ok': all(r['verify_ok'] for r in recs),
            'wall_median': statistics.median(walls),
            'wall_min': min(walls),
            'wall_max': max(walls),
            'wall_stdev': statistics.stdev(walls) if len(walls) > 1 else 0.0,
            'wall_all': walls,
            'warmup_wall': None,
            'timer_medians': {k: statistics.median(v) for k, v in timers.items()},
            'counter_medians': {k: statistics.median(v) for k, v in counters.items()},
        }
    with open(os.path.join(outdir, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
