#!/usr/bin/env python3
"""Instrumented repeated sweep for algorithm 18 and algorithm 19 MTL.

Uses the instrumented copies in ../instrumented-toolkit.  Zone template,
keys, parameters and measurement shape match tools/measure-mtl.py.
Each process receives MTL_COUNTERS_OUT and writes its counter JSON at exit.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import platform
import random
import struct
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.dirname(SCRIPT_DIR)
TOOLKIT = os.path.join(DEFAULT_OUT, 'instrumented-toolkit')
MINT = os.path.join(TOOLKIT, 'Mint')
ASSAY = os.path.join(TOOLKIT, 'Assay')
ZONEDUP = os.path.join(TOOLKIT, 'ZonedUp')

KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
INCEPTION = '20261215000000'
EXPIRATION = '20270114000000'
EVAL_TIME = '20261220000000'
MASTER_SEED = 20261220

VARIANTS = (
    ('alg18', 18, []),
    ('alg19-full', 19, ['--mtl-draft', '07']),
    ('alg19-dedup', 19, ['--mtl-draft', '07', '--mtl-dedup']),
)


def build_zone(count):
    lines = [
        '$ORIGIN bench.mtl.test.',
        '$TTL 300',
        '@ IN SOA ns1.bench.mtl.test. hostmaster.bench.mtl.test. 2026122001 300 60 86400 300',
        '@ IN NS ns1.bench.mtl.test.',
        '@ IN A 192.0.2.10',
        'ns1 IN A 192.0.2.53',
    ]
    for i in range(count):
        lines.append(f'r{i:05d} IN A 192.0.2.{1 + (i % 254)}')
    return '\n'.join(lines) + '\n'


def rrsig_stats(path, algorithm):
    count = 0
    total = 0
    full = 0
    condensed = 0
    unique_tails = set()
    min_len = None
    max_len = None
    for line in open(path):
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 5 or parts[3] != 'RRSIG':
            continue
        f = parts[4].split()
        if len(f) < 9 or f[1] != str(algorithm):
            continue
        raw = base64.b64decode(f[8])
        count += 1
        total += len(raw)
        min_len = len(raw) if min_len is None else min(min_len, len(raw))
        max_len = len(raw) if max_len is None else max(max_len, len(raw))
        if algorithm == 19:
            sibs = struct.unpack('>H', raw[74:76])[0]
            clen = 76 + 16 * sibs
            if len(raw) > clen:
                full += 1
                unique_tails.add(hashlib.sha256(raw[clen:]).hexdigest())
            else:
                condensed += 1
        else:
            full += 1
    return {
        'rrsig_count': count,
        'full_rrsig_count': full,
        'condensed_rrsig_count': condensed,
        'unique_signed_ladders': len(unique_tails),
        'total_rrsig_payload_bytes': total,
        'min_rrsig_bytes': min_len,
        'max_rrsig_bytes': max_len,
    }


def timed(cmd, env=None, memory_file=None):
    if memory_file:
        real_cmd = ['/usr/bin/time', '-f', '%M', '-o', memory_file] + cmd
    else:
        real_cmd = cmd
    start = time.perf_counter()
    p = subprocess.run(real_cmd, capture_output=True, text=True, env=env)
    elapsed = time.perf_counter() - start
    rss_kib = None
    if memory_file and os.path.exists(memory_file):
        try:
            rss_kib = int(open(memory_file).read().strip().splitlines()[-1])
        except (ValueError, OSError):
            rss_kib = None
    return p, elapsed, rss_kib


def assay_json(stdout):
    for line in reversed(stdout.strip().splitlines()):
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and 'ok' in obj:
            return obj
    return None


def clean_env():
    env = dict(os.environ)
    env.pop('MTL_COUNTERS_OUT', None)
    env.pop('MTL_PROCESS_TAG', None)
    return env


def read_counter(path):
    with open(path) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output-dir', default=DEFAULT_OUT)
    ap.add_argument('--counts', default='1,16,64,256,512')
    ap.add_argument('--repeats', type=int, default=5)
    ap.add_argument('--repeats-512', type=int, default=3)
    ap.add_argument('--master-seed', type=int, default=MASTER_SEED)
    ap.add_argument('--warmup', action='store_true', default=True)
    ap.add_argument('--no-warmup', dest='warmup', action='store_false')
    args = ap.parse_args()

    out = os.path.abspath(args.output_dir)
    raw_dir = os.path.join(out, 'raw')
    logs_dir = os.path.join(out, 'logs')
    work_dir = os.path.join(out, 'work')
    for d in (raw_dir, logs_dir, work_dir,
              os.path.join(raw_dir, 'runs'), os.path.join(raw_dir, 'logs')):
        os.makedirs(d, exist_ok=True)
    records_path = os.path.join(raw_dir, 'records.jsonl')
    log_path = os.path.join(logs_dir, 'sweep.log')

    counts = [int(x) for x in args.counts.split(',') if x.strip()]
    logf = open(log_path, 'a')
    recf = open(records_path, 'w')

    def log(msg):
        line = f'{datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")} {msg}'
        print(line, flush=True)
        logf.write(line + '\n')
        logf.flush()

    openssl_version = subprocess.run(['openssl', 'version'], capture_output=True,
                                     text=True).stdout.strip()
    meta = {
        'tool': 'sweep_instrumented',
        'generated_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'python': sys.version.split()[0],
        'platform': platform.platform(),
        'openssl': openssl_version,
        'instrumented_toolkit': TOOLKIT,
        'counts': counts,
        'variants': [v[0] for v in VARIANTS],
        'repeats': args.repeats,
        'repeats_512': args.repeats_512,
        'master_seed': args.master_seed,
        'zone_template': 'bench.mtl.test. with N distinct A RRsets and dual ZONEMD',
        'inception': INCEPTION,
        'expiration': EXPIRATION,
        'at_time': EVAL_TIME,
        'profile': 'complete',
        'mtl_draft_alg19': '07',
        'warmup': bool(args.warmup),
    }
    with open(os.path.join(raw_dir, 'sweep_meta.json'), 'w') as f:
        json.dump(meta, f, indent=2, sort_keys=True)
        f.write('\n')

    order_info = {'master_seed': args.master_seed, 'counts': {}}
    log(f'start counts={counts} repeats={args.repeats} repeats_512={args.repeats_512} '
        f'master_seed={args.master_seed} openssl={openssl_version}')

    with tempfile.TemporaryDirectory(prefix='sweep-work-', dir=work_dir) as td:
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
            p = subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                                '-pkeyopt', f'hexseed:{seed}', '-out', path],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f'openssl genpkey failed: {p.stderr}')

        def run_one(count, variant, algorithm, extra, zone_path, td, phase,
                    repeat, seed, order, position):
            run_id = f'{variant}-{count}-' + (f'r{repeat}' if phase == 'recorded' else 'warmup')
            run_dir = os.path.join(td, run_id)
            os.makedirs(run_dir, exist_ok=True)
            cdir = os.path.join(run_dir, 'counters')
            os.makedirs(cdir, exist_ok=True)
            signed = os.path.join(run_dir, f'{variant}-{count}.signed')
            ds = os.path.join(run_dir, f'{variant}-{count}.ds')
            mint_c = os.path.join(cdir, 'Mint.json')
            assay_c = os.path.join(cdir, 'Assay.json')
            zoned_c = os.path.join(cdir, 'ZonedUp.json')

            mint_env = clean_env()
            mint_env['MTL_COUNTERS_OUT'] = mint_c
            sign_cmd = [sys.executable, MINT, zone_path,
                        '--algorithm', str(algorithm), '--ksk', ksk, '--zsk', zsk,
                        '--zonemd', 'sha384', '--zonemd', 'sha512',
                        '--inception', INCEPTION, '--expiration', EXPIRATION,
                        '--out', signed, '--ds-out', ds,
                        '--work-dir', os.path.join(run_dir, 'sign-work'),
                        '--quiet'] + extra
            p_sign, sign_wall, _ = timed(sign_cmd, env=mint_env)
            if p_sign.returncode != 0:
                raise RuntimeError(f'{run_id}: Mint failed: {p_sign.stderr[-500:]}')
            mint_doc = read_counter(mint_c)

            stats = rrsig_stats(signed, algorithm)
            stats.update({
                'input_rrsets': count,
                'algorithm': algorithm,
                'variant': variant,
                'sign_wall_seconds': sign_wall,
                'signed_zone_bytes': os.path.getsize(signed),
                'unsigned_zone_bytes': os.path.getsize(zone_path),
                'ml_dsa_sign_ops_model': (
                    stats['rrsig_count'] if algorithm == 18
                    else stats['unique_signed_ladders']),
            })

            assay_cmd = [sys.executable, ASSAY, signed, '--profile', 'complete',
                         '--require-algorithms', str(algorithm),
                         '--at-time', EVAL_TIME, '--json']
            if algorithm == 19:
                assay_cmd += ['--mtl-draft', '07']
            assay_env = clean_env()
            assay_env['ASSAY_WORK'] = os.path.join(run_dir, 'assay-work')
            assay_env['MTL_COUNTERS_OUT'] = assay_c
            mem_file = os.path.join(run_dir, 'assay.rss')
            p_assay, verify_wall, rss = timed(assay_cmd, env=assay_env,
                                              memory_file=mem_file)
            assay_doc = read_counter(assay_c)
            obj = assay_json(p_assay.stdout)
            verify_ok = bool(obj and obj.get('ok') and p_assay.returncode == 0)
            stats.update({
                'verify_wall_seconds': verify_wall,
                'verify_peak_rss_kib': rss,
                'verify_ok': verify_ok,
                'verify_ml_dsa_ops_model': (
                    stats['rrsig_count'] if algorithm == 18
                    else stats['unique_signed_ladders']),
            })

            zoned_env = clean_env()
            zoned_env['MTL_COUNTERS_OUT'] = zoned_c
            zcmd = [sys.executable, ZONEDUP, '--require-all', signed]
            p_zoned, zoned_wall, _ = timed(zcmd, env=zoned_env)
            zoned_doc = read_counter(zoned_c)
            zoned_ok = p_zoned.returncode == 0 and 'valid=2' in p_zoned.stdout
            stats.update({
                'zonemd_wall_seconds': zoned_wall,
                'zonemd_ok': zoned_ok,
            })

            if phase == 'recorded':
                rlog_dir = os.path.join(raw_dir, 'logs', run_id)
                os.makedirs(rlog_dir, exist_ok=True)
                for tag, proc in (('mint', p_sign), ('assay', p_assay), ('zonemd', p_zoned)):
                    with open(os.path.join(rlog_dir, tag + '.out'), 'w') as f:
                        f.write(proc.stdout)
                    with open(os.path.join(rlog_dir, tag + '.err'), 'w') as f:
                        f.write(proc.stderr)
                record = {
                    'run_id': run_id,
                    'phase': 'recorded',
                    'count': count,
                    'variant': variant,
                    'algorithm': algorithm,
                    'repeat': repeat,
                    'order_seed': seed,
                    'order': order,
                    'position_in_order': position,
                    'sign_ok': p_sign.returncode == 0,
                    'verify_ok': verify_ok,
                    'zonemd_ok': zoned_ok,
                    'sign_wall_seconds': sign_wall,
                    'verify_wall_seconds': verify_wall,
                    'zonemd_wall_seconds': zoned_wall,
                    'verify_peak_rss_kib': rss,
                    'signed_zone_bytes': stats['signed_zone_bytes'],
                    'unsigned_zone_bytes': stats['unsigned_zone_bytes'],
                    'total_rrsig_payload_bytes': stats['total_rrsig_payload_bytes'],
                    'min_rrsig_bytes': stats['min_rrsig_bytes'],
                    'max_rrsig_bytes': stats['max_rrsig_bytes'],
                    'rrsig_count': stats['rrsig_count'],
                    'full_rrsig_count': stats['full_rrsig_count'],
                    'condensed_rrsig_count': stats['condensed_rrsig_count'],
                    'unique_signed_ladders': stats['unique_signed_ladders'],
                    'ml_dsa_sign_ops_model': stats['ml_dsa_sign_ops_model'],
                    'verify_ml_dsa_ops_model': stats['verify_ml_dsa_ops_model'],
                    'assay_result': obj,
                    'counters': {
                        'Mint': mint_doc,
                        'Assay': assay_doc,
                        'ZonedUp': zoned_doc,
                    },
                }
                recf.write(json.dumps(record, sort_keys=True) + '\n')
                recf.flush()
                with open(os.path.join(raw_dir, 'runs', run_id + '.json'), 'w') as f:
                    json.dump(record, f, indent=2, sort_keys=True)
                    f.write('\n')
                log(f"REC {run_id} pos={position} sign={sign_wall:.4f} "
                    f"verify={verify_wall:.4f} zonedup={zoned_wall:.4f} "
                    f"rss={rss} ok={verify_ok}/{zoned_ok} "
                    f"mldsa_v={assay_doc['counters'].get('mldsa_verify_calls')} "
                    f"cshake={assay_doc['counters'].get('cshake128_calls_total')} "
                    f"proof={assay_doc['counters'].get('proof_root_calls')}")
            else:
                log(f"WARM {run_id} order={order} sign={sign_wall:.4f} "
                    f"verify={verify_wall:.4f} zonedup={zoned_wall:.4f} "
                    f"ok={verify_ok}/{zoned_ok}")
            return stats

        for ci, count in enumerate(counts):
            zone_path = os.path.join(td, f'bench-{count}.zone')
            with open(zone_path, 'w') as f:
                f.write(build_zone(count))
            reps = args.repeats_512 if count == 512 else args.repeats
            wseed = args.master_seed + 1000 * ci + 500
            worder = list(VARIANTS)
            random.Random(wseed).shuffle(worder)
            order_info['counts'][str(count)] = {
                'warmup_seed': wseed,
                'warmup_order': [v[0] for v in worder],
                'repeats': {},
            }
            if args.warmup:
                log(f'WARMUP count={count} seed={wseed} order={[v[0] for v in worder]}')
                for pos, (variant, algorithm, extra) in enumerate(worder, 1):
                    run_one(count, variant, algorithm, extra, zone_path, td, 'warmup',
                            0, wseed, [v[0] for v in worder], pos)
            for r in range(1, reps + 1):
                seed = args.master_seed + 1000 * ci + r
                order = list(VARIANTS)
                random.Random(seed).shuffle(order)
                order_names = [v[0] for v in order]
                order_info['counts'][str(count)]['repeats'][str(r)] = {
                    'seed': seed,
                    'order': order_names,
                }
                log(f'REPEAT count={count} repeat={r}/{reps} seed={seed} order={order_names}')
                for pos, (variant, algorithm, extra) in enumerate(order, 1):
                    run_one(count, variant, algorithm, extra, zone_path, td, 'recorded',
                            r, seed, order_names, pos)
            with open(os.path.join(raw_dir, 'order.json'), 'w') as f:
                json.dump(order_info, f, indent=2, sort_keys=True)
                f.write('\n')

    recf.close()
    logf.close()


if __name__ == '__main__':
    sys.exit(main())
