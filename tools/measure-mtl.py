#!/usr/bin/env python3
"""Measure algorithm 18 and algorithm 19 signing, verification and sizes.

Generates an unsigned test zone with N distinct A RRsets, signs it with Mint
for algorithm 18 and algorithm 19 draft 07 (full and --mtl-dedup), verifies
each signed zone with Assay and ZonedUp, and records wall time, signature
payload sizes, full/condensed counts, exact-ladder counts and peak Assay RSS.
With --warmup and --repeats it runs warm-up and repeated rounds in shuffled
variant order and reports medians and spread. Each Mint, Assay and ZonedUp
process receives MTL_COUNTERS_OUT and writes measured invocation counters and
component timers, which are attached to the JSON records and summarised.

These are local toolkit measurements, not DNS traffic measurements and not a
BIND implementation benchmark. Optional BIND and C-cSHAKE diagnostics are
separate evidence captures.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MINT = os.path.join(REPO, 'Mint')
ASSAY = os.path.join(REPO, 'Assay')
ZONEDUP = os.path.join(REPO, 'ZonedUp')
KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
INCEPTION = '20261215000000'
EXPIRATION = '20270114000000'
EVAL_TIME = '20261220000000'
VARIANTS = (
    (18, 'alg18', []),
    (19, 'alg19-full', ['--mtl-draft', '07']),
    (19, 'alg19-dedup', ['--mtl-draft', '07', '--mtl-dedup']),
)
SUMMARY_METRICS = (
    'sign_wall_seconds', 'verify_wall_seconds', 'zonemd_wall_seconds',
    'verify_peak_rss_kib', 'signed_zone_bytes', 'unsigned_zone_bytes',
    'total_rrsig_payload_bytes', 'rrsig_count', 'full_rrsig_count',
    'condensed_rrsig_count', 'unique_signed_ladders',
    'ml_dsa_sign_ops_model', 'verify_ml_dsa_ops_model',
    'ml_dsa_sign_calls_actual', 'ml_dsa_verify_calls_actual',
    'pkey_convert_calls_actual', 'pkeyutl_verify_calls_actual',
    'openssl_sign_subprocess_launches_actual',
    'cshake128_calls_actual', 'keccak_f_calls_actual',
    'proof_root_calls_actual', 'parse_signature_calls_actual',
    'parse_signed_ladder_calls_actual', 'ladder_cache_lookups_actual',
    'ladder_cache_hits_actual', 'ladder_cache_misses_actual',
    'ladder_cache_entries_retained_actual',
    'condensed_candidate_ladders_examined_actual',
    'mtl_preverify_calls_actual', 'mtl_verify_calls_actual',
    'mint_cshake128_calls_actual', 'mint_cshake128_seconds',
    'assay_parse_zone_seconds', 'signed_message_seconds',
    'parse_signed_ladder_seconds', 'mldsa_verify_seconds',
    'proof_root_seconds', 'cshake128_seconds', 'mtl_verify_seconds',
)


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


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


def theoretical_payload(count):
    """Payload model for one perfect-binary node set with N power-of-two RRsets."""
    if count < 1 or count & (count - 1):
        raise ValueError('theoretical count must be a positive power of two')
    depth = count.bit_length() - 1
    condensed = 76 + 16 * depth
    ladder = 36 + 32 + 4 + 2420
    full = condensed + ladder
    return {
        'rrset_count': count,
        'alg18_ml_dsa_bytes': count * 2420,
        'alg19_condensed_bytes': condensed,
        'alg19_full_bytes': full,
        'alg19_full_total_bytes': count * full,
        'alg19_dedup_total_bytes': full + (count - 1) * condensed,
        'note': 'one node set, one ladder, one perfect binary rung; excludes DNSKEY/RRSIG/header/transport overhead',
    }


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
    p = run(real_cmd, env=env)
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
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def counter_view(docs):
    mint = (docs.get('Mint') or {}).get('counters', {})
    assay = (docs.get('Assay') or {}).get('counters', {})
    mint_t = (docs.get('Mint') or {}).get('timers_seconds', {})
    assay_t = (docs.get('Assay') or {}).get('timers_seconds', {})
    return {
        'ml_dsa_sign_calls_actual': mint.get('ml_dsa_sign_calls_total'),
        'openssl_sign_subprocess_launches_actual': mint.get('openssl_sign_subprocess_launches'),
        'mint_cshake128_calls_actual': mint.get('cshake128_calls_total'),
        'mint_cshake128_seconds': mint_t.get('cshake128_seconds'),
        'ml_dsa_verify_calls_actual': assay.get('mldsa_verify_calls'),
        'pkey_convert_calls_actual': assay.get('mldsa_pkey_convert_calls'),
        'pkeyutl_verify_calls_actual': assay.get('mldsa_pkeyutl_verify_calls'),
        'cshake128_calls_actual': assay.get('cshake128_calls_total'),
        'keccak_f_calls_actual': assay.get('keccak_f_calls'),
        'proof_root_calls_actual': assay.get('proof_root_calls'),
        'parse_signature_calls_actual': assay.get('parse_signature_calls'),
        'parse_signed_ladder_calls_actual': assay.get('parse_signed_ladder_calls'),
        'ladder_cache_lookups_actual': assay.get('ladder_cache_lookups'),
        'ladder_cache_hits_actual': assay.get('ladder_cache_hits'),
        'ladder_cache_misses_actual': assay.get('ladder_cache_misses'),
        'ladder_cache_entries_retained_actual': assay.get('ladder_cache_entries_retained'),
        'condensed_candidate_ladders_examined_actual': assay.get('condensed_candidate_ladders_examined'),
        'mtl_preverify_calls_actual': assay.get('mtl_preverify_calls'),
        'mtl_verify_calls_actual': assay.get('mtl_verify_calls'),
        'assay_parse_zone_seconds': assay_t.get('assay_parse_zone_seconds'),
        'signed_message_seconds': assay_t.get('signed_message_seconds'),
        'parse_signed_ladder_seconds': assay_t.get('parse_signed_ladder_seconds'),
        'mldsa_verify_seconds': assay_t.get('mldsa_verify_seconds'),
        'proof_root_seconds': assay_t.get('proof_root_seconds'),
        'cshake128_seconds': assay_t.get('cshake128_seconds'),
        'mtl_verify_seconds': assay_t.get('mtl_verify_seconds'),
    }


def describe(values):
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return {
        'n': len(vals),
        'median': statistics.median(vals),
        'min': min(vals),
        'max': max(vals),
        'mean': statistics.fmean(vals),
        'stdev': statistics.stdev(vals) if len(vals) > 1 else 0.0,
    }


def summarise(measurements):
    groups = {}
    for m in measurements:
        groups.setdefault((m['input_rrsets'], m['variant']), []).append(m)
    out = []
    for count in sorted({k[0] for k in groups}):
        for _, variant, _ in VARIANTS:
            rows = groups.get((count, variant), [])
            if not rows:
                continue
            entry = {
                'input_rrsets': count,
                'variant': variant,
                'algorithm': rows[0]['algorithm'],
                'runs': len(rows),
                'sign_ok': all(r['sign_ok'] for r in rows),
                'verify_ok': all(r['verify_ok'] for r in rows),
                'zonemd_ok': all(r['zonemd_ok'] for r in rows),
            }
            for metric in SUMMARY_METRICS:
                stats = describe([r.get(metric) for r in rows])
                if stats is not None:
                    entry[metric] = stats
            out.append(entry)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--counts', default='1,16,64,256',
                    help='comma-separated A RRset counts to sign and verify')
    ap.add_argument('--theoretical-counts', default='64,4096')
    ap.add_argument('--at-time', default=EVAL_TIME)
    ap.add_argument('--repeats', type=int, default=1,
                    help='recorded repeats per count and variant (default 1)')
    ap.add_argument('--repeats-512', type=int, default=None,
                    help='recorded repeats for the 512-RRset count (default --repeats)')
    ap.add_argument('--warmup', type=int, default=0,
                    help='unrecorded warm-up rounds per count (default 0)')
    ap.add_argument('--seed', type=int, default=20261220,
                    help='master seed for shuffled variant order')
    ap.add_argument('--no-shuffle', action='store_true',
                    help='keep alg18, alg19-full, alg19-dedup order every round')
    ap.add_argument('--no-rss', action='store_true',
                    help='skip GNU time and report null peak RSS in individual measurements')
    ap.add_argument('--out-json')
    ap.add_argument('--out-md')
    args = ap.parse_args()
    if not args.no_rss and not os.access('/usr/bin/time', os.X_OK):
        ap.error('peak RSS requires GNU time at /usr/bin/time. Use --no-rss to omit it.')
    if args.repeats < 1 or args.warmup < 0:
        ap.error('--repeats must be at least 1 and --warmup must be 0 or more')
    counts = [int(x) for x in args.counts.split(',') if x.strip()]
    theoretical_counts = [int(x) for x in args.theoretical_counts.split(',') if x.strip()]
    os.makedirs(args.work_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mtl-measure-', dir=args.work_dir) as td:
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
            p = run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                     '-pkeyopt', f'hexseed:{seed}', '-out', path])
            if p.returncode != 0:
                raise RuntimeError(f'openssl genpkey failed: {p.stderr}')
        openssl_version = run(['openssl', 'version']).stdout.strip()
        measurements = []
        errors = []
        order_log = []
        for ci, count in enumerate(counts):
            zone_path = os.path.join(td, f'bench-{count}.zone')
            zone_text = build_zone(count)
            open(zone_path, 'w').write(zone_text)
            reps = args.repeats_512 if (count == 512 and args.repeats_512 is not None) else args.repeats
            rounds = [('warmup', w) for w in range(1, args.warmup + 1)]
            rounds += [('recorded', r) for r in range(1, reps + 1)]
            for phase, round_no in rounds:
                order = list(VARIANTS)
                if not args.no_shuffle and (args.repeats > 1 or args.warmup > 0):
                    oseed = args.seed + 1000 * ci + (500 + round_no if phase == 'warmup' else round_no)
                    random.Random(oseed).shuffle(order)
                order_names = [v[1] for v in order]
                order_log.append({'count': count, 'phase': phase, 'round': round_no,
                                  'order': order_names})
                for pos, (algorithm, variant, extra) in enumerate(order, 1):
                    tag = f'{variant}-{count}' + (f'-r{round_no}' if phase == 'recorded' else f'-warm{round_no}')
                    run_dir = os.path.join(td, tag)
                    os.makedirs(run_dir, exist_ok=True)
                    signed = os.path.join(run_dir, f'{variant}-{count}.signed')
                    ds = os.path.join(run_dir, f'{variant}-{count}.ds')
                    cdir = os.path.join(run_dir, 'counters')
                    os.makedirs(cdir, exist_ok=True)
                    sign_cmd = [sys.executable, MINT, zone_path,
                                '--algorithm', str(algorithm), '--ksk', ksk, '--zsk', zsk,
                                '--zonemd', 'sha384', '--zonemd', 'sha512',
                                '--inception', INCEPTION, '--expiration', EXPIRATION,
                                '--out', signed, '--ds-out', ds,
                                '--work-dir', os.path.join(run_dir, 'sign-work'),
                                '--quiet'] + extra
                    mint_env = clean_env()
                    mint_env['MTL_COUNTERS_OUT'] = os.path.join(cdir, 'Mint.json')
                    p, sign_wall, _rss = timed(sign_cmd, env=mint_env)
                    if p.returncode != 0:
                        errors.append(f'{tag}: Mint failed: {p.stderr[-300:]}')
                        continue
                    stats = rrsig_stats(signed, algorithm)
                    assay_cmd = [sys.executable, ASSAY, signed, '--profile', 'complete',
                                 '--require-algorithms', str(algorithm),
                                 '--at-time', args.at_time, '--json']
                    if algorithm == 19:
                        assay_cmd += ['--mtl-draft', '07']
                    assay_env = clean_env()
                    assay_env['ASSAY_WORK'] = os.path.join(run_dir, 'assay-work')
                    assay_env['MTL_COUNTERS_OUT'] = os.path.join(cdir, 'Assay.json')
                    mem_file = None if args.no_rss else os.path.join(run_dir, 'assay.rss')
                    p_assay, verify_wall, rss = timed(assay_cmd, env=assay_env, memory_file=mem_file)
                    obj = assay_json(p_assay.stdout)
                    verify_ok = bool(obj and obj.get('ok') and p_assay.returncode == 0)
                    zcmd = [sys.executable, ZONEDUP, '--require-all', signed]
                    zenv = clean_env()
                    zenv['MTL_COUNTERS_OUT'] = os.path.join(cdir, 'ZonedUp.json')
                    p_z, zoned_wall, _ = timed(zcmd, env=zenv)
                    zoned_ok = p_z.returncode == 0 and 'valid=2' in p_z.stdout
                    if not verify_ok:
                        errors.append(f'{tag}: Assay failed: {p_assay.stdout[-300:]} {p_assay.stderr[-200:]}')
                    if not zoned_ok:
                        errors.append(f'{tag}: ZonedUp failed: {p_z.stdout[-300:]} {p_z.stderr[-200:]}')
                    docs = {
                        'Mint': read_counter(os.path.join(cdir, 'Mint.json')),
                        'Assay': read_counter(os.path.join(cdir, 'Assay.json')),
                        'ZonedUp': read_counter(os.path.join(cdir, 'ZonedUp.json')),
                    }
                    record = {
                        'input_rrsets': count,
                        'algorithm': algorithm,
                        'variant': variant,
                        'phase': phase,
                        'repeat': round_no,
                        'position_in_order': pos,
                        'order': order_names,
                        'sign_ok': True,
                        'verify_ok': verify_ok,
                        'zonemd_ok': zoned_ok,
                        'sign_wall_seconds': round(sign_wall, 4),
                        'verify_wall_seconds': round(verify_wall, 4),
                        'zonemd_wall_seconds': round(zoned_wall, 4),
                        'verify_peak_rss_kib': rss,
                        'signed_zone_bytes': os.path.getsize(signed),
                        'unsigned_zone_bytes': os.path.getsize(zone_path),
                        'ml_dsa_sign_ops_model': (
                            stats['rrsig_count'] if algorithm == 18
                            else stats['unique_signed_ladders']),
                        'verify_ml_dsa_ops_model': (
                            stats['rrsig_count'] if algorithm == 18
                            else stats['unique_signed_ladders']),
                        'assay_result': obj,
                        'counters': docs,
                    }
                    record.update(stats)
                    record.update(counter_view(docs))
                    if phase == 'recorded':
                        measurements.append(record)
                        print(f"{tag} pos={pos}: sign={record['sign_wall_seconds']}s "
                              f"verify={record['verify_wall_seconds']}s "
                              f"rrsigs={record['rrsig_count']} "
                              f"payload={record['total_rrsig_payload_bytes']}B", flush=True)
                    else:
                        print(f"{tag} pos={pos}: warmup sign={sign_wall:.4f}s "
                              f"verify={verify_wall:.4f}s", flush=True)
                    shutil.rmtree(run_dir, ignore_errors=True)
        if errors:
            print('\n'.join(errors), file=sys.stderr)
            return 1
        summary = summarise(measurements)
        doc = {
            'tool': 'measure-mtl',
            'rss_method': 'disabled' if args.no_rss else 'GNU time %M',
            'generated_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'openssl': openssl_version,
            'zone_template': 'bench.mtl.test. with N distinct A RRsets and dual ZONEMD',
            'at_time': args.at_time,
            'counts': counts,
            'repeats': args.repeats,
            'repeats_512': args.repeats_512,
            'warmup': args.warmup,
            'seed': args.seed,
            'order': order_log,
            'theoretical': [theoretical_payload(n) for n in theoretical_counts],
            'measurements': measurements,
            'summary': summary,
            'notes': [
                'Local toolkit measurements, not DNS traffic measurements.',
                'Signing and verification wall times include Python/OpenSSL process startup.',
                'Operation models count one sign/verify per algorithm-18 RRSIG and one per unique algorithm-19 signed ladder; actual counters are measured when MTL_COUNTERS_OUT is set.',
                'BIND implementation and C-cSHAKE diagnostic measurements are separate evidence captures.',
            ],
        }
        summary_by = {(s['input_rrsets'], s['variant']): s for s in summary}

        def med(key, field):
            stats = summary_by.get(key, {}).get(field)
            return '-' if stats is None else stats['median']

        md = [
            '# Algorithm 18/19 MTL measurements',
            '',
            'Peak RSS measurement was disabled.' if args.no_rss else 'Peak RSS uses GNU time.',
            '',
            f"Generated {doc['generated_utc']}; OpenSSL {openssl_version}; evaluation time {args.at_time}.",
            f"Warm-up rounds: {args.warmup}; recorded repeats: {args.repeats} (512 RRsets: {args.repeats_512 if args.repeats_512 is not None else args.repeats}); seed {args.seed}.",
            '',
            'Zone template: `bench.mtl.test.` with N distinct A RRsets, algorithm-18 or algorithm-19 draft 07 Mint signing, dual ZONEMD. Local toolkit timings include Python/OpenSSL process startup; sizes are presentation-zone and RRSIG signature-field sizes, not DNS wire traffic.',
            '',
            '| Input RRsets | Variant | Runs | Sign s | RRSIGs | Full/condensed | Unique ladders | RRSIG payload KiB | Zone KiB | Verify s | Peak RSS KiB | ZONEMD s |',
            '|---:|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|',
        ]
        for s in summary:
            key = (s['input_rrsets'], s['variant'])
            sign = med(key, 'sign_wall_seconds')
            verify = med(key, 'verify_wall_seconds')
            zonemd = med(key, 'zonemd_wall_seconds')
            rss = med(key, 'verify_peak_rss_kib')
            payload = med(key, 'total_rrsig_payload_bytes')
            zone = med(key, 'signed_zone_bytes')
            rrsigs = med(key, 'rrsig_count')
            full = med(key, 'full_rrsig_count')
            cond = med(key, 'condensed_rrsig_count')
            ladders = med(key, 'unique_signed_ladders')
            md.append(
                f"| {s['input_rrsets']} | {s['variant']} | {s['runs']} | {sign} | {rrsigs} | "
                f"{full}/{cond} | {ladders} | {payload / 1024.0:.2f} | {zone / 1024.0:.2f} | "
                f"{verify} | {rss} | {zonemd} |")
        md += ['', '## Measured counters and component timers (medians)', '',
               '| Input RRsets | Variant | ML-DSA sign | OpenSSL sign | ML-DSA verify | OpenSSL verify | cSHAKE128 | keccak_f | proof_root | cache hit/miss | candidates | verify proof s | verify cSHAKE s | ML-DSA s |',
               '|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|']
        for s in summary:
            key = (s['input_rrsets'], s['variant'])
            def c(field):
                val = med(key, field)
                if isinstance(val, float):
                    return f'{val:.4f}'
                return str(val)
            hv = med(key, 'ladder_cache_hits_actual')
            mv = med(key, 'ladder_cache_misses_actual')
            pkey_conv = med(key, 'pkey_convert_calls_actual')
            pkey_ver = med(key, 'pkeyutl_verify_calls_actual')
            if isinstance(pkey_conv, (int, float)) and isinstance(pkey_ver, (int, float)):
                osub = pkey_conv + pkey_ver
            else:
                osub = '-'
            md.append(
                f"| {s['input_rrsets']} | {s['variant']} | {c('ml_dsa_sign_calls_actual')} | "
                f"{c('openssl_sign_subprocess_launches_actual')} | {c('ml_dsa_verify_calls_actual')} | "
                f"{osub} | {c('cshake128_calls_actual')} | {c('keccak_f_calls_actual')} | "
                f"{c('proof_root_calls_actual')} | {hv}/{mv} | "
                f"{c('condensed_candidate_ladders_examined_actual')} | "
                f"{c('proof_root_seconds')} | {c('cshake128_seconds')} | {c('mldsa_verify_seconds')} |")
        md += ['', '## Theoretical payload model', '',
               '| RRsets in one node set | Alg 18 ML-DSA | Alg 19 full | Alg 19 deduplicated |',
               '|---:|---:|---:|---:|']
        for t in doc['theoretical']:
            md.append(f"| {t['rrset_count']} | {t['alg18_ml_dsa_bytes']/1024:.2f} KiB | "
                      f"{t['alg19_full_total_bytes']/1024:.2f} KiB | "
                      f"{t['alg19_dedup_total_bytes']/1024:.2f} KiB |")
        md += ['', 'Model: one perfect-binary node set, one ladder and one rung; excludes DNSKEY, RRSIG and DNS headers, transport overhead and other node sets. Deduplication assumes the full signature and all condensed signatures are available together.', '']
        if args.out_json:
            with open(args.out_json, 'w') as f:
                json.dump(doc, f, indent=2, sort_keys=True)
                f.write('\n')
        if args.out_md:
            open(args.out_md, 'w').write('\n'.join(md) + '\n')
        if not args.out_json and not args.out_md:
            print('\n'.join(md))
    return 0


if __name__ == '__main__':
    sys.exit(main())
