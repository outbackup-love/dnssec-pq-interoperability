#!/usr/bin/env python3
"""Measure algorithm 18 and algorithm 19 signing, verification and sizes.

Generates an unsigned test zone with N distinct A RRsets, signs it with Mint
for algorithm 18 and algorithm 19 draft 07 (full and --mtl-dedup), verifies
each signed zone with Assay and ZonedUp, and records wall time, signature
payload sizes, full/condensed counts, exact-ladder counts and peak Assay RSS.

These are local toolkit measurements, not DNS traffic measurements and not a
BIND implementation benchmark. Optional BIND measurements remain separate.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import shutil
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--counts', default='1,16,64,256',
                    help='comma-separated A RRset counts to sign and verify')
    ap.add_argument('--theoretical-counts', default='64,4096')
    ap.add_argument('--at-time', default=EVAL_TIME)
    ap.add_argument('--out-json')
    ap.add_argument('--out-md')
    args = ap.parse_args()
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
        for count in counts:
            zone_path = os.path.join(td, f'bench-{count}.zone')
            zone_text = build_zone(count)
            open(zone_path, 'w').write(zone_text)
            for algorithm, variant, extra in (
                    (18, 'alg18', []),
                    (19, 'alg19-full', ['--mtl-draft', '07']),
                    (19, 'alg19-dedup', ['--mtl-draft', '07', '--mtl-dedup'])):
                name = f'{variant}-{count}'
                signed = os.path.join(td, name + '.signed')
                ds = os.path.join(td, name + '.ds')
                sign_cmd = [sys.executable, MINT, zone_path,
                            '--algorithm', str(algorithm), '--ksk', ksk, '--zsk', zsk,
                            '--zonemd', 'sha384', '--zonemd', 'sha512',
                            '--inception', INCEPTION, '--expiration', EXPIRATION,
                            '--out', signed, '--ds-out', ds,
                            '--work-dir', os.path.join(td, 'sign-' + name),
                            '--quiet'] + extra
                p, sign_wall, _rss = timed(sign_cmd)
                if p.returncode != 0:
                    errors.append(f'{name}: Mint failed: {p.stderr[-300:]}')
                    continue
                stats = rrsig_stats(signed, algorithm)
                stats.update({
                    'input_rrsets': count,
                    'algorithm': algorithm,
                    'variant': variant,
                    'sign_wall_seconds': round(sign_wall, 4),
                    'signed_zone_bytes': os.path.getsize(signed),
                    'unsigned_zone_bytes': os.path.getsize(zone_path),
                    'ml_dsa_sign_ops_model': (
                        stats['rrsig_count'] if algorithm == 18
                        else stats['unique_signed_ladders']),
                })
                assay_cmd = [sys.executable, ASSAY, signed, '--profile', 'complete',
                             '--require-algorithms', str(algorithm),
                             '--at-time', args.at_time, '--json']
                if algorithm == 19:
                    assay_cmd += ['--mtl-draft', '07']
                assay_env = {**os.environ, 'ASSAY_WORK': os.path.join(td, 'assay-' + name)}
                mem_file = os.path.join(td, 'assay-' + name + '.rss')
                p, verify_wall, rss = timed(assay_cmd, env=assay_env, memory_file=mem_file)
                obj = assay_json(p.stdout)
                stats.update({
                    'verify_wall_seconds': round(verify_wall, 4),
                    'verify_peak_rss_kib': rss,
                    'verify_ok': bool(obj and obj.get('ok') and p.returncode == 0),
                    'verify_ml_dsa_ops_model': (
                        stats['rrsig_count'] if algorithm == 18
                        else stats['unique_signed_ladders']),
                })
                if not stats['verify_ok']:
                    errors.append(f'{name}: Assay failed: {p.stdout[-300:]} {p.stderr[-200:]}')
                zcmd = [sys.executable, ZONEDUP, '--require-all', signed]
                p, zoned_wall, _ = timed(zcmd)
                stats.update({
                    'zonemd_wall_seconds': round(zoned_wall, 4),
                    'zonemd_ok': p.returncode == 0 and 'valid=2' in p.stdout,
                })
                if not stats['zonemd_ok']:
                    errors.append(f'{name}: ZonedUp failed: {p.stdout[-300:]} {p.stderr[-200:]}')
                measurements.append(stats)
                print(f'{name}: sign={stats["sign_wall_seconds"]}s '
                      f'verify={stats["verify_wall_seconds"]}s '
                      f'rrsigs={stats["rrsig_count"]} '
                      f'payload={stats["total_rrsig_payload_bytes"]}B', flush=True)
        if errors:
            print('\n'.join(errors), file=sys.stderr)
            return 1
        doc = {
            'tool': 'measure-mtl',
            'generated_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'openssl': openssl_version,
            'zone_template': 'bench.mtl.test. with N distinct A RRsets and dual ZONEMD',
            'at_time': args.at_time,
            'counts': counts,
            'theoretical': [theoretical_payload(n) for n in theoretical_counts],
            'measurements': measurements,
            'notes': [
                'Local toolkit measurements, not DNS traffic measurements.',
                'Signing and verification wall times include Python/OpenSSL process startup.',
                'ML-DSA operation models count one sign/verify per algorithm-18 RRSIG and one per unique algorithm-19 signed ladder.',
                'BIND implementation measurements are separate and not included here.',
            ],
        }
        md = [
            '# Algorithm 18/19 MTL measurements',
            '',
            f"Generated {doc['generated_utc']}; OpenSSL {openssl_version}; evaluation time {args.at_time}.",
            '',
            'Zone template: `bench.mtl.test.` with N distinct A RRsets, algorithm-18 or algorithm-19 draft 07 Mint signing, dual ZONEMD. Local toolkit timings include Python/OpenSSL process startup; sizes are presentation-zone and RRSIG signature-field sizes, not DNS wire traffic.',
            '',
            '| Input RRsets | Variant | Sign s | RRSIGs | Full/condensed | Unique ladders | RRSIG payload KiB | Zone KiB | Verify s | Peak RSS KiB | ZONEMD s |',
            '|---:|---|---:|---:|---|---:|---:|---:|---:|---:|---:|',
        ]
        for m in measurements:
            md.append('| {input_rrsets} | {variant} | {sign_wall_seconds} | {rrsig_count} | '
                      '{full_rrsig_count}/{condensed_rrsig_count} | {unique_signed_ladders} | '
                      '{kib:.2f} | {zonekib:.2f} | {verify_wall_seconds} | {rss} | {zonemd_wall_seconds} |'.format(
                          **m,
                          kib=m['total_rrsig_payload_bytes'] / 1024.0,
                          zonekib=m['signed_zone_bytes'] / 1024.0,
                          rss=m['verify_peak_rss_kib']))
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
