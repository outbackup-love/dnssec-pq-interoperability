#!/usr/bin/env python3
"""Time patched BIND dnssec-verify / named-checkzone on Love.

Runs on Love. Each timed child is measured with time.perf_counter_ns() around
Popen..os.wait4(), which also yields per-child rusage (maxrss, user, sys).
Variant order is rotated per repeat (Latin-square rotation) and one untimed
warm-up pass per file precedes the timed repeats.
"""
import argparse
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import time

BIND_BIN = '/opt/bind-9.21/bin/dnssec-verify'
CHECKZONE_BIN = '/opt/bind-9.21/bin/named-checkzone'
ORIGIN = 'bench.mtl.test.'
VARIANTS = ['alg18', 'alg19-full', 'alg19-dedup', 'alg13']


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def run_timed(cmd, scratch, label):
    out_path = os.path.join(scratch, 'child.stdout')
    err_path = os.path.join(scratch, 'child.stderr')
    with open(out_path, 'wb') as fo, open(err_path, 'wb') as fe:
        t0 = time.perf_counter_ns()
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe)
        while True:
            try:
                pid, status, ru = os.wait4(p.pid, 0)
                break
            except InterruptedError:
                continue
        t1 = time.perf_counter_ns()
    rc = os.waitstatus_to_exitcode(status)
    p.returncode = rc
    stdout = open(out_path, 'r', encoding='utf-8', errors='replace').read()
    stderr = open(err_path, 'r', encoding='utf-8', errors='replace').read()
    return {
        'command': cmd,
        'wall_seconds': round((t1 - t0) / 1e9, 6),
        'returncode': rc,
        'signal': status & 0x7f,
        'maxrss_kib': ru.ru_maxrss,
        'user_seconds': round(ru.ru_utime, 6),
        'sys_seconds': round(ru.ru_stime, 6),
        'stdout': stdout,
        'stderr': stderr,
        'ok': rc == 0,
        'zone_fully_signed': 'Zone fully signed:' in (stdout + stderr),
    }


def sys_info():
    def cmd_out(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception as exc:
            return f'error: {exc}'
    return {
        'hostname': socket.gethostname(),
        'uname': platform.uname()._asdict(),
        'nproc': os.cpu_count(),
        'lscpu': cmd_out(['lscpu']),
        'meminfo_head': '\n'.join(open('/proc/meminfo').read().splitlines()[:5]),
        'loadavg': open('/proc/loadavg').read().strip(),
        'dnssec_verify_path': BIND_BIN,
        'dnssec_verify_sha256': sha256_file(BIND_BIN),
        'dnssec_verify_V': cmd_out([BIND_BIN, '-V']),
        'named_checkzone_path': CHECKZONE_BIN,
        'named_checkzone_sha256': sha256_file(CHECKZONE_BIN),
        'named_checkzone_V': cmd_out([CHECKZONE_BIN, '-v']),
        'openssl_version': cmd_out(['openssl', 'version']),
        'zone_hashes': {
            f: sha256_file(os.path.join(ZONES, f))
            for f in sorted(os.listdir(ZONES)) if f.endswith('.signed') or f.endswith('.zone')
        },
    }


def main():
    global ZONES
    ap = argparse.ArgumentParser()
    ap.add_argument('--zones', required=True)
    ap.add_argument('--scratch', required=True)
    ap.add_argument('--counts', default='1,16,64,256,512')
    ap.add_argument('--repeats-default', type=int, default=6)
    ap.add_argument('--repeats-512', type=int, default=3)
    ap.add_argument('--checkzone-repeats', type=int, default=3)
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    ZONES = args.zones
    os.makedirs(args.scratch, exist_ok=True)
    if os.path.dirname(args.out):
        os.makedirs(os.path.dirname(args.out), exist_ok=True)

    counts = [int(x) for x in args.counts.split(',') if x.strip()]
    started_utc = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    info = sys_info()

    verify_runs = []
    warmups = []
    checkzone_runs = []
    skipped = []
    for count in counts:
        present = []
        files = {}
        for variant in VARIANTS:
            path = os.path.join(ZONES, f'{variant}-{count}.signed')
            if os.path.exists(path):
                present.append(variant)
                files[variant] = path
            else:
                skipped.append(f'{variant}-{count} missing')
        if not present:
            continue
        # Untimed warm-up (page cache, dynamic loader) for every file.
        for variant in present:
            cmd = [BIND_BIN, '-o', ORIGIN, files[variant]]
            r = run_timed(cmd, args.scratch, f'warm-{variant}-{count}')
            r.update({'variant': variant, 'count': count, 'phase': 'dnssec-verify-warmup'})
            warmups.append(r)
        repeats = args.repeats_512 if count == 512 else args.repeats_default
        for rep in range(repeats):
            offset = rep % len(present)
            order = present[offset:] + present[:offset]
            for variant in order:
                cmd = [BIND_BIN, '-o', ORIGIN, files[variant]]
                r = run_timed(cmd, args.scratch, f'{variant}-{count}-{rep}')
                r.update({
                    'variant': variant,
                    'count': count,
                    'repeat': rep,
                    'position_in_repeat': order.index(variant),
                    'order_for_repeat': list(order),
                    'phase': 'dnssec-verify',
                    'zone_path': files[variant],
                })
                verify_runs.append(r)
        # named-checkzone: zone parse/load without DNSSEC verification.
        for rep in range(args.checkzone_repeats):
            offset = rep % len(present)
            order = present[offset:] + present[:offset]
            for variant in order:
                cmd = [CHECKZONE_BIN, ORIGIN, files[variant]]
                r = run_timed(cmd, args.scratch, f'cz-{variant}-{count}-{rep}')
                r.update({
                    'variant': variant,
                    'count': count,
                    'repeat': rep,
                    'position_in_repeat': order.index(variant),
                    'order_for_repeat': list(order),
                    'phase': 'named-checkzone',
                    'zone_path': files[variant],
                })
                checkzone_runs.append(r)

    # Unsigned-zone failure path baseline (smallest zone) if present.
    unsigned_baseline = []
    upath = os.path.join(ZONES, 'bench-1.zone')
    if os.path.exists(upath):
        for tool, phase in ((BIND_BIN, 'dnssec-verify-unsigned'),
                            (CHECKZONE_BIN, 'named-checkzone-unsigned')):
            cmd = ([tool, '-o', ORIGIN, upath] if tool == BIND_BIN
                   else [tool, ORIGIN, upath])
            r = run_timed(cmd, args.scratch, 'unsigned')
            r.update({'phase': phase, 'zone_path': upath, 'variant': 'unsigned', 'count': 1})
            unsigned_baseline.append(r)

    result = {
        'started_utc': started_utc,
        'finished_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'origin_flag': ORIGIN,
        'notes': [
            'Wall time uses time.perf_counter_ns around Popen..os.wait4 on Love; ssh latency excluded.',
            'maxrss_kib/user_seconds/sys_seconds come from os.wait4 rusage of the timed child.',
            'One untimed warm-up per file precedes timed repeats; files are in page cache.',
            'Variant order rotates cyclically per repeat.',
            'dnssec-verify is offline zone-file verification, not live query-path validation.',
        ],
        'system_before': info,
        'system_after': {
            'loadavg': open('/proc/loadavg').read().strip(),
            'meminfo_head': '\n'.join(open('/proc/meminfo').read().splitlines()[:5]),
        },
        'config': {
            'counts': counts,
            'repeats_default': args.repeats_default,
            'repeats_512': args.repeats_512,
            'checkzone_repeats': args.checkzone_repeats,
            'variants': VARIANTS,
        },
        'skipped': skipped,
        'warmups': warmups,
        'dnssec_verify': verify_runs,
        'named_checkzone': checkzone_runs,
        'unsigned_baseline': unsigned_baseline,
    }
    text = json.dumps(result, indent=1)
    with open(args.out, 'w') as f:
        f.write(text + '\n')
    print(text)


if __name__ == '__main__':
    main()
