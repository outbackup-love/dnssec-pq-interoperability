#!/usr/bin/env python3
"""Generate fresh deterministic fixtures for the A5 reference snapshot.

Deterministic inputs: fixed ML-DSA-44 key seeds, fixed zone template and a fixed
Mint --seed-hex.  Outputs go to ../fixtures (relative to this script).
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLKIT = os.path.join(ROOT, 'toolkit')
KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
MINT_SEED = 'ab' * 32
INCEPTION = '20261215000000'
EXPIRATION = '20270114000000'
AT_TIME = '20261222000000'


def run(cmd, env=None, check=True):
    p = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise SystemExit(f'FAILED: {cmd[:4]}... rc={p.returncode}\n{p.stderr[-800:]}')
    return p


def make_zone(path, count):
    lines = ["$ORIGIN bench.mtl.test.", "$TTL 300",
             "@ IN SOA ns1.bench.mtl.test. hostmaster.bench.mtl.test. 2026122201 300 60 86400 300",
             "@ IN NS ns1.bench.mtl.test.", "@ IN A 192.0.2.10", "ns1 IN A 192.0.2.53"]
    lines += [f"r{i:05d} IN A 192.0.2.{1 + (i % 254)}" for i in range(count)]
    with open(path, 'w') as f:
        f.write("\n".join(lines) + "\n")


def env_native():
    env = dict(os.environ)
    env['MTL_CSHAKE_LIB'] = os.path.join(TOOLKIT, 'libmtlcshake.so')
    return env


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=os.path.join(ROOT, 'fixtures'))
    ap.add_argument('--count', type=int, default=1024)
    args = ap.parse_args()
    out = args.out
    os.makedirs(out, exist_ok=True)
    env = env_native()
    ksk = os.path.join(out, 'ksk.pem')
    zsk = os.path.join(out, 'zsk.pem')
    for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
        if not os.path.exists(path):
            run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                 '-pkeyopt', f'hexseed:{seed}', '-out', path])
    zone = os.path.join(out, f'bench-{args.count}.zone')
    make_zone(zone, args.count)
    wd = tempfile.mkdtemp(prefix='a5fix-')
    for alg, tag, extra in ((19, 'a19full', ['--mtl-draft', '07', '--mtl-tree', 'packed']),
                            (18, 'alg18full', [])):
        signed = os.path.join(out, f'{tag}-{args.count}.signed')
        ds = os.path.join(out, f'{tag}-{args.count}.ds')
        run([sys.executable, os.path.join(TOOLKIT, 'Mint'), zone,
             '--algorithm', str(alg), '--ksk', ksk, '--zsk', zsk,
             '--inception', INCEPTION, '--expiration', EXPIRATION,
             '--deterministic', '--seed-hex', MINT_SEED, '--hash-backend', 'native',
             '--out', signed, '--ds-out', ds, '--work-dir', wd, '--quiet'] + extra, env=env)
    # Tampered copy: flip one base64 character in the first RRSIG signature field.
    src = os.path.join(out, f'a19full-{args.count}.signed')
    tam = os.path.join(out, f'a19full-{args.count}-tampered.signed')
    flipped = False
    with open(src) as f, open(tam, 'w') as g:
        for line in f:
            if not flipped and '\tRRSIG\t' in line:
                parts = line.rstrip('\n').split('\t')
                fields = parts[-1].split(' ')
                sig = fields[-1]
                mid = len(sig) // 2
                ch = sig[mid]
                fields[-1] = sig[:mid] + ('B' if ch == 'A' else 'A') + sig[mid + 1:]
                parts[-1] = ' '.join(fields)
                g.write('\t'.join(parts) + '\n')
                flipped = True
            else:
                g.write(line)
    if not flipped:
        raise SystemExit('no RRSIG line found to tamper')
    shutil.rmtree(wd, ignore_errors=True)
    # quick self-check
    base = run([sys.executable, os.path.join(TOOLKIT, 'Assay'), src, '--profile', 'complete',
                '--require-algorithms', '19', '--at-time', AT_TIME, '--mtl-draft', '07',
                '--hash-backend', 'native', '--json'], env=env)
    bad = run([sys.executable, os.path.join(TOOLKIT, 'Assay'), tam, '--profile', 'complete',
               '--require-algorithms', '19', '--at-time', AT_TIME, '--mtl-draft', '07',
               '--hash-backend', 'native', '--json'], env=env, check=False)
    ok_good = '"ok": true' in base.stdout.strip().splitlines()[-1]
    ok_bad = bad.returncode != 0
    if not ok_good or not ok_bad:
        raise SystemExit(f'fixture self-check failed: good_ok={ok_good} tampered_fails={ok_bad}')
    # manifest
    names = sorted(os.listdir(out))
    with open(os.path.join(out, 'SHA256SUMS'), 'w') as m:
        for name in names:
            if name == 'SHA256SUMS':
                continue
            p = os.path.join(out, name)
            if os.path.isfile(p):
                h = hashlib.sha256(open(p, 'rb').read()).hexdigest()
                m.write(f'{h}  {name}\n')
    print(f'fixtures written to {out}:')
    for line in open(os.path.join(out, 'SHA256SUMS')):
        print(' ', line.rstrip())


if __name__ == '__main__':
    main()
