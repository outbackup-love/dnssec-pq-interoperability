#!/usr/bin/env python3
"""Optional patched-BIND draft 07 cross-check.

Generates a Mint-signed algorithm-19 zone with full and --mtl-dedup signatures
and verifies the draft 07 zone with a patched BIND dnssec-verify. The draft 05
control must be rejected under draft 07 framing. Not part of the default
offline CI because stock BIND has no algorithm 19.
"""
import argparse
import base64
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MINT = os.path.join(REPO, 'Mint')
ASSAY = os.path.join(REPO, 'Assay')
KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
SIGN_SEED = 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf'

ZONE = '''$ORIGIN cross.test.
$TTL 300
@ IN SOA ns1.cross.test. hostmaster.cross.test. 2026122001 300 60 86400 300
@ IN NS ns1.cross.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
mail IN A 192.0.2.25
txt1 IN TXT "one"
txt2 IN TXT "two"
'''


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bind-bin', required=True,
                    help='directory containing the patched-BIND dnssec-verify binary')
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    dnssec_verify = os.path.join(args.bind_bin, 'dnssec-verify')
    if not os.access(dnssec_verify, os.X_OK):
        raise RuntimeError(f'not executable: {dnssec_verify}')
    checks = 0
    with tempfile.TemporaryDirectory(prefix='bind-crosscheck-', dir=args.work_dir) as td:
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
            run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                 '-pkeyopt', f'hexseed:{seed}', '-out', path])
        zone = os.path.join(td, 'cross.test.zone')
        open(zone, 'w').write(ZONE)

        def sign(name, extra):
            signed = os.path.join(td, name + '.signed')
            cmd = [sys.executable, MINT, zone, '--algorithm', '19',
                   '--ksk', ksk, '--zsk', zsk,
                   '--inception', '20261215000000',
                   '--expiration', '20270114000000',
                   '--work-dir', os.path.join(td, 'sign-' + name),
                   '--deterministic', '--seed-hex', SIGN_SEED,
                   '--out', signed, '--quiet'] + extra
            run(cmd)
            return signed

        full = sign('draft07-full', ['--mtl-draft', '07'])
        dedup = sign('draft07-dedup', ['--mtl-draft', '07', '--mtl-dedup'])
        draft05 = sign('draft05', [])

        alg19 = []
        for line in open(dedup):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] == 'RRSIG':
                f = parts[4].split()
                if len(f) >= 9 and f[1] == '19':
                    alg19.append(base64.b64decode(f[8]))
        if not any(len(sig) > 2568 for sig in alg19):
            raise AssertionError('draft 07 dedup fixture has no multi-leaf full signature')
        if not any(len(sig) < 500 for sig in alg19):
            raise AssertionError('draft 07 dedup fixture has no condensed signature')
        checks += 1

        for label, path in (('full', full), ('dedup', dedup)):
            p = run([dnssec_verify, '-o', 'cross.test.', path])
            if 'Zone fully signed' not in p.stderr and 'Zone fully signed' not in p.stdout:
                raise AssertionError(f'BIND did not verify draft 07 {label}\n{p.stdout}\n{p.stderr}')
            if 'MTLMLDSA44' not in (p.stdout + p.stderr):
                raise AssertionError(f'BIND output lacks MTLMLDSA44 for {label}')
            checks += 1

        p = subprocess.run([dnssec_verify, '-o', 'cross.test.', draft05],
                           capture_output=True, text=True)
        if p.returncode == 0:
            raise AssertionError(f'BIND accepted draft 05 control as draft 07\n{p.stdout}\n{p.stderr}')
        checks += 1

        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay-work')
        p = subprocess.run([sys.executable, ASSAY, dedup, '--mtl-draft', '07',
                            '--at-time', '20261220000000',
                            '--require-algorithms', '19'],
                           capture_output=True, text=True, env=env)
        if p.returncode != 0 or 'PASS' not in p.stdout:
            raise AssertionError(f'Assay rejected the draft 07 dedup fixture\n{p.stdout}\n{p.stderr}')
        checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
