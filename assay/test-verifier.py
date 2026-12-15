#!/usr/bin/env python3
"""Regression checks for Assay trust-binding and strict input handling.

Runs offline against the committed deterministic vectors.  Uses --work-dir
(for temporary copies and MTL19_WORK) so no files are written to /tmp.
"""
import argparse
import base64
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
VERIFY = os.path.join(HERE, 'verify-mtl19.py')
VECTORS = os.path.join(REPO, 'mint', 'vectors')


def run_verify(zone, work, *extra):
    env = dict(os.environ)
    env['MTL19_WORK'] = work
    return subprocess.run([sys.executable, VERIFY, zone, *extra],
                          capture_output=True, text=True, env=env)


def key_record_id(path, alg, flags=257):
    for line in open(path):
        p = line.split()
        if len(p) > 7 and p[3] == 'DNSKEY' and int(p[4]) == flags and int(p[6]) == alg:
            key = base64.b64decode(''.join(p[7:]))
            rdata = struct.pack('>HBB', flags, 3, alg) + key
            return hashlib.sha256(rdata).hexdigest()
    raise RuntimeError(f'no DNSKEY flags={flags} alg={alg} in {path}')


def mutate_rrsig(src, dst, pred, field, value):
    lines = []
    changed = 0
    for line in open(src):
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 5 and parts[3] == 'RRSIG':
            fields = parts[4].split()
            if pred(fields) and changed == 0:
                fields[field] = value(fields[field]) if callable(value) else value
                line = '\t'.join(parts[:4] + [' '.join(fields)]) + '\n'
                changed += 1
        lines.append(line)
    if changed != 1:
        raise RuntimeError(f'expected 1 mutation, got {changed}')
    open(dst, 'w').writelines(lines)


def mutate_dnskey(src, dst, field, value):
    lines = []
    changed = 0
    for line in open(src):
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 5 and parts[3] == 'DNSKEY' and changed == 0:
            fields = parts[4].split()
            fields[field] = value
            line = '\t'.join(parts[:4] + [' '.join(fields)]) + '\n'
            changed += 1
        lines.append(line)
    if changed != 1:
        raise RuntimeError(f'expected 1 DNSKEY mutation, got {changed}')
    open(dst, 'w').writelines(lines)


def expect_fail(res, needles, label):
    if res.returncode == 0:
        raise AssertionError(f'{label}: expected failure, got PASS\n{res.stdout}')
    if '^FAIL' not in needles and 'FAIL' not in res.stdout:
        raise AssertionError(f'{label}: missing FAIL\n{res.stdout}')
    for needle in needles:
        if needle == '^FAIL':
            if not any(line.startswith('FAIL') for line in res.stdout.splitlines()):
                raise AssertionError(f'{label}: missing FAIL line\n{res.stdout}')
        elif needle not in res.stdout:
            raise AssertionError(f'{label}: missing {needle!r}\n{res.stdout}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='assay-tests-', dir=args.work_dir) as td:
        z19 = os.path.join(VECTORS, 'vector.test.alg19.signed')
        z8 = os.path.join(VECTORS, 'vector.test.alg8.signed')
        kid = key_record_id(z19, 19)
        res = run_verify(z19, os.path.join(td, 'v-good'), '--at-time', '20261220000000',
                         '--require-dnskey-signers', f'19:59830:{kid}')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'exact key id should pass\n{res.stdout}')
        checks += 1
        res = run_verify(z19, os.path.join(td, 'v-bad'), '--at-time', '20261220000000',
                         '--require-dnskey-signers', f'19:59830:{"0" * 64}')
        expect_fail(res, ['MISSING required DNSKEY signer alg=19', 'COVERAGE FAIL'],
                    'wrong key id')
        checks += 1

        # Malformed zone input must be rejected, not silently skipped.
        base = open(z8).read()
        malformed = {
            'directive.zone': '$ORIGIN example.\n',
            'omitted-owner.zone': '   300 IN A 192.0.2.1\n',
            'relative-owner.zone': 'relative 300 IN A 192.0.2.1\n',
            'paren.zone': 'x.example. 300 IN TXT ( "foo" )\n',
            'unknown-type.zone': 'x.example. 300 IN NOPE bar\n',
        }
        for name, add in malformed.items():
            path = os.path.join(td, name)
            open(path, 'w').write(base + add)
            res = run_verify(path, os.path.join(td, 'v-' + name))
            if res.returncode == 0 or not res.stdout.startswith('FAIL:'):
                raise AssertionError(f'{name}: malformed line accepted\n{res.stdout}')
            checks += 1

        # DNSKEY protocol/flags must be semantically valid.
        path = os.path.join(td, 'bad-proto.zone')
        mutate_dnskey(z8, path, 1, '2')
        res = run_verify(path, os.path.join(td, 'v-proto'))
        expect_fail(res, ['protocol=2'], 'DNSKEY protocol')
        checks += 1
        path = os.path.join(td, 'bad-flags.zone')
        mutate_dnskey(z8, path, 0, '1')
        res = run_verify(path, os.path.join(td, 'v-flags'))
        expect_fail(res, ['lacks Zone Key flag'], 'DNSKEY Zone Key flag')
        checks += 1

        # RRSIG labels and signer must match the zone/owner.
        path = os.path.join(td, 'bad-labels.zone')
        mutate_rrsig(z8, path,
                     lambda f: f[0] == 'A' and f[1] == '8',
                     2, lambda v: str(int(v) + 1))
        res = run_verify(path, os.path.join(td, 'v-labels'))
        expect_fail(res, ['labels', 'CRYPTO FAIL'], 'RRSIG labels')
        checks += 1
        path = os.path.join(td, 'bad-signer.zone')
        mutate_rrsig(z8, path,
                     lambda f: f[0] == 'A' and f[1] == '8',
                     7, 'other.example.')
        res = run_verify(path, os.path.join(td, 'v-signer'))
        expect_fail(res, ['signer other.example.', 'CRYPTO FAIL'], 'RRSIG signer')
        checks += 1

        # Coverage separation: alg 19 zone has no alg 13 signatures.
        res = run_verify(z19, os.path.join(td, 'v-cov'), '--at-time', '20261220000000',
                         '--require-algorithms', '13')
        expect_fail(res, ['MISSING required alg13 RRSIG', 'COVERAGE FAIL'], 'coverage')
        if 'CRYPTO PASS' not in res.stdout:
            raise AssertionError(f'coverage failure should keep CRYPTO PASS\n{res.stdout}')
        checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
