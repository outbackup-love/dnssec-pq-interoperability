#!/usr/bin/env python3
"""Generate mixed-algorithm DNSSEC policy fixtures with Mint."""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SIGNER = os.path.join(REPO, 'Mint')


def load_signer():
    spec = importlib.util.spec_from_loader('mtl19_signer', importlib.machinery.SourceFileLoader('mtl19_signer', SIGNER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()

SEEDS = {
    (18, 257): bytes(range(0x00, 0x20)).hex(),
    (18, 256): bytes(range(0x20, 0x40)).hex(),
    (19, 257): bytes(range(0x40, 0x60)).hex(),
    (19, 256): bytes(range(0x60, 0x80)).hex(),
}
TREE_SEED = bytes(range(0xa0, 0xe0)).hex()
DEFAULT_BASE = '20261215000000'
VALIDITY_DAYS = 30

SCENARIOS = [
    ('valid-13-18', [13, 18], [], 'valid dual classical + ML-DSA-44'),
    ('valid-13-19', [13, 19], [], 'valid dual classical + MTL-ML-DSA-44'),
    ('valid-18-19', [18, 19], [], 'valid dual post-quantum'),
    ('valid-13-18-19', [13, 18, 19], [], 'valid triple'),
    ('downgrade-13-18', [13, 18], ['bad-a:18'], 'valid 13, invalid 18 A path'),
    ('upgrade-13-18', [13, 18], ['bad-a:13'], 'invalid 13, valid 18 A path'),
    ('downgrade-13-19', [13, 19], ['bad-a:19'], 'valid 13, invalid 19 A path'),
    ('downgrade-13-19-missing', [13, 19], ['omit-a:19'], 'valid 13, missing 19 A RRSIG'),
    ('upgrade-13-19', [13, 19], ['bad-a:13'], 'invalid 13, valid 19 A path'),
    ('downgrade-pq', [18, 19], ['bad-a:19'], 'valid 18, invalid 19 A path'),
    ('reverse-pq', [18, 19], ['bad-a:18'], 'invalid 18, valid 19 A path'),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")


def generate_ml_key(seed_hex, path):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed_hex}', '-out', path])


def generate_ec_key(path):
    run(['openssl', 'genpkey', '-algorithm', 'EC',
         '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path])


def zone_text(apex):
    return '\n'.join([
        f'$ORIGIN {apex}',
        '$TTL 300',
        f'@ IN SOA ns1.{apex} hostmaster.{apex} 2026121501 300 60 86400 300',
        f'@ IN NS ns1.{apex}',
        '@ IN A 192.0.2.10',
        '@ IN AAAA 2001:db8::10',
        '@ IN TXT "policy fixture"',
        'ns1 IN A 192.0.2.53',
        'www IN A 192.0.2.80',
    ]) + '\n'


def expectations(name):
    if name.startswith('valid-'):
        return {'harden_yes': 'secure', 'harden_no': 'secure'}
    if name.startswith('upgrade-'):
        return {'harden_yes': 'bogus', 'harden_no': 'secure'}
    if name.startswith('reverse-pq'):
        return {'harden_yes': 'bogus', 'harden_no': 'secure'}
    if name.startswith('downgrade-'):
        return {'harden_yes': 'bogus', 'harden_no': 'secure'}
    return {'harden_yes': 'bogus', 'harden_no': 'bogus'}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out-dir', default=os.path.join(REPO, 'fixtures', 'policy'))
    ap.add_argument('--work-dir', default=None)
    ap.add_argument('--base-time', default=DEFAULT_BASE)
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
    base_epoch = mod.parse_time(args.base_time)
    exp_epoch = base_epoch + VALIDITY_DAYS * 86400
    exp = mod.datetime.datetime.fromtimestamp(
        exp_epoch, mod.datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
    temp_parent = args.work_dir or None
    if args.work_dir:
        temp_obj = None
        td = args.work_dir
    else:
        temp_obj = tempfile.TemporaryDirectory(prefix='mtl19-policy-')
        td = temp_obj.name
    try:
        ec_path = os.path.join(td, 'ec.pem')
        generate_ec_key(ec_path)
        key_paths = {}
        for (alg, flags), seed in SEEDS.items():
            p = os.path.join(td, f'ksk{alg}.pem' if flags == 257 else f'zsk{alg}.pem')
            generate_ml_key(seed, p)
            key_paths[(alg, flags)] = p
        manifest = {
            'description': 'Mixed-algorithm DNSSEC policy fixtures',
            'warning': 'Test-only keys; not for production use.',
            'base_time': args.base_time,
            'inception': args.base_time,
            'expiration': exp,
            'validity_days': VALIDITY_DAYS,
            'signer_sha256': hashlib.sha256(open(SIGNER, 'rb').read()).hexdigest(),
            'scenarios': {},
        }
        for name, algs, faults, description in SCENARIOS:
            apex = f'policy-{name}.suite.sk8scott.love.'
            unsigned = os.path.join(td, f'{name}.unsigned.zone')
            with open(unsigned, 'w') as f:
                f.write(zone_text(apex))
            signed = os.path.join(args.out_dir, f'{name}.zone')
            ds_path = os.path.join(args.out_dir, f'{name}.ds')
            cmd = [sys.executable, SIGNER, unsigned,
                   '--inception', args.base_time, '--expiration', exp,
                   '--now', args.base_time, '--work-dir', td,
                   '--deterministic', '--seed-hex', TREE_SEED,
                   '--out', signed, '--ds-out', ds_path, '--quiet']
            for alg in algs:
                if alg == 13:
                    cmd += ['--alg-key', f'13:{ec_path}:{ec_path}']
                else:
                    cmd += ['--alg-key',
                            f'{alg}:{key_paths[(alg, 257)]}:{key_paths[(alg, 256)]}']
            for fault in faults:
                cmd += ['--fault', fault]
            run(cmd)
            manifest['scenarios'][name] = {
                'zone': f'{name}.zone',
                'ds': f'{name}.ds',
                'apex': apex,
                'algorithms': algs,
                'faults': faults,
                'description': description,
                'query': apex,
                'expect': expectations(name),
                'sha256_zone': hashlib.sha256(open(signed, 'rb').read()).hexdigest(),
                'sha256_ds': hashlib.sha256(open(ds_path, 'rb').read()).hexdigest(),
            }
    finally:
        if temp_obj is not None:
            temp_obj.cleanup()
    out_manifest = os.path.join(args.out_dir, 'manifest.json')
    with open(out_manifest, 'w') as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write('\n')
    print(out_manifest)


if __name__ == '__main__':
    main()
