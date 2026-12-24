#!/usr/bin/env python3
"""Generate per-algorithm 7/8/10/13/14/15/16/17/18/19/23 failure-zone fixtures with Mint."""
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

from test_rsa_keys import RSA_KSK_PEM, RSA_ZSK_PEM
from test_ec_keys import (
    EC_P256_KSK_PEM, EC_P256_ZSK_PEM, EC_P384_KSK_PEM, EC_P384_ZSK_PEM,
    ED25519_KSK_PEM, ED25519_ZSK_PEM, ED448_KSK_PEM, ED448_ZSK_PEM,
)
from test_gost_keys import GOST_KSK_PEM, GOST_ZSK_PEM
from test_sm2_keys import SM2_KSK_PEM, SM2_ZSK_PEM


def load_signer():
    spec = importlib.util.spec_from_loader('mtl19_signer', importlib.machinery.SourceFileLoader('mtl19_signer', SIGNER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()

KSK_SEED = bytes(range(0x00, 0x20)).hex()
ZSK_SEED = bytes(range(0x20, 0x40)).hex()
TREE_SEED = bytes(range(0xa0, 0xe0)).hex()
DEFAULT_BASE = '20261215000000'
VALIDITY_DAYS = 30

SCENARIOS = [
    ('valid', {}, 'secure NSEC zone'),
    ('expired-a', {'fault': 'expired-a'}, 'apex A RRSIG expired'),
    ('future-a', {'fault': 'future-a'}, 'apex A RRSIG inception in future'),
    ('expired-dnskey', {'fault': 'expired-dnskey'}, 'DNSKEY RRSIG expired'),
    ('future-dnskey', {'fault': 'future-dnskey'}, 'DNSKEY RRSIG inception in future'),
    ('bad-a', {'fault': 'bad-a'}, 'apex A RRSIG corrupted'),
    ('bad-dnskey', {'fault': 'bad-dnskey'}, 'DNSKEY RRSIG corrupted'),
    ('badds', {'badds': True}, 'parent DS digest does not match KSK'),
    ('nsec3', {'nsec3': True}, 'NSEC3 denial of existence'),
    ('wildcard', {'wildcard': True}, 'signed wildcard answer'),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")


def generate_key(seed_hex, path):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed_hex}', '-out', path])


def zone_text(apex, wildcard=False):
    lines = [
        f'$ORIGIN {apex}',
        '$TTL 300',
        f'@ IN SOA ns1.{apex} hostmaster.{apex} 2026121501 300 60 86400 300',
        f'@ IN NS ns1.{apex}',
        '@ IN A 192.0.2.10',
        '@ IN AAAA 2001:db8::10',
        '@ IN TXT "suite fixture"',
        f'ns1 IN A 192.0.2.53',
        'www IN A 192.0.2.80',
    ]
    if wildcard:
        lines.append('* IN A 192.0.2.99')
    return '\n'.join(lines) + '\n'


def expectations(scenario, apex):
    if scenario in ('expired-a', 'future-a', 'bad-a'):
        return {'www': 'secure', 'apex-a': 'bogus'}
    if scenario in ('expired-dnskey', 'future-dnskey', 'bad-dnskey', 'badds'):
        return {'www': 'bogus', 'apex-a': 'bogus'}
    if scenario == 'nsec3':
        return {'www': 'secure', 'nxdomain': 'secure', 'denial': 'nsec3'}
    if scenario == 'wildcard':
        return {'www': 'secure', 'wildcard_query': 'secure', 'wildcard_name': 'anything.' + apex}
    return {'www': 'secure', 'nxdomain': 'secure', 'denial': 'nsec'}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out-dir', default=os.path.join(REPO, 'fixtures', 'algorithms'))
    ap.add_argument('--work-dir', default=None)
    ap.add_argument('--base-time', default=DEFAULT_BASE,
                    help='reference time (YYYYMMDDHHMMSS) for fault zones')
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
    base_epoch = mod.parse_time(args.base_time)
    inc = args.base_time
    exp_epoch = base_epoch + VALIDITY_DAYS * 86400
    exp = mod.datetime.datetime.fromtimestamp(
        exp_epoch, mod.datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
    temp_parent = args.work_dir or None
    with tempfile.TemporaryDirectory(prefix='mtl19-suite-', dir=temp_parent) as td:
        ksk_path = os.path.join(td, 'ksk.pem')
        zsk_path = os.path.join(td, 'zsk.pem')
        generate_key(KSK_SEED, ksk_path)
        generate_key(ZSK_SEED, zsk_path)
        rsa_ksk_path = os.path.join(td, 'rsa-ksk.pem')
        rsa_zsk_path = os.path.join(td, 'rsa-zsk.pem')
        with open(rsa_ksk_path, 'w') as f:
            f.write(RSA_KSK_PEM)
        with open(rsa_zsk_path, 'w') as f:
            f.write(RSA_ZSK_PEM)
        ec_ksk_path = os.path.join(td, 'ec-ksk.pem')
        ec_zsk_path = os.path.join(td, 'ec-zsk.pem')
        with open(ec_ksk_path, 'w') as f:
            f.write(EC_P256_KSK_PEM)
        with open(ec_zsk_path, 'w') as f:
            f.write(EC_P256_ZSK_PEM)
        extra_keys = {}
        for alg, ksk_pem, zsk_pem in (
                (14, EC_P384_KSK_PEM, EC_P384_ZSK_PEM),
                (15, ED25519_KSK_PEM, ED25519_ZSK_PEM),
                (16, ED448_KSK_PEM, ED448_ZSK_PEM),
                (17, SM2_KSK_PEM, SM2_ZSK_PEM),
                (23, GOST_KSK_PEM, GOST_ZSK_PEM)):
            kp = os.path.join(td, f'alg{alg}-ksk.pem')
            zp = os.path.join(td, f'alg{alg}-zsk.pem')
            with open(kp, 'w') as f:
                f.write(ksk_pem)
            with open(zp, 'w') as f:
                f.write(zsk_pem)
            extra_keys[alg] = (kp, zp)
        manifest = {
            'description': 'Per-algorithm DNSSEC 7/8/10/13/14/15/16/17/18/19/23 failure-zone fixtures',
            'warning': 'Test-only RSA, ECDSA P-256/P-384, Ed25519, Ed448, SM2, ML-DSA-44 and GOST R 34.10-2012 keys; not for production use.',
            'base_time': args.base_time,
            'inception': inc,
            'expiration': exp,
            'validity_days': VALIDITY_DAYS,
            'signer_sha256': hashlib.sha256(open(SIGNER, 'rb').read()).hexdigest(),
            'scenarios': {},
        }
        for alg in (7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23):
            alg_dir = os.path.join(args.out_dir, f'alg{alg}')
            os.makedirs(alg_dir, exist_ok=True)
            if alg in (7, 8, 10):
                key_ksk, key_zsk = rsa_ksk_path, rsa_zsk_path
            elif alg == 13:
                key_ksk, key_zsk = ec_ksk_path, ec_zsk_path
            elif alg in extra_keys:
                key_ksk, key_zsk = extra_keys[alg]
            else:
                key_ksk, key_zsk = ksk_path, zsk_path
            alg_entry = {}
            for scenario, opts, description in SCENARIOS:
                apex = f'alg{alg}-{scenario}.suite.sk8scott.love.'
                unsigned = os.path.join(td, f'alg{alg}-{scenario}.unsigned.zone')
                with open(unsigned, 'w') as f:
                    f.write(zone_text(apex, wildcard=opts.get('wildcard', False)))
                signed = os.path.join(alg_dir, f'{scenario}.zone')
                ds_path = os.path.join(alg_dir, f'{scenario}.ds')
                cmd = [sys.executable, SIGNER, unsigned, '--algorithm', str(alg),
                       '--ksk', key_ksk, '--zsk', key_zsk,
                       '--out', signed, '--ds-out', ds_path,
                       '--inception', inc, '--expiration', exp,
                       '--now', args.base_time,
                       '--work-dir', td]
                if alg in (17, 18, 19, 23):
                    cmd += ['--deterministic', '--seed-hex', TREE_SEED]
                if alg in (5, 7):
                    cmd += ['--allow-legacy']
                cmd += ['--quiet']
                if 'fault' in opts:
                    cmd += ['--fault', opts['fault']]
                if opts.get('nsec3'):
                    cmd += ['--nsec3', '--nsec3-iterations', '0']
                run(cmd)
                correct_ds = open(ds_path).read().strip()
                if opts.get('badds'):
                    parts = correct_ds.split()
                    wrong_digest = hashlib.sha256(
                        b'wrong-ds' + bytes.fromhex(parts[-1])).hexdigest().upper()
                    wrong_parts = list(parts)
                    wrong_parts[-1] = wrong_digest
                    with open(ds_path, 'w') as f:
                        f.write(' '.join(wrong_parts) + '\n')
                alg_entry[scenario] = {
                    'zone': f'alg{alg}/{scenario}.zone',
                    'ds': f'alg{alg}/{scenario}.ds',
                    'apex': apex,
                    'scenario': scenario,
                    'description': description,
                    'options': opts,
                    'correct_ds': correct_ds if opts.get('badds') else None,
                    'expect': expectations(scenario, apex),
                    'sha256_zone': hashlib.sha256(open(signed, 'rb').read()).hexdigest(),
                    'sha256_ds': hashlib.sha256(open(ds_path, 'rb').read()).hexdigest(),
                }
            manifest['scenarios'][f'alg{alg}'] = alg_entry
    out_manifest = os.path.join(args.out_dir, 'manifest.json')
    with open(out_manifest, 'w') as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write('\n')
    print(out_manifest)


if __name__ == '__main__':
    main()
