#!/usr/bin/env python3
"""Generate local staged algorithm-19 KSK rollover fixtures.

No live systems are touched. Uses rollover19.polkadot under a locally signed
alg-13 polkadot. parent zone.
"""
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
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
SIGNER = os.path.join(REPO, 'Mint')
STAGES_DIR = os.path.join(REPO, 'fixtures', 'rollover-lab', 'stages')


def load_signer():
    spec = importlib.util.spec_from_loader('mtl19_signer', importlib.machinery.SourceFileLoader('mtl19_signer', SIGNER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()

K1_SEED = bytes(range(0x00, 0x20)).hex()
K2_SEED = bytes(range(0x20, 0x40)).hex()
Z_SEED = bytes(range(0x40, 0x60)).hex()
TREE_SEED = bytes(range(0xa0, 0xe0)).hex()
BASE = '20261215000000'
VALIDITY_DAYS = 30

STAGES = [
    ('s0-baseline', ['k1'], 'k1', [], 'K1 signs DNSKEY; DS1 only'),
    ('s1-prepublish-k2', ['k1'], 'k1', ['k2'], 'K2 published in DNSKEY; K1 still signs; DS1 only'),
    ('s2-double-ds', ['k1', 'k2'], 'k1', ['k2'], 'DS1 and DS2 published; K1 still signs'),
    ('s3-activate-k2', ['k1', 'k2'], 'k1', ['k2:sign'], 'K1 and K2 both sign DNSKEY; DS1 and DS2 published'),
    ('s4-remove-ds1', ['k2'], 'k1', ['k2:sign'], 'K1 and K2 sign DNSKEY; DS2 only'),
    ('s5-retire-k1', ['k2'], 'k2', [], 'K1 removed; K2 signs DNSKEY; DS2 only'),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")


def gen_ml(seed, path):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed}', '-out', path])


def gen_ec(path):
    run(['openssl', 'genpkey', '-algorithm', 'EC',
         '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path])


CHILD_ZONE = """$ORIGIN rollover19.polkadot.
$TTL 300
@ IN SOA ns1.rollover19.polkadot. hostmaster.rollover19.polkadot. 2026121501 300 60 86400 300
@ IN NS ns1.rollover19.polkadot.
ns1 IN A 192.0.2.1
www IN A 192.0.2.80
"""

PARENT_HEAD = """$ORIGIN polkadot.
$TTL 300
@ IN SOA ns1.polkadot. hostmaster.polkadot. 2026121501 900 1800 3600000 300
@ IN NS ns.sk8scott.love.
@ IN NS pqpostie.sk8scott.love.
rollover19 IN NS ns1.rollover19.polkadot.
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out-dir', default=STAGES_DIR)
    ap.add_argument('--work-dir', default=None)
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
    base_epoch = mod.parse_time(BASE)
    exp = mod.datetime.datetime.fromtimestamp(
        base_epoch + VALIDITY_DAYS * 86400, mod.datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
    if args.work_dir:
        temp_obj = None
        td = args.work_dir
    else:
        temp_obj = tempfile.TemporaryDirectory(prefix='mtl19-rollover-')
        td = temp_obj.name
    try:
        keys = {}
        for name, seed in [('k1', K1_SEED), ('k2', K2_SEED), ('z', Z_SEED)]:
            p = os.path.join(td, f'{name}.pem')
            gen_ml(seed, p)
            keys[name] = p
        ec_ksk = os.path.join(td, 'parent-ksk.pem')
        ec_zsk = os.path.join(td, 'parent-zsk.pem')
        gen_ec(ec_ksk)
        gen_ec(ec_zsk)
        manifest = {
            'description': 'Local staged algorithm-19 KSK rollover fixtures',
            'warning': 'Test-only keys; local fixture generation only.',
            'base_time': BASE,
            'inception': BASE,
            'expiration': exp,
            'child_zone': 'rollover19.polkadot.',
            'parent_zone': 'polkadot.',
            'stages': {},
        }
        for name, ds_keys, primary_ksk, extras, description in STAGES:
            stage_dir = os.path.join(args.out_dir, name)
            os.makedirs(stage_dir, exist_ok=True)
            child_unsigned = os.path.join(td, f'{name}-child.zone')
            with open(child_unsigned, 'w') as f:
                f.write(CHILD_ZONE)
            child_signed = os.path.join(stage_dir, 'child.zone')
            child_ds_all = os.path.join(stage_dir, 'child-all.ds')
            cmd = [sys.executable, SIGNER, child_unsigned, '--algorithm', '19',
                   '--inception', BASE, '--expiration', exp, '--now', BASE,
                   '--work-dir', td, '--deterministic', '--seed-hex', TREE_SEED,
                   '--out', child_signed, '--ds-out', child_ds_all, '--quiet',
                   '--alg-key', f'19:{keys[primary_ksk]}:{keys["z"]}']
            for extra in extras:
                if extra.endswith(':sign'):
                    cmd += ['--extra-ksk', f'19:{keys[extra[:-5]]}:sign']
                else:
                    cmd += ['--extra-ksk', f'19:{keys[extra]}']
            run(cmd)
            ds_map = {}
            for line in open(child_ds_all):
                line = line.strip()
                if not line:
                    continue
                p = line.split()
                if len(p) >= 7 and p[2] == 'DS':
                    ds_map[int(p[3])] = ' '.join(p[3:])
            # identify key tags by signer summary? derive from expected DS map by key tags
            # Select DS lines by writing them in key order K1/K2 from child ds file: parse tags via key tags computed from key rdata.
            # Recompute tags from keys.
            tags = {}
            for kname in ('k1', 'k2', 'z'):
                pub = mod.load_key(keys[kname], 19)
                import struct
                rdata = struct.pack('>HBB', 257 if kname in ('k1', 'k2') else 256, 3, 19) + pub
                tags[kname] = mod.key_tag(rdata)
            selected = []
            for dsk in ds_keys:
                tag = tags[dsk]
                if tag not in ds_map:
                    raise RuntimeError(f'{name}: missing DS for {dsk} tag {tag}; have {list(ds_map)}')
                selected.append(f'rollover19.polkadot. IN DS {ds_map[tag]}')
            parent_unsigned = os.path.join(td, f'{name}-parent.zone')
            with open(parent_unsigned, 'w') as f:
                f.write(PARENT_HEAD)
                for line in selected:
                    f.write(line + '\n')
            parent_signed = os.path.join(stage_dir, 'parent.zone')
            parent_ds = os.path.join(stage_dir, 'parent.ds')
            run([sys.executable, SIGNER, parent_unsigned, '--algorithm', '13',
                 '--ksk', ec_ksk, '--zsk', ec_zsk,
                 '--inception', BASE, '--expiration', exp, '--now', BASE,
                 '--work-dir', td, '--out', parent_signed, '--ds-out', parent_ds,
                 '--quiet'])
            # Extract parent KSK DNSKEY for trust anchor (same keys across stages; taken each stage)
            anchor = None
            for line in open(parent_signed):
                p = line.split()
                if len(p) >= 8 and p[3] == 'DNSKEY' and p[4:7] == ['257', '3', '13']:
                    anchor = f'polkadot. IN DNSKEY 257 3 13 {"".join(p[7:])}'
                    break
            if not anchor:
                raise RuntimeError('parent KSK DNSKEY missing')
            if name == 's0-baseline':
                child_keys = ['k1', 'z']
            elif name == 's5-retire-k1':
                child_keys = ['k2', 'z']
            else:
                child_keys = ['k1', 'k2', 'z']
            if name in ('s3-activate-k2', 's4-remove-ds1'):
                sig_keys = ['k1', 'k2']
            elif name == 's5-retire-k1':
                sig_keys = ['k2']
            else:
                sig_keys = ['k1']
            manifest['stages'][name] = {
                'description': description,
                'child_zone': 'rollover19.polkadot.',
                'parent_zone': 'polkadot.',
                'ds_tags': [tags[d] for d in ds_keys],
                'child_key_tags': sorted(tags[k] for k in child_keys),
                'dnskey_rrsig_tags': sorted(tags[k] for k in sig_keys),
                'trust_anchor': anchor,
                'child_zone_file': f'{name}/child.zone',
                'parent_zone_file': f'{name}/parent.zone',
            }
        out_manifest = os.path.join(args.out_dir, 'manifest.json')
        with open(out_manifest, 'w') as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write('\n')
        print(out_manifest)
    finally:
        if temp_obj is not None:
            temp_obj.cleanup()


if __name__ == '__main__':
    main()
