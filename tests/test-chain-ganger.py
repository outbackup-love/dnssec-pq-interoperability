#!/usr/bin/env python3
"""Offline Chain-ganger checks: multi-label delegations and PQ intermediates.

Builds private root/TLD/registered chains with Mint, serves the signed RRsets
through a fake `dig` on PATH, and runs Chain-ganger for:
  - a mixed chain (root 13, TLD 18, registered 19, child 18)
  - an all-algorithm-18 chain
  - an all-algorithm-19 chain
  - an all-algorithm-19 chain using draft 07 full-signature framing
The child apex skips one or more labels below the previous delegation, so
traversal by DS discovery is required.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SIGNER = os.path.join(REPO, 'Mint')
CHAIN = os.path.join(REPO, 'Chain-ganger')
sys.path.insert(0, os.path.join(REPO, 'tools'))
import test_ec_keys  # noqa: E402


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def gen_ml_dsa(path, seed_hex):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed_hex}', '-out', path])


def sign_zone(td, name, alg, zone_text, keys, mtl_draft='05', extra_args=None):
    zone = os.path.join(td, f'{name}.zone')
    signed = os.path.join(td, f'{name}.signed')
    ds = os.path.join(td, f'{name}.ds')
    open(zone, 'w').write(zone_text)
    cmd = [sys.executable, SIGNER, zone, '--algorithm', str(alg),
           '--ksk', keys['ksk'], '--zsk', keys['zsk'], '--out', signed,
           '--ds-out', ds, '--inception', '20261215000000',
           '--expiration', '20270114000000', '--work-dir',
           os.path.join(td, f'work-{name}'), '--quiet']
    if alg == 19:
        cmd += ['--mtl-draft', mtl_draft]
    if alg in (18, 19):
        cmd += ['--deterministic', '--seed-hex', 'c0' * 32]
    if extra_args:
        cmd += extra_args
    run(cmd)
    return signed, ds


def make_chain(td, label, root_alg, tld_alg, mid_alg, child_alg, multi=True, mtl_draft='05',
               child_extra_ksk=False, all_child_ds=False, bad_child_ds=False):
    key_dir = os.path.join(td, 'keys')
    os.makedirs(key_dir, exist_ok=True)
    keys = {}
    for name, alg in (('root', root_alg), ('tld', tld_alg),
                      ('mid', mid_alg), ('child', child_alg)):
        if alg == 13:
            ksk_pem, zsk_pem = test_ec_keys.EC_P256_KSK_PEM, test_ec_keys.EC_P256_ZSK_PEM
            ksk = os.path.join(key_dir, f'{label}-{name}-ksk.pem')
            zsk = os.path.join(key_dir, f'{label}-{name}-zsk.pem')
            open(ksk, 'w').write(ksk_pem)
            open(zsk, 'w').write(zsk_pem)
        else:
            ksk = os.path.join(key_dir, f'{label}-{name}-ksk.pem')
            zsk = os.path.join(key_dir, f'{label}-{name}-zsk.pem')
            gen_ml_dsa(ksk, hashlib.sha256(f'{label}-{name}-k'.encode()).hexdigest())
            gen_ml_dsa(zsk, hashlib.sha256(f'{label}-{name}-z'.encode()).hexdigest())
        keys[name] = {'ksk': ksk, 'zsk': zsk, 'alg': alg}

    child_apex = 'research.department.example.test.' if multi else 'child.example.test.'
    if mid_alg is None:
        # root -> tld -> child directly below tld
        child_apex = 'research.department.test.' if multi else 'child.test.'
        mid_apex = None
    else:
        mid_apex = 'example.test.'
    tld_apex = 'test.'

    child_zone = f'''$ORIGIN {child_apex}
$TTL 300
@ IN SOA ns1.{child_apex} hostmaster.{child_apex} 1 300 60 86400 300
@ IN NS ns1.{child_apex}
ns1 IN A 192.0.2.60
www IN A 192.0.2.80
'''
    child_extra_args = []
    if child_extra_ksk:
        extra_child = os.path.join(key_dir, f'{label}-child-extra-ksk.pem')
        gen_ml_dsa(extra_child, hashlib.sha256(f'{label}-child-extra-k'.encode()).hexdigest())
        child_extra_args = ['--extra-ksk', f'19:{extra_child}']
    child_signed, child_ds = sign_zone(td, f'{label}-child', child_alg, child_zone,
                                       keys['child'], mtl_draft, extra_args=child_extra_args)
    child_ds_lines = [ln.split('\t', 3)[3] for ln in open(child_ds) if ln.strip()]
    if not child_ds_lines:
        raise AssertionError('child DS file is empty')
    child_ds_rdata = child_ds_lines[0]
    parent_child_ds = list(child_ds_lines) if all_child_ds else [child_ds_rdata]
    if bad_child_ds:
        fields = child_ds_rdata.split()
        bad_ds = ' '.join(fields[:3] + ['F' * len(fields[3])])
        parent_child_ds = [child_ds_rdata, bad_ds]
    child_ds_block = ''.join(f'{child_apex} IN DS {rd}\n' for rd in parent_child_ds)

    if mid_apex is not None:
        mid_zone = f'''$ORIGIN {mid_apex}
$TTL 300
@ IN SOA ns1.{mid_apex} hostmaster.{mid_apex} 1 300 60 86400 300
@ IN NS ns1.{mid_apex}
ns1 IN A 192.0.2.53
{child_apex} IN NS ns.{child_apex}
{child_ds_block}ns.{child_apex} IN A 192.0.2.61
'''
        mid_signed, mid_ds = sign_zone(td, f'{label}-mid', mid_alg, mid_zone, keys['mid'], mtl_draft)
        mid_ds_rdata = open(mid_ds).read().strip().split('\t', 3)[3]
        parent_apex = mid_apex
        parent_name = 'mid'
        parent_ds_rdata = mid_ds_rdata
    else:
        parent_apex = child_apex
        parent_name = 'child'
        parent_ds_rdata = child_ds_rdata

    if mid_apex is None:
        parent_ds_line = child_ds_block
    else:
        parent_ds_line = f'{parent_apex} IN DS {parent_ds_rdata}\n'
    tld_zone = f'''$ORIGIN {tld_apex}
$TTL 300
@ IN SOA ns1.{tld_apex} hostmaster.{tld_apex} 1 300 60 86400 300
@ IN NS ns1.{tld_apex}
ns1 IN A 192.0.2.52
{parent_apex} IN NS ns.{parent_apex}
{parent_ds_line}ns.{parent_apex} IN A 192.0.2.54
'''
    tld_signed, tld_ds = sign_zone(td, f'{label}-tld', tld_alg, tld_zone, keys['tld'], mtl_draft)
    tld_ds_rdata = open(tld_ds).read().strip().split('\t', 3)[3]

    root_zone = f'''$ORIGIN .
$TTL 300
@ IN SOA ns.root. hostmaster.root. 1 300 60 86400 300
@ IN NS ns.root.
ns.root. IN A 192.0.2.1
{tld_apex} IN NS ns.{tld_apex}
{tld_apex} IN DS {tld_ds_rdata}
ns.{tld_apex} IN A 192.0.2.50
'''
    root_signed, _ = sign_zone(td, f'{label}-root', root_alg, root_zone, keys['root'], mtl_draft)
    root_lines = open(root_signed).read().splitlines()
    ksk_line = next(ln for ln in root_lines
                    if '\tDNSKEY\t' in ln and ln.split('\t')[4].startswith('257 '))
    p = ksk_line.split('\t')
    f = p[4].split()
    anchor = os.path.join(td, f'{label}.anchor')
    open(anchor, 'w').write(f"{p[0]} IN DNSKEY {f[0]} {f[1]} {f[2]} {f[3]}\n")

    zone_files = [root_signed, tld_signed, child_signed]
    if mid_apex is not None:
        zone_files.append(mid_signed)
    mapping = {}
    for path in zone_files:
        for line in open(path):
            if not line.strip():
                continue
            parts = line.rstrip('\n').split('\t')
            owner, _ttl, _cls, rtype = parts[:4]
            rdata = parts[4] if len(parts) > 4 else ''
            if rtype == 'RRSIG':
                f = rdata.split()
                cov = f[0]
                val = f"{cov} {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {f[6]} {f[7]} {f[8]}"
                mapping.setdefault(f'{owner.lower()}|RRSIG:{cov}', []).append(val)
            elif rtype in ('DNSKEY', 'DS'):
                f = rdata.split()
                if rtype == 'DNSKEY':
                    val = f"{f[0]} {f[1]} {f[2]} {f[3]}"
                else:
                    val = f"{f[0]} {f[1]} {f[2]} {f[3]}"
                mapping.setdefault(f'{owner.lower()}|{rtype}', []).append(val)
            elif rtype in ('NS', 'A', 'AAAA'):
                mapping.setdefault(f'{owner.lower()}|{rtype}', []).append(rdata)
    return child_signed, anchor, mapping, keys


def install_fake_dig(td):
    bin_dir = os.path.join(td, 'bin')
    os.makedirs(bin_dir, exist_ok=True)
    script = '''#!/usr/bin/env python3
import json, os, sys
args = [a for a in sys.argv[1:] if not a.startswith(('+', '@'))]
if len(args) < 2:
    sys.exit(1)
name, typ = args[-2].lower(), args[-1].upper()
d = json.load(open(os.environ['FAKE_DIG_MAP']))
out = list(d.get(name + '|' + typ, []))
if '+dnssec' in sys.argv:
    out += d.get(name + '|RRSIG:' + typ, [])
for x in out:
    print(x)
'''
    path = os.path.join(bin_dir, 'dig')
    open(path, 'w').write(script)
    os.chmod(path, 0o755)
    return bin_dir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='chain-ganger-tests-', dir=args.work_dir) as td:
        bin_dir = install_fake_dig(td)
        chains = [
            ('mixed', 13, 18, 19, 18, '05'),
            ('alg18', 18, 18, None, 18, '05'),
            ('alg19', 19, 19, None, 19, '05'),
            ('alg19-d07', 19, 19, None, 19, '07'),
        ]
        for label, root_alg, tld_alg, mid_alg, child_alg, mtl_draft in chains:
            child_signed, anchor, mapping, _keys = make_chain(
                td, label, root_alg, tld_alg, mid_alg, child_alg, mtl_draft=mtl_draft)
            map_path = os.path.join(td, f'{label}.map.json')
            open(map_path, 'w').write(json.dumps(mapping))
            env = dict(os.environ)
            env['PATH'] = bin_dir + os.pathsep + env.get('PATH', '')
            env['FAKE_DIG_MAP'] = map_path
            env['CHAIN_WORK'] = os.path.join(td, f'chain-{label}')
            cmd = [sys.executable, CHAIN, child_signed, anchor,
                   '--mtl-draft', mtl_draft, '--at-time', '20261220000000', '--json']
            p = subprocess.run(cmd, capture_output=True, text=True, env=env)
            if p.returncode != 0 or 'CHAIN PASS' not in p.stdout:
                raise AssertionError(f'{label}: Chain-ganger failed\n{p.stdout}\n{p.stderr}')
            obj = json.loads(p.stdout.strip().splitlines()[-1])
            if not obj.get('ok') or not obj.get('chain_ok') or not obj.get('coverage_ok'):
                raise AssertionError(f'{label}: bad JSON result {obj}')
            checks += 1
            if label == 'alg19-d07':
                p = subprocess.run([sys.executable, CHAIN, child_signed, anchor,
                                    '--mtl-draft', '05',
                                    '--at-time', '20261220000000', '--json'],
                                   capture_output=True, text=True, env=env)
                if p.returncode == 0 or 'CRYPTO FAIL' not in p.stdout:
                    raise AssertionError(f'draft 07 chain accepted under draft 05 framing\n{p.stdout}')
                checks += 1
            if label == 'mixed':
                # A mismatched intermediate DS must fail the chain while the
                # root and earlier lookups remain cryptographically valid.
                bad_map = json.loads(json.dumps(mapping))
                ds_lines = bad_map.get('example.test.|DS', [])
                if not ds_lines:
                    raise AssertionError('mixed chain has no example.test DS to mutate')
                parts = ds_lines[0].split()
                parts[3] = 'F' * len(parts[3])
                bad_map['example.test.|DS'] = [' '.join(parts)]
                bad_map_path = os.path.join(td, 'mixed-bad-ds.map.json')
                open(bad_map_path, 'w').write(json.dumps(bad_map))
                env['FAKE_DIG_MAP'] = bad_map_path
                p = subprocess.run([sys.executable, CHAIN, child_signed, anchor,
                                    '--mtl-draft', '05',
                                    '--at-time', '20261220000000', '--json'],
                                   capture_output=True, text=True, env=env)
                if p.returncode == 0 or '"ok": false' not in p.stdout or 'CRYPTO FAIL' not in p.stdout:
                    raise AssertionError(f'mismatched intermediate DS accepted\n{p.stdout}')
                checks += 1
        # A valid DS beside a non-matching DS (signed in the parent zone)
        # still authorizes the matching child key.
        label = 'mixed-extra-ds'
        child_signed, anchor, mapping, _keys = make_chain(
            td, label, 13, 18, 19, 18, mtl_draft='05', bad_child_ds=True)
        map_path = os.path.join(td, f'{label}.map.json')
        open(map_path, 'w').write(json.dumps(mapping))
        env = dict(os.environ)
        env['PATH'] = bin_dir + os.pathsep + env.get('PATH', '')
        env['FAKE_DIG_MAP'] = map_path
        env['CHAIN_WORK'] = os.path.join(td, f'chain-{label}')
        p = subprocess.run([sys.executable, CHAIN, child_signed, anchor,
                            '--mtl-draft', '05',
                            '--at-time', '20261220000000', '--json'],
                           capture_output=True, text=True, env=env)
        if p.returncode != 0 or 'CHAIN PASS' not in p.stdout:
            raise AssertionError(f'{label}: valid DS beside bad DS failed\n{p.stdout}\n{p.stderr}')
        if 'does not match any child zone key, skipped' not in p.stdout:
            raise AssertionError(f'{label}: non-matching DS was not reported\n{p.stdout}')
        checks += 1
        # Two child KSKs published with two DS records; only the primary KSK
        # signs child DNSKEY.  Any matching DS-bound signer satisfies the chain.
        label = 'alg19-d07-2ksk'
        child_signed, anchor, mapping, _keys = make_chain(
            td, label, 19, 19, None, 19, mtl_draft='07',
            child_extra_ksk=True, all_child_ds=True)
        child_apex = 'research.department.test.'
        if len(mapping.get(child_apex + '|DS', [])) != 2:
            raise AssertionError('two-KSK child DS RRset does not have two DS records')
        checks += 1
        map_path = os.path.join(td, f'{label}.map.json')
        open(map_path, 'w').write(json.dumps(mapping))
        env = dict(os.environ)
        env['PATH'] = bin_dir + os.pathsep + env.get('PATH', '')
        env['FAKE_DIG_MAP'] = map_path
        env['CHAIN_WORK'] = os.path.join(td, f'chain-{label}')
        cmd = [sys.executable, CHAIN, child_signed, anchor,
               '--mtl-draft', '07', '--at-time', '20261220000000', '--json']
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if p.returncode != 0 or 'CHAIN PASS' not in p.stdout:
            raise AssertionError(f'{label}: two-KSK Chain-ganger failed\n{p.stdout}\n{p.stderr}')
        obj = json.loads(p.stdout.strip().splitlines()[-1])
        if not obj.get('ok') or not obj.get('chain_ok'):
            raise AssertionError(f'{label}: bad JSON result {obj}')
        checks += 1
    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
