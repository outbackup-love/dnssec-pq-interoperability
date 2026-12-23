#!/usr/bin/env python3
"""Checks for measured MTL counters and the repeated measure-mtl.py harness.

Runs offline with --work-dir. Counters are enabled only through
MTL_COUNTERS_OUT; unset behaviour is checked to remain byte-identical for a
deterministic signing fixture and to write no counter file.
"""
import argparse
import base64
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
DET_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'


def zone_text(count):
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


def run(cmd, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise AssertionError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def clean_env():
    env = dict(os.environ)
    env.pop('MTL_COUNTERS_OUT', None)
    env.pop('MTL_PROCESS_TAG', None)
    return env


def read_json(path):
    with open(path) as f:
        return json.load(f)


def count_rrsigs(signed_path, algorithm=19):
    rrsigs = 0
    proof_calls = 0
    full = 0
    condensed = 0
    for line in open(signed_path):
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 5 or parts[3] != 'RRSIG':
            continue
        f = parts[4].split()
        if len(f) < 9 or f[1] != str(algorithm):
            continue
        raw = base64.b64decode(f[8])
        rrsigs += 1
        if algorithm == 18:
            full += 1
            continue
        sibs = struct.unpack('>H', raw[74:76])[0]
        condensed_len = 76 + 16 * sibs
        proof_calls += 1 + sibs
        if len(raw) > condensed_len:
            full += 1
        else:
            condensed += 1
    return rrsigs, proof_calls, full, condensed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='mtl-counters-', dir=args.work_dir) as td:
        native_lib = None
        cc = shutil.which('cc') or shutil.which('gcc')
        if cc:
            native_lib = os.path.join(td, 'libmtlcshake.so')
            run([cc, '-O2', '-shared', '-fPIC', '-Wall', '-Wextra',
                 '-o', native_lib, os.path.join(REPO, 'csrc', 'mtlcshake.c')])
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
            run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                 '-pkeyopt', f'hexseed:{seed}', '-out', path])
        zone = os.path.join(td, 'bench.zone')
        open(zone, 'w').write(zone_text(4))
        base = [sys.executable, os.path.join(REPO, 'Mint'), zone,
                '--ksk', ksk, '--zsk', zsk, '--zonemd', 'sha384', '--zonemd', 'sha512',
                '--inception', '20261215000000', '--expiration', '20270114000000',
                '--deterministic', '--seed-hex', DET_SEED, '--quiet']

        # Disabled mode: deterministic signed output and no counter file.
        signed_off = os.path.join(td, 'off18.signed')
        ds_off = os.path.join(td, 'off18.ds')
        c_off = os.path.join(td, 'off.json')
        env = clean_env()
        run(base + ['--algorithm', '18', '--out', signed_off, '--ds-out', ds_off,
                    '--work-dir', os.path.join(td, 'sign-off')], env=env)
        if os.path.exists(c_off) or 'MTL_COUNTERS_OUT' in env:
            raise AssertionError('counter output appeared while disabled')
        checks += 1

        # Enabled mode: alg18 Mint counters and deterministic byte equality.
        signed_on = os.path.join(td, 'on18.signed')
        ds_on = os.path.join(td, 'on18.ds')
        mint_c = os.path.join(td, 'mint18.json')
        env = clean_env()
        env['MTL_COUNTERS_OUT'] = mint_c
        run(base + ['--algorithm', '18', '--out', signed_on, '--ds-out', ds_on,
                    '--work-dir', os.path.join(td, 'sign-on')], env=env)
        if open(signed_off, 'rb').read() != open(signed_on, 'rb').read():
            raise AssertionError('enabled counters changed deterministic Mint output')
        checks += 1
        mint_doc = read_json(mint_c)
        mc = mint_doc['counters']
        mbackend = mint_doc.get('meta', {}).get('mldsa_backend', 'subprocess')
        r18, _p18, f18, c18 = count_rrsigs(signed_on, 18)
        if mc.get('ml_dsa_sign_calls_total') != r18:
            raise AssertionError(f'alg18 Mint counters wrong: {mc} rrsigs={r18}')
        if mbackend == 'inproc':
            if (mc.get('ml_dsa_sign_inproc_calls') != r18
                    or mc.get('openssl_sign_subprocess_launches', 0) != 0):
                raise AssertionError(f'alg18 Mint inproc counters wrong: {mc} rrsigs={r18}')
        elif mc.get('openssl_sign_subprocess_launches') != r18:
            raise AssertionError(f'alg18 Mint counters wrong: {mc} rrsigs={r18}')
        checks += 1
        if mc.get('cshake128_calls_total', 0) != 0 or mc.get('keccak_f_calls', 0) != 0:
            raise AssertionError(f'alg18 Mint counted MTL primitives: {mc}')
        checks += 1

        # alg18 Assay counters.
        assay_c = os.path.join(td, 'assay18.json')
        env = clean_env()
        env['ASSAY_WORK'] = os.path.join(td, 'assay18-work')
        env['MTL_COUNTERS_OUT'] = assay_c
        run([sys.executable, os.path.join(REPO, 'Assay'), signed_on,
             '--profile', 'complete', '--require-algorithms', '18',
             '--at-time', '20261220000000', '--json'], env=env)
        assay_doc = read_json(assay_c)
        ac = assay_doc['counters']
        abackend = assay_doc.get('meta', {}).get('mldsa_backend', 'subprocess')
        if ac.get('mldsa_verify_calls') != r18:
            raise AssertionError(f'alg18 Assay verify counters wrong: {ac} rrsigs={r18}')
        if abackend == 'inproc':
            if (ac.get('mldsa_verify_inproc_calls') != r18
                    or ac.get('mldsa_pkey_convert_calls', 0) != 0
                    or ac.get('mldsa_pkeyutl_verify_calls', 0) != 0):
                raise AssertionError(f'alg18 Assay inproc counters wrong: {ac} rrsigs={r18}')
        elif (ac.get('mldsa_pkey_convert_calls') != r18
                or ac.get('mldsa_pkeyutl_verify_calls') != r18):
            raise AssertionError(f'alg18 Assay verify counters wrong: {ac} rrsigs={r18}')
        checks += 1
        if ac.get('proof_root_calls', 0) != 0 or ac.get('cshake128_calls_total', 0) != 0:
            raise AssertionError(f'alg18 Assay counted MTL primitives: {ac}')
        checks += 1

        # alg19 full and dedup counters from Mint and Assay.
        for variant, extra in (('alg19-full', ['--mtl-draft', '07']),
                               ('alg19-dedup', ['--mtl-draft', '07', '--mtl-dedup'])):
            signed = os.path.join(td, variant + '.signed')
            ds = os.path.join(td, variant + '.ds')
            mint_c = os.path.join(td, variant + '-mint.json')
            env = clean_env()
            env['MTL_COUNTERS_OUT'] = mint_c
            run(base + ['--algorithm', '19', '--out', signed, '--ds-out', ds,
                        '--work-dir', os.path.join(td, 'sign-' + variant)] + extra, env=env)
            mint_doc = read_json(mint_c)
            mcount = mint_doc['counters']
            mbackend = mint_doc.get('meta', {}).get('mldsa_backend', 'subprocess')
            r19, proof_expected, full, cond = count_rrsigs(signed)
            if mcount.get('ml_dsa_sign_calls_total') != 3:
                raise AssertionError(f'{variant} Mint sign calls wrong: {mcount}')
            if mbackend == 'inproc':
                if (mcount.get('ml_dsa_sign_inproc_calls') != 3
                        or mcount.get('openssl_sign_subprocess_launches', 0) != 0):
                    raise AssertionError(f'{variant} Mint inproc sign calls wrong: {mcount}')
            elif mcount.get('openssl_sign_subprocess_launches') != 3:
                raise AssertionError(f'{variant} Mint sign calls wrong: {mcount}')
            checks += 1
            if (mcount.get('cshake128_calls_total', 0) <= 0
                    or mcount.get('keccak_f_calls', 0) <= 0):
                raise AssertionError(f'{variant} Mint cSHAKE counters missing: {mcount}')
            checks += 1
            assay_c = os.path.join(td, variant + '-assay.json')
            env = clean_env()
            env['ASSAY_WORK'] = os.path.join(td, 'assay-' + variant)
            env['MTL_COUNTERS_OUT'] = assay_c
            run([sys.executable, os.path.join(REPO, 'Assay'), signed,
                 '--profile', 'complete', '--require-algorithms', '19',
                 '--at-time', '20261220000000', '--json', '--mtl-draft', '07'], env=env)
            assay_doc = read_json(assay_c)
            ac = assay_doc['counters']
            abackend = assay_doc.get('meta', {}).get('mldsa_backend', 'subprocess')
            if ac.get('mldsa_verify_calls') != 3:
                raise AssertionError(f'{variant} Assay verify calls wrong: {ac}')
            if abackend == 'inproc':
                if (ac.get('mldsa_verify_inproc_calls') != 3
                        or ac.get('mldsa_pkey_convert_calls', 0) != 0
                        or ac.get('mldsa_pkeyutl_verify_calls', 0) != 0):
                    raise AssertionError(f'{variant} Assay inproc calls wrong: {ac}')
            elif (ac.get('mldsa_pkey_convert_calls') != 3
                    or ac.get('mldsa_pkeyutl_verify_calls') != 3):
                raise AssertionError(f'{variant} Assay verify calls wrong: {ac}')
            checks += 1
            if ac.get('proof_root_calls') != r19:
                raise AssertionError(f'{variant} proof_root calls wrong: {ac} rrsigs={r19}')
            checks += 1
            if ac.get('cshake128_calls_total') != proof_expected:
                raise AssertionError(f'{variant} cSHAKE calls {ac.get("cshake128_calls_total")} '
                                     f'!= expected {proof_expected}')
            checks += 1
            if variant == 'alg19-dedup':
                if (ac.get('ladder_cache_lookups') != 6
                        or ac.get('ladder_cache_hits') != 3
                        or ac.get('ladder_cache_misses') != 3
                        or ac.get('ladder_cache_entries_retained') != 3):
                    raise AssertionError(f'dedup ladder cache counters wrong: {ac}')
                checks += 1
                if ac.get('condensed_candidate_ladders_examined') != cond:
                    raise AssertionError(f'dedup candidate ladders wrong: {ac} condensed={cond}')
                checks += 1
                if ac.get('parse_signature_full_calls') != 6 or ac.get('parse_signature_condensed_calls') != 2 * cond:
                    raise AssertionError(f'dedup signature parse counters wrong: {ac}')
                checks += 1
                if native_lib is not None:
                    native_c = os.path.join(td, variant + '-assay-native.json')
                    env = clean_env()
                    env['ASSAY_WORK'] = os.path.join(td, 'assay-native-' + variant)
                    env['MTL_COUNTERS_OUT'] = native_c
                    env['MTL_CSHAKE_LIB'] = native_lib
                    p_nat = run([sys.executable, os.path.join(REPO, 'Assay'), signed,
                                 '--profile', 'complete', '--require-algorithms', '19',
                                 '--at-time', '20261220000000', '--json', '--mtl-draft', '07',
                                 '--hash-backend', 'native'], env=env)
                    if '"ok": true' not in p_nat.stdout:
                        raise AssertionError(f'native Assay verification failed: {p_nat.stdout[-400:]}')
                    checks += 1
                    nac = read_json(native_c)
                    nc = nac['counters']
                    if (nac.get('meta', {}).get('hash_backend') != 'native'
                            or nc.get('cshake128_calls_total') != proof_expected
                            or nc.get('cshake128_calls_native') != proof_expected
                            or nc.get('cshake128_calls_native_prefix') != proof_expected
                            or nc.get('cshake128_calls_native_generic', 0) != 0
                            or nc.get('keccak_f_calls') != nc.get('keccak_f_native_calls')
                            or nc.get('keccak_f_calls', 0) <= 0
                            or nc.get('keccak_f_calls', 0) > ac.get('keccak_f_calls', 0)):
                        raise AssertionError(f'native dedup counters wrong: meta={nac.get("meta")} '
                                             f'native={nc} python={ac}')
                    checks += 1

        # measure-mtl.py repeated harness smoke test with warm-up and counters.
        no_rss = not os.access('/usr/bin/time', os.X_OK)
        mdir = os.path.join(td, 'measure')
        out_json = os.path.join(td, 'measure.json')
        out_md = os.path.join(td, 'measure.md')
        run([sys.executable, os.path.join(REPO, 'tools', 'measure-mtl.py'),
             '--work-dir', mdir, '--counts', '1', '--warmup', '1', '--repeats', '2',
             '--seed', '7', '--out-json', out_json, '--out-md', out_md] + (['--no-rss'] if no_rss else []))
        doc = read_json(out_json)
        if no_rss:
            if (doc.get('rss_method') != 'disabled' or not doc['measurements']
                    or any(m['verify_peak_rss_kib'] is not None for m in doc['measurements'])
                    or any('verify_peak_rss_kib' in g for g in doc['summary'])):
                raise AssertionError('unexpected RSS result when disabled')
            print('GNU time unavailable. Peak RSS explicitly disabled in smoke test.')
        if len(doc.get('summary', [])) != 3:
            raise AssertionError(f'measure-mtl summary groups wrong: {len(doc.get("summary", []))}')
        checks += 1
        for group in doc['summary']:
            if group['runs'] != 2 or not group['verify_ok'] or not group['zonemd_ok']:
                raise AssertionError(f'measure-mtl group failed: {group}')
            if group.get('ml_dsa_verify_calls_actual', {}).get('median') is None:
                raise AssertionError(f'measure-mtl counters missing: {group}')
        checks += 1
        if len(doc.get('order', [])) != 3:
            raise AssertionError(f'measure-mtl order log wrong: {doc.get("order")}')
        checks += 1
        if not os.path.exists(out_md) or 'Measured counters' not in open(out_md).read():
            raise AssertionError('measure-mtl markdown missing counter table')
        checks += 1
    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
