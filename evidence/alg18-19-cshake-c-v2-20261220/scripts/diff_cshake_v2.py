#!/usr/bin/env python3
"""Differential proof v2: diagnostic C cSHAKE128 (generic + precomputed MTL
prefix states) vs toolkit Python cSHAKE128.

LOCAL DIAGNOSTIC ONLY.

Loads the patched diagnostic toolkit copy three times:
  - mldsa44_pyref:  MTL_CSHAKE_C unset (pure-Python / hashlib path)
  - mldsa44_cgen:   MTL_CSHAKE_C=generic (C generic path for all inputs)
  - mldsa44_cpref:  MTL_CSHAKE_C=prefix (C precomputed prefix states for
                    n=b'', s=b'MTLLEAF' or b'MTLINT'; generic otherwise)

Compares primitive outputs across the same 1,286 cases as the prior diagnostic
(standard vectors, rate boundaries, long customization, 1000 seeded random),
a dedicated prefix-state matrix (empty messages, rate boundaries, multiple
squeeze blocks), and proof roots from all four signed alg19 zones.
"""
import base64
import datetime
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import random
import struct
import sys

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLKIT = os.path.join(OUT, 'toolkit')
ZONES_ROOT = '<workdir>/zones'
ZONES_EXTRA = '<workdir>/bind/zones-extra'
FIXTURE_VECTORS = '<repo>/fixtures/vectors/alg19-vectors.json'


def load_mod(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def fill_pattern(length, mul, add):
    return bytes((i * mul + add) & 0xFF for i in range(length))


def main():
    os.environ.pop('MTL_CSHAKE_C', None)
    os.environ.pop('MTL_CSHAKE_C_MODE', None)
    os.environ.pop('MTL_COUNTERS_OUT', None)
    py_mod = load_mod('mldsa44_pyref', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ['MTL_CSHAKE_C'] = 'generic'
    gen_mod = load_mod('mldsa44_cgen', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ['MTL_CSHAKE_C'] = 'prefix'
    pref_mod = load_mod('mldsa44_cpref', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ.pop('MTL_CSHAKE_C', None)

    assert not py_mod._CSHAKE_C_ENV
    assert gen_mod._CSHAKE_C_ENV == 'generic'
    assert pref_mod._CSHAKE_C_ENV == 'prefix'
    # Load both libraries eagerly so setup meta/counters happen once.
    gen_lib, gen_mode, _ = gen_mod._cshake_c_load()
    pref_lib, pref_mode, pref_funcs = pref_mod._cshake_c_load()
    assert gen_mode == 'generic' and pref_mode == 'prefix'

    results = {
        'description': 'C cSHAKE128 (generic and precomputed prefix) vs toolkit Python cSHAKE128 differential',
        'label': 'local diagnostic only; not an upstream toolkit change',
        'libraries': {
            'instrumented': os.path.join(TOOLKIT, 'libmtlcshake.so'),
            'nocount': os.path.join(TOOLKIT, 'libmtlcshake_nocount.so'),
        },
        'categories': {},
        'prefix_matrix': {},
        'total_cases': 0,
        'total_mismatches': 0,
        'mismatch_examples': [],
    }
    total_cases = 0
    total_mismatches = 0
    prefix_direct_cases = 0

    def mismatch(cat, label, detail, in_category=True):
        nonlocal total_mismatches
        total_mismatches += 1
        if in_category and cat in results['categories']:
            results['categories'][cat]['mismatches'] += 1
        if len(results['mismatch_examples']) < 20:
            results['mismatch_examples'].append({'category': cat, 'label': label, **detail})

    def direct_prefix(s, data, outlen):
        """Direct C prefix API (counted variant), independent of module env."""
        nonlocal prefix_direct_cases
        name = ('mtl_cshake128_mtlleaf_counted' if s == b'MTLLEAF'
                else 'mtl_cshake128_mtlint_counted')
        fn = pref_funcs[name]
        import ctypes
        out = ctypes.create_string_buffer(outlen) if outlen else None
        counts = pref_mod._MtlCounts()
        fn(data, len(data), outlen, out, ctypes.byref(counts))
        prefix_direct_cases += 1
        return (out.raw if out is not None else b''), counts.keccak_f

    def check(cat, label, data, outlen, n=b'', s=b''):
        nonlocal total_cases, total_mismatches
        py_out = py_mod.cshake128(data, outlen, n=n, s=s)
        gen_out = gen_mod.cshake128(data, outlen, n=n, s=s)
        pref_out = pref_mod.cshake128(data, outlen, n=n, s=s)
        total_cases += 1
        results['categories'].setdefault(cat, {'cases': 0, 'mismatches': 0})
        results['categories'][cat]['cases'] += 1
        ok = (py_out == gen_out == pref_out)
        if not ok:
            mismatch(cat, label, {
                'outlen': outlen, 'n_len': len(n), 's_len': len(s),
                'data_len': len(data), 'py': py_out.hex(),
                'gen': gen_out.hex(), 'pref': pref_out.hex(),
            })
        # Prefix-state path must be exercised directly whenever applicable.
        if not n and s in (b'MTLLEAF', b'MTLINT'):
            d_out, d_kf = direct_prefix(s, data, outlen)
            if d_out != py_out:
                mismatch(cat, label + '_direct_prefix', {
                    'outlen': outlen, 'data_len': len(data),
                    'py': py_out.hex(), 'direct_prefix': d_out.hex(),
                }, in_category=False)
            # Prefix path permutation count: floor(data_len/168) full data
            # blocks plus one finalize block. The prefix block permutation is
            # precomputed once at library load and is not per-call.
            exp_kf = ((len(data) // 168) + 1 +
                      ((outlen - 1) // 168 if outlen > 0 else 0))
            if d_kf != exp_kf:
                mismatch(cat, label + '_direct_prefix_kf', {
                    'expected_kf': exp_kf, 'actual_kf': d_kf,
                }, in_category=False)
        return py_out, gen_out, pref_out, ok

    # 1) Standard SP 800-185 / toolkit known-answer vectors (same 28 cases).
    nist = bytes.fromhex('c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5')
    py_out, _, _, _ = check('standard_vectors', 'nist_cshake128_00010203_EmailSignature',
                            bytes.fromhex('00010203'), 32, b'', b'Email Signature')
    if py_out != nist:
        results['categories']['standard_vectors']['mismatches'] += 1
        total_mismatches += 1
        results['mismatch_examples'].append({'label': 'NIST expected mismatch'})

    fixture_cases = 0
    if os.path.exists(FIXTURE_VECTORS):
        with open(FIXTURE_VECTORS) as f:
            vec = json.load(f)
        for item in vec.get('cshake128', []):
            data = bytes.fromhex(item['input_hex'])
            n = bytes.fromhex(item.get('n_hex', ''))
            s = bytes.fromhex(item.get('s_hex', ''))
            outlen = item['outlen']
            expected = bytes.fromhex(item['output_hex'])
            py_out, _, _, _ = check('standard_vectors', item['name'], data, outlen, n, s)
            fixture_cases += 1
            if py_out != expected:
                results['categories']['standard_vectors']['mismatches'] += 1
                total_mismatches += 1
                results['mismatch_examples'].append({'label': 'fixture mismatch ' + item['name']})
    results['fixture_vectors'] = fixture_cases

    leaf_lengths = [
        (0, '32f19e07d4b6773f0ce3c95d03e834b7'),
        (1, '8cc9afa9d242c1996a14059006d7c87d'),
        (135, 'c1a1ce4fe4447c1e72a350accead469f'),
        (136, 'db42f2040bdaf3967c6dac6b91b74dbf'),
        (167, '4736c8f3dcd44aab21518b8341ccd2ef'),
        (168, '8adc2d853586b732fd664eb690a2112b'),
        (169, '7eadaaed1253f0a8b95fadb19b8ac0eb'),
        (271, '0b7bfda75dda4a36b2635396d0e3cac8'),
        (272, '223bac6b8e1cc49a47e73b69757c1ca4'),
        (335, 'baa5f5a25c2ef10ae2417feae603f863'),
        (336, 'e1cb3681eb355cd3cc4d062fa68960a3'),
        (512, 'b7d2977a2ab496ae21d4cca57a7f81de'),
    ]
    for length, expected_hex in leaf_lengths:
        py_out, _, _, _ = check('standard_vectors', f'mtlleaf_{length}',
                                fill_pattern(length, 7, 3), 16, b'', b'MTLLEAF')
        if py_out.hex() != expected_hex:
            results['categories']['standard_vectors']['mismatches'] += 1
            total_mismatches += 1
            results['mismatch_examples'].append({'label': f'MTLLEAF {length} expected mismatch'})

    int_lengths = [
        (0, 'a935c51e91d989cd555faf20e8776655'),
        (168, '430432bb6f3a304f91d1a4d7f49e6cd8'),
        (169, 'af336aed880f2605c86ed6afbb557786'),
        (512, 'dc99fdb8ec06ce9152505a50a01123d3'),
    ]
    for length, expected_hex in int_lengths:
        py_out, _, _, _ = check('standard_vectors', f'mtlint_{length}',
                                fill_pattern(length, 7, 3), 16, b'', b'MTLINT')
        if py_out.hex() != expected_hex:
            results['categories']['standard_vectors']['mismatches'] += 1
            total_mismatches += 1
            results['mismatch_examples'].append({'label': f'MTLINT {length} expected mismatch'})

    custom_lengths = [
        (1, 'adc7d8fce73300d305d9ebf12ece86a8'),
        (7, '11072295bc761b775520b4d5b3268eb3'),
        (167, '8874684f6a1c52e2d262a813cf9bc02c'),
        (168, '62689f159aab6e39183f30aa06dfb35a'),
        (169, '63868fc9eeccb399af11d531ad5ddfa1'),
        (200, 'a341642ec136fba1242c2a6c3b1ecccb'),
        (400, 'b2c1559cbccf59310bd75a8323f264ed'),
    ]
    for clen, expected_hex in custom_lengths:
        s = fill_pattern(clen, 37, 11)
        py_out, _, _, _ = check('standard_vectors', f'custom_{clen}',
                                fill_pattern(200, 1, 0), 16, b'', s)
        if py_out.hex() != expected_hex:
            results['categories']['standard_vectors']['mismatches'] += 1
            total_mismatches += 1
            results['mismatch_examples'].append({'label': f'custom {clen} expected mismatch'})

    py_out, _, _, _ = check('standard_vectors', 'empty_custom_200',
                            fill_pattern(200, 1, 0), 16)
    if py_out.hex() != '0c4234ca1e31801ae606f8b8d8e0665c':
        results['categories']['standard_vectors']['mismatches'] += 1
        total_mismatches += 1
        results['mismatch_examples'].append({'label': 'empty custom 200 expected mismatch'})

    # 2) Rate-boundary matrix including requested lengths and MTL labels (96 cases).
    msg_lengths = [0, 1, 167, 168, 169, 335, 336, 337, 500, 515, 516, 517]
    label_cases = [
        (b'', b'', 16), (b'', b'', 32), (b'', b'', 200),
        (b'', b'MTLLEAF', 16), (b'', b'MTLINT', 16),
        (b'X', b'MTLLEAF', 32), (b'N', b'Email Signature', 32),
        (b'context', b'', 24),
    ]
    for length in msg_lengths:
        data = fill_pattern(length, 13, 5)
        for n, s, outlen in label_cases:
            check('rate_boundaries', f'len={length} n={n!r} s={s!r} out={outlen}',
                  data, outlen, n, s)

    # 3) Multi-block customization strings (162 cases).
    custom_str_lengths = [129, 130, 161, 162, 163, 200, 300, 513, 1000]
    for slen in custom_str_lengths:
        for mlen in [0, 1, 16, 136, 168, 200]:
            for outlen in [16, 24, 32]:
                check('long_customization', f'slen={slen} mlen={mlen} out={outlen}',
                      fill_pattern(mlen, 17, 3), outlen, b'N', fill_pattern(slen, 29, 7))

    # 4) 1000 seeded random cases.
    rng = random.Random(20261220)
    choices_s = [b'', b'MTLLEAF', b'MTLINT', b'Email Signature']
    for i in range(1000):
        dlen = rng.randint(0, 600)
        data = bytes(rng.getrandbits(8) for _ in range(dlen))
        nlen = rng.choice([0, 0, 1, 2, 7, 16, 32, rng.randint(0, 40)])
        n = bytes(rng.getrandbits(8) for _ in range(nlen))
        if rng.random() < 0.75:
            s = rng.choice(choices_s)
        else:
            s = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 300)))
        outlen = rng.choice([16, 16, 16, 1, 8, 24, 32, 48, 64, 168, 169, 200])
        py_out, _, _, _ = check('random_1000', f'case_{i}', data, outlen, n, s)
        if not n and not s:
            if py_out != hashlib.shake_128(data).digest(outlen):
                results['categories']['random_1000']['mismatches'] += 1
                total_mismatches += 1
                results['mismatch_examples'].append({'label': f'random {i} SHAKE128 comparison mismatch'})

    primitive_cases = total_cases

    # 4b) Dedicated prefix-state matrix: MTL leaf/interior, all boundaries,
    # multiple output blocks. Compares Python vs generic C vs prefix C and
    # direct prefix API.
    pm = results['prefix_matrix']
    pm_cases = 0
    pm_mismatches_start = total_mismatches
    for s in (b'MTLLEAF', b'MTLINT'):
        for dlen in [0, 1, 7, 13, 127, 167, 168, 169, 200, 335, 336, 337, 512, 600]:
            for outlen in [16, 32, 168, 169, 200]:
                data = fill_pattern(dlen, 31, 9)
                py_out = py_mod.cshake128(data, outlen, n=b'', s=s)
                gen_out = gen_mod.cshake128(data, outlen, n=b'', s=s)
                pref_out = pref_mod.cshake128(data, outlen, n=b'', s=s)
                d_out, d_kf = direct_prefix(s, data, outlen)
                pm_cases += 1
                exp_kf = ((dlen // 168) + 1 +
                          ((outlen - 1) // 168 if outlen > 0 else 0))
                if not (py_out == gen_out == pref_out == d_out):
                    mismatch('prefix_matrix', f'{s.decode()} dlen={dlen} out={outlen}', {
                        'py': py_out.hex(), 'gen': gen_out.hex(),
                        'pref': pref_out.hex(), 'direct': d_out.hex(),
                    })
                if d_kf != exp_kf:
                    mismatch('prefix_matrix', f'{s.decode()} dlen={dlen} out={outlen} kf', {
                        'expected_kf': exp_kf, 'actual_kf': d_kf,
                    }, in_category=False)
    pm['cases'] = pm_cases
    pm['mismatches'] = total_mismatches - pm_mismatches_start
    results['prefix_direct_cases'] = prefix_direct_cases

    # 5) Real RRSIG proof-root differential from signed zones.
    zone_mod = load_mod('zone_codecs_diag', os.path.join(TOOLKIT, 'Zone-Codecs'))

    def parse_signed_zone(path):
        rrs = []
        rrsigs = []
        with open(path) as f:
            for raw in f.read().splitlines():
                if not raw.strip() or raw.strip().startswith(';'):
                    continue
                p = zone_mod.tokenize_zone_line(raw)
                owner = zone_mod.canonical_name(p[0])
                ttl = int(p[1])
                rtype = zone_mod.type_name_from_token(p[3])
                if rtype == 'RRSIG':
                    covered = p[4]
                    try:
                        covered = zone_mod.type_name_from_token(covered)
                    except Exception:
                        covered = covered.upper()
                    exp = int(datetime.datetime.strptime(p[8], '%Y%m%d%H%M%S')
                              .replace(tzinfo=datetime.timezone.utc).timestamp())
                    inc = int(datetime.datetime.strptime(p[9], '%Y%m%d%H%M%S')
                              .replace(tzinfo=datetime.timezone.utc).timestamp())
                    rrsigs.append({
                        'owner': owner, 'ttl': ttl, 'type': 'RRSIG',
                        'covered': covered, 'alg': int(p[5]), 'labels': int(p[6]),
                        'ottl': int(p[7]), 'exp': exp, 'inc': inc,
                        'tag': int(p[10]), 'signer': p[11],
                        'sig': base64.b64decode(p[12], validate=True),
                    })
                    continue
                r = p[4:]
                if rtype == 'NSEC':
                    r = list(r)
                    for idx, token in enumerate(r[1:], 1):
                        r[idx] = zone_mod.type_name_from_token(token)
                rrs.append({'owner': owner, 'ttl': ttl, 'type': rtype, 'rdata': r})
        return rrs, rrsigs

    def rr_wire(rr):
        if rr.get('wire') is not None:
            return rr['wire']
        return zone_mod.rdata_wire(rr['type'], rr['rdata'])

    def rrsig_rdata_wo_sig(rr):
        covered = zone_mod.type_code_from_name(rr['covered'])
        return (struct.pack('>HBBIIIH', covered, rr['alg'], rr['labels'], rr['ottl'],
                            rr['exp'], rr['inc'], rr['tag']) +
                zone_mod.wire_name(rr['signer']))

    def signed_message(rrset, rrsig):
        data = rrsig_rdata_wo_sig(rrsig)
        seen = set()
        for rr in sorted(rrset, key=rr_wire):
            rd = rr_wire(rr)
            dedupe = (rr['owner'].lower(), zone_mod.type_code_from_name(rr['type']), rd)
            if dedupe in seen:
                continue
            seen.add(dedupe)
            data += (zone_mod.wire_name(rr['owner']) +
                     struct.pack('>HHIH', zone_mod.type_code_from_name(rr['type']), 1,
                                 rrsig['ottl'], len(rd)) + rd)
        return data

    zone_specs = [
        ('alg19-full-256.signed', os.path.join(ZONES_ROOT, 'alg19-full-256.signed')),
        ('alg19-dedup-256.signed', os.path.join(ZONES_ROOT, 'alg19-dedup-256.signed')),
        ('alg19-full-512.signed', os.path.join(ZONES_EXTRA, 'alg19-full-512.signed')),
        ('alg19-dedup-512.signed', os.path.join(ZONES_EXTRA, 'alg19-dedup-512.signed')),
    ]
    zone_results = {}
    for zone_name, zpath in zone_specs:
        if not os.path.exists(zpath):
            continue
        rrs, rrsigs = parse_signed_zone(zpath)
        by_key = {}
        for rr in rrs:
            by_key.setdefault((rr['type'], rr['owner'].lower()), []).append(rr)
        roots = 0
        mismatches = 0
        leaf_calls = 0
        internal_calls = 0
        sigs = 0
        for rsig in rrsigs:
            if rsig['alg'] != 19:
                continue
            sigs += 1
            parsed, err = py_mod._parse_signature_impl(rsig['sig'], '07')
            if err or parsed is None:
                mismatches += 1
                results['mismatch_examples'].append({
                    'label': f'{zone_name} parse error', 'err': err})
                continue
            rrset = by_key.get((rsig['covered'], rsig['owner'].lower()))
            if not rrset:
                mismatches += 1
                results['mismatch_examples'].append({
                    'label': f'{zone_name} missing rrset {rsig["covered"]} {rsig["owner"]}'})
                continue
            msg = signed_message(rrset, rsig)
            rl, rr_ = parsed['rung_left'], parsed['rung_right']
            py_root = py_mod._proof_root_impl(parsed, msg, rl, rr_)
            gen_root = gen_mod._proof_root_impl(parsed, msg, rl, rr_)
            pref_root = pref_mod._proof_root_impl(parsed, msg, rl, rr_)
            roots += 1
            leaf_calls += 1
            internal_calls += parsed['sibs']
            if py_root != gen_root or py_root != pref_root or py_root is None:
                mismatches += 1
                if len(results['mismatch_examples']) < 20:
                    results['mismatch_examples'].append({
                        'label': f'{zone_name} proof root mismatch',
                        'owner': rsig['owner'], 'covered': rsig['covered'],
                        'py': py_root.hex() if py_root else None,
                        'gen': gen_root.hex() if gen_root else None,
                        'pref': pref_root.hex() if pref_root else None,
                    })
        zone_results[zone_name] = {
            'path': zpath,
            'alg19_rrsigs': sigs,
            'proof_roots_compared': roots,
            'leaf_hash_calls': leaf_calls,
            'internal_hash_calls': internal_calls,
            'total_cshake_calls': leaf_calls + internal_calls,
            'mismatches': mismatches,
        }
        total_mismatches += mismatches

    results['zones'] = zone_results
    results['total_primitive_cases'] = primitive_cases
    results['total_mismatches'] = total_mismatches
    results['zero_mismatches'] = (total_mismatches == 0)
    results['total_cshake_calls_compared'] = sum(
        z['total_cshake_calls'] for z in zone_results.values())

    out_path = os.path.join(OUT, 'raw', 'cshake_differential_v2.json')
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w') as f:
        json.dump(results, f, indent=2, sort_keys=True)
        f.write('\n')
    print(json.dumps({
        'categories': results['categories'],
        'prefix_matrix': results['prefix_matrix'],
        'total_primitive_cases': results['total_primitive_cases'],
        'prefix_direct_cases': results['prefix_direct_cases'],
        'zones': zone_results,
        'total_cshake_calls_compared': results['total_cshake_calls_compared'],
        'total_mismatches': total_mismatches,
        'zero_mismatches': results['zero_mismatches'],
    }, indent=2, sort_keys=True))
    return 0 if total_mismatches == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
