#!/usr/bin/env python3
"""Direct ctypes microbenchmark on real alg19 proof-workload cSHAKE calls.

Extracts the exact cSHAKE128 call stream (data, outlen, n, s) performed by
_proof_root_impl on the signed 256 and 512 zones, then times direct calls to
the C libraries (instrumentation enabled and compiled-out builds; generic and
precomputed-prefix paths). One warm-up per variant plus 5 alternating repeats.
This isolates C library + ctypes overhead from Assay/RSS/process startup.
"""
import base64
import ctypes
import datetime
import importlib.machinery
import importlib.util
import json
import os
import statistics
import struct
import sys
import time

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLKIT = os.path.join(OUT, 'toolkit')
ZONES = '<workdir>/zones'
ZONES_EXTRA = '<workdir>/bind/zones-extra'
LIB_EN = os.path.join(TOOLKIT, 'libmtlcshake.so')
LIB_NC = os.path.join(TOOLKIT, 'libmtlcshake_nocount.so')


def load_mod(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def make_lib(path):
    lib = ctypes.CDLL(path)
    fn_generic = lib.mtl_cshake128
    fn_generic.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                           ctypes.c_char_p, ctypes.c_size_t,
                           ctypes.c_char_p, ctypes.c_size_t,
                           ctypes.c_size_t, ctypes.c_void_p]
    fn_generic.restype = None
    leaf = lib.mtl_cshake128_mtlleaf
    leaf.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                     ctypes.c_size_t, ctypes.c_void_p]
    leaf.restype = None
    intr = lib.mtl_cshake128_mtlint
    intr.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                     ctypes.c_size_t, ctypes.c_void_p]
    intr.restype = None
    return {'generic': fn_generic, 'leaf': leaf, 'int': intr}


def main():
    for key in ('MTL_CSHAKE_C', 'MTL_CSHAKE_C_MODE', 'MTL_COUNTERS_OUT',
                'MTL_PROCESS_TAG'):
        os.environ.pop(key, None)
    py_mod = load_mod('mldsa44_pyref_bd', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ['MTL_CSHAKE_C'] = 'prefix'
    pref_mod = load_mod('mldsa44_cpref_bd', os.path.join(TOOLKIT, 'mldsa44.py'))
    os.environ.pop('MTL_CSHAKE_C', None)
    zone_mod = load_mod('zone_codecs_bd', os.path.join(TOOLKIT, 'Zone-Codecs'))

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

    suites = {
        '256': [('alg19-full-256', os.path.join(ZONES, 'alg19-full-256.signed')),
                ('alg19-dedup-256', os.path.join(ZONES, 'alg19-dedup-256.signed'))],
        '512': [('alg19-full-512', os.path.join(ZONES_EXTRA, 'alg19-full-512.signed')),
                ('alg19-dedup-512', os.path.join(ZONES_EXTRA, 'alg19-dedup-512.signed'))],
    }
    libs = {'enabled': make_lib(LIB_EN), 'nocount': make_lib(LIB_NC)}

    results = {
        'description': 'Direct ctypes benchmark on real alg19 proof cSHAKE call streams',
        'libraries': {'enabled': LIB_EN, 'nocount': LIB_NC},
        'suites': {},
    }

    for suite, zone_list in suites.items():
        all_calls = []
        zone_stats = {}
        for zname, zpath in zone_list:
            rrs, rrsigs = parse_signed_zone(zpath)
            by_key = {}
            for rr in rrs:
                by_key.setdefault((rr['type'], rr['owner'].lower()), []).append(rr)
            calls = []
            orig = pref_mod.cshake128

            def recording(data, outlen, n=b'', s=b''):
                calls.append((data, outlen, n, s))
                return orig(data, outlen, n=n, s=s)

            pref_mod.cshake128 = recording
            roots = 0
            try:
                for rsig in rrsigs:
                    if rsig['alg'] != 19:
                        continue
                    parsed, err = py_mod._parse_signature_impl(rsig['sig'], '07')
                    if err or parsed is None:
                        continue
                    rrset = by_key.get((rsig['covered'], rsig['owner'].lower()))
                    if not rrset:
                        continue
                    msg = signed_message(rrset, rsig)
                    root = pref_mod._proof_root_impl(
                        parsed, msg, parsed['rung_left'], parsed['rung_right'])
                    if root is None:
                        raise RuntimeError(f'root None for {zname} {rsig["owner"]}')
                    roots += 1
            finally:
                pref_mod.cshake128 = orig
            leaf = sum(1 for c in calls if c[3] == b'MTLLEAF' and c[1] == 16)
            intr = sum(1 for c in calls if c[3] == b'MTLINT' and c[1] == 16)
            zone_stats[zname] = {
                'path': zpath,
                'roots': roots,
                'calls': len(calls),
                'leaf_calls': leaf,
                'int_calls': intr,
            }
            all_calls.extend(calls)

        # Prebuild kind + data references for the loop.
        encoded = []
        for data, outlen, n, s in all_calls:
            if not n and s == b'MTLLEAF':
                encoded.append(('leaf', data, outlen, n, s))
            elif not n and s == b'MTLINT':
                encoded.append(('int', data, outlen, n, s))
            else:
                encoded.append(('generic', data, outlen, n, s))
        # Reusable output buffers per outlen (the C call writes them; outputs
        # are not compared in the timed loop; differential covers correctness).
        out_bufs = {o: ctypes.create_string_buffer(o) for o in (16, 32, 200)}

        def run_pass(funcs, path):
            # path: 'generic' or 'prefix'
            if path == 'generic':
                fn = funcs['generic']
                for kind, data, outlen, n, s in encoded:
                    fn(data, len(data), n, len(n), s, len(s), outlen,
                       out_bufs[outlen])
            else:
                leaf = funcs['leaf']
                intr = funcs['int']
                gen = funcs['generic']
                for kind, data, outlen, n, s in encoded:
                    if kind == 'leaf':
                        leaf(data, len(data), outlen, out_bufs[outlen])
                    elif kind == 'int':
                        intr(data, len(data), outlen, out_bufs[outlen])
                    else:
                        gen(data, len(data), n, len(n), s, len(s), outlen,
                            out_bufs[outlen])

        variants = [
            ('c_generic_enabled', libs['enabled'], 'generic'),
            ('c_generic_nocount', libs['nocount'], 'generic'),
            ('c_prefix_enabled', libs['enabled'], 'prefix'),
            ('c_prefix_nocount', libs['nocount'], 'prefix'),
        ]
        suite_rec = {
            'zone_stats': zone_stats,
            'total_calls': len(encoded),
            'leaf_calls': sum(1 for e in encoded if e[0] == 'leaf'),
            'int_calls': sum(1 for e in encoded if e[0] == 'int'),
            'generic_calls': sum(1 for e in encoded if e[0] == 'generic'),
            'variants': {},
        }
        # One warm-up per variant.
        for name, funcs, path in variants:
            run_pass(funcs, path)
        per_variant = {name: [] for name, _, _ in variants}
        order_log = []
        for repeat in range(1, 6):
            order = variants if repeat % 2 == 1 else list(reversed(variants))
            order_log.append({'repeat': repeat, 'order': [v[0] for v in order]})
            for name, funcs, path in order:
                t0 = time.perf_counter()
                run_pass(funcs, path)
                dt = time.perf_counter() - t0
                per_variant[name].append(dt)
        for name, vals in per_variant.items():
            suite_rec['variants'][name] = {
                'repeats_seconds': vals,
                'median_seconds': statistics.median(vals),
                'min_seconds': min(vals),
                'max_seconds': max(vals),
                'stdev_seconds': statistics.stdev(vals) if len(vals) > 1 else None,
            }
        suite_rec['order_log'] = order_log
        results['suites'][suite] = suite_rec

    out_path = os.path.join(OUT, 'raw', 'bench_c_direct.json')
    with open(out_path, 'w') as f:
        json.dump(results, f, indent=2, sort_keys=True)
        f.write('\n')
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
