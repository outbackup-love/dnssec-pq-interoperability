#!/usr/bin/env python3
"""Operation-record tests (B4 Assay integration).

Run from p4-assay:  python3 tests_operation.py [out.json]
Uses the sibling toolkit/ or MTL_TOOLKIT.
"""
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLKIT = os.path.normpath(os.path.join(HERE, '..', 'toolkit'))
if not os.path.isdir(TOOLKIT):
    TOOLKIT = os.environ.get('MTL_TOOLKIT', HERE)
if TOOLKIT not in sys.path:
    sys.path.insert(0, TOOLKIT)

import mldsa44 as pq
import mtl_strict as st
import mtl_operation as opmod
import prepared_rrset as prepared
from types import MappingProxyType

DEFAULT_ZONE = os.path.normpath(os.path.join(HERE, '..', 'fixtures', 'a19full-1024.signed'))


def main():
    out_json = (sys.argv[1] if len(sys.argv) > 1
                else os.path.join(HERE, 'results', 'tests_operation-results.json'))
    workdir = tempfile.mkdtemp(prefix='mtl-operation-tests-')
    results = []
    native_lib = os.environ.get('MTL_CSHAKE_LIB',
                                os.path.join(TOOLKIT, 'libmtlcshake.so'))
    if os.path.exists(native_lib):
        pq.configure_hash_backend('native', native_lib)
    try:
        pq.configure_mldsa_backend('inproc')
    except Exception:
        pass

    def record(name, ok, detail):
        results.append({'test': name, 'ok': bool(ok), 'detail': detail})
        print(('PASS ' if ok else 'FAIL ') + name + ': ' + str(detail)[:500])

    try:
        built = st.build_zone_entries(DEFAULT_ZONE)
        entries = built['entries']
        subset = entries[:16]
        rdata_mod = st.Mint._rdata
        prepared.bind(rdata_mod)

        pq.clear_signature_parse_cache()
        op = opmod.Operation(
            workdir, draft='07', pq_module=pq, prepared_module=prepared,
            rdata_module=rdata_mod,
            wire_name_fn=rdata_mod.wire_name,
            type_code_fn=rdata_mod.type_code_from_name,
            use_global_parse_cache=False)
        # Prepare signatures and check immutable record shape.
        preps = {}
        for i, e in enumerate(subset):
            preps[i] = op.prepare_signature(i, e['sig'])
        p0 = preps[0]
        immut = True
        try:
            p0.sig = b'x'
            immut = False
        except Exception:
            pass
        try:
            p0.parsed['flags'] = 99
            immut = False
        except Exception:
            pass
        try:
            p0.parsed['siblings'][0] = b'x'
            immut = False
        except Exception:
            pass
        shape = (isinstance(p0.parsed, MappingProxyType) and
                 isinstance(p0.parsed['siblings'], tuple) and
                 isinstance(p0.ladder_parse, opmod.LadderParse) and
                 p0.tail is not None and
                 p0.tailhash == hashlib.sha256(p0.tail).digest() and
                 p0.condensed == p0.parsed['condensed'])
        same_obj = (op.prepare_signature(0, subset[0]['sig']) is p0)
        cache_empty = (pq.signature_parse_cache_info()[0] == 0)
        stats1 = op.stats()
        ok = (immut and shape and same_obj and cache_empty and
              stats1['parse_calls'] == len({e['sig'] for e in subset}) and
              stats1['prepared_signatures'] == len(subset) and
              stats1['parse_reuses'] >= 1 and
              stats1['cache_bytes'] > 0)
        record('prepared_signature_immutable_and_local', ok, {
            'immutable': immut, 'shape': shape, 'same_object': same_obj,
            'global_cache_entries': pq.signature_parse_cache_info()[0],
            'stats': {k: stats1[k] for k in
                      ('prepared_signatures', 'unique_signatures',
                       'parse_calls', 'parse_reuses', 'cache_bytes')}})

        # preverify twice: auth once per distinct (key, tailhash), second
        # preverify reuses cached ladder/auth without new mldsa calls.
        pairs = set()
        for i, e in enumerate(subset):
            for cand in (e['key'],):
                r, _out = op.preverify(preps[i], cand)
                if preps[i].tailhash is not None:
                    pairs.add((bytes(cand), preps[i].tailhash))
        auth_calls_1 = op.stats()['ladder_auth_calls']
        for i, e in enumerate(subset):
            op.preverify(preps[i], e['key'])
        stats2 = op.stats()
        auth_once = (auth_calls_1 == len(pairs) and
                     stats2['ladder_auth_calls'] == auth_calls_1 and
                     stats2['preauthenticated_pairs'] == len(pairs) and
                     stats2['preverify_calls'] == 2 * len(subset))
        record('ladder_auth_once_per_key_tail', auth_once, {
            'distinct_pairs': len(pairs), 'auth_calls': auth_calls_1,
            'preverify_calls': stats2['preverify_calls'],
            'preauthenticated_pairs': stats2['preauthenticated_pairs']})

        # Strict engine consumes preauthenticated/prepared records without
        # authenticating again; verdicts match ordinary for the same entries.
        strict_entries = []
        for i, e in enumerate(subset):
            strict_entries.append(
                op.strict_entry(i, preps[i], e['key'], e['msg']))
        sd = op.verify_strict(strict_entries, st, allow_sparse=True,
                              native_table=True, policy='strict')
        ord_res = []
        for i, e in enumerate(subset):
            ord_res.append(op.verify(preps[i], e['msg'], e['key']))
        sres = sd['results']
        strict_ok = (sd['applicable'] and len(sres) == len(subset) and
                     all(r['path_ok'] and r['sig_ok'] for r in sres) and
                     all(bool(r['path_ok']) == bool(o[0]) and
                         bool(r['sig_ok']) == bool(o[1])
                         for r, o in zip(sres, ord_res)) and
                     sd['stats']['ladder_auth_calls'] == 0 and
                     sd['stats']['preauthenticated_pairs'] == len(pairs))
        record('strict_engine_consumes_prepared_and_preauth', strict_ok, {
            'strict_stats': {k: sd['stats'][k] for k in
                             ('ladder_auth_calls', 'preauthenticated_pairs',
                              'condensed_entries', 'dense_groups',
                              'sparse_fallback_entries')},
            'entries': len(subset)})

        # Message preparation once per handle, reused.
        # (Use a synthetic rrset impossible here; verify count via op stats
        # after Assay not available; at least ensure no message yet.)
        record('prepared_messages_lazy_until_requested',
               op.stats()['prepared_messages'] == 0, {
                   'prepared_messages': op.stats()['prepared_messages']})

        # Deterministic close: cache released, subsequent calls fail.
        before = op.cache_bytes()
        op.close()
        st_after = op.stats()
        closed_ok = (st_after['closed'] is True and
                     st_after['cache_bytes'] == 0 and
                     before > 0 and
                     st_after['released_cache_bytes'] == before)
        raised = False
        try:
            op.prepare_signature(99, subset[0]['sig'])
        except RuntimeError:
            raised = True
        record('deterministic_close_releases_records', closed_ok and raised, {
            'released_bytes': st_after['released_cache_bytes'],
            'closed': st_after['closed'], 'raised_after_close': raised})

        # Global parse cache mode: explicit opt-in fills LRU then close clears.
        pq.clear_signature_parse_cache()
        with opmod.Operation(
                workdir, draft='07', pq_module=pq,
                prepared_module=prepared, rdata_module=rdata_mod,
                use_global_parse_cache=True) as op2:
            op2.prepare_signature(0, subset[0]['sig'])
            g_while_open = pq.signature_parse_cache_info()[0]
            op2.prepare_signature(1, subset[1]['sig'])
            g_open2 = pq.signature_parse_cache_info()[0]
        g_after = pq.signature_parse_cache_info()[0]
        record('global_parse_cache_opt_in_scoped',
               g_while_open == 1 and g_open2 == 2 and g_after == 0, {
                   'entries_while_open': [g_while_open, g_open2],
                   'entries_after_close': g_after})

        # Strict direct prepared-entry extension without operation maps.
        prep_entries = []
        for i, e in enumerate(subset):
            p = pq._parse_signature(e['sig'], '07')
            parsed, err = p
            prep_entries.append({'sig': e['sig'], 'msg': e['msg'],
                                 'key': e['key'], 'id': i,
                                 'parsed': parsed,
                                 'tailhash': hashlib.sha256(parsed['tail']).digest()
                                 if parsed and parsed['tail'] else None})
        sd2 = st.verify_entries_detailed(prep_entries, workdir, draft='07',
                                         allow_sparse=True)
        direct_ok = (sd2['applicable'] and
                     all(r['path_ok'] and r['sig_ok']
                         for r in sd2['results']) and
                     len(sd2['results']) == len(subset))
        record('strict_direct_prepared_entries', direct_ok, {
            'status': sd2['status'], 'entries': len(prep_entries)})
    except Exception:
        record('operation_suite_exception', False, traceback.format_exc())

    passed = sum(1 for r in results if r['ok'])
    failed = len(results) - passed
    print(f'PASS {passed}/{len(results)} FAIL {failed}')
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, 'w') as f:
        json.dump({'passed': passed, 'failed': failed, 'tests': results},
                  f, indent=2)
    shutil.rmtree(workdir, ignore_errors=True)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
