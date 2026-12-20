#!/usr/bin/env python3
"""Direct checks for shared DS digest helpers and canonical owner encoding."""
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def load(name, filename):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, os.path.join(REPO, filename)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ds = load('dsdigest_test', 'dsdigest.py')


def fixture_keys():
    zone = os.path.join(REPO, 'fixtures', 'vectors', 'vector.test.alg19.signed')
    keys = []
    for line in open(zone):
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 5 or parts[3] != 'DNSKEY':
            continue
        f = parts[4].split()
        flags, proto, alg = int(f[0]), int(f[1]), int(f[2])
        pub = base64.b64decode(''.join(f[3:]))
        rdata = struct.pack('>HBB', flags, proto, alg) + pub
        keys.append({
            'key_tag': ds_digest_tag(rdata),
            'algorithm': alg,
            'flags': flags,
            'rdata': rdata,
            'key_id': hashlib.sha256(rdata).hexdigest(),
        })
    return keys


def ds_digest_tag(rdata):
    total = 0
    for i, b in enumerate(rdata):
        total += b << 8 if (i % 2) == 0 else b
    return (total + (total >> 16)) & 0xFFFF


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    # Escaped decimal octets must use Zone-Codecs canonical name encoding.
    escaped = r'a\046b.example.'
    if ds.wire_name(escaped).hex() != '03612e62076578616d706c6500':
        raise AssertionError(f'escaped dot wire name wrong: {ds.wire_name(escaped).hex()}')
    checks += 1
    upper_escape = r'\065.example.'
    if ds.wire_name(upper_escape).hex() != '0161076578616d706c6500':
        raise AssertionError(f'escaped alpha wire name wrong: {ds.wire_name(upper_escape).hex()}')
    checks += 1
    rdata = struct.pack('>HBB', 257, 3, 19) + bytes(range(64)) * 2
    for dtype in (1, 2, 4, 5, 6):
        got = ds.ds_digest(escaped, rdata, dtype)
        if got is None:
            raise AssertionError(f'DS digest type {dtype} returned None')
        if dtype == 1:
            expected = hashlib.sha1(ds.wire_name(escaped) + rdata).hexdigest().upper()
            if got != expected:
                raise AssertionError('SHA-1 escaped-owner digest mismatch')
        checks += 1
    parsed = ds.parse_ds_line('example. 300 IN DS 12345 19 2 AABB')
    if (parsed['owner'], parsed['key_tag'], parsed['algorithm'],
            parsed['digest_type'], parsed['digest']) != ('example.', 12345, 19, 2, 'AABB'):
        raise AssertionError(f'DS line parse wrong: {parsed}')
    checks += 1
    bare = ds.parse_ds_line('12345 19 4 CCDD')
    if bare['owner'] is not None or bare['digest_type'] != 4:
        raise AssertionError(f'bare DS parse wrong: {bare}')
    checks += 1
    keys = fixture_keys()
    ksk = next(k for k in keys if k['flags'] == 257)
    digest = ds.ds_digest('vector.test.', ksk['rdata'], 2)
    ds_record = {'key_tag': ksk['key_tag'], 'algorithm': 19,
                 'digest_type': 2, 'digest': digest}
    result = ds.match_ds('vector.test.', ds_record, keys)
    if (not result['supported'] or len(result['matches']) != 1
            or result['matches'][0]['key_id'] != ksk['key_id']):
        raise AssertionError(f'DS match failed: {result}')
    checks += 1
    decoy = {'key_tag': ksk['key_tag'], 'algorithm': 19, 'rdata': b'\x00' * 5,
             'key_id': 'decoy'}
    result = ds.match_ds('vector.test.', ds_record, [decoy, ksk])
    if [k['key_id'] for k in result['matches']] != [ksk['key_id']]:
        raise AssertionError(f'same-tag decoy matched: {result}')
    checks += 1
    result = ds.match_ds('vector.test.', {'key_tag': ksk['key_tag'], 'algorithm': 19,
                                          'digest_type': 3, 'digest': 'AA'},
                         [ksk])
    if result['supported'] or result['matches']:
        raise AssertionError(f'unsupported digest type accepted: {result}')
    checks += 1
    with tempfile.TemporaryDirectory(prefix='dsdigest-', dir=args.work_dir) as td:
        path = os.path.join(td, 'z.ds')
        open(path, 'w').write(f'vector.test.\tIN\tDS\t{ksk["key_tag"]} 19 2 {digest}\n')
        loaded = ds.load_ds_file(path)
        if len(loaded) != 1 or loaded[0]['digest'] != digest:
            raise AssertionError(f'DS file load wrong: {loaded}')
        checks += 1
    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
