#!/usr/bin/env python3
"""Verify every algorithm-23 RRSIG in a Mint-signed zone with OpenSSL gostprov.

Requires OpenSSL 4.x with the GOST provider loaded (OPENSSL_CONF and
OPENSSL_MODULES). Uses the repository Mint module only for canonical signed
message construction, DNSKEY wire RDATA and key tags.
"""
import base64
import importlib.machinery
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def load_module(name, filename):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, os.path.join(REPO, filename)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_module('mint', 'Mint')
SPKI_PREFIX = bytes.fromhex(
    '305e301706082a85030701010101300b06092a85030701020101010343000440')


def parse_signed_zone(path):
    records = {}
    rrsigs = []
    for line in open(path):
        p = line.split()
        if len(p) < 5 or p[2] != 'IN':
            continue
        owner, ttl, rtype = p[0].lower(), int(p[1]), p[3].upper()
        if rtype == 'RRSIG':
            rrsigs.append({
                'owner': owner, 'ttl': ttl, 'type': 'RRSIG',
                'covered': p[4], 'alg': int(p[5]), 'labels': int(p[6]),
                'ottl': int(p[7]), 'exp': mod.parse_time(p[8]),
                'inc': mod.parse_time(p[9]), 'tag': int(p[10]),
                'signer': p[11].lower(), 'sig': base64.b64decode(p[12]),
            })
        else:
            rr = {'owner': owner, 'ttl': ttl, 'type': rtype, 'rdata': p[4:]}
            records.setdefault((owner, rtype), []).append(rr)
    return records, rrsigs


def main():
    zone = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        REPO, 'fixtures', 'vectors', 'vector.test.alg23.signed')
    records, rrsigs = parse_signed_zone(zone)
    dnskeys = {}
    for (owner, rtype), rrset in records.items():
        if rtype != 'DNSKEY':
            continue
        for rr in rrset:
            tokens = rr['rdata']
            if int(tokens[2]) != 23:
                continue
            pub = base64.b64decode(''.join(tokens[3:]))
            rdata = struct.pack('>HBB', int(tokens[0]), int(tokens[1]), 23) + pub
            dnskeys[mod.key_tag(rdata)] = (pub, __import__('hashlib').sha256(rdata).hexdigest()[:16])
    if not dnskeys:
        raise SystemExit('no algorithm 23 DNSKEY')
    count = 0
    with tempfile.TemporaryDirectory(prefix='gostprov-verify-') as td:
        for rsig in rrsigs:
            if rsig['alg'] != 23:
                continue
            key = dnskeys.get(rsig['tag'])
            if key is None:
                raise SystemExit(f'missing DNSKEY tag {rsig["tag"]}')
            pub, keyid = key
            rrset = records[(rsig['owner'], rsig['covered'])]
            msg = mod.signed_message(rrset, rsig)
            pub_der = SPKI_PREFIX + pub
            pd = os.path.join(td, 'pub.der')
            pp = os.path.join(td, 'pub.pem')
            mf = os.path.join(td, 'msg.bin')
            sf = os.path.join(td, 'sig.bin')
            open(pd, 'wb').write(pub_der)
            open(mf, 'wb').write(msg)
            open(sf, 'wb').write(rsig['sig'])
            subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER',
                            '-in', pd, '-out', pp],
                           check=True, capture_output=True)
            p = subprocess.run(['openssl', 'dgst', '-md_gost12_256', '-verify', pp,
                                '-signature', sf, mf],
                               capture_output=True, text=True)
            if p.returncode != 0:
                print(f'FAIL {rsig["covered"]} {rsig["owner"]} tag={rsig["tag"]}: '
                      f'{p.stdout.strip()} {p.stderr.strip()}')
                return 1
            print(f'PASS {rsig["covered"]} {rsig["owner"]} tag={rsig["tag"]} '
                  f'alg23 keyid={keyid}')
            count += 1
    print(f'{count} algorithm 23 RRSIGs verified with OpenSSL gostprov')
    return 0


if __name__ == '__main__':
    sys.exit(main())
