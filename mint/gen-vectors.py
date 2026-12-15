#!/usr/bin/env python3
"""Generate deterministic algorithm 18/19 known-answer vectors.

Uses a fixed test-only ML-DSA-44 key seed and OpenSSL deterministic signing.
The test key seed and signing seed are public test material; do not use them
for any real zone.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNER = os.path.join(HERE, 'sign-mtl19.py')


def load_signer():
    spec = importlib.util.spec_from_file_location('mtl19_signer', SIGNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()

KSK_SEED = bytes(range(0x00, 0x20)).hex()
ZSK_SEED = bytes(range(0x20, 0x40)).hex()
TREE_SEED = bytes(range(0xa0, 0xe0)).hex()
INCEPTION = '20261215000000'
EXPIRATION = '20270114000000'

VECTOR_ZONE = """$ORIGIN vector.test.
$TTL 300
@ IN SOA @ hostmaster.vector.test. 2026121501 300 60 86400 300
@ IN NS @
@ IN A 192.0.2.10
www IN A 192.0.2.80
"""


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")


def generate_key(seed_hex, path):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed_hex}', '-out', path])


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


def parse_mtl_signature(sig):
    if not sig or sig[0] != 1:
        raise ValueError('not a full MTL signature')
    b = sig[1:]
    flags = struct.unpack('>H', b[0:2])[0]
    sid = b[2:34]
    randomizer = b[34:50]
    leaf, rung_left, rung_right = struct.unpack('>QQQ', b[50:74])
    sib_count = struct.unpack('>H', b[74:76])[0]
    siblings = [b[76 + 16 * i:76 + 16 * (i + 1)] for i in range(sib_count)]
    off = 76 + 16 * sib_count
    lflags = struct.unpack('>H', b[off:off + 2])[0]
    lsid = b[off + 2:off + 34]
    rung_count = struct.unpack('>H', b[off + 34:off + 36])[0]
    roff = off + 36
    rungs = []
    for _ in range(rung_count):
        l, r = struct.unpack('>QQ', b[roff:roff + 16])
        rungs.append({'left': l, 'right': r, 'hash': b[roff + 16:roff + 32]})
        roff += 32
    signed_ladder = b[off:roff]
    siglen = struct.unpack('>I', b[roff:roff + 4])[0]
    inner_sig = b[roff + 4:roff + 4 + siglen]
    if roff + 4 + siglen != len(b):
        raise ValueError('trailing bytes in MTL signature')
    return {
        'flags': flags, 'sid': sid, 'randomizer': randomizer,
        'leaf': leaf, 'rung_left': rung_left, 'rung_right': rung_right,
        'siblings': siblings, 'ladder_flags': lflags, 'ladder_sid': lsid,
        'rungs': rungs, 'signed_ladder': signed_ladder,
        'inner_sig': inner_sig,
    }


def mtl_path_root(leaf, siblings, leaf_hash, sid):
    h = leaf_hash
    if len(siblings) == 0:
        return h
    for i in range(1, len(siblings) + 1):
        li = leaf & ~((1 << i) - 1)
        ri = li + (1 << i) - 1
        mid = li + (1 << (i - 1))
        sib = siblings[i - 1]
        data = sid + struct.pack('>QQ', li, ri)
        data += (h + sib) if leaf < mid else (sib + h)
        h = mod.cshake128(data, 16, s=b'MTLINT')
    return h


def make_vector_rrsig(records, rsig):
    rrset = records.get((rsig['owner'], rsig['covered']))
    if not rrset:
        raise ValueError(f"missing RRset for {rsig['owner']} {rsig['covered']}")
    rrset = sorted(rrset, key=mod.rdata_wire)
    template = dict(rsig)
    msg = mod.signed_message(rrset, template)
    out = {
        'owner': rsig['owner'],
        'type_covered': rsig['covered'],
        'key_tag': rsig['tag'],
        'algorithm': rsig['alg'],
        'labels': rsig['labels'],
        'original_ttl': rsig['ottl'],
        'inception': rsig['inc'],
        'expiration': rsig['exp'],
        'signer': rsig['signer'],
        'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(template).hex(),
        'signed_message_hex': msg.hex(),
        'signature_base64': base64.b64encode(rsig['sig']).decode('ascii'),
    }
    if rsig['alg'] == 19:
        p = parse_mtl_signature(rsig['sig'])
        leaf_data = p['sid'] + p['randomizer'] + struct.pack('>Q', p['leaf']) + b'\x00' + msg
        leaf_hash = mod.cshake128(leaf_data, 16, s=b'MTLLEAF')
        rung_hash = mtl_path_root(p['leaf'], p['siblings'], leaf_hash, p['sid'])
        stored = next((r['hash'] for r in p['rungs']
                       if r['left'] == p['rung_left'] and r['right'] == p['rung_right']), None)
        if stored != rung_hash:
            raise ValueError(f"vector path mismatch for {rsig['owner']} {rsig['covered']}")
        out.update({
            'mtl': {
                'flags': p['flags'],
                'sid_hex': p['sid'].hex(),
                'randomizer_hex': p['randomizer'].hex(),
                'leaf_index': p['leaf'],
                'rung_left': p['rung_left'],
                'rung_right': p['rung_right'],
                'sibling_hashes_hex': [x.hex() for x in p['siblings']],
                'leaf_input_hex': leaf_data.hex(),
                'leaf_hash_hex': leaf_hash.hex(),
                'rung_hash_hex': rung_hash.hex(),
                'ladder_flags': p['ladder_flags'],
                'ladder_sid_hex': p['ladder_sid'].hex(),
                'rung_count': len(p['rungs']),
                'rungs': [{'left': r['left'], 'right': r['right'], 'hash_hex': r['hash'].hex()}
                          for r in p['rungs']],
                'signed_ladder_hex': p['signed_ladder'].hex(),
                'inner_signature_hex': p['inner_sig'].hex(),
                'full_signature_hex': rsig['sig'].hex(),
            }
        })
    else:
        out['signature_hex'] = rsig['sig'].hex()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out-dir', default=os.path.join(HERE, 'vectors'))
    ap.add_argument('--work-dir', default=None)
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    temp_parent = args.work_dir or None
    if temp_parent:
        os.makedirs(temp_parent, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='mtl19-vectors-', dir=temp_parent) as td:
        zone_path = os.path.join(args.out_dir, 'vector.test.zone')
        with open(zone_path, 'w') as f:
            f.write(VECTOR_ZONE)
        ksk_path = os.path.join(td, 'ksk.pem')
        zsk_path = os.path.join(td, 'zsk.pem')
        generate_key(KSK_SEED, ksk_path)
        generate_key(ZSK_SEED, zsk_path)
        alg_results = {}
        for alg in (19, 18):
            signed = os.path.join(args.out_dir, f'vector.test.alg{alg}.signed')
            ds = os.path.join(args.out_dir, f'vector.test.alg{alg}.ds')
            run([sys.executable, SIGNER, zone_path, '--algorithm', str(alg),
                 '--ksk', ksk_path, '--zsk', zsk_path,
                 '--out', signed, '--ds-out', ds,
                 '--inception', INCEPTION, '--expiration', EXPIRATION,
                 '--work-dir', td, '--deterministic', '--seed-hex', TREE_SEED,
                 '--quiet'])
            records, rrsigs = parse_signed_zone(signed)
            alg_results[alg] = {
                'signed_zone': os.path.basename(signed),
                'ds_file': os.path.basename(ds),
                'rrsigs': [make_vector_rrsig(records, r) for r in rrsigs
                           if r['alg'] == alg],
            }
            with open(ds) as f:
                alg_results[alg]['ds_text'] = f.read()
        keys = {}
        for role, path, flags in [('ksk', ksk_path, 257), ('zsk', zsk_path, 256)]:
            pub = mod.load_key(path)
            entry = {
                'role': role, 'flags': flags,
                'seed_hex': KSK_SEED if role == 'ksk' else ZSK_SEED,
                'public_key_hex': pub.hex(),
                'public_key_base64': base64.b64encode(pub).decode('ascii'),
                'algorithms': {},
            }
            for alg in (19, 18):
                rdata = struct.pack('>HBB', flags, 3, alg) + pub
                digest = hashlib.sha256(mod.wire_name('vector.test.') + rdata).hexdigest().upper()
                entry['algorithms'][str(alg)] = {
                    'key_tag': mod.key_tag(rdata),
                    'dnskey_rdata_hex': rdata.hex(),
                    'ds_sha256_hex': digest,
                }
            keys[role] = entry

    sample = bytes(range(64))
    vectors = {
        'description': 'Deterministic DNSSEC algorithm 18/19 known-answer vectors',
        'generated': '2026-12-15',
        'warning': 'Test-only ML-DSA-44 key seeds and signing seed; not for production use.',
        'draft': 'draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05',
        'openssl': subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip(),
        'seeds': {
            'ksk_seed_hex': KSK_SEED,
            'zsk_seed_hex': ZSK_SEED,
            'tree_seed_hex': TREE_SEED,
        },
        'zone': {
            'apex': 'vector.test.',
            'origin_text': VECTOR_ZONE,
            'inception': INCEPTION,
            'expiration': EXPIRATION,
            'inception_epoch': mod.parse_time(INCEPTION),
            'expiration_epoch': mod.parse_time(EXPIRATION),
        },
        'keys': keys,
        'cshake128': [
            {
                'name': 'nist_prefix_00010203_EmailSignature',
                'input_hex': '00010203', 'n_hex': '', 's_hex': b'Email Signature'.hex(),
                'outlen': 32,
                'output_hex': mod.cshake128(bytes.fromhex('00010203'), 32, s=b'Email Signature').hex(),
            },
            {
                'name': 'mtlleaf_fixed_64',
                'input_hex': sample.hex(), 'n_hex': '', 's_hex': b'MTLLEAF'.hex(),
                'outlen': 16,
                'output_hex': mod.cshake128(sample, 16, s=b'MTLLEAF').hex(),
            },
            {
                'name': 'mtlint_fixed_64',
                'input_hex': sample.hex(), 'n_hex': '', 's_hex': b'MTLINT'.hex(),
                'outlen': 16,
                'output_hex': mod.cshake128(sample, 16, s=b'MTLINT').hex(),
            },
        ],
        'leaf_vector': None,
        'internal_vector': None,
        'algorithm19': alg_results[19],
        'algorithm18': alg_results[18],
    }
    sid = bytes(range(0x10, 0x30))
    rand = bytes(range(0x30, 0x40))
    leaf_index = 1
    msg = b'alg19 vector message'
    leaf_input = sid + rand + struct.pack('>Q', leaf_index) + b'\x00' + msg
    vectors['leaf_vector'] = {
        'sid_hex': sid.hex(), 'randomizer_hex': rand.hex(),
        'leaf_index': leaf_index, 'message_hex': msg.hex(),
        'input_hex': leaf_input.hex(),
        'leaf_hash_hex': mod.cshake128(leaf_input, 16, s=b'MTLLEAF').hex(),
    }
    hl = bytes(range(0x00, 0x10))
    hr = bytes(range(0x10, 0x20))
    internal_input = sid + struct.pack('>QQ', 4, 7) + hl + hr
    vectors['internal_vector'] = {
        'sid_hex': sid.hex(), 'left': 4, 'right': 7,
        'left_hash_hex': hl.hex(), 'right_hash_hex': hr.hex(),
        'input_hex': internal_input.hex(),
        'internal_hash_hex': mod.cshake128(internal_input, 16, s=b'MTLINT').hex(),
    }

    out_json = os.path.join(args.out_dir, 'alg19-vectors.json')
    with open(out_json, 'w') as f:
        json.dump(vectors, f, indent=2, sort_keys=True)
        f.write('\n')
    print(out_json)


if __name__ == '__main__':
    main()
