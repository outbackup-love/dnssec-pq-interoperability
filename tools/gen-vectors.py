#!/usr/bin/env python3
"""Generate known-answer vectors for algorithms 5, 7, 8, 10, 13-19 and 23.

Uses fixed test-only ML-DSA-44, SM2 and GOST key material, OpenSSL
deterministic ML-DSA signing and seeded test nonces for algorithms 17 and 23.
The test keys and signing seeds are public test material; do not use them for
any real zone. Algorithm 19 vectors are generated for both draft 05 (existing
alg19-vectors.json and vector.test.alg19.signed) and draft 07
(alg19-draft07-vectors.json and vector.test.alg19-draft07.signed).
"""
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import struct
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


def parse_mtl_signature(sig, draft='05'):
    if draft not in ('05', '07'):
        raise ValueError(f'unsupported MTL draft {draft}')
    if draft == '05':
        if not sig or sig[0] != 1:
            raise ValueError('not a full MTL signature')
        b = sig[1:]
    else:
        if not sig:
            raise ValueError('empty MTL signature')
        b = sig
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


def mtl_path_root(leaf, siblings, leaf_hash, sid, rung_left=0):
    h = leaf_hash
    if not siblings:
        return h
    offset = leaf - rung_left
    for i in range(1, len(siblings) + 1):
        if i == 64:
            li, ri, mid = 0, (1 << 64) - 1, 1 << 63
        else:
            size_i = 1 << i
            start = rung_left + (offset & ~(size_i - 1))
            li = start
            ri = start + size_i - 1
            mid = start + (size_i >> 1)
        sib = siblings[i - 1]
        data = sid + struct.pack('>QQ', li, ri)
        data += (h + sib) if leaf < mid else (sib + h)
        h = mod.cshake128(data, 16, s=b'MTLINT')
    return h


def make_vector_rrsig(records, rsig, draft='05'):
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
        p = parse_mtl_signature(rsig['sig'], draft=draft)
        leaf_data = p['sid'] + p['randomizer'] + struct.pack('>Q', p['leaf']) + b'\x00' + msg
        leaf_hash = mod.cshake128(leaf_data, 16, s=b'MTLLEAF')
        rung_hash = mtl_path_root(p['leaf'], p['siblings'], leaf_hash, p['sid'],
                                  rung_left=p['rung_left'])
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
    ap.add_argument('--out-dir', default=os.path.join(REPO, 'fixtures', 'vectors'))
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
                 '--ksk', ksk_path, '--zsk', zsk_path, '--mtl-draft', '05',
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
        signed19_d07 = os.path.join(args.out_dir, 'vector.test.alg19-draft07.signed')
        ds19_d07 = os.path.join(args.out_dir, 'vector.test.alg19-draft07.ds')
        run([sys.executable, SIGNER, zone_path, '--algorithm', '19',
             '--ksk', ksk_path, '--zsk', zsk_path,
             '--mtl-draft', '07',
             '--out', signed19_d07, '--ds-out', ds19_d07,
             '--inception', INCEPTION, '--expiration', EXPIRATION,
             '--work-dir', td, '--deterministic', '--seed-hex', TREE_SEED,
             '--quiet'])
        records19_d07, rrsigs19_d07 = parse_signed_zone(signed19_d07)
        alg19_d07_results = {
            'signed_zone': os.path.basename(signed19_d07),
            'ds_file': os.path.basename(ds19_d07),
            'rrsigs': [make_vector_rrsig(records19_d07, r, draft='07')
                       for r in rrsigs19_d07 if r['alg'] == 19],
        }
        with open(ds19_d07) as f:
            alg19_d07_results['ds_text'] = f.read()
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

        rsa_ksk_path = os.path.join(td, 'rsa-ksk.pem')
        rsa_zsk_path = os.path.join(td, 'rsa-zsk.pem')
        with open(rsa_ksk_path, 'w') as f:
            f.write(RSA_KSK_PEM)
        with open(rsa_zsk_path, 'w') as f:
            f.write(RSA_ZSK_PEM)
        rsa_signed = os.path.join(args.out_dir, 'vector.test.alg8.signed')
        rsa_ds = os.path.join(args.out_dir, 'vector.test.alg8.ds')
        run([sys.executable, SIGNER, zone_path, '--algorithm', '8',
             '--ksk', rsa_ksk_path, '--zsk', rsa_zsk_path,
             '--out', rsa_signed, '--ds-out', rsa_ds,
             '--inception', INCEPTION, '--expiration', EXPIRATION,
             '--work-dir', td, '--quiet'])
        records8, rrsigs8 = parse_signed_zone(rsa_signed)
        rsa_keys = {}
        for role, path, flags in [('ksk', rsa_ksk_path, 257), ('zsk', rsa_zsk_path, 256)]:
            pub = mod.load_key(path, 8)
            e, n, modulus_octets = mod.parse_rsa_dnskey(pub)
            rdata = struct.pack('>HBB', flags, 3, 8) + pub
            rsa_keys[role] = {
                'role': role, 'flags': flags,
                'public_exponent': e,
                'public_exponent_hex': e.to_bytes((e.bit_length() + 7) // 8, 'big').hex(),
                'rsa_modulus_bits': n.bit_length(),
                'rsa_modulus_octets': modulus_octets,
                'public_key_hex': pub.hex(),
                'public_key_base64': base64.b64encode(pub).decode('ascii'),
                'dnskey_rdata_hex': rdata.hex(),
                'key_tag': mod.key_tag(rdata),
                'ds_sha256_hex': hashlib.sha256(
                    mod.wire_name('vector.test.') + rdata).hexdigest().upper(),
            }
        rsa_algs = {
            'signed_zone': os.path.basename(rsa_signed),
            'ds_file': os.path.basename(rsa_ds),
            'ds_text': open(rsa_ds).read(),
            'rrsigs': [make_vector_rrsig(records8, r) for r in rrsigs8 if r['alg'] == 8],
            'zone_sha256': hashlib.sha256(open(rsa_signed, 'rb').read()).hexdigest(),
        }

        ec_ksk_path = os.path.join(td, 'ec-ksk.pem')
        ec_zsk_path = os.path.join(td, 'ec-zsk.pem')
        with open(ec_ksk_path, 'w') as f:
            f.write(EC_P256_KSK_PEM)
        with open(ec_zsk_path, 'w') as f:
            f.write(EC_P256_ZSK_PEM)
        ec_signed = os.path.join(args.out_dir, 'vector.test.alg13.signed')
        ec_ds = os.path.join(args.out_dir, 'vector.test.alg13.ds')
        run([sys.executable, SIGNER, zone_path, '--algorithm', '13',
             '--ksk', ec_ksk_path, '--zsk', ec_zsk_path,
             '--out', ec_signed, '--ds-out', ec_ds,
             '--inception', INCEPTION, '--expiration', EXPIRATION,
             '--work-dir', td, '--quiet'])
        records13, rrsigs13 = parse_signed_zone(ec_signed)
        ec_keys = {}
        for role, path, flags in [('ksk', ec_ksk_path, 257), ('zsk', ec_zsk_path, 256)]:
            pub = mod.load_key(path, 13)
            rdata = struct.pack('>HBB', flags, 3, 13) + pub
            ec_keys[role] = {
                'role': role, 'flags': flags,
                'public_key_hex': pub.hex(),
                'public_key_base64': base64.b64encode(pub).decode('ascii'),
                'dnskey_rdata_hex': rdata.hex(),
                'key_tag': mod.key_tag(rdata),
                'ds_sha256_hex': hashlib.sha256(
                    mod.wire_name('vector.test.') + rdata).hexdigest().upper(),
            }
        ec_algs = {
            'signed_zone': os.path.basename(ec_signed),
            'ds_file': os.path.basename(ec_ds),
            'ds_text': open(ec_ds).read(),
            'rrsigs': [make_vector_rrsig(records13, r) for r in rrsigs13 if r['alg'] == 13],
        }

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

    draft07_vectors = json.loads(json.dumps(vectors))
    draft07_vectors['description'] = 'Deterministic DNSSEC algorithm 18/19 known-answer vectors under MTL draft 07'
    draft07_vectors['generated'] = '2026-12-17'
    draft07_vectors['draft'] = 'draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07'
    draft07_vectors['algorithm19'] = alg19_d07_results
    out_d07_json = os.path.join(args.out_dir, 'alg19-draft07-vectors.json')
    with open(out_d07_json, 'w') as f:
        json.dump(draft07_vectors, f, indent=2, sort_keys=True)
        f.write('\n')
    print(out_d07_json)

    rfc_pub_b64 = ('AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8P'
                   'kxUdp6p/DlUmObdk=')
    rfc_sig_b64 = ('kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEa'
                   'cFYK/lPtPiVYP4bwg==')
    rfc_pub = base64.b64decode(rfc_pub_b64)
    rfc_sig = base64.b64decode(rfc_sig_b64)
    rfc_rr = {'owner': 'www.example.net.', 'ttl': 3600, 'type': 'A',
              'rdata': ['192.0.2.91']}
    rfc_rsig = {
        'owner': 'www.example.net.', 'ttl': 3600, 'type': 'RRSIG',
        'covered': 'A', 'alg': 8, 'labels': 3, 'ottl': 3600,
        'exp': mod.parse_time('20300101000000'),
        'inc': mod.parse_time('20000101000000'),
        'tag': 9033, 'signer': 'example.net.',
    }
    rfc_msg = mod.signed_message([rfc_rr], rfc_rsig)
    alg8_vectors = {
        'format': 'alg8-vectors-v1',
        'description': 'Deterministic DNSSEC algorithm 8 (RSA/SHA-256) known-answer vectors',
        'generated': '2026-12-15',
        'warning': 'Test-only RSA private keys in tools/test_rsa_keys.py; not for production use.',
        'references': ['RFC 5702', 'RFC 3110'],
        'openssl': subprocess.run(['openssl', 'version'], capture_output=True,
                                  text=True).stdout.strip(),
        'zone': vectors['zone'],
        'keys': rsa_keys,
        'algorithm8': rsa_algs,
        'rfc5702': {
            'reference': 'RFC 5702 section 6.1',
            'owner': 'www.example.net.',
            'type_covered': 'A',
            'rdata': '192.0.2.91',
            'original_ttl': 3600,
            'algorithm': 8,
            'labels': 3,
            'inception': mod.parse_time('20000101000000'),
            'expiration': mod.parse_time('20300101000000'),
            'key_tag': 9033,
            'signer': 'example.net.',
            'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(rfc_rsig).hex(),
            'signed_message_hex': rfc_msg.hex(),
            'public_key_base64': rfc_pub_b64,
            'public_key_hex': rfc_pub.hex(),
            'signature_base64': rfc_sig_b64,
            'signature_hex': rfc_sig.hex(),
        },
    }
    out_alg8 = os.path.join(args.out_dir, 'alg8-vectors.json')
    with open(out_alg8, 'w') as f:
        json.dump(alg8_vectors, f, indent=2, sort_keys=True)
        f.write('\n')

    rfc13_pub_b64 = ('GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb'
                     'krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==')
    rfc13_sig_b64 = ('qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA'
                     'yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==')
    rfc13_pub = base64.b64decode(rfc13_pub_b64)
    rfc13_sig = base64.b64decode(rfc13_sig_b64)
    rfc13_rr = {'owner': 'www.example.net.', 'ttl': 3600, 'type': 'A',
                'rdata': ['192.0.2.1']}
    rfc13_rsig = {
        'owner': 'www.example.net.', 'ttl': 3600, 'type': 'RRSIG',
        'covered': 'A', 'alg': 13, 'labels': 3, 'ottl': 3600,
        'exp': mod.parse_time('20100909100439'),
        'inc': mod.parse_time('20100812100439'),
        'tag': 55648, 'signer': 'example.net.',
    }
    rfc13_msg = mod.signed_message([rfc13_rr], rfc13_rsig)
    alg13_vectors = {
        'format': 'alg13-vectors-v1',
        'description': 'DNSSEC algorithm 13 (ECDSA P-256/SHA-256) known-answer vectors',
        'generated': '2026-12-15',
        'warning': 'Test-only ECDSA P-256 private keys in tools/test_ec_keys.py; not for production use. Signatures are randomised, so regeneration is not byte-identical.',
        'references': ['RFC 6605'],
        'openssl': subprocess.run(['openssl', 'version'], capture_output=True,
                                  text=True).stdout.strip(),
        'zone': vectors['zone'],
        'keys': ec_keys,
        'algorithm13': ec_algs,
        'rfc6605': {
            'reference': 'RFC 6605 section 6.1',
            'owner': 'www.example.net.',
            'type_covered': 'A',
            'rdata': '192.0.2.1',
            'original_ttl': 3600,
            'algorithm': 13,
            'labels': 3,
            'inception': mod.parse_time('20100812100439'),
            'expiration': mod.parse_time('20100909100439'),
            'key_tag': 55648,
            'signer': 'example.net.',
            'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(rfc13_rsig).hex(),
            'signed_message_hex': rfc13_msg.hex(),
            'public_key_base64': rfc13_pub_b64,
            'public_key_hex': rfc13_pub.hex(),
            'signature_base64': rfc13_sig_b64,
            'signature_hex': rfc13_sig.hex(),
        },
    }
    out_alg13 = os.path.join(args.out_dir, 'alg13-vectors.json')
    with open(out_alg13, 'w') as f:
        json.dump(alg13_vectors, f, indent=2, sort_keys=True)
        f.write('\n')
    print(out_json)
    print(out_alg8)
    print(out_alg13)

    # Algorithms 7, 10, 14, 15 and 16 vectors.
    with tempfile.TemporaryDirectory(prefix='alg-vectors-', dir=temp_parent) as td2:
        def write_vectors(alg, fmt, desc, warning, refs, ksk_pem, zsk_pem,
                          sign_extra=(), rfc=None):
            kp = os.path.join(td2, f'alg{alg}-ksk.pem')
            zp = os.path.join(td2, f'alg{alg}-zsk.pem')
            open(kp, 'w').write(ksk_pem)
            open(zp, 'w').write(zsk_pem)
            signed = os.path.join(args.out_dir, f'vector.test.alg{alg}.signed')
            ds = os.path.join(args.out_dir, f'vector.test.alg{alg}.ds')
            cmd = [sys.executable, SIGNER, zone_path, '--algorithm', str(alg),
                   '--ksk', kp, '--zsk', zp, '--out', signed, '--ds-out', ds,
                   '--inception', INCEPTION, '--expiration', EXPIRATION,
                   '--work-dir', td2, '--quiet'] + list(sign_extra)
            if alg in (5, 7):
                cmd.append('--allow-legacy')
            run(cmd)
            recs, sigs = parse_signed_zone(signed)
            key_entries = {}
            for role, path, flags in [('ksk', kp, 257), ('zsk', zp, 256)]:
                pub = mod.load_key(path, alg)
                rdata = struct.pack('>HBB', flags, 3, alg) + pub
                key_entries[role] = {
                    'role': role, 'flags': flags,
                    'public_key_hex': pub.hex(),
                    'public_key_base64': base64.b64encode(pub).decode('ascii'),
                    'dnskey_rdata_hex': rdata.hex(),
                    'key_tag': mod.key_tag(rdata),
                    'ds_sha256_hex': hashlib.sha256(
                        mod.wire_name('vector.test.') + rdata).hexdigest().upper(),
                }
            payload = {
                'format': fmt,
                'description': desc,
                'generated': '2026-12-16',
                'warning': warning,
                'references': refs,
                'openssl': subprocess.run(['openssl', 'version'], capture_output=True,
                                          text=True).stdout.strip(),
                'zone': vectors['zone'],
                'keys': key_entries,
                f'algorithm{alg}': {
                    'signed_zone': os.path.basename(signed),
                    'ds_file': os.path.basename(ds),
                    'ds_text': open(ds).read(),
                    'rrsigs': [make_vector_rrsig(recs, r) for r in sigs if r['alg'] == alg],
                },
            }
            if rfc is not None:
                payload[rfc[0]] = rfc[1]
            out_path = os.path.join(args.out_dir, f'alg{alg}-vectors.json')
            with open(out_path, 'w') as f:
                json.dump(payload, f, indent=2, sort_keys=True)
                f.write('\n')
            print(out_path)

        write_vectors(5, 'alg5-vectors-v1',
                      'DNSSEC algorithm 5 (RSA/SHA-1) test vectors',
                      'Test-only RSA keys in tools/test_rsa_keys.py; not for production use. Algorithm 5 Use Sign is MUST NOT in RFC 9904; test-only signing.',
                      ['RFC 3110', 'RFC 4034'], RSA_KSK_PEM, RSA_ZSK_PEM)
        write_vectors(7, 'alg7-vectors-v1',
                      'DNSSEC algorithm 7 (RSA/SHA-1 NSEC3-SHA1) test vectors',
                      'Test-only RSA keys in tools/test_rsa_keys.py; not for production use. Algorithm 7 Use Sign is MUST NOT in RFC 9904; test-only signing.',
                      ['RFC 5155', 'RFC 3110'], RSA_KSK_PEM, RSA_ZSK_PEM,
                      sign_extra=['--nsec3', '--nsec3-iterations', '0'])
        # RFC 5702 section 6.2 example (algorithm 10 RSA/SHA-512).
        rfc10_pub_b64 = (
            'AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQuj'
            'X/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztN'
            'FLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL')
        rfc10_sig_b64 = (
            'tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRa'
            'eUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv'
            '6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=')
        rfc10_rr = {'owner': 'www.example.net.', 'ttl': 3600, 'type': 'A',
                    'rdata': ['192.0.2.91']}
        rfc10_rsig = {
            'owner': 'www.example.net.', 'ttl': 3600, 'type': 'RRSIG',
            'covered': 'A', 'alg': 10, 'labels': 3, 'ottl': 3600,
            'exp': mod.parse_time('20300101000000'),
            'inc': mod.parse_time('20000101000000'),
            'tag': 3740, 'signer': 'example.net.',
        }
        rfc10_msg = mod.signed_message([rfc10_rr], rfc10_rsig)
        write_vectors(10, 'alg10-vectors-v1',
                      'DNSSEC algorithm 10 (RSA/SHA-512) known-answer vectors',
                      'Test-only RSA keys in tools/test_rsa_keys.py; not for production use.',
                      ['RFC 5702', 'RFC 3110'], RSA_KSK_PEM, RSA_ZSK_PEM,
                      rfc=('rfc5702_6_2', {
                          'reference': 'RFC 5702 section 6.2',
                          'owner': 'www.example.net.', 'type_covered': 'A',
                          'rdata': '192.0.2.91', 'original_ttl': 3600,
                          'algorithm': 10, 'labels': 3,
                          'inception': mod.parse_time('20000101000000'),
                          'expiration': mod.parse_time('20300101000000'),
                          'key_tag': 3740, 'signer': 'example.net.',
                          'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(rfc10_rsig).hex(),
                          'signed_message_hex': rfc10_msg.hex(),
                          'public_key_base64': rfc10_pub_b64,
                          'public_key_hex': base64.b64decode(rfc10_pub_b64).hex(),
                          'signature_base64': rfc10_sig_b64,
                          'signature_hex': base64.b64decode(rfc10_sig_b64).hex(),
                      }))
        rfc14_pub_b64 = (
            'xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ'
            '6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40')
        rfc14_sig_b64 = (
            '/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8'
            'Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm')
        rfc14_rr = {'owner': 'www.example.net.', 'ttl': 3600, 'type': 'A',
                    'rdata': ['192.0.2.1']}
        rfc14_rsig = {
            'owner': 'www.example.net.', 'ttl': 3600, 'type': 'RRSIG',
            'covered': 'A', 'alg': 14, 'labels': 3, 'ottl': 3600,
            'exp': mod.parse_time('20100909102025'),
            'inc': mod.parse_time('20100812102025'),
            'tag': 10771, 'signer': 'example.net.',
        }
        rfc14_msg = mod.signed_message([rfc14_rr], rfc14_rsig)
        write_vectors(14, 'alg14-vectors-v1',
                      'DNSSEC algorithm 14 (ECDSA P-384/SHA-384) known-answer vectors',
                      'Test-only ECDSA P-384 private keys in tools/test_ec_keys.py; not for production use. Signatures are randomised, so regeneration is not byte-identical.',
                      ['RFC 6605'], EC_P384_KSK_PEM, EC_P384_ZSK_PEM,
                      rfc=('rfc6605_6_2', {
                          'reference': 'RFC 6605 section 6.2',
                          'owner': 'www.example.net.', 'type_covered': 'A',
                          'rdata': '192.0.2.1', 'original_ttl': 3600,
                          'algorithm': 14, 'labels': 3,
                          'inception': mod.parse_time('20100812102025'),
                          'expiration': mod.parse_time('20100909102025'),
                          'key_tag': 10771, 'signer': 'example.net.',
                          'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(rfc14_rsig).hex(),
                          'signed_message_hex': rfc14_msg.hex(),
                          'public_key_base64': rfc14_pub_b64,
                          'public_key_hex': base64.b64decode(rfc14_pub_b64).hex(),
                          'signature_base64': rfc14_sig_b64,
                          'signature_hex': base64.b64decode(rfc14_sig_b64).hex(),
                      }))
        write_vectors(15, 'alg15-vectors-v1',
                      'DNSSEC algorithm 15 (Ed25519) known-answer vectors',
                      'Test-only Ed25519 private keys in tools/test_ec_keys.py; not for production use.',
                      ['RFC 8080', 'RFC 8032'], ED25519_KSK_PEM, ED25519_ZSK_PEM)
        write_vectors(16, 'alg16-vectors-v1',
                      'DNSSEC algorithm 16 (Ed448) known-answer vectors',
                      'Test-only Ed448 private keys in tools/test_ec_keys.py; not for production use.',
                      ['RFC 8080', 'RFC 8032'], ED448_KSK_PEM, ED448_ZSK_PEM)

        # Algorithm 23 (GOST R 34.10-2012 / Streebog-256, RFC 9558).
        gost_kp = os.path.join(td2, 'alg23-ksk.pem')
        gost_zp = os.path.join(td2, 'alg23-zsk.pem')
        open(gost_kp, 'w').write(GOST_KSK_PEM)
        open(gost_zp, 'w').write(GOST_ZSK_PEM)
        gost_signed = os.path.join(args.out_dir, 'vector.test.alg23.signed')
        gost_ds = os.path.join(args.out_dir, 'vector.test.alg23.ds')
        run([sys.executable, SIGNER, zone_path, '--algorithm', '23',
             '--ksk', gost_kp, '--zsk', gost_zp,
             '--out', gost_signed, '--ds-out', gost_ds,
             '--inception', INCEPTION, '--expiration', EXPIRATION,
             '--work-dir', td2, '--deterministic', '--seed-hex', TREE_SEED,
             '--quiet'])
        recs23, sigs23 = parse_signed_zone(gost_signed)
        gost_keys = {}
        for role, path, flags in [('ksk', gost_kp, 257), ('zsk', gost_zp, 256)]:
            pub = mod.load_key(path, 23)
            rdata = struct.pack('>HBB', flags, 3, 23) + pub
            gost_keys[role] = {
                'role': role, 'flags': flags,
                'public_key_hex': pub.hex(),
                'public_key_base64': base64.b64encode(pub).decode('ascii'),
                'dnskey_rdata_hex': rdata.hex(),
                'key_tag': mod.key_tag(rdata),
                'ds_sha256_hex': hashlib.sha256(
                    mod.wire_name('vector.test.') + rdata).hexdigest().upper(),
                'ds_gost12_256_hex': mod._gost.streebog(
                    mod.wire_name('vector.test.') + rdata, 32).hex().upper(),
            }
        # RFC 6986 vectors are printed least-significant byte first; the
        # standard library/OpenSSL byte order is the byte reverse of the RFC
        # message and digest display.
        rfc6986_m1_rfc = ('32313039383736353433323130393837'
                          '36353433323130393837363534333231'
                          '30393837363534333231303938373635'
                          '343332313039383736353433323130')
        rfc6986_m2_rfc = ('fbe2e5f0eee3c820fbeafaebef20fffb'
                          'f0e1e0f0f520e0ed20e8ece0ebe5f0f2'
                          'f120fff0eeec20f120faf2fee5e2202c'
                          'e8f6f3ede220e8e6eee1e8f0f2d1202c'
                          'e8f0f2e5e220e5d1')
        m1 = bytes.fromhex(rfc6986_m1_rfc)[::-1]
        m2 = bytes.fromhex(rfc6986_m2_rfc)[::-1]
        rfc6986 = {
            'note': 'RFC 6986 prints vectors least-significant byte first; standard output is the byte reverse of the printed hash.',
            'm1_standard_hex': m1.hex(),
            'm1_256_standard_hex': mod._gost.streebog(m1, 32).hex(),
            'm1_256_rfc_printed_hex': mod._gost.streebog(m1, 32)[::-1].hex(),
            'm1_512_standard_hex': mod._gost.streebog(m1, 64).hex(),
            'm1_512_rfc_printed_hex': mod._gost.streebog(m1, 64)[::-1].hex(),
            'm2_standard_hex': m2.hex(),
            'm2_256_standard_hex': mod._gost.streebog(m2, 32).hex(),
            'm2_256_rfc_printed_hex': mod._gost.streebog(m2, 32)[::-1].hex(),
            'm2_512_standard_hex': mod._gost.streebog(m2, 64).hex(),
            'm2_512_rfc_printed_hex': mod._gost.streebog(m2, 64)[::-1].hex(),
        }
        # RFC 7091 section 7 test example (512-bit test curve, decimal/hex).
        rfc7091 = {
            'reference': 'RFC 7091 section 7',
            'p_hex': '8000000000000000000000000000000000000000000000000000000000000431',
            'a_hex': '07',
            'b_hex': '5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e',
            'q_hex': '8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3',
            'px_hex': '02',
            'py_hex': '8e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8',
            'd_hex': '7a929ade789bb9be10ed359dd39a72c11b60961f49397eee1d19ce9891ec3b28',
            'qx_hex': '7f2b49e270db6d90d8595bec458b50c58585ba1d4e9b788f6689dbd8e56fd80b',
            'qy_hex': '26f1b489d6701dd185c8413a977b3cbbaf64d1c593d26627dffb101a87ff77da',
            'e_hex': '2dfbc1b372d89a1188c09c52e0eec61fce52032ab1022e8e67ece6672b043ee5',
            'k_hex': '77105c9b20bcd3122823c8cf6fcc7b956de33814e95b7fe64fed924594dceab3',
            'cx_hex': '41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493',
            'cy_hex': '489c375a9941a3049e33b34361dd204172ad98c3e5916de27695d22a61fae46e',
            'r_hex': '41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493',
            's_hex': '1456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40',
        }
        # RFC 9558 sections 2.2, 3.1 and 4.1.
        rfc9558_priv_b64 = ('MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBBCD/Mw9o6R5lQHJ13'
                            'jz0W+C1tdsS4W7RJn04rk9MGJq3Hg==')
        rfc9558_priv_der = base64.b64decode(rfc9558_priv_b64)
        rfc9558_pub_b64 = ('XGiiHlKUJd5fSeAK5O3L4tUNCPxs4pGqum6wKbqjdkqu'
                           'IQ8nOXrilXZ9HcY8b2AETkWrtWHfwvJD4twPPJFQSA==')
        rfc9558_ksk_b64 = ('p8Req8DLJOfPymO5vExuK4gCcihF5N1YL7veCJ47av+w'
                           'h/qs9yJpD064k02rYUHfWnr7IjvJlbn3Z0sTZe9GRQ==')
        rfc9558_pub = base64.b64decode(rfc9558_pub_b64)
        rfc9558_sig_b64 = ('EuLO0Qpn6zT1pzj9T2H5AWjcgzfmjNiK/vj811bExa0V'
                           'HMOVD9ma8rpf0B+D+V4Q0CWu1Ayzu+H/SyndnOWGxw==')
        rfc9558_sig = base64.b64decode(rfc9558_sig_b64)
        rfc9558_rr = {'owner': 'example.', 'ttl': 600, 'type': 'MX',
                      'rdata': ['10', 'mail.example.']}
        rfc9558_rsig = {
            'owner': 'example.', 'ttl': 600, 'type': 'RRSIG',
            'covered': 'MX', 'alg': 23, 'labels': 1, 'ottl': 600,
            'exp': mod.parse_time('20221103123230'),
            'inc': mod.parse_time('20221006123230'),
            'tag': 47355, 'signer': 'example.',
        }
        rfc9558_msg = mod.signed_message([rfc9558_rr], rfc9558_rsig)
        rfc9558_ksk_rdata = struct.pack('>HBB', 257, 3, 23) + base64.b64decode(rfc9558_ksk_b64)
        rfc9558_zsk_rdata = struct.pack('>HBB', 256, 3, 23) + rfc9558_pub
        rfc9558 = {
            'reference': 'RFC 9558 sections 2.2, 3.1 and 4.1',
            'private_key_base64': rfc9558_priv_b64,
            'private_key_der_hex': rfc9558_priv_der.hex(),
            'zsk_public_key_base64': rfc9558_pub_b64,
            'zsk_public_key_hex': rfc9558_pub.hex(),
            'zsk_key_tag': mod.key_tag(rfc9558_zsk_rdata),
            'ksk_public_key_base64': rfc9558_ksk_b64,
            'ksk_key_tag': mod.key_tag(rfc9558_ksk_rdata),
            'ds_digest_type': 5,
            'ds_digest_hex': mod._gost.streebog(
                mod.wire_name('example.') + rfc9558_ksk_rdata, 32).hex(),
            'owner': 'example.',
            'type_covered': 'MX',
            'rdata': '10 mail.example.',
            'original_ttl': 600,
            'algorithm': 23,
            'labels': 1,
            'inception': mod.parse_time('20221006123230'),
            'expiration': mod.parse_time('20221103123230'),
            'key_tag': 47355,
            'signer': 'example.',
            'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(rfc9558_rsig).hex(),
            'signed_message_hex': rfc9558_msg.hex(),
            'streebog_digest_hex': mod._gost.streebog(rfc9558_msg, 32).hex(),
            'nonce_hex': '08BBD0CE7CAF3FC1C2503DF30D13ED5DB75EEC44060FA22FB7E29628407C1E34',
            'signature_base64': rfc9558_sig_b64,
            'signature_hex': rfc9558_sig.hex(),
            'signature_s_hex': rfc9558_sig[:32].hex(),
            'signature_r_hex': rfc9558_sig[32:].hex(),
        }
        alg23_vectors = {
            'format': 'alg23-vectors-v1',
            'description': 'DNSSEC algorithm 23 (GOST R 34.10-2012 / Streebog-256) known-answer vectors',
            'generated': '2026-12-16',
            'warning': 'Test-only GOST R 34.10-2012 private keys in tools/test_gost_keys.py; not for production use. Vector signing uses a deterministic test nonce.',
            'references': ['RFC 9558', 'RFC 7091', 'RFC 6986', 'RFC 7836', 'RFC 9215'],
            'openssl': subprocess.run(['openssl', 'version'], capture_output=True,
                                      text=True).stdout.strip(),
            'zone': vectors['zone'],
            'keys': gost_keys,
            'algorithm23': {
                'signed_zone': os.path.basename(gost_signed),
                'ds_file': os.path.basename(gost_ds),
                'ds_text': open(gost_ds).read(),
                'rrsigs': [make_vector_rrsig(recs23, r) for r in sigs23 if r['alg'] == 23],
            },
            'rfc6986': rfc6986,
            'rfc7091': rfc7091,
            'rfc9558': rfc9558,
        }
        out_alg23 = os.path.join(args.out_dir, 'alg23-vectors.json')
        with open(out_alg23, 'w') as f:
            json.dump(alg23_vectors, f, indent=2, sort_keys=True)
            f.write('\n')
        print(out_alg23)

        # Algorithm 17 (SM2/SM3, RFC 9563).
        sm2_kp = os.path.join(td2, 'alg17-ksk.pem')
        sm2_zp = os.path.join(td2, 'alg17-zsk.pem')
        open(sm2_kp, 'w').write(SM2_KSK_PEM)
        open(sm2_zp, 'w').write(SM2_ZSK_PEM)
        sm2_signed = os.path.join(args.out_dir, 'vector.test.alg17.signed')
        sm2_ds = os.path.join(args.out_dir, 'vector.test.alg17.ds')
        run([sys.executable, SIGNER, zone_path, '--algorithm', '17',
             '--ksk', sm2_kp, '--zsk', sm2_zp,
             '--out', sm2_signed, '--ds-out', sm2_ds,
             '--inception', INCEPTION, '--expiration', EXPIRATION,
             '--work-dir', td2, '--deterministic', '--seed-hex', TREE_SEED,
             '--quiet'])
        recs17, sigs17 = parse_signed_zone(sm2_signed)
        sm2_keys = {}
        for role, path, flags in [('ksk', sm2_kp, 257), ('zsk', sm2_zp, 256)]:
            pub = mod.load_key(path, 17)
            rdata = struct.pack('>HBB', flags, 3, 17) + pub
            sm2_keys[role] = {
                'role': role, 'flags': flags,
                'public_key_hex': pub.hex(),
                'public_key_base64': base64.b64encode(pub).decode('ascii'),
                'dnskey_rdata_hex': rdata.hex(),
                'key_tag': mod.key_tag(rdata),
                'ds_sha256_hex': hashlib.sha256(
                    mod.wire_name('vector.test.') + rdata).hexdigest().upper(),
                'ds_sm3_hex': mod._sm2.sm3(
                    mod.wire_name('vector.test.') + rdata).hex().upper(),
            }
        sm2_rfc_priv_b64 = 'V24tjJgXxp2ykscKRZdT+iuR5J1xRQN+FKoQACmo9fA='
        sm2_rfc_priv = base64.b64decode(sm2_rfc_priv_b64)
        sm2_rfc_d = int.from_bytes(sm2_rfc_priv, 'big')
        sm2_rfc_ksk_pub = mod._sm2.sm2_public_key(sm2_rfc_d)
        sm2_rfc_ksk_b64 = ('jZbZMBImG9dtGWSVEwnv2l32OVKcX7MMJv+83/+A41iaZuO0ajXMcuy'
                           'JbTr8Ud+kae6UlfqrnsG6tgADIPHxXA==')
        sm2_rfc_zsk_pub = base64.b64decode(
            '7EQ32PTAp+1ac6R9Ze2nfB8pPc2OJqkHSjugALr4SuD9awuQxhfw7wMpiXv7JK4/VwwTrCxJwu+qUuDsgoBK4w==')
        sm2_rfc_sig_b64 = ('lF2eq49e62Nn4aT5x8ZI6PdRSTPHPDixZdyllM6GWu4lkRWkpTgWLE4l'
                           'QK/+qHdNS4DdTd36Jsuu0FSO5k48Qg==')
        sm2_rfc_sig = base64.b64decode(sm2_rfc_sig_b64)
        sm2_ksk_rdata = struct.pack('>HBB', 257, 3, 17) + sm2_rfc_ksk_pub
        sm2_zsk_rdata = struct.pack('>HBB', 256, 3, 17) + sm2_rfc_zsk_pub
        sm2_rsig = {
            'owner': 'example.', 'ttl': 3600, 'type': 'RRSIG',
            'covered': 'DNSKEY', 'alg': 17, 'labels': 1, 'ottl': 3600,
            'exp': mod.parse_time('20230901000000'),
            'inc': mod.parse_time('20220901000000'),
            'tag': 65042, 'signer': 'example.',
        }
        sm2_rr_ksk = {'owner': 'example.', 'ttl': 3600, 'type': 'DNSKEY',
                      'rdata': ['257', '3', '17', sm2_rfc_ksk_b64]}
        sm2_rr_zsk = {'owner': 'example.', 'ttl': 3600, 'type': 'DNSKEY',
                      'rdata': ['256', '3', '17',
                                base64.b64encode(sm2_rfc_zsk_pub).decode('ascii')]}
        sm2_msg = mod.signed_message([sm2_rr_ksk, sm2_rr_zsk], sm2_rsig)
        sm2_digest = mod._sm2.sm2_digest(sm2_msg, sm2_rfc_zsk_pub)
        assert mod._sm2.sm2_verify(sm2_msg, sm2_rfc_zsk_pub, sm2_rfc_sig)[0]
        sm2_ds_digest = mod._sm2.sm3(mod.wire_name('example.net.') + sm2_ksk_rdata).hex()
        assert sm2_ds_digest == '86671f82dd872e4ee73647a95dff7fd0af599ff8a43ffa26c9a2593091653c0e'
        rfc9563 = {
            'reference': 'RFC 9563 sections 2-6',
            'note': 'The RFC 9563 printed DS uses owner example. while its digest matches SM3 of example.net. | KSK RDATA; the printed DNSKEY excerpt omits the KSK DNSKEY and the DNSKEY RRSIG verifies over the canonical RRset containing both the KSK (tag 27215) and ZSK (tag 65042).',
            'private_key_base64': sm2_rfc_priv_b64,
            'private_key_hex': sm2_rfc_priv.hex(),
            'ksk_public_key_base64': sm2_rfc_ksk_b64,
            'ksk_public_key_hex': sm2_rfc_ksk_pub.hex(),
            'ksk_dnskey_rdata_hex': sm2_ksk_rdata.hex(),
            'ksk_key_tag': mod.key_tag(sm2_ksk_rdata),
            'zsk_public_key_base64': base64.b64encode(sm2_rfc_zsk_pub).decode('ascii'),
            'zsk_public_key_hex': sm2_rfc_zsk_pub.hex(),
            'zsk_dnskey_rdata_hex': sm2_zsk_rdata.hex(),
            'zsk_key_tag': mod.key_tag(sm2_zsk_rdata),
            'ds_digest_type': 6,
            'ds_digest_hex': sm2_ds_digest,
            'ds_owner_wire': 'example.net.',
            'owner': 'example.',
            'type_covered': 'DNSKEY',
            'original_ttl': 3600,
            'algorithm': 17,
            'labels': 1,
            'inception': mod.parse_time('20220901000000'),
            'expiration': mod.parse_time('20230901000000'),
            'key_tag': 65042,
            'signer': 'example.',
            'distinguishing_id_base64': base64.b64encode(mod._sm2.SM2_DEFAULT_ID).decode('ascii'),
            'rrsig_rdata_wo_sig_hex': mod.make_rrsig_rdata_wo_sig(sm2_rsig).hex(),
            'signed_message_hex': sm2_msg.hex(),
            'za_hex': mod._sm2.sm2_za(sm2_rfc_zsk_pub).hex(),
            'digest_hex': sm2_digest.hex(),
            'signature_base64': sm2_rfc_sig_b64,
            'signature_hex': sm2_rfc_sig.hex(),
        }
        sm2_vectors = {
            'format': 'alg17-vectors-v1',
            'description': 'DNSSEC algorithm 17 (SM2/SM3, RFC 9563) known-answer vectors',
            'generated': '2026-12-16',
            'warning': 'Test-only SM2 private keys in tools/test_sm2_keys.py; not for production use. Vector signing uses a deterministic test nonce.',
            'references': ['RFC 9563', 'GB/T 32918', 'GB/T 32905', 'GM/T 0003', 'GM/T 0004'],
            'openssl': subprocess.run(['openssl', 'version'], capture_output=True,
                                      text=True).stdout.strip(),
            'zone': vectors['zone'],
            'keys': sm2_keys,
            'algorithm17': {
                'signed_zone': os.path.basename(sm2_signed),
                'ds_file': os.path.basename(sm2_ds),
                'ds_text': open(sm2_ds).read(),
                'rrsigs': [make_vector_rrsig(recs17, r) for r in sigs17 if r['alg'] == 17],
            },
            'sm3': [
                {'name': 'abc', 'input_hex': b'abc'.hex(),
                 'output_hex': '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0'},
                {'name': 'abcd_x16', 'input_hex': (b'abcd' * 16).hex(),
                 'output_hex': 'debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732'},
            ],
            'rfc9563': rfc9563,
        }
        out_alg17 = os.path.join(args.out_dir, 'alg17-vectors.json')
        with open(out_alg17, 'w') as f:
            json.dump(sm2_vectors, f, indent=2, sort_keys=True)
            f.write('\n')
        print(out_alg17)


if __name__ == '__main__':
    main()
