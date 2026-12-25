#!/usr/bin/env python3
"""RFC 9980 OpenPGP v6/PQC key fixture and OPENPGPKEY checks.

Parses the RFC 9980 Appendix A.3.2 transferable public key, checks v6 key
packet versions, algorithm IDs, key lengths and fingerprints, then verifies
the committed algorithm-19 signed OPENPGPKEY zone fixture with Assay.
"""
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
_spec = importlib.util.spec_from_loader('zone_codecs', importlib.machinery.SourceFileLoader('zone_codecs', os.path.join(REPO, 'Zone-Codecs')))
zone_codecs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zone_codecs)

VERIFY = os.path.join(REPO, 'Assay')
FIXTURE = os.path.join(REPO, 'fixtures', 'openpgp-rfc9980')
ASC = os.path.join(FIXTURE, 'rfc9980-mldsa65-ed25519.pub.asc')
SIGNED = os.path.join(FIXTURE, 'openpgp-rfc9980.signed')
DS = os.path.join(FIXTURE, 'openpgp-rfc9980.ds')
EXPECTED_PRIMARY = 'a3e2e14b6a493ff930fb27321f125e9a6880338be9fb7da3ae065ea65793242f'
EXPECTED_SUBKEY = '7dae8fbce23022607167af72a002e774e0ca379a2d7ae072384e1e8fde3265e4'


def decode_armor(path):
    lines = open(path).read().splitlines()
    body = [l for l in lines if not l.startswith('-----')]
    return base64.b64decode(''.join(body), validate=True)


def parse_packets(data):
    packets = []
    i = 0
    while i < len(data):
        if i >= len(data) or not (data[i] & 0x80):
            raise ValueError('invalid OpenPGP packet header')
        tag_byte = data[i]
        i += 1
        if tag_byte & 0x40:
            tag = tag_byte & 0x3f
            if i >= len(data):
                raise ValueError('truncated packet length')
            l0 = data[i]
            i += 1
            if l0 < 192:
                length = l0
            elif l0 < 224:
                if i >= len(data):
                    raise ValueError('truncated packet length')
                length = ((l0 - 192) << 8) + data[i] + 192
                i += 1
            elif l0 == 255:
                if i + 4 > len(data):
                    raise ValueError('truncated packet length')
                length = int.from_bytes(data[i:i + 4], 'big')
                i += 4
            else:
                raise ValueError('partial packet body not supported')
        else:
            tag = (tag_byte >> 2) & 0x0f
            lt = tag_byte & 3
            if lt == 0:
                if i >= len(data):
                    raise ValueError('truncated packet length')
                length = data[i]
                i += 1
            elif lt == 1:
                length = int.from_bytes(data[i:i + 2], 'big')
                i += 2
            elif lt == 2:
                length = int.from_bytes(data[i:i + 4], 'big')
                i += 4
            else:
                length = len(data) - i
        if i + length > len(data):
            raise ValueError('truncated packet body')
        packets.append((tag, data[i:i + length]))
        i += length
    return packets


def parse_key_packet(body):
    if len(body) < 10:
        raise ValueError('key packet too short')
    version = body[0]
    timestamp = int.from_bytes(body[1:5], 'big')
    algorithm = body[5]
    klen = int.from_bytes(body[6:10], 'big')
    key = body[10:]
    if version != 6:
        raise ValueError(f'key version {version} is not 6')
    if len(key) != klen:
        raise ValueError(f'key length {len(key)} != declared {klen}')
    fp_input = b'\x9b' + len(body).to_bytes(4, 'big') + body
    fingerprint = hashlib.sha256(fp_input).hexdigest()
    return {'version': version, 'timestamp': timestamp, 'algorithm': algorithm,
            'key_length': klen, 'fingerprint': fingerprint, 'key': key}


def parse_sig_packet(body):
    if len(body) < 12:
        raise ValueError('signature packet too short')
    version, sig_type, pk_alg, hash_alg = body[0], body[1], body[2], body[3]
    if version != 6:
        raise ValueError(f'signature version {version} is not 6')
    hashed_len = int.from_bytes(body[4:8], 'big')
    off = 8
    if off + hashed_len + 4 > len(body):
        raise ValueError('signature hashed subpackets truncated')
    hashed = body[off:off + hashed_len]
    off += hashed_len
    unhashed_len = int.from_bytes(body[off:off + 4], 'big')
    off += 4
    if off + unhashed_len + 2 > len(body):
        raise ValueError('signature unhashed subpackets truncated')
    unhashed = body[off:off + unhashed_len]
    off += unhashed_len
    sig_material = body[off + 2:]
    if not sig_material:
        raise ValueError('signature material is empty')
    issuer_fps = []
    for area in (hashed, unhashed):
        j = 0
        while j < len(area):
            first = area[j]
            if first < 192:
                slen = first
                j += 1
            elif first < 255:
                if j + 2 > len(area):
                    raise ValueError('truncated subpacket length')
                slen = ((first - 192) << 8) + area[j + 1] + 192
                j += 2
            else:
                if j + 5 > len(area):
                    raise ValueError('truncated subpacket length')
                slen = int.from_bytes(area[j + 1:j + 5], 'big')
                j += 5
            if slen < 1 or j + slen > len(area):
                raise ValueError('truncated subpacket')
            sub = area[j:j + slen]
            j += slen
            stype = sub[0] & 0x7f
            if stype == 33 and len(sub) == 34:
                if sub[1] != 6:
                    raise ValueError('issuer fingerprint subpacket is not v6')
                issuer_fps.append(sub[2:].hex())
    return {'version': version, 'type': sig_type, 'pk_alg': pk_alg,
            'hash_alg': hash_alg, 'issuer_fps': issuer_fps,
            'sig_length': len(sig_material)}


def parse_transferable_public_key(data):
    packets = parse_packets(data)
    if len(packets) < 4:
        raise ValueError('too few packets in transferable public key')
    if packets[0][0] != 6:
        raise ValueError('first packet is not a Public Key packet')
    primary = parse_key_packet(packets[0][1])
    subkeys = []
    sigs = []
    userids = []
    for tag, body in packets[1:]:
        if tag == 13:
            userids.append(body.decode('utf-8', errors='strict'))
        elif tag == 14:
            subkeys.append(parse_key_packet(body))
        elif tag == 2:
            sigs.append(parse_sig_packet(body))
    if not userids or not subkeys or not sigs:
        raise ValueError('transferable public key is missing user ID, signature or subkey')
    return {'primary': primary, 'userids': userids, 'subkeys': subkeys, 'signatures': sigs}


def check_rfc9980(data):
    doc = parse_transferable_public_key(data)
    primary = doc['primary']
    if primary['algorithm'] != 30:
        raise ValueError(f'primary algorithm {primary["algorithm"]} != 30 (ML-DSA-65+Ed25519)')
    if primary['key_length'] != 1984:
        raise ValueError(f'primary key length {primary["key_length"]} != 1984')
    if primary['fingerprint'] != EXPECTED_PRIMARY:
        raise ValueError(f'primary fingerprint {primary["fingerprint"]} != RFC 9980 value')
    sub = doc['subkeys'][0]
    if sub['algorithm'] != 35:
        raise ValueError(f'subkey algorithm {sub["algorithm"]} != 35 (ML-KEM-768+X25519)')
    if sub['key_length'] != 1216:
        raise ValueError(f'subkey key length {sub["key_length"]} != 1216')
    if sub['fingerprint'] != EXPECTED_SUBKEY:
        raise ValueError(f'subkey fingerprint {sub["fingerprint"]} != RFC 9980 value')
    sig_types = [s['type'] for s in doc['signatures']]
    if 31 not in sig_types or 19 not in sig_types or 24 not in sig_types:
        raise ValueError(f'missing expected v6 self/certification/subkey signatures: {sig_types}')
    for sig in doc['signatures']:
        if sig['pk_alg'] != 30:
            raise ValueError(f'signature public-key algorithm {sig["pk_alg"]} != 30')
        if EXPECTED_PRIMARY not in sig['issuer_fps'] and EXPECTED_SUBKEY not in sig['issuer_fps']:
            raise ValueError('signature lacks RFC 9980 issuer fingerprint subpacket')
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    raw = decode_armor(ASC)
    doc = check_rfc9980(raw)
    checks += 1

    # The OPENPGPKEY RDATA is the raw OpenPGP transferable public key.
    zone_b64 = None
    for line in open(os.path.join(FIXTURE, 'openpgp-rfc9980.zone')):
        if 'OPENPGPKEY' in line:
            fields = line.split()
            zone_b64 = ''.join(fields[fields.index('OPENPGPKEY') + 1:])
    if zone_b64 is None:
        raise AssertionError('fixture zone has no OPENPGPKEY record')
    if base64.b64decode(zone_b64, validate=True) != raw:
        raise AssertionError('OPENPGPKEY fixture base64 does not match RFC 9980 key')
    if zone_codecs.rdata_wire('OPENPGPKEY', [zone_b64]) != raw:
        raise AssertionError('OPENPGPKEY wire differs from RFC 9980 key bytes')
    checks += 1

    # Committed algorithm-19 signed fixture verifies with Assay.
    ds = next(line.split()[6] for line in open(DS)
              if len(line.split()) >= 7 and line.split()[4] == '19')
    env = {**os.environ, 'ASSAY_WORK': os.path.join(args.work_dir, 'assay')}
    p = subprocess.run([sys.executable, VERIFY, SIGNED, ds, '--at-time', '20261220000000',
                        '--require-algorithms', '19', '--mtl-draft', '05', '--json'],
                       capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise AssertionError(f'Assay failed on RFC 9980 OPENPGPKEY fixture\n{p.stdout}\n{p.stderr}')
    if 'OPENPGPKEY' not in p.stdout or 'ALG19 OPENPGPKEY' not in p.stdout:
        raise AssertionError(f'OPENPGPKEY verification line missing\n{p.stdout}')
    result = json.loads(p.stdout.strip().splitlines()[-1])
    if not (result.get('ok') and result.get('crypto_ok') and result.get('ds_ok')):
        raise AssertionError(f'bad Assay JSON result: {result}')
    checks += 1

    # Negative packet checks: wrong version, wrong algorithm and truncation.
    mutated = bytearray(raw)
    # First packet body starts at byte 4 in this fixture; version field is offset 4.
    mutated[4] = 5
    try:
        check_rfc9980(bytes(mutated))
    except ValueError:
        checks += 1
    else:
        raise AssertionError('OpenPGP v5 key version accepted')
    mutated = bytearray(raw)
    mutated[9] = 27  # primary algorithm byte: body starts at 4, version+timestamp = 5 -> offset 9
    try:
        check_rfc9980(bytes(mutated))
    except ValueError:
        checks += 1
    else:
        raise AssertionError('non-RFC9980 primary algorithm accepted')
    try:
        check_rfc9980(raw[:-10])
    except ValueError:
        checks += 1
    else:
        raise AssertionError('truncated OpenPGP key accepted')

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
