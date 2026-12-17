#!/usr/bin/env python3
"""Draft 07 ldns verification check.

Requires a draft 07 patched ldns-verify-zone. Checks the draft 07 vector,
draft 05 rejection, malformed draft 07 signatures, and deduplicated zone
fixtures. Writes captures to the supplied evidence directory.
"""
import argparse
import base64
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MINT = os.path.join(REPO, 'Mint')
VECTORS = os.path.join(REPO, 'fixtures', 'vectors')
KSK_SEED = bytes(range(0x00, 0x20)).hex()
ZSK_SEED = bytes(range(0x20, 0x40)).hex()
SIGN_SEED = bytes(range(0xa0, 0xe0)).hex()
INCEPTION = '20261217000000'
EXPIRATION = '20270116000000'


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def gen_key(path, seed):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed}', '-out', path])


def cond_len(raw):
    sib = struct.unpack('>H', raw[74:76])[0]
    return 76 + 16 * sib


def decode_sig(lines, covered, owner):
    for line in lines:
        p = line.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == covered and p[0] == owner):
            return p, base64.b64decode(p[-1])
    raise RuntimeError(f'missing RRSIG {covered} {owner}')


def rewrite_www_a(src, dst, mutate):
    out = []
    changed = 0
    for line in open(src):
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == 'A' and p[0].startswith('www.')):
            raw = base64.b64decode(p[-1])
            p[-1] = base64.b64encode(mutate(raw)).decode('ascii')
            line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
            changed += 1
        out.append(line)
    if changed != 1:
        raise RuntimeError(f'expected one www A RRSIG change, got {changed}')
    open(dst, 'w').writelines(out)


def sign_dedup_zone(work, ksk, zsk, apex):
    zone = os.path.join(work, 'dedup.zone')
    signed = os.path.join(work, 'dedup-zone.signed')
    ds = os.path.join(work, 'dedup-zone.ds')
    open(zone, 'w').write(f'''$ORIGIN {apex}
$TTL 300
@ IN SOA ns1.{apex} hostmaster.{apex} 2026121701 300 60 86400 300
@ IN NS ns1.{apex}
ns1 IN A 127.0.0.1
www IN A 192.0.2.80
''')
    run([sys.executable, MINT, zone, '--algorithm', '19', '--ksk', ksk, '--zsk', zsk,
         '--mtl-draft', '07', '--mtl-dedup', '--inception', INCEPTION,
         '--expiration', EXPIRATION, '--deterministic', '--seed-hex', SIGN_SEED,
         '--out', signed, '--ds-out', ds, '--work-dir', os.path.join(work, 'mint'), '--quiet'])
    return zone, signed, ds


def build_dedup_response_zone(src, dst, apex):
    lines = open(src).readlines()
    nsec_p, nsec_raw = decode_sig(lines, 'NSEC', apex)
    tag = nsec_p[10]
    sid = nsec_raw[2:34]
    carrier = None
    for line in lines:
        p = line.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[0] == apex and p[10] == tag):
            raw = base64.b64decode(p[-1])
            if len(raw) > cond_len(raw) and raw[2:34] == sid:
                carrier = raw
                break
    if carrier is None:
        raise RuntimeError('dedup zone has no full ladder carrier for NSEC')
    tail = carrier[cond_len(carrier):]
    out = []
    changed = False
    for line in lines:
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == 'NSEC' and p[0] == apex):
            p[-1] = base64.b64encode(nsec_raw + tail).decode('ascii')
            line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
            changed = True
        out.append(line)
    if not changed:
        raise RuntimeError('could not rewrite NSEC RRSIG')
    open(dst, 'w').writelines(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ldns-verify', required=True)
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--evidence-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(args.evidence_dir, exist_ok=True)
    w = args.work_dir
    e = args.evidence_dir

    good = os.path.join(VECTORS, 'vector.test.alg19-draft07.signed')
    old = os.path.join(VECTORS, 'vector.test.alg19.signed')
    trailing = os.path.join(w, 'trailing.signed')
    flags = os.path.join(w, 'flags.signed')
    truncated = os.path.join(w, 'truncated.signed')
    rewrite_www_a(good, trailing, lambda raw: raw + b'\x00')
    rewrite_www_a(good, flags, lambda raw: b'\x00\x01' + raw[2:])
    rewrite_www_a(good, truncated, lambda raw: raw[:-1])

    ksk = os.path.join(w, 'ksk.pem')
    zsk = os.path.join(w, 'zsk.pem')
    gen_key(ksk, KSK_SEED)
    gen_key(zsk, ZSK_SEED)
    apex = 'draft07-ldns.' + 'suite.sk8scott.love.'
    _, dedup_zone, dedup_ds = sign_dedup_zone(w, ksk, zsk, apex)
    dedup_resp = os.path.join(w, 'dedup-response.signed')
    build_dedup_response_zone(dedup_zone, dedup_resp, apex)

    checks = []

    def check(name, zone, expect_ok):
        p = subprocess.run([args.ldns_verify, zone], capture_output=True, text=True)
        out = p.stdout + p.stderr
        open(os.path.join(e, name + '.txt'), 'w').write(out)
        ok = (p.returncode == 0 and 'Zone is verified and complete' in out)
        if expect_ok and not ok:
            raise AssertionError(f'{name} should verify\nrc={p.returncode}\n{out}')
        if not expect_ok and (p.returncode == 0 or 'Zone is verified and complete' in out):
            raise AssertionError(f'{name} should fail\nrc={p.returncode}\n{out}')
        checks.append('PASS ' + name)

    check('draft07-vector', good, True)
    check('draft05-under-draft07', old, False)
    check('trailing', trailing, False)
    check('flags', flags, False)
    check('truncated', truncated, False)
    check('dedup-zone', dedup_zone, True)
    check('dedup-response', dedup_resp, True)

    v = subprocess.run([args.ldns_verify, '-v'], capture_output=True, text=True)
    version = (v.stdout + v.stderr).strip()
    h = hashlib.sha256(open(args.ldns_verify, 'rb').read()).hexdigest()
    open(os.path.join(e, 'build.txt'), 'w').write(
        f"captured_utc: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
        f"ldns_verify: {args.ldns_verify}\nldns_verify_sha256: {h}\n{version}\n")
    open(os.path.join(e, 'checks.txt'), 'w').write('\n'.join(checks) + '\n')

    for name, src in (
        ('trailing.signed', trailing),
        ('flags.signed', flags),
        ('truncated.signed', truncated),
        ('dedup-zone.signed', dedup_zone),
        ('dedup-zone.ds', dedup_ds),
        ('dedup-response.signed', dedup_resp),
    ):
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(e, name))

    print(f'PASS draft 07 ldns check ({len(checks)} checks)')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
