#!/usr/bin/env python3
"""Regression checks for Assay trust-binding and strict input handling.

Runs offline against the committed deterministic vectors.  Uses --work-dir
(for temporary copies and ASSAY_WORK) so no files are written to /tmp.
"""
import argparse
import base64
import hashlib
import os
import shutil
import struct
import subprocess
import json
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, 'tools'))
VERIFY = os.path.join(REPO, 'Assay')
VERIFY_ZONEMD = os.path.join(REPO, 'ZonedUp')
SIGNER = os.path.join(REPO, 'Mint')
VECTORS = os.path.join(REPO, 'fixtures', 'vectors')


def run_verify(zone, work, *extra):
    env = dict(os.environ)
    env['ASSAY_WORK'] = work
    return subprocess.run([sys.executable, VERIFY, zone, *extra],
                          capture_output=True, text=True, env=env)


def key_record_id(path, alg, flags=257):
    for line in open(path):
        p = line.split()
        if len(p) > 7 and p[3] == 'DNSKEY' and int(p[4]) == flags and int(p[6]) == alg:
            key = base64.b64decode(''.join(p[7:]))
            rdata = struct.pack('>HBB', flags, 3, alg) + key
            return hashlib.sha256(rdata).hexdigest()
    raise RuntimeError(f'no DNSKEY flags={flags} alg={alg} in {path}')


def mutate_rrsig(src, dst, pred, field, value):
    lines = []
    changed = 0
    for line in open(src):
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 5 and parts[3] == 'RRSIG':
            fields = parts[4].split()
            if pred(fields) and changed == 0:
                fields[field] = value(fields[field]) if callable(value) else value
                line = '\t'.join(parts[:4] + [' '.join(fields)]) + '\n'
                changed += 1
        lines.append(line)
    if changed != 1:
        raise RuntimeError(f'expected 1 mutation, got {changed}')
    open(dst, 'w').writelines(lines)


def mutate_dnskey(src, dst, field, value):
    lines = []
    changed = 0
    for line in open(src):
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 5 and parts[3] == 'DNSKEY' and changed == 0:
            fields = parts[4].split()
            fields[field] = value
            line = '\t'.join(parts[:4] + [' '.join(fields)]) + '\n'
            changed += 1
        lines.append(line)
    if changed != 1:
        raise RuntimeError(f'expected 1 DNSKEY mutation, got {changed}')
    open(dst, 'w').writelines(lines)


def expect_fail(res, needles, label):
    if res.returncode == 0:
        raise AssertionError(f'{label}: expected failure, got PASS\n{res.stdout}')
    if '^FAIL' not in needles and 'FAIL' not in res.stdout:
        raise AssertionError(f'{label}: missing FAIL\n{res.stdout}')
    for needle in needles:
        if needle == '^FAIL':
            if not any(line.startswith('FAIL') for line in res.stdout.splitlines()):
                raise AssertionError(f'{label}: missing FAIL line\n{res.stdout}')
        elif needle not in res.stdout:
            raise AssertionError(f'{label}: missing {needle!r}\n{res.stdout}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='assay-tests-', dir=args.work_dir) as td:
        z19 = os.path.join(VECTORS, 'vector.test.alg19.signed')
        z8 = os.path.join(VECTORS, 'vector.test.alg8.signed')
        kid = key_record_id(z19, 19)
        res = run_verify(z19, os.path.join(td, 'v-good'), '--at-time', '20261220000000',
                         '--mtl-draft', '05',
                         '--require-dnskey-signers', f'19:59830:{kid}')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'exact key id should pass\n{res.stdout}')
        checks += 1
        res = run_verify(z19, os.path.join(td, 'v-bad'), '--at-time', '20261220000000',
                         '--mtl-draft', '05',
                         '--require-dnskey-signers', f'19:59830:{"0" * 64}')
        expect_fail(res, ['MISSING required DNSKEY signer alg=19', 'COVERAGE FAIL'],
                    'wrong key id')
        checks += 1

        # Malformed zone input must be rejected, not silently skipped.
        base = open(z8).read()
        malformed = {
            'directive.zone': '$ORIGIN example.\n',
            'omitted-owner.zone': '   300 IN A 192.0.2.1\n',
            'relative-owner.zone': 'relative 300 IN A 192.0.2.1\n',
            'paren.zone': 'x.example. 300 IN TXT ( "foo" )\n',
            'unknown-type.zone': 'x.example. 300 IN NOPE bar\n',
            'cds-fields.zone': 'vector.test. 300 IN CDS 1 19 2\n',
            'cds-digest.zone': 'vector.test. 300 IN CDS 1 19 2 XYZ\n',
            'cdnskey-key.zone': 'vector.test. 300 IN CDNSKEY 257 3 19 ***\n',
            'nxname.zone': 'vector.test. 300 IN NXNAME 1\n',
            'loc-bad.zone': 'vector.test. 300 IN LOC 91 N 0 E 0m\n',
            'deleg-bad.zone': 'vector.test. 300 IN DELEG mandatory=server-ipv4 server-ipv6=2001:db8::1\n',
            'opaque-no-generic.zone': 'vector.test. 300 IN TYPE65280 00\n',
            'opaque-bad-len.zone': 'vector.test. 300 IN TYPE65280 \\# 2 00\n',
            'opaque-query.zone': 'vector.test. 300 IN TYPE41 \\# 0\n',
            'opaque-reserved.zone': 'vector.test. 300 IN TYPE65535 \\# 0\n',
            'opaque-known-bad.zone': 'vector.test. 300 IN TYPE1 \\# 1 FF\n',
        }
        for name, add in malformed.items():
            path = os.path.join(td, name)
            open(path, 'w').write(base + add)
            res = run_verify(path, os.path.join(td, 'v-' + name))
            if res.returncode == 0 or not res.stdout.startswith('FAIL:'):
                raise AssertionError(f'{name}: malformed line accepted\n{res.stdout}')
            checks += 1

        # DNSKEY protocol/flags must be semantically valid.
        path = os.path.join(td, 'bad-proto.zone')
        mutate_dnskey(z8, path, 1, '2')
        res = run_verify(path, os.path.join(td, 'v-proto'))
        expect_fail(res, ['protocol=2'], 'DNSKEY protocol')
        checks += 1
        path = os.path.join(td, 'bad-flags.zone')
        mutate_dnskey(z8, path, 0, '1')
        res = run_verify(path, os.path.join(td, 'v-flags'))
        expect_fail(res, ['lacks Zone Key flag'], 'DNSKEY Zone Key flag')
        checks += 1

        # RRSIG labels and signer must match the zone/owner.
        path = os.path.join(td, 'bad-labels.zone')
        mutate_rrsig(z8, path,
                     lambda f: f[0] == 'A' and f[1] == '8',
                     2, lambda v: str(int(v) + 1))
        res = run_verify(path, os.path.join(td, 'v-labels'))
        expect_fail(res, ['labels', 'CRYPTO FAIL'], 'RRSIG labels')
        checks += 1
        path = os.path.join(td, 'bad-signer.zone')
        mutate_rrsig(z8, path,
                     lambda f: f[0] == 'A' and f[1] == '8',
                     7, 'other.example.')
        res = run_verify(path, os.path.join(td, 'v-signer'))
        expect_fail(res, ['signer other.example.', 'CRYPTO FAIL'], 'RRSIG signer')
        checks += 1

        # Coverage separation: alg 19 zone has no alg 13 signatures.
        res = run_verify(z19, os.path.join(td, 'v-cov'), '--at-time', '20261220000000',
                         '--mtl-draft', '05', '--require-algorithms', '13')
        expect_fail(res, ['MISSING required alg13 RRSIG', 'COVERAGE FAIL'], 'coverage')
        if 'CRYPTO PASS' not in res.stdout:
            raise AssertionError(f'coverage failure should keep CRYPTO PASS\n{res.stdout}')
        checks += 1

        # CDS/CDNSKEY round trip: sign with Mint, verify with Assay, reject a
        # mutated CDS/CDNSKEY signature.
        ksk = os.path.join(td, 'cds-ksk.pem')
        zsk = os.path.join(td, 'cds-zsk.pem')
        for seed, path in (
                ('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', ksk),
                ('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', zsk)):
            p = subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                                '-pkeyopt', f'hexseed:{seed}', '-out', path],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f'openssl genpkey failed: {p.stderr}')
        cds_zone = os.path.join(td, 'cds.test.zone')
        with open(cds_zone, 'w') as f:
            f.write('''$ORIGIN cds.test.
$TTL 300
@ IN SOA ns1.cds.test. hostmaster.cds.test. 2026121501 300 60 86400 300
@ IN NS ns1.cds.test.
ns1 IN A 192.0.2.53
@ IN CDS 65115 19 2 3187EABD932A80A433ED3B421F1B48DA4A7E8C548DAE69F1C4FB7129A681352F
@ IN CDNSKEY 257 3 19 AQID
''')
        cds_signed = os.path.join(td, 'cds.test.signed')
        cds_ds = os.path.join(td, 'cds.test.ds')
        p = subprocess.run([sys.executable, SIGNER, cds_zone, '--algorithm', '19',
                            '--ksk', ksk, '--zsk', zsk, '--mtl-draft', '05',
                            '--out', cds_signed,
                            '--ds-out', cds_ds, '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'cds-sign'), '--deterministic',
                            '--seed-hex',
                            'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
                            '--quiet'], capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'CDS/CDNSKEY signing failed\n{p.stdout}\n{p.stderr}')
        ds_value = next(line.split()[6] for line in open(cds_ds)
                        if len(line.split()) >= 7 and line.split()[4] == '19')
        res = run_verify(cds_signed, os.path.join(td, 'v-cds'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '05')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'CDS/CDNSKEY signed zone should pass\n{res.stdout}')
        for needle in ('ALG19 CDS ', 'ALG19 CDNSKEY '):
            if needle not in res.stdout:
                raise AssertionError(f'CDS/CDNSKEY verification missing {needle!r}\n{res.stdout}')
        checks += 1
        mutate_rrsig(cds_signed, os.path.join(td, 'cds-bad.zone'),
                     lambda f: f[0] == 'CDNSKEY' and f[1] == '19',
                     8, lambda v: ('B' if v[0] != 'B' else 'C') + v[1:])
        res = run_verify(os.path.join(td, 'cds-bad.zone'), os.path.join(td, 'v-cds-bad'),
                         ds_value, '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '05')
        expect_fail(res, ['CRYPTO FAIL'], 'corrupt CDNSKEY RRSIG')
        checks += 1

        # Draft 07 full-signature framing: omit the draft 05 MTL-Type octet.
        first05 = None
        for line in open(cds_signed):
            parts = line.split()
            if len(parts) >= 13 and parts[3] == 'RRSIG' and parts[5] == '19':
                first05 = base64.b64decode(''.join(parts[12:]))
                break
        if first05 is None or not first05.startswith(b'\x01\x00\x00'):
            raise AssertionError('default draft 05 signature should start with 0x01 MTL-Type')
        d07_signed = os.path.join(td, 'cds-draft07.signed')
        p = subprocess.run([sys.executable, SIGNER, cds_zone, '--algorithm', '19',
                            '--ksk', ksk, '--zsk', zsk, '--mtl-draft', '07',
                            '--out', d07_signed,
                            '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'cds-sign-d07'), '--deterministic',
                            '--seed-hex',
                            'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
                            '--quiet'], capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'draft 07 signing failed\n{p.stdout}\n{p.stderr}')
        first07 = None
        for line in open(d07_signed):
            parts = line.split()
            if len(parts) >= 13 and parts[3] == 'RRSIG' and parts[5] == '19':
                first07 = base64.b64decode(''.join(parts[12:]))
                break
        if first07 is None or not first07.startswith(b'\x00\x00'):
            raise AssertionError('draft 07 signature should start with Flags 0x0000 without type octet')
        if len(first07) != len(first05) - 1:
            raise AssertionError(f'draft 07 signature length {len(first07)} != draft 05 length - 1')
        res = run_verify(d07_signed, os.path.join(td, 'v-d07'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'draft 07 signed zone should pass with selector\n{res.stdout}')
        checks += 1
        res = run_verify(d07_signed, os.path.join(td, 'v-d07-as-05'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '05')
        expect_fail(res, ['CRYPTO FAIL', 'not full (0x01)'], 'draft 07 signature under draft 05 framing')
        checks += 1

        # Draft 07 condensed signatures and signed-ladder reuse (deduplicated node set).
        d07_dedup = os.path.join(td, 'cds-draft07-dedup.signed')
        p = subprocess.run([sys.executable, SIGNER, cds_zone, '--algorithm', '19',
                            '--ksk', ksk, '--zsk', zsk, '--mtl-draft', '07',
                            '--mtl-dedup', '--out', d07_dedup,
                            '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'cds-sign-d07-dedup'), '--deterministic',
                            '--seed-hex',
                            'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
                            '--quiet'], capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'draft 07 dedup signing failed\n{p.stdout}\n{p.stderr}')
        dedup_lines = open(d07_dedup).readlines()
        alg19 = []
        for idx, line in enumerate(dedup_lines):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] == 'RRSIG':
                f = parts[4].split()
                if len(f) >= 9 and f[1] == '19':
                    raw = base64.b64decode(f[8])
                    if not raw.startswith(b'\x00\x00'):
                        raise AssertionError('draft 07 dedup signature loses Flags prefix')
                    alg19.append((idx, f[6], raw))
        if not alg19 or max(len(x[2]) for x in alg19) < 2000:
            raise AssertionError('draft 07 dedup fixture has no full ladder signature')
        if min(len(x[2]) for x in alg19) >= 500:
            raise AssertionError('draft 07 dedup fixture has no condensed signatures')
        res = run_verify(d07_dedup, os.path.join(td, 'v-d07-dedup'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'draft 07 dedup zone should pass with ladder reuse\n{res.stdout}')
        checks += 1
        p = subprocess.run([sys.executable, SIGNER, cds_zone, '--algorithm', '19',
                            '--ksk', ksk, '--zsk', zsk, '--mtl-draft', '05',
                            '--mtl-dedup', '--out', os.path.join(td, 'bad-dedup.signed'),
                            '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'cds-sign-dedup-bad'), '--quiet'],
                           capture_output=True, text=True)
        if p.returncode == 0:
            raise AssertionError('draft 05 accepted --mtl-dedup')
        checks += 1
        # Remove the first full ladder RRSIG for the repeated SID: later
        # condensed signatures have no ladder in the file.
        tag_counts = {}
        for _idx, tag, raw in alg19:
            tag_counts.setdefault(tag, []).append(len(raw))
        has_condensed_tag = next((tag for tag, lens in tag_counts.items()
                                  if len(lens) > 1 and max(lens) > 2000 and min(lens) < 500), None)
        if has_condensed_tag is None:
            raise AssertionError('draft 07 dedup fixture has no repeated node-set tag')
        no_ladder = os.path.join(td, 'cds-draft07-no-ladder.signed')
        removed = False
        kept = []
        for line in dedup_lines:
            parts = line.rstrip('\n').split('\t')
            if not removed and len(parts) >= 5 and parts[3] == 'RRSIG':
                f = parts[4].split()
                if len(f) >= 9 and f[1] == '19' and f[6] == has_condensed_tag:
                    raw = base64.b64decode(f[8])
                    if len(raw) > 2000:
                        removed = True
                        continue
            kept.append(line)
        if not removed:
            raise AssertionError('could not remove draft 07 ladder carrier')
        open(no_ladder, 'w').writelines(kept)
        res = run_verify(no_ladder, os.path.join(td, 'v-d07-no-ladder'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        expect_fail(res, ['CRYPTO FAIL', 'condensed signature has no signed ladder'],
                    'draft 07 condensed signature without ladder')
        checks += 1
        # Trailing octets after the signed ladder make the RRSIG malformed.
        trailing = os.path.join(td, 'cds-draft07-trailing.signed')
        changed = False
        out_lines = []
        for line in open(d07_signed):
            parts = line.rstrip('\n').split('\t')
            if not changed and len(parts) >= 5 and parts[3] == 'RRSIG':
                f = parts[4].split()
                if len(f) >= 9 and f[1] == '19':
                    raw = base64.b64decode(f[8])
                    if len(raw) > 2000:
                        f[8] = base64.b64encode(raw + b'\x00').decode('ascii')
                        line = '\t'.join(parts[:4] + [' '.join(f)]) + '\n'
                        changed = True
            out_lines.append(line)
        if not changed:
            raise AssertionError('could not add trailing octet to draft 07 signature')
        open(trailing, 'w').writelines(out_lines)
        res = run_verify(trailing, os.path.join(td, 'v-d07-trailing'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        expect_fail(res, ['CRYPTO FAIL', 'trailing bytes or truncated inner signature'],
                    'draft 07 trailing octets')
        checks += 1
        # Nonzero ladder Flags and reversed rung indexes make the ladder malformed.
        def _ladder_offset(raw):
            sib = struct.unpack('>H', raw[74:76])[0]
            return 76 + 16 * sib
        def bad_ladder_flags(v):
            raw = bytearray(base64.b64decode(v))
            off = _ladder_offset(raw)
            raw[off:off + 2] = b'\x00\x01'
            return base64.b64encode(bytes(raw)).decode('ascii')
        bad_ladder = os.path.join(td, 'cds-draft07-ladder-flags.signed')
        mutate_rrsig(d07_signed, bad_ladder, lambda f: f[1] == '19', 8, bad_ladder_flags)
        res = run_verify(bad_ladder, os.path.join(td, 'v-d07-ladder-flags'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        expect_fail(res, ['CRYPTO FAIL', 'ladder flags/SID mismatch'],
                    'draft 07 ladder flags')
        checks += 1
        def bad_rung_order(v):
            raw = bytearray(base64.b64decode(v))
            off = _ladder_offset(raw)
            raw[off + 36:off + 52] = struct.pack('>QQ', 1, 0)
            return base64.b64encode(bytes(raw)).decode('ascii')
        bad_rung = os.path.join(td, 'cds-draft07-rung-order.signed')
        mutate_rrsig(d07_signed, bad_rung, lambda f: f[1] == '19', 8, bad_rung_order)
        res = run_verify(bad_rung, os.path.join(td, 'v-d07-rung-order'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        expect_fail(res, ['CRYPTO FAIL', 'ladder rung indexes reversed'],
                    'draft 07 ladder rung order')
        checks += 1

        # Draft 07 condensed signatures are order-independent: reverse the
        # RRSIG order so every condensed signature precedes its full carrier.
        dedup_text = open(d07_dedup).readlines()
        non_sigs = [ln for ln in dedup_text if '\tRRSIG\t' not in ln]
        sig_only = [ln for ln in dedup_text if '\tRRSIG\t' in ln]
        reordered = os.path.join(td, 'cds-draft07-reordered.signed')
        open(reordered, 'w').writelines(non_sigs + list(reversed(sig_only)))
        res = run_verify(reordered, os.path.join(td, 'v-d07-reordered'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'draft 07 reversed RRSIG order should pass\n{res.stdout}')
        checks += 1

        # Canonical RRsets exclude duplicate RRs in both Mint and Assay.
        dup_zone = os.path.join(td, 'vector-alg19-dup.zone')
        z19_lines = open(z19).read().splitlines()
        a_line = next(ln for ln in z19_lines
                      if '\tA\t' in ln and not ln.split('\t')[0].startswith('www.'))
        open(dup_zone, 'w').write('\n'.join(z19_lines + [a_line]) + '\n')
        res = run_verify(dup_zone, os.path.join(td, 'v-z19-dup'),
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '05')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'duplicate RR in signed zone should verify\n{res.stdout}')
        checks += 1
        dup_cds_zone = os.path.join(td, 'cds-dup.test.zone')
        open(dup_cds_zone, 'w').write(open(cds_zone).read() +
                                      'ns1 IN A 192.0.2.53\n')
        dup_cds_signed = os.path.join(td, 'cds-dup.test.signed')
        p = subprocess.run([sys.executable, SIGNER, dup_cds_zone, '--algorithm', '19',
                            '--ksk', ksk, '--zsk', zsk, '--mtl-draft', '07',
                            '--out', dup_cds_signed, '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'cds-dup-sign'), '--deterministic',
                            '--seed-hex',
                            'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
                            '--quiet'], capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'duplicate RR signing failed\n{p.stdout}\n{p.stderr}')
        res = run_verify(dup_cds_signed, os.path.join(td, 'v-cds-dup'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'duplicate RR Mint/Assay round trip failed\n{res.stdout}')
        checks += 1

        def mutate_sig_raw(src, dst, chooser, transform):
            changed = 0
            out = []
            for line in open(src):
                parts = line.rstrip('\n').split('\t')
                if not changed and len(parts) >= 5 and parts[3] == 'RRSIG':
                    f = parts[4].split()
                    if len(f) >= 9 and f[1] == '19':
                        raw = bytearray(base64.b64decode(f[8]))
                        if chooser(raw):
                            transform(raw)
                            f[8] = base64.b64encode(bytes(raw)).decode('ascii')
                            line = '\t'.join(parts[:4] + [' '.join(f)]) + '\n'
                            changed += 1
                out.append(line)
            if changed != 1:
                raise RuntimeError(f'expected one signature mutation, got {changed}')
            open(dst, 'w').writelines(out)
            return dst

        def check_d07_mutation(name, needle, chooser, transform, src=d07_signed):
            path = os.path.join(td, name + '.signed')
            mutate_sig_raw(src, path, chooser, transform)
            r = run_verify(path, os.path.join(td, 'v-' + name), ds_value,
                           '--at-time', '20261220000000', '--require-algorithms', '19',
                           '--mtl-draft', '07')
            expect_fail(r, ['CRYPTO FAIL', needle], name)
            return r

        full = lambda r: len(r) > 2000
        def _tail_off(raw):
            return 76 + 16 * struct.unpack('>H', raw[74:76])[0]
        def _ladder_count(raw):
            off = _tail_off(raw)
            return struct.unpack('>H', raw[off + 34:off + 36])[0]
        full_multi = lambda r: len(r) > 2000 and _ladder_count(r) >= 2

        # Draft 07 framing mutations.
        for label, flags in (('cond-low', b'\x00\x01'), ('cond-high', b'\x01\x00')):
            check_d07_mutation('cds-d07-' + label, 'condensed flags not zero',
                               full, lambda r, fl=flags: r.__setitem__(slice(0, 2), fl))
            checks += 1
        check_d07_mutation('cds-d07-d05-prefix', 'condensed flags not zero',
                           full, lambda r: r.__setitem__(slice(None), b'\x01' + bytes(r)))
        checks += 1
        check_d07_mutation('cds-d07-nsib65', 'sibling hash count too large',
                           full, lambda r: r.__setitem__(slice(74, 76), struct.pack('>H', 65)))
        checks += 1
        check_d07_mutation('cds-d07-rung-set', 'rung size does not match sibling count',
                           full, lambda r: r.__setitem__(
                               slice(66, 74),
                               struct.pack('>Q', struct.unpack('>Q', bytes(r[66:74]))[0] + 1)))
        checks += 1
        check_d07_mutation('cds-d07-leaf-out', 'rung does not contain leaf index',
                           full, lambda r: r.__setitem__(
                               slice(50, 58),
                               struct.pack('>Q', struct.unpack('>Q', bytes(r[66:74]))[0] + 1)))
        checks += 1
        def truncate_condensed(r):
            sibs = struct.unpack('>H', bytes(r[74:76]))[0]
            del r[76 + 16 * sibs - 1:]
        check_d07_mutation('cds-d07-trunc-condensed', 'truncated condensed signature',
                           lambda r: len(r) > 2000 and struct.unpack('>H', bytes(r[74:76]))[0] > 0,
                           truncate_condensed)
        checks += 1
        check_d07_mutation('cds-d07-cond-trailing', 'signature too short for ladder',
                           lambda r: len(r) < 500,
                           lambda r: r.extend(b'\x00'), src=d07_dedup)
        checks += 1

        # Ladder framing and rung order mutations.
        for label, flags in (('low', b'\x00\x01'), ('high', b'\x01\x00')):
            check_d07_mutation('cds-d07-lflags-' + label, 'ladder flags/SID mismatch',
                               full, lambda r, fl=flags, off=_tail_off: r.__setitem__(
                                   slice(off(r), off(r) + 2), fl))
            checks += 1
        check_d07_mutation('cds-d07-lsid', 'ladder flags/SID mismatch',
                           full, lambda r, off=_tail_off: r.__setitem__(
                               off(r) + 2, r[off(r) + 2] ^ 1))
        checks += 1
        for label, count in (('empty', 0), ('truncated', 0xffff)):
            check_d07_mutation('cds-d07-lcount-' + label,
                               'empty ladder' if count == 0 else 'truncated ladder',
                               full, lambda r, c=count, off=_tail_off: r.__setitem__(
                                   slice(off(r) + 34, off(r) + 36), struct.pack('>H', c)))
            checks += 1
        def swap_rungs(r):
            off = _tail_off(r)
            rung0, rung1 = off + 36, off + 68
            take0, take1 = bytes(r[rung0:rung0 + 32]), bytes(r[rung1:rung1 + 32])
            r[rung0:rung0 + 32] = take1
            r[rung1:rung1 + 32] = take0
        check_d07_mutation('cds-d07-rungs-desc', 'ladder rungs overlap or are out of order',
                           full_multi, swap_rungs)
        checks += 1
        def overlap_rungs(r):
            off = _tail_off(r)
            rung0, rung1 = off + 36, off + 68
            r0 = struct.unpack('>Q', bytes(r[rung0 + 8:rung0 + 16]))[0]
            r1 = struct.unpack('>Q', bytes(r[rung1 + 8:rung1 + 16]))[0]
            r[rung1:rung1 + 16] = struct.pack('>QQ', r0, r1)
        check_d07_mutation('cds-d07-rungs-overlap', 'ladder rungs overlap or are out of order',
                           full_multi, overlap_rungs)
        checks += 1
        def duplicate_rungs(r):
            off = _tail_off(r)
            rung0, rung1 = off + 36, off + 68
            r[rung1:rung1 + 32] = r[rung0:rung0 + 32]
        check_d07_mutation('cds-d07-rungs-dup', 'ladder rungs overlap or are out of order',
                           full_multi, duplicate_rungs)
        checks += 1
        for bad_len in (0, 1, 2419, 2421, 0xffffffff):
            def set_len(r, bl=bad_len):
                off = _tail_off(r)
                roff = off + 36 + 32 * _ladder_count(r)
                r[roff:roff + 4] = struct.pack('>I', bl)
            check_d07_mutation(f'cds-d07-inner-{bad_len}',
                               'inner signature length is not 2420', full, set_len)
            checks += 1
        check_d07_mutation('cds-d07-inner-trunc',
                           'trailing bytes or truncated inner signature',
                           full, lambda r: r.__delitem__(slice(-1, None)))
        checks += 1
        check_d07_mutation('cds-d07-second-ladder',
                           'trailing bytes or truncated inner signature',
                           full, lambda r: r.extend(r[_tail_off(r):]))
        checks += 1

        # An algorithm-19 DNSKEY with a non-1312-byte key is rejected.
        bad_key_path = os.path.join(td, 'cds-d07-bad-keylen.signed')
        changed = False
        out_lines = []
        for line in open(d07_signed):
            parts = line.rstrip('\n').split('\t')
            if not changed and len(parts) >= 5 and parts[3] == 'DNSKEY':
                f = parts[4].split()
                if len(f) >= 4 and f[2] == '19':
                    raw_key = base64.b64decode(''.join(f[3:]))
                    f[3] = base64.b64encode(raw_key[:-1]).decode('ascii')
                    line = '\t'.join(parts[:4] + [' '.join(f)]) + '\n'
                    changed = True
            out_lines.append(line)
        if not changed:
            raise AssertionError('could not shorten alg19 DNSKEY')
        open(bad_key_path, 'w').writelines(out_lines)
        res = run_verify(bad_key_path, os.path.join(td, 'v-d07-bad-keylen'), ds_value,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07')
        expect_fail(res, ['key length 1311', 'must be 1312', 'CRYPTO FAIL'],
                    'algorithm 19 DNSKEY key length')
        checks += 1

        # Algorithm 19 ZONEMD is signed in a separate single-leaf node set
        # with a distinct SID; Assay and ZonedUp both validate it.
        zmd_dir = os.path.join(td, 'cds-d07-zonemd')
        zmd_zone = os.path.join(td, 'cds-zonemd.test.signed')
        zmd_ds = os.path.join(td, 'cds-zonemd.test.ds')
        p = subprocess.run([sys.executable, SIGNER, cds_zone, '--algorithm', '19',
                            '--ksk', ksk, '--zsk', zsk, '--mtl-draft', '07',
                            '--zonemd', 'sha384', '--zonemd', 'sha512',
                            '--out', zmd_zone, '--ds-out', zmd_ds,
                            '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'cds-zonemd-sign'), '--deterministic',
                            '--seed-hex',
                            'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf'],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'alg19 ZONEMD signing failed\n{p.stdout}\n{p.stderr}')
        zmd_sig = None
        other_sig = None
        for line in open(zmd_zone):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] == 'RRSIG':
                f = parts[4].split()
                if len(f) >= 9 and f[1] == '19':
                    raw = base64.b64decode(f[8])
                    if f[0] == 'ZONEMD':
                        zmd_sig = raw
                    elif len(raw) > 2000 and other_sig is None:
                        other_sig = raw
        if zmd_sig is None or other_sig is None:
            raise AssertionError('alg19 ZONEMD or main full signature missing')
        if len(zmd_sig) != 2568:
            raise AssertionError(f'alg19 ZONEMD signature length {len(zmd_sig)} != 2568')
        if zmd_sig[2:34] == other_sig[2:34]:
            raise AssertionError('alg19 ZONEMD reused the main node-set SID')
        checks += 1
        sid_lines = [ln for ln in p.stderr.splitlines()
                     if 'SID ' in ln and 'alg 19 ' in ln]
        sids = [ln.split('SID ')[1].split()[0] for ln in sid_lines]
        if len(sids) < 2 or len(set(sids)) < 2 or not any('ZONEMD messages 1' in ln for ln in sid_lines):
            raise AssertionError(f'Mint ZONEMD summary metadata wrong\n{p.stderr}')
        checks += 1
        ds_zmd = next(line.split()[6] for line in open(zmd_ds)
                      if len(line.split()) >= 7 and line.split()[4] == '19')
        res = run_verify(zmd_zone, os.path.join(td, 'v-cds-zmd'), ds_zmd,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '07', '--json')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'alg19 ZONEMD Assay failed\n{res.stdout}')
        checks += 1
        res = subprocess.run([sys.executable, VERIFY_ZONEMD, '--require-all', zmd_zone],
                             capture_output=True, text=True)
        if res.returncode != 0 or 'valid=2' not in res.stdout:
            raise AssertionError(f'alg19 ZONEMD ZonedUp failed\n{res.stdout}\n{res.stderr}')
        checks += 1

        # New algorithm vectors: 7, 10, 14, 15, 16, 17, 23 verify and return JSON.
        for alg in (5, 7, 10, 14, 15, 16, 17, 23):
            zpath = os.path.join(VECTORS, f'vector.test.alg{alg}.signed')
            dspath = os.path.join(VECTORS, f'vector.test.alg{alg}.ds')
            ds_val = next(line.split()[6] for line in open(dspath)
                          if len(line.split()) >= 7 and line.split()[4] == str(alg))
            res = run_verify(zpath, os.path.join(td, f'v-alg{alg}'), ds_val,
                             '--at-time', '20261220000000', '--require-algorithms', str(alg),
                             '--json')
            if res.returncode != 0:
                raise AssertionError(f'alg{alg} vector failed\n{res.stdout}\n{res.stderr}')
            obj = json.loads(res.stdout.strip().splitlines()[-1])
            if not (obj.get('ok') and obj.get('crypto_ok') and obj.get('coverage_ok')
                    and obj.get('ds_ok') and obj.get('dnskey_signers_ok')):
                raise AssertionError(f'alg{alg} JSON result bad: {obj}')
            checks += 1

        # Algorithm 23: corrupt a GOST signature and reject it.
        z23 = os.path.join(VECTORS, 'vector.test.alg23.signed')
        ds23 = next(line.split()[6] for line in open(
            os.path.join(VECTORS, 'vector.test.alg23.ds'))
            if len(line.split()) >= 7 and line.split()[4] == '23')
        bad23 = os.path.join(td, 'alg23-bad-sig.zone')
        mutate_rrsig(z23, bad23,
                     lambda f: f[0] == 'A' and f[1] == '23',
                     8, lambda v: ('B' if v[0] != 'B' else 'C') + v[1:])
        res = run_verify(bad23, os.path.join(td, 'v-alg23-bad'), ds23,
                         '--at-time', '20261220000000', '--require-algorithms', '23')
        expect_fail(res, ['CRYPTO FAIL'], 'corrupt alg23 signature')
        checks += 1

        # Algorithm 17: corrupt an SM2 signature and reject it.
        z17 = os.path.join(VECTORS, 'vector.test.alg17.signed')
        ds17 = next(line.split()[6] for line in open(
            os.path.join(VECTORS, 'vector.test.alg17.ds'))
            if len(line.split()) >= 7 and line.split()[4] == '17')
        bad17 = os.path.join(td, 'alg17-bad-sig.zone')
        mutate_rrsig(z17, bad17,
                     lambda f: f[0] == 'A' and f[1] == '17',
                     8, lambda v: ('B' if v[0] != 'B' else 'C') + v[1:])
        res = run_verify(bad17, os.path.join(td, 'v-alg17-bad'), ds17,
                         '--at-time', '20261220000000', '--require-algorithms', '17')
        expect_fail(res, ['CRYPTO FAIL'], 'corrupt alg17 signature')
        checks += 1

        # Algorithm 17: an off-curve DNSKEY point must fail verification.
        z17_key = next(
            line.split('\t')[4].split()[3] for line in open(z17)
            if len(line.split('\t')) >= 5 and line.split('\t')[3] == 'DNSKEY'
            and line.split('\t')[4].startswith('257 3 17 '))
        raw_key = bytearray(base64.b64decode(z17_key))
        raw_key[-1] ^= 1
        bad17_key = os.path.join(td, 'alg17-bad-key.zone')
        mutate_dnskey(z17, bad17_key, 3, base64.b64encode(bytes(raw_key)).decode())
        res = run_verify(bad17_key, os.path.join(td, 'v-alg17-key'),
                         '--at-time', '20261220000000', '--require-algorithms', '17')
        expect_fail(res, ['CRYPTO FAIL'], 'off-curve alg17 DNSKEY')
        checks += 1

        # ZONEMD verifier: a trailing $ORIGIN change must not replace the SOA apex.
        zmd_zone = os.path.join(td, 'zonemd-origin.zone')
        with open(zmd_zone, 'w') as f:
            f.write('''$ORIGIN zmd.test.
$TTL 300
@ IN SOA ns1.zmd.test. hostmaster.zmd.test. 2026121501 300 60 86400 300
@ IN NS ns1.zmd.test.
@ IN A 192.0.2.10
www IN A 192.0.2.80
''')
        zmd_signed = os.path.join(td, 'zonemd-origin.signed')
        import test_rsa_keys
        open(os.path.join(td, 'zmd-ksk.pem'), 'w').write(test_rsa_keys.RSA_KSK_PEM)
        open(os.path.join(td, 'zmd-zsk.pem'), 'w').write(test_rsa_keys.RSA_ZSK_PEM)
        p = subprocess.run([sys.executable, SIGNER, zmd_zone, '--algorithm', '8',
                            '--ksk', os.path.join(td, 'zmd-ksk.pem'),
                            '--zsk', os.path.join(td, 'zmd-zsk.pem'),
                            '--zonemd', 'sha384', '--zonemd', 'sha512',
                            '--out', zmd_signed, '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'zmd-sign'), '--quiet'],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'ZONEMD test signing failed\n{p.stdout}\n{p.stderr}')
        with open(zmd_signed, 'a') as f:
            f.write('$ORIGIN subordinate.zmd.test.\n')
        res = subprocess.run([sys.executable, VERIFY_ZONEMD, '--require-all', zmd_signed],
                             capture_output=True, text=True)
        if res.returncode != 0 or 'valid=2' not in res.stdout:
            raise AssertionError(f'ZONEMD trailing $ORIGIN test failed\n{res.stdout}\n{res.stderr}')
        checks += 1

        # Denial-proof checks: NSEC, NSEC3 and wildcard NSEC chains pass.
        fixtures = os.path.join(REPO, 'fixtures', 'algorithms', 'alg8')
        for scenario in ('valid', 'nsec3', 'wildcard'):
            z = os.path.join(fixtures, scenario + '.zone')
            d = os.path.join(fixtures, scenario + '.ds')
            ds_val = next(line.split()[6] for line in open(d)
                          if len(line.split()) >= 7 and line.split()[4] == '8')
            res = run_verify(z, os.path.join(td, 'v-denial-' + scenario), ds_val,
                             '--at-time', '20261220000000', '--require-algorithms', '8',
                             '--json')
            if res.returncode != 0 or 'DENIAL PASS' not in res.stdout:
                raise AssertionError(f'{scenario} denial should pass\n{res.stdout}')
            obj = json.loads(res.stdout.strip().splitlines()[-1])
            if obj.get('denial_ok') is not True:
                raise AssertionError(f'{scenario} JSON denial_ok: {obj}')
            checks += 1
        # Tampered NSEC next name and NSEC3 next hash fail denial.
        ns_bad = os.path.join(td, 'nsec-bad.zone')
        lines = []
        for line in open(os.path.join(fixtures, 'valid.zone')):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] == 'NSEC':
                r = parts[4].split()
                r[0] = 'wrong.example.'
                line = '\t'.join(parts[:4] + [' '.join(r)]) + '\n'
            lines.append(line)
        open(ns_bad, 'w').writelines(lines)
        ds_val = next(line.split()[6] for line in open(os.path.join(fixtures, 'valid.ds'))
                      if len(line.split()) >= 7 and line.split()[4] == '8')
        res = run_verify(ns_bad, os.path.join(td, 'v-denial-nsec-bad'), ds_val,
                         '--at-time', '20261220000000', '--require-algorithms', '8')
        expect_fail(res, ['DENIAL FAIL'], 'tampered NSEC chain')
        checks += 1
        n3_bad = os.path.join(td, 'nsec3-bad.zone')
        lines = []
        for line in open(os.path.join(fixtures, 'nsec3.zone')):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] == 'NSEC3':
                r = parts[4].split()
                r[4] = '00000000000000000000000000000000'
                line = '\t'.join(parts[:4] + [' '.join(r)]) + '\n'
            lines.append(line)
        open(n3_bad, 'w').writelines(lines)
        ds_val = next(line.split()[6] for line in open(os.path.join(fixtures, 'nsec3.ds'))
                      if len(line.split()) >= 7 and line.split()[4] == '8')
        res = run_verify(n3_bad, os.path.join(td, 'v-denial-nsec3-bad'), ds_val,
                         '--at-time', '20261220000000', '--require-algorithms', '8')
        expect_fail(res, ['DENIAL FAIL'], 'tampered NSEC3 chain')
        checks += 1

        # NSEC3 empty non-terminals: a.b creates b with an empty type bitmap,
        # and the same chain must verify across every supported algorithm.
        import test_rsa_keys, test_ec_keys, test_gost_keys, test_sm2_keys
        key_map = {
            7: (test_rsa_keys.RSA_KSK_PEM, test_rsa_keys.RSA_ZSK_PEM),
            8: (test_rsa_keys.RSA_KSK_PEM, test_rsa_keys.RSA_ZSK_PEM),
            10: (test_rsa_keys.RSA_KSK_PEM, test_rsa_keys.RSA_ZSK_PEM),
            13: (test_ec_keys.EC_P256_KSK_PEM, test_ec_keys.EC_P256_ZSK_PEM),
            14: (test_ec_keys.EC_P384_KSK_PEM, test_ec_keys.EC_P384_ZSK_PEM),
            15: (test_ec_keys.ED25519_KSK_PEM, test_ec_keys.ED25519_ZSK_PEM),
            16: (test_ec_keys.ED448_KSK_PEM, test_ec_keys.ED448_ZSK_PEM),
            17: (test_sm2_keys.SM2_KSK_PEM, test_sm2_keys.SM2_ZSK_PEM),
            23: (test_gost_keys.GOST_KSK_PEM, test_gost_keys.GOST_ZSK_PEM),
        }
        for seed_alg, seed_hex in (
                (18, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
                (19, '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f')):
            kp = os.path.join(td, f'ent-alg{seed_alg}-ksk.pem')
            zp = os.path.join(td, f'ent-alg{seed_alg}-zsk.pem')
            for path, seed in ((kp, seed_hex), (zp, seed_hex)):
                p = subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                                    '-pkeyopt', f'hexseed:{seed}', '-out', path],
                                   capture_output=True, text=True)
                if p.returncode != 0:
                    raise RuntimeError(f'openssl genpkey failed: {p.stderr}')
            key_map[seed_alg] = (kp, zp)
        ent_zone = os.path.join(td, 'ent.test.zone')
        with open(ent_zone, 'w') as f:
            f.write('''$ORIGIN ent.test.
$TTL 300
@ IN SOA ns1.ent.test. hostmaster.ent.test. 2026121501 300 60 86400 300
@ IN NS ns1.ent.test.
ns1 IN A 192.0.2.53
a.b IN A 192.0.2.1
* IN A 192.0.2.99
''')
        wire_b = b'\x01b\x03ent\x04test\x00'
        ent_hash = base64.b32hexencode(hashlib.sha1(wire_b).digest()).decode().rstrip('=').lower()
        ent_zone_out = None
        for alg in (7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23):
            kp, zp = key_map[alg]
            ksk_path = os.path.join(td, f'ent-alg{alg}-ksk.pem')
            zsk_path = os.path.join(td, f'ent-alg{alg}-zsk.pem')
            if not os.path.exists(ksk_path):
                open(ksk_path, 'w').write(kp)
                open(zsk_path, 'w').write(zp)
            signed = os.path.join(td, f'ent-alg{alg}.signed')
            ds_path = os.path.join(td, f'ent-alg{alg}.ds')
            cmd = [sys.executable, SIGNER, ent_zone, '--algorithm', str(alg),
                   '--ksk', ksk_path, '--zsk', zsk_path, '--nsec3',
                   '--out', signed, '--ds-out', ds_path,
                   '--inception', '20261215000000', '--expiration', '20270114000000',
                   '--work-dir', os.path.join(td, f'ent-sign-{alg}'), '--quiet']
            if alg in (17, 18, 19, 23):
                cmd += ['--deterministic', '--seed-hex',
                        'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf']
            if alg in (5, 7):
                cmd += ['--allow-legacy']
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f'ENT signing alg {alg} failed\n{p.stdout}\n{p.stderr}')
            lines = open(signed).read().splitlines()
            ent_line = next((ln for ln in lines if ln.startswith(ent_hash + '.ent.test.\t') and '\tNSEC3\t' in ln), None)
            if ent_line is None:
                raise AssertionError(f'alg {alg}: no NSEC3 for empty non-terminal')
            fields = ent_line.split('\t')[4].split()
            if len(fields) != 5:
                raise AssertionError(f'alg {alg}: ENT NSEC3 bitmap not empty: {fields}')
            ds_val = next(line.split()[6] for line in open(ds_path)
                          if len(line.split()) >= 7 and line.split()[4] == str(alg))
            res = run_verify(signed, os.path.join(td, f'v-ent-{alg}'), ds_val,
                             '--at-time', '20261220000000', '--require-algorithms', str(alg),
                             '--json')
            if res.returncode != 0 or 'DENIAL PASS' not in res.stdout:
                raise AssertionError(f'alg {alg}: ENT NSEC3 should pass\n{res.stdout}')
            obj = json.loads(res.stdout.strip().splitlines()[-1])
            if not obj.get('ok') or obj.get('denial_ok') is not True:
                raise AssertionError(f'alg {alg}: ENT JSON bad: {obj}')
            if alg == 8:
                ent_zone_out = (signed, ds_val)
            checks += 1
        if ent_zone_out is not None:
            signed, ds_val = ent_zone_out
            bad_ent = os.path.join(td, 'ent-no-nsec3.zone')
            open(bad_ent, 'w').write('\n'.join(
                ln for ln in open(signed).read().splitlines()
                if not (ln.startswith(ent_hash + '.ent.test.\t') and '\tNSEC3\t' in ln)) + '\n')
            res = run_verify(bad_ent, os.path.join(td, 'v-ent-missing'), ds_val,
                             '--at-time', '20261220000000', '--require-algorithms', '8')
            expect_fail(res, ['DENIAL FAIL'], 'missing ENT NSEC3')
            checks += 1

        # Delegation boundaries: delegation NS and glue are not signed; DS is
        # signed; glue-only names stay out of the NSEC3 chain. Repeat across all
        # supported algorithms, plus an NSEC parent check.
        delegation_zone = os.path.join(td, 'deleg.test.zone')
        with open(delegation_zone, 'w') as f:
            f.write('''$ORIGIN deleg.test.
$TTL 300
@ IN SOA ns1.deleg.test. hostmaster.deleg.test. 2026121501 300 60 86400 300
@ IN NS ns1.deleg.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
a.b IN A 192.0.2.81
leaf IN NS ns.leaf.deleg.test.
leaf IN DS 12345 8 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
ns.leaf IN A 192.0.2.1
deleg IN NS ns.deleg.deleg.test.
ns.deleg IN A 192.0.2.2
''')

        def wire_name_simple(name):
            out = b''
            for label in name.rstrip('.').split('.'):
                out += bytes([len(label)]) + label.encode()
            return out + b'\x00'

        def n3hash(name):
            return base64.b32hexencode(hashlib.sha1(wire_name_simple(name)).digest()).decode().rstrip('=').lower()

        def sign_parent(alg, nsec3):
            ksk_path = os.path.join(td, f'ent-alg{alg}-ksk.pem')
            zsk_path = os.path.join(td, f'ent-alg{alg}-zsk.pem')
            signed = os.path.join(td, f'deleg-alg{alg}-{"n3" if nsec3 else "n"}.signed')
            ds_path = os.path.join(td, f'deleg-alg{alg}-{"n3" if nsec3 else "n"}.ds')
            cmd = [sys.executable, SIGNER, delegation_zone, '--algorithm', str(alg),
                   '--ksk', ksk_path, '--zsk', zsk_path, '--out', signed,
                   '--ds-out', ds_path, '--inception', '20261215000000',
                   '--expiration', '20270114000000', '--work-dir',
                   os.path.join(td, f'deleg-sign-{alg}'), '--quiet']
            if alg in (17, 18, 19, 23):
                cmd += ['--deterministic', '--seed-hex',
                        'b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf']
            if alg in (5, 7):
                cmd += ['--allow-legacy']
            if nsec3:
                cmd += ['--nsec3']
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f'delegation signing alg {alg} failed\n{p.stdout}\n{p.stderr}')
            return signed, ds_path

        for alg in (7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23):
            signed, ds_path = sign_parent(alg, True)
            text = open(signed).read()
            lines = text.splitlines()
            if any('\tRRSIG\tNS ' in ln and ln.startswith(('leaf.deleg.test.', 'deleg.deleg.test.'))
                   for ln in lines):
                raise AssertionError(f'alg {alg}: delegation NS was signed')
            if any('\tRRSIG\t' in ln and ln.startswith(('ns.leaf.deleg.test.', 'ns.deleg.deleg.test.'))
                   for ln in lines):
                raise AssertionError(f'alg {alg}: glue RRset was signed')
            if not any('\tRRSIG\tDS ' in ln and ln.startswith('leaf.deleg.test.') for ln in lines):
                raise AssertionError(f'alg {alg}: delegation DS was not signed')
            n3lines = {ln.split('\t')[0].split('.')[0].lower(): ln.split('\t')[4].split()
                       for ln in lines if '\tNSEC3\t' in ln}
            for glue in ('ns.leaf.deleg.test.', 'ns.deleg.deleg.test.'):
                if n3hash(glue) in n3lines:
                    raise AssertionError(f'alg {alg}: glue-only name in NSEC3 chain')
            leaf_types = set(n3lines.get(n3hash('leaf.deleg.test.'), [])[5:])
            deleg_types = set(n3lines.get(n3hash('deleg.deleg.test.'), [])[5:])
            if not ({'NS', 'DS', 'RRSIG'} <= leaf_types):
                raise AssertionError(f'alg {alg}: signed delegation bitmap {leaf_types}')
            if deleg_types != {'NS'}:
                raise AssertionError(f'alg {alg}: unsigned delegation bitmap {deleg_types}')
            ds_val = next(line.split()[6] for line in open(ds_path)
                          if len(line.split()) >= 7 and line.split()[4] == str(alg))
            res = run_verify(signed, os.path.join(td, f'v-deleg-{alg}'), ds_val,
                             '--at-time', '20261220000000', '--require-algorithms', str(alg),
                             '--json')
            if res.returncode != 0 or 'DENIAL PASS' not in res.stdout:
                raise AssertionError(f'alg {alg}: delegation zone should pass\n{res.stdout}')
            obj = json.loads(res.stdout.strip().splitlines()[-1])
            if not obj.get('ok'):
                raise AssertionError(f'alg {alg}: delegation JSON bad: {obj}')
            checks += 1
        # Algorithm 18 uses the same ML-DSA-44 path and is covered by the ENT
        # loop; verify the NSEC parent path with algorithm 8.
        signed, ds_path = sign_parent(8, False)
        lines = open(signed).read().splitlines()
        if any('\tRRSIG\tNS ' in ln and ln.startswith(('leaf.deleg.test.', 'deleg.deleg.test.'))
               for ln in lines):
            raise AssertionError('NSEC: delegation NS was signed')
        if any('\tRRSIG\t' in ln and ln.startswith(('ns.leaf.deleg.test.', 'ns.deleg.deleg.test.'))
               for ln in lines):
            raise AssertionError('NSEC: glue RRset was signed')
        if any('\tNSEC\t' in ln and ln.startswith(('ns.leaf.deleg.test.', 'ns.deleg.deleg.test.'))
               for ln in lines):
            raise AssertionError('NSEC: glue-only name in NSEC chain')
        ds_val = next(line.split()[6] for line in open(ds_path)
                      if len(line.split()) >= 7 and line.split()[4] == '8')
        res = run_verify(signed, os.path.join(td, 'v-deleg-nsec'), ds_val,
                         '--at-time', '20261220000000', '--require-algorithms', '8')
        if res.returncode != 0 or 'DENIAL PASS' not in res.stdout:
            raise AssertionError(f'NSEC delegation zone should pass\n{res.stdout}')
        checks += 1
        bad_signed = os.path.join(td, 'deleg-ns-signed.zone')
        bad_lines = []
        injected = False
        for ln in open(os.path.join(td, 'deleg-alg8-n3.signed')).read().splitlines():
            if not injected and '\tRRSIG\tDS ' in ln and ln.startswith('leaf.deleg.test.'):
                parts = ln.split('\t')
                fields = parts[4].split()
                fields[0] = 'NS'
                bad_lines.append('\t'.join(parts[:4] + [' '.join(fields)]))
                injected = True
            else:
                bad_lines.append(ln)
        if not injected:
            raise AssertionError('could not inject delegation NS RRSIG')
        open(bad_signed, 'w').write('\n'.join(bad_lines) + '\n')
        res = run_verify(bad_signed, os.path.join(td, 'v-deleg-bad'),
                         '--at-time', '20261220000000', '--require-algorithms', '8')
        expect_fail(res, ['non-authoritative delegation or glue data'], 'signed delegation NS')
        checks += 1

        # Verification profiles and exact DS-to-DNSKEY binding.
        # KSK A and KSK B published; DNSKEY RRset signed only by KSK B; DS
        # digest for KSK A is correct.  crypto and complete pass; authenticated
        # fails because the DS-matched key A did not sign the DNSKEY RRset.
        ksk_a = os.path.join(td, 'profile-ksk-a.pem')
        ksk_b = os.path.join(td, 'profile-ksk-b.pem')
        open(ksk_a, 'w').write(test_rsa_keys.RSA_KSK_PEM)
        open(ksk_b, 'w').write(test_rsa_keys.RSA_ZSK_PEM)
        profile_zone = os.path.join(td, 'profile.test.zone')
        with open(profile_zone, 'w') as f:
            f.write('''$ORIGIN profile.test.
$TTL 300
@ IN SOA ns1.profile.test. hostmaster.profile.test. 2026121501 300 60 86400 300
@ IN NS ns1.profile.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
''')
        profile_signed = os.path.join(td, 'profile.test.signed')
        profile_ds = os.path.join(td, 'profile.test.ds')
        p = subprocess.run([sys.executable, SIGNER, profile_zone, '--algorithm', '8',
                            '--ksk', ksk_b, '--zsk', ksk_b,
                            '--extra-ksk', f'8:{ksk_a}',
                            '--out', profile_signed, '--ds-out', profile_ds,
                            '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'profile-sign'), '--quiet'],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'profile signing failed\n{p.stdout}\n{p.stderr}')
        ds_lines = open(profile_ds).read().splitlines()
        if len(ds_lines) != 2:
            raise AssertionError(f'expected two KSK DS lines, got {ds_lines}')
        ds_b = ds_lines[0].split()[6]
        ds_a = ds_lines[1].split()[6]
        for prof in ('crypto', 'complete'):
            res = run_verify(profile_signed, os.path.join(td, 'v-prof-' + prof), ds_a,
                             '--profile', prof, '--at-time', '20261220000000')
            if res.returncode != 2 or 'incompatible' not in res.stderr:
                raise AssertionError(f'profile {prof} with DS A should be rejected\n'
                                     f'rc={res.returncode}\n{res.stdout}\n{res.stderr}')
            checks += 1
        res = run_verify(profile_signed, os.path.join(td, 'v-prof-auth-bad'), ds_a,
                         '--profile', 'authenticated', '--at-time', '20261220000000',
                         '--json')
        expect_fail(res, ['AUTH FAIL', 'exact DS-matched DNSKEY'], 'authenticated DS A')
        obj = json.loads(res.stdout.strip().splitlines()[-1])
        if obj.get('ok') or obj.get('auth_ok') or not obj.get('ds_ok') or obj.get('dnskey_signers_ok'):
            raise AssertionError(f'authenticated DS A JSON bad: {obj}')
        checks += 1
        res = run_verify(profile_signed, os.path.join(td, 'v-prof-auth-good'), ds_b,
                         '--profile', 'authenticated', '--at-time', '20261220000000',
                         '--json')
        if res.returncode != 0 or 'AUTH PASS' not in res.stdout:
            raise AssertionError(f'authenticated DS B should pass\n{res.stdout}')
        checks += 1
        # Supplying an expected DS selects authenticated verification.
        res = run_verify(profile_signed, os.path.join(td, 'v-prof-ds-good'), ds_b,
                         '--at-time', '20261220000000', '--json')
        if (res.returncode != 0 or 'PROFILE authenticated' not in res.stdout
                or 'AUTH PASS' not in res.stdout):
            raise AssertionError(f'correct DS should auto-select authenticated\n{res.stdout}')
        obj = json.loads(res.stdout.strip().splitlines()[-1])
        if (not obj.get('ok') or not obj.get('auth_ok') or not obj.get('ds_ok')
                or obj.get('profile') != 'authenticated'):
            raise AssertionError(f'correct DS auto-auth JSON bad: {obj}')
        checks += 1
        # A deliberately incorrect DS digest must fail under the default profile.
        bad_ds = ds_b[:-1] + ('0' if ds_b[-1] != '0' else '1')
        res = run_verify(profile_signed, os.path.join(td, 'v-prof-ds-bad'), bad_ds,
                         '--at-time', '20261220000000', '--json')
        expect_fail(res, ['DS FAIL', 'AUTH FAIL', 'expected DS digest did not match any KSK'],
                    'incorrect DS auto-auth')
        obj = json.loads(res.stdout.strip().splitlines()[-1])
        if (obj.get('ok') or obj.get('auth_ok') or obj.get('ds_ok')
                or obj.get('profile') != 'authenticated'):
            raise AssertionError(f'incorrect DS auto-auth JSON bad: {obj}')
        checks += 1
        # --require-dnskey-signers-any uses an ANY policy; KSK B signs DNSKEY.
        tag_b = ds_lines[0].split()[3]
        tag_a = ds_lines[1].split()[3]
        res = run_verify(profile_signed, os.path.join(td, 'v-prof-any-ok'),
                         '--profile', 'complete', '--require-dnskey-signers-any',
                         f'8:{tag_a},8:{tag_b}', '--at-time', '20261220000000', '--json')
        if res.returncode != 0 or 'PASS' not in res.stdout:
            raise AssertionError(f'ANY DNSKEY signer check should pass\n{res.stdout}')
        obj = json.loads(res.stdout.strip().splitlines()[-1])
        if not obj.get('dnskey_signers_ok') or not obj.get('dnskey_signers_any_ok'):
            raise AssertionError(f'ANY signer JSON bad: {obj}')
        checks += 1
        res = run_verify(profile_signed, os.path.join(td, 'v-prof-any-bad'),
                         '--profile', 'complete', '--require-dnskey-signers-any',
                         f'8:{tag_a}', '--at-time', '20261220000000')
        expect_fail(res, ['COVERAGE FAIL', 'MISSING any required DNSKEY signer'],
                    'ANY DNSKEY signer check failure')
        checks += 1

        # Complete DS-file authentication and all supported DS digest types.
        z19_ds = os.path.join(VECTORS, 'vector.test.alg19.ds')
        res = run_verify(z19, os.path.join(td, 'v-dsfile'), '--ds-file', z19_ds,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '05')
        if res.returncode != 0 or 'AUTH PASS' not in res.stdout:
            raise AssertionError(f'DS file authentication failed\n{res.stdout}')
        checks += 1
        ksk_line = next(line for line in open(z19)
                        if len(line.split('\t')) >= 5 and line.split('\t')[3] == 'DNSKEY'
                        and line.split('\t')[4].startswith('257 3 19 '))
        kf = ksk_line.rstrip('\n').split('\t')[4].split()
        ksk_key = base64.b64decode(''.join(kf[3:]))
        ksk_rdata = struct.pack('>HBB', int(kf[0]), int(kf[1]), int(kf[2])) + ksk_key
        ds_fields = next(line.split() for line in open(z19_ds)
                         if len(line.split()) >= 7 and line.split()[4] == '19')
        ds_tag = ds_fields[3]
        owner_wire = b'\x06vector\x04test\x00'
        for dtype, fn in ((1, hashlib.sha1), (4, hashlib.sha384)):
            digest = fn(owner_wire + ksk_rdata).hexdigest().upper()
            path = os.path.join(td, f'z19-ds-{dtype}.ds')
            open(path, 'w').write(f'vector.test.\tIN\tDS\t{ds_tag} 19 {dtype} {digest}\n')
            res = run_verify(z19, os.path.join(td, f'v-dsfile-{dtype}'), '--ds-file', path,
                             '--at-time', '20261220000000', '--require-algorithms', '19',
                             '--mtl-draft', '05')
            if res.returncode != 0 or 'AUTH PASS' not in res.stdout:
                raise AssertionError(f'DS file type {dtype} failed\n{res.stdout}')
            checks += 1
        unsupported = os.path.join(td, 'z19-ds-unsupported.ds')
        open(unsupported, 'w').write(
            f'vector.test.\tIN\tDS\t{ds_tag} 19 3 {"AB" * 20}\n')
        res = run_verify(z19, os.path.join(td, 'v-dsfile-unsupported'),
                         '--ds-file', unsupported, '--at-time', '20261220000000',
                         '--require-algorithms', '19', '--mtl-draft', '05')
        expect_fail(res, ['DS FAIL', 'AUTH FAIL',
                          'expected DS file did not match any served zone key'],
                    'unsupported DS digest type')
        checks += 1
        wrong_tag = os.path.join(td, 'z19-ds-wrong-tag.ds')
        valid_ds_line = open(z19_ds).read().strip()
        parts = valid_ds_line.split()
        parts[3] = str((int(parts[3]) + 1) & 0xffff)
        open(wrong_tag, 'w').write(' '.join(parts) + '\n')
        res = run_verify(z19, os.path.join(td, 'v-dsfile-wrong-tag'),
                         '--ds-file', wrong_tag, '--at-time', '20261220000000',
                         '--require-algorithms', '19', '--mtl-draft', '05')
        expect_fail(res, ['DS FAIL', 'AUTH FAIL'], 'DS file wrong key tag')
        checks += 1
        multi = os.path.join(td, 'z19-ds-multi.ds')
        open(multi, 'w').write(valid_ds_line + '\n' + ' '.join(parts) + '\n')
        res = run_verify(z19, os.path.join(td, 'v-dsfile-multi'), '--ds-file', multi,
                         '--at-time', '20261220000000', '--require-algorithms', '19',
                         '--mtl-draft', '05')
        if res.returncode != 0 or 'AUTH PASS' not in res.stdout:
            raise AssertionError(f'DS file valid plus non-matching DS failed\n{res.stdout}')
        checks += 1
        res = run_verify(z19, os.path.join(td, 'v-dsfile-profile'), '--ds-file', z19_ds,
                         '--profile', 'complete', '--at-time', '20261220000000',
                         '--mtl-draft', '05')
        if res.returncode != 2 or 'incompatible' not in res.stderr:
            raise AssertionError(f'--ds-file with complete profile not rejected\n{res.stderr}')
        checks += 1

        # profile separation: omitted RRSIG fails coverage/complete, not crypto.
        omit_signed = os.path.join(td, 'omit-profile.signed')
        p = subprocess.run([sys.executable, SIGNER, profile_zone, '--algorithm', '8',
                            '--ksk', ksk_b, '--zsk', ksk_b, '--fault', 'omit-www-a',
                            '--out', omit_signed, '--inception', '20261215000000',
                            '--expiration', '20270114000000', '--work-dir',
                            os.path.join(td, 'profile-omit-sign'), '--quiet'],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError(f'profile omit signing failed\n{p.stdout}\n{p.stderr}')
        res = run_verify(omit_signed, os.path.join(td, 'v-prof-omit-crypto'),
                         '--profile', 'crypto', '--at-time', '20261220000000')
        if res.returncode != 0 or 'CRYPTO PASS' not in res.stdout:
            raise AssertionError(f'crypto profile should pass omitted RRSIG\n{res.stdout}')
        res = run_verify(omit_signed, os.path.join(td, 'v-prof-omit-complete'),
                         '--at-time', '20261220000000')
        expect_fail(res, ['COVERAGE FAIL', 'MISSING required alg8 RRSIG for A www.profile.test.'],
                    'complete profile omitted RRSIG')
        checks += 1

        # complete requires denial-of-existence, crypto does not.
        no_denial = os.path.join(td, 'no-denial.zone')
        kept = []
        for line in open(z8):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 4 and parts[3] == 'NSEC':
                continue
            if len(parts) >= 5 and parts[3] == 'RRSIG' and parts[4].split()[0] == 'NSEC':
                continue
            kept.append(line)
        open(no_denial, 'w').writelines(kept)
        res = run_verify(no_denial, os.path.join(td, 'v-no-denial-crypto'),
                         '--profile', 'crypto', '--at-time', '20261220000000')
        if res.returncode != 0 or 'CRYPTO PASS' not in res.stdout:
            raise AssertionError(f'crypto profile should pass missing denial\n{res.stdout}')
        res = run_verify(no_denial, os.path.join(td, 'v-no-denial-complete'),
                         '--at-time', '20261220000000')
        expect_fail(res, ['DENIAL NOT_CHECKED'], 'complete profile missing denial')
        checks += 1

        # RFC 9824 compact-denial fixtures: NSEC and NSEC3 pass; tampering fails.
        compact_dir = os.path.join(REPO, 'fixtures', 'compact-denial')
        for mode in ('nsec', 'nsec3'):
            cpath = os.path.join(compact_dir, 'compact-' + mode + '.signed')
            cds = os.path.join(compact_dir, 'compact-' + mode + '.ds')
            ds_val = next(line.split()[6] for line in open(cds)
                          if len(line.split()) >= 7 and line.split()[4] == '15')
            res = run_verify(cpath, os.path.join(td, 'v-compact-' + mode), ds_val,
                             '--at-time', '20261220000000', '--require-algorithms', '15',
                             '--compact-denial', 'nothere.compact.test.', '--json')
            if res.returncode != 0 or 'DENIAL PASS' not in res.stdout:
                raise AssertionError(f'compact {mode} fixture should pass\n{res.stdout}')
            if 'PASS' not in res.stdout or 'DENIAL FAIL' in res.stdout:
                raise AssertionError(f'compact {mode} fixture result bad\n{res.stdout}')
            checks += 1
        bad_compact = os.path.join(td, 'compact-bad.zone')
        lines = []
        for line in open(os.path.join(compact_dir, 'compact-nsec.signed')):
            if 'NXNAME' in line:
                line = line.replace('NXNAME', 'A')
            lines.append(line)
        open(bad_compact, 'w').writelines(lines)
        res = run_verify(bad_compact, os.path.join(td, 'v-compact-bad'),
                         '--at-time', '20261220000000', '--require-algorithms', '15',
                         '--compact-denial', 'nothere.compact.test.')
        expect_fail(res, ['DENIAL FAIL'], 'compact NSEC tamper')
        checks += 1
        res = run_verify(os.path.join(compact_dir, 'compact-nsec.signed'),
                         os.path.join(td, 'v-compact-wrong-qname'),
                         '--at-time', '20261220000000', '--require-algorithms', '15',
                         '--compact-denial', 'other.compact.test.')
        expect_fail(res, ['DENIAL FAIL'], 'compact NSEC wrong QNAME')
        checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
