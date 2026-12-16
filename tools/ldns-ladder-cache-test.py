#!/usr/bin/env python3
"""Reproduce the Verisign mtl-mode-ldns ladder-cache ordering behaviour.

Requires a patched mtl-mode-ldns ldns-verify-zone and the base signed zone
fixtures/vectors/vector.test.alg19.signed. Generates four zone variants and records
exit codes and output.
"""
import argparse
import base64
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_BASE = os.path.join(REPO, 'fixtures', 'vectors', 'vector.test.alg19.signed')


def read_zone(path):
    return open(path).read().splitlines()


def rrsig_fields(line):
    p = line.split('\t')
    if len(p) >= 4 and p[3] == 'RRSIG':
        return p, p[4].split()
    # tolerate space-separated zone presentation
    p = line.split()
    if len(p) >= 5 and p[3] == 'RRSIG':
        return p, p[4:]
    return p, None


def mutate_last_sig_byte(line):
    p, fields = rrsig_fields(line)
    if fields is None:
        return line
    b = bytearray(base64.b64decode(fields[-1]))
    b[-1] ^= 1
    fields[-1] = base64.b64encode(bytes(b)).decode('ascii')
    if '\t' in line:
        return '\t'.join(p[:4] + [' '.join(fields)])
    return ' '.join(p[:4] + fields)


def build_zones(base_path, out_dir):
    lines = read_zone(base_path)
    apex = None
    tags_by_owner_cov = []
    tags_dnskey = set()
    tags_other = set()
    owners = set()
    for line in lines:
        p, fields = rrsig_fields(line)
        if fields is not None and len(fields) >= 8 and int(fields[1]) == 19:
            tag = int(fields[6])
            covered, owner = fields[0], p[0].lower()
            tags_by_owner_cov.append((owner, covered, tag))
            if covered == 'DNSKEY':
                tags_dnskey.add(tag)
            else:
                tags_other.add(tag)
                owners.add(owner)
        elif fields is None and len(p) >= 4 and p[3] != 'RRSIG':
            owners.add(p[0].lower())
    # apex is the DNSKEY owner
    for line in lines:
        p = line.split()
        if len(p) > 7 and p[3] == 'DNSKEY':
            apex = p[0].lower()
            break
    if not apex:
        raise RuntimeError('no DNSKEY owner in base zone')
    www = 'www.' + apex if 'www.' + apex in owners else None
    if not tags_dnskey or not tags_other:
        raise RuntimeError('expected both KSK and ZSK algorithm-19 RRSIGs')
    zsk = sorted(tags_other)[0]

    def write_variant(name, predicate):
        out = []
        mutated = 0
        for line in lines:
            p, fields = rrsig_fields(line)
            if fields is not None and len(fields) >= 8 and int(fields[1]) == 19:
                if predicate(p[0].lower(), fields[0], int(fields[6])):
                    line = mutate_last_sig_byte(line)
                    mutated += 1
            out.append(line)
        path = os.path.join(out_dir, name)
        open(path, 'w').write('\n'.join(out) + '\n')
        if mutated == 0:
            raise RuntimeError(f'no RRSIG mutated for {name}')
        return path, mutated

    paths = {}
    paths['01-valid.zone'] = (os.path.join(out_dir, '01-valid.zone'), 0)
    open(paths['01-valid.zone'][0], 'w').write('\n'.join(lines) + '\n')
    paths['02-corrupt-before-valid.zone'] = write_variant(
        '02-corrupt-before-valid.zone',
        lambda owner, covered, tag: tag == zsk and owner == apex and covered == 'A')
    paths['03-corrupt-after-valid.zone'] = write_variant(
        '03-corrupt-after-valid.zone',
        lambda owner, covered, tag: tag == zsk and covered == 'A' and (www is None or owner == www))
    paths['04-empty-cache.zone'] = write_variant(
        '04-empty-cache.zone',
        lambda owner, covered, tag: tag == zsk)
    return paths, {'apex': apex, 'www': www, 'ksk_tags': sorted(tags_dnskey),
                   'zsk_tags': sorted(tags_other), 'target_zsk': zsk}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ldns-verify-zone', required=True)
    ap.add_argument('--base-zone', default=DEFAULT_BASE)
    ap.add_argument('--out-dir', default=os.path.join(REPO, 'work', 'ldns-ladder-cache', 'zones'))
    ap.add_argument('--json-out', default=os.path.join(REPO, 'work', 'ldns-ladder-cache', 'result.json'))
    ap.add_argument('--env-ld-path', default='')
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    paths, meta = build_zones(args.base_zone, args.out_dir)
    env = dict(os.environ)
    if args.env_ld_path:
        env['LD_LIBRARY_PATH'] = args.env_ld_path
    results = []
    for name in sorted(paths):
        path, mutated = paths[name]
        p = subprocess.run([args.ldns_verify_zone, path],
                           capture_output=True, text=True, env=env)
        out = p.stdout + p.stderr
        verified = ('Zone is verified and complete' in out)
        errors = [line.strip() for line in out.splitlines() if line.strip()]
        results.append({
            'test': name,
            'mutated_rrsigs': mutated,
            'exit_code': p.returncode,
            'reports_verified': verified,
            'output_lines': errors,
        })
        print(f"{name}: exit={p.returncode} verified={verified} mutated={mutated}")
        for line in errors[-3:]:
            print('  ' + line)
    doc = {'base_zone': os.path.abspath(args.base_zone),
           'ldns_verify_zone': os.path.abspath(args.ldns_verify_zone),
           'meta': meta, 'tests': results}
    with open(args.json_out, 'w') as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
