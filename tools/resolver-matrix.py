#!/usr/bin/env python3
"""Query the public algorithm 18/19 test zones through several resolvers.

Read-only. Writes JSON and a Markdown table for the resolver behaviour matrix.
"""
import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

RESOLVERS = [
    ('auth', '148.113.58.240', 53, 'Kenzie authoritative'),
    ('patched-unbound', '100.104.97.15', 5357, 'Kenzie patched Unbound (harden)'),
    ('cloudflare', '1.1.1.1', 53, 'Cloudflare 1.1.1.1'),
    ('google', '8.8.8.8', 53, 'Google 8.8.8.8'),
    ('quad9', '9.9.9.9', 53, 'Quad9 9.9.9.9'),
]


def run_dig(dig_bin, server, port, name, rtype, use_tcp=True):
    cmd = [dig_bin, f'@{server}', '-p', str(port), name, rtype,
           '+dnssec', '+time=3', '+tries=1']
    if use_tcp:
        cmd.append('+tcp')
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    status = None
    ad = False
    rrsig_algs = []
    ede = []
    for line in out.splitlines():
        if '->>HEADER<<-' in line and 'status:' in line:
            status = line.split('status:')[1].split(',')[0].strip()
        if line.startswith(';; flags:'):
            flags = line.split('flags:')[1].strip().split(';')[0].split()
            ad = 'ad' in flags
        m = re.search(r'\bRRSIG\s+A\s+(\d+)\s', line)
        if m:
            alg = int(m.group(1))
            if alg not in rrsig_algs:
                rrsig_algs.append(alg)
        if 'EDE:' in line:
            ede.append(line.split('EDE:', 1)[1].strip())
    return {
        'status': status,
        'ad': ad,
        'rrsig_algs': sorted(rrsig_algs),
        'ede': ede,
        'raw_head': '\n'.join(out.splitlines()[:20]),
    }


def label_result(res):
    if res['status'] is None:
        return 'no-response'
    parts = [res['status']]
    if res['ad']:
        parts.append('ad')
    if res['rrsig_algs']:
        parts.append('sig:' + '+'.join(str(x) for x in res['rrsig_algs']))
    if res['ede']:
        parts.append('EDE:' + '|'.join(e.split()[0] for e in res['ede']))
    return ' '.join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--zones', default=os.path.join(REPO, 'fixtures', 'public-matrix-config.json'))
    ap.add_argument('--dig', default='dig')
    ap.add_argument('--out-json', required=True)
    ap.add_argument('--out-md', required=True)
    ap.add_argument('--resolvers', default='all',
                    help='comma-separated resolver names or all')
    ap.add_argument('--resolvers-file', default=None,
                    help='JSON list of [name, server, port, description]')
    args = ap.parse_args()
    zones = json.load(open(args.zones))
    all_resolvers = RESOLVERS
    if args.resolvers_file:
        all_resolvers = [tuple(r) for r in json.load(open(args.resolvers_file))]
    wanted = None if args.resolvers == 'all' else set(args.resolvers.split(','))
    resolvers = [r for r in all_resolvers if wanted is None or r[0] in wanted]
    rows = []
    started = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    for z in zones:
        zone = z['zone']
        label = z.get('query', 'www')
        if label == 'apex':
            q = zone
        elif label == 'www':
            q = 'www.' + zone
        else:
            q = label + '.' + zone
        qname = q + '.'
        row = {'zone': zone, 'category': z.get('category'),
               'algorithms': z.get('algorithms'), 'query': qname,
               'expected_ub': z.get('expected_ub'), 'results': {}}
        def query_one(r):
            name, server, port, desc = r
            res = run_dig(args.dig, server, port, qname, 'A')
            for _ in range(2):
                if res['status'] is not None:
                    break
                res = run_dig(args.dig, server, port, qname, 'A')
            return name, res
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(resolvers)) as ex:
            for name, res in ex.map(query_one, resolvers):
                row['results'][name] = res
        rows.append(row)
    doc = {'started_utc': started, 'resolvers': [
        {'name': n, 'server': s, 'port': p, 'description': d}
        for n, s, p, d in resolvers], 'rows': rows}
    with open(args.out_json, 'w') as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write('\n')
    lines = []
    lines.append('# Public algorithm 18/19 resolver behaviour matrix')
    lines.append('')
    lines.append(f'Captured {started}. Read-only dig queries (`+dnssec +tcp`).')
    lines.append('')
    header = '| Zone | Query | Alg | Expected ub | ' + ' | '.join(
        f'{n}' for n, _, _, _ in resolvers) + ' |'
    lines.append(header)
    lines.append('|' + '---|' * (4 + len(resolvers)))
    for r in rows:
        cells = [r['zone'], r['query'].rstrip('.'), '+'.join(str(x) for x in r['algorithms']),
                 r['expected_ub'] or '']
        for n, _, _, _ in resolvers:
            cells.append(label_result(r['results'][n]))
        lines.append('| ' + ' | '.join(cells) + ' |')
    lines.append('')
    lines.append('Resolver list:')
    for n, s, p, d in resolvers:
        lines.append(f'- {n}: @{s}' + (f' -p {p}' if p != 53 else '') + f' ({d})')
    with open(args.out_md, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    print(args.out_md)


if __name__ == '__main__':
    main()
