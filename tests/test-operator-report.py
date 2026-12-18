#!/usr/bin/env python3
"""Offline checks for Operator-Report v0.1 using the committed algorithm-19 vector.

A fake `dig` serves DS, NS, SOA, DNSKEY, A and RRSIG answers from the fixture
through PATH. The report runs Assay and ZonedUp against the signed zone file.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
REPORT = os.path.join(REPO, 'Operator-Report')
VECTORS = os.path.join(REPO, 'fixtures', 'vectors')
SIGNED = os.path.join(VECTORS, 'vector.test.alg19.signed')
DS_FILE = os.path.join(VECTORS, 'vector.test.alg19.ds')


def fail(msg):
    raise AssertionError(msg)


def install_fake_dig(td):
    bin_dir = os.path.join(td, 'bin')
    os.makedirs(bin_dir, exist_ok=True)
    script = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
server = None
rest = []
i = 0
while i < len(args):
    a = args[i]
    if a.startswith('@'):
        server = a[1:].lower()
    elif a == '-p':
        i += 1
    elif a.startswith('+'):
        pass
    else:
        rest.append(a)
    i += 1
if len(rest) < 2:
    sys.exit(1)
name = rest[-2].lower().rstrip('.') + '.'
rtype = rest[-1].upper()
key = name + '|' + rtype
d = json.load(open(os.environ['FAKE_DIG_MAP']))
entry = d.get(key, {'status': 'NOERROR', 'flags': [], 'answers': []})
status = entry.get('status', 'NOERROR')
flags = entry.get('flags', [])
print(';; ->>HEADER<<- opcode: QUERY, status: %s, id: 1' % status)
print(';; flags: %s; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 1' %
      (' '.join(flags), len(entry.get('answers', []))))
print()
print(';; QUESTION SECTION:')
print(';%s IN %s' % (name, rtype))
print()
if entry.get('answers'):
    print(';; ANSWER SECTION:')
    for line in entry['answers']:
        print(line)
    print()
'''
    path = os.path.join(bin_dir, 'dig')
    open(path, 'w').write(script)
    os.chmod(path, 0o755)
    return bin_dir


def build_map(signed_path, ds_path):
    recs = {}
    for raw in open(signed_path):
        line = raw.rstrip('\n')
        if not line.strip():
            continue
        p = line.split()
        owner = p[0].lower()
        rtype = p[3].upper()
        if rtype == 'RRSIG':
            rtype = 'RRSIG:' + p[4].upper()
        recs.setdefault((owner, rtype), []).append(line)
    ds_line = open(ds_path).read().strip()
    dparts = ds_line.split()
    if not dparts[1].isdigit():
        ds_line = ' '.join(dparts[:1] + ['300'] + dparts[1:])
    m = {}
    for (owner, rtype), lines in recs.items():
        if rtype.startswith('RRSIG:'):
            covered = rtype.split(':', 1)[1]
            # RRSIG answers accompany the covered RRset, not a separate query.
            m.setdefault(owner + '|' + covered, {'status': 'NOERROR',
                        'flags': ['qr', 'aa', 'rd', 'ra', 'ad'], 'answers': []})
            m[owner + '|' + covered]['answers'].extend(lines)
        else:
            m[owner + '|' + rtype] = {'status': 'NOERROR',
                    'flags': ['qr', 'aa', 'rd', 'ra', 'ad'], 'answers': lines}
    # The fixture's NS/SOA/DNSKEY/A are at vector.test. and www.vector.test.
    m['vector.test.|DS'] = {'status': 'NOERROR',
                            'flags': ['qr', 'rd', 'ra', 'ad'],
                            'answers': [ds_line]}
    return m


def run_report(bin_dir, map_path, work_dir, *extra):
    env = dict(os.environ)
    env['PATH'] = bin_dir + os.pathsep + env.get('PATH', '')
    env['FAKE_DIG_MAP'] = map_path
    out_json = os.path.join(work_dir, 'report.json')
    out_md = os.path.join(work_dir, 'report.md')
    cmd = [sys.executable, REPORT, 'vector.test',
           '--work-dir', os.path.join(work_dir, 'work'),
           '--out-json', out_json, '--out-md', out_md,
           '--at-time', '20261220000000'] + list(extra)
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return p, out_json, out_md


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='operator-report-', dir=args.work_dir) as td:
        bin_dir = install_fake_dig(td)
        good_map = build_map(SIGNED, DS_FILE)
        map_path = os.path.join(td, 'good.json')
        open(map_path, 'w').write(json.dumps(good_map))
        work = os.path.join(td, 'good')
        os.makedirs(work)
        p, jpath, mpath = run_report(bin_dir, map_path, work, '--zone-file', SIGNED)
        if p.returncode != 0:
            fail('good report failed:\n%s\n%s' % (p.stdout, p.stderr))
        doc = json.load(open(jpath))
        if not doc['summary']['ok'] or doc['summary']['issues']:
            fail('good report issues: %s' % doc['summary'])
        if not doc['parent']['ds_records'] or not doc['parent']['ds_records'][0]['matches_served_key']:
            fail('DS did not match served key: %s' % doc['parent'])
        keys = doc['dnskeys']['records']
        if not any(k['role'] == 'KSK' and k['matched_by_ds'] for k in keys):
            fail('KSK not marked DS-matched: %s' % keys)
        if not doc['dnssec']['assay'].get('ok'):
            fail('Assay not ok: %s' % doc['dnssec'])
        if not doc['signatures'].get('checked') or doc['signatures']['expired_count'] != 0:
            fail('signature inventory bad: %s' % doc['signatures'])
        if doc['signatures']['earliest_expiration_utc'] != '2027-01-14T00:00:00Z':
            fail('unexpected earliest expiry: %s' % doc['signatures'])
        if not doc['nameservers']['consistent'] or not doc['nameservers']['serial_consistent']:
            fail('nameserver/serial consistency bad: %s' % doc['nameservers'])
        if doc['zonemd'].get('status') != 'not_present':
            fail('fixture ZONEMD status should be not_present: %s' % doc['zonemd'])
        if not doc['resolvers']['consistent']:
            fail('resolver classes unexpected: %s' % doc['resolvers'])
        if not any('Chain-ganger' in x for x in doc['summary']['not_checked']):
            fail('missing chain not_checked note: %s' % doc['summary'])
        inv = doc.get('inventory', {})
        if not inv.get('checked') or not inv.get('ok') or inv.get('record_count', 0) < 6:
            fail('zone-file inventory bad: %s' % inv)
        if any(r['served_count'] != r['nameserver_count'] or r['status'] != 'ok'
               for r in inv.get('records', [])):
            fail('zone-file inventory records bad: %s' % inv.get('records'))
        md = open(mpath).read()
        if ('Parent DS and DNSKEY correspondence' not in md or 'Signature expiry' not in md
                or 'Record inventory' not in md):
            fail('markdown missing sections')
        checks += 6

        # A deliberately wrong DS digest must fail.
        bad_map = json.loads(json.dumps(good_map))
        bad_line = bad_map['vector.test.|DS']['answers'][0]
        parts = bad_line.split()
        parts[-1] = parts[-1][:-1] + ('0' if parts[-1][-1] != '0' else '1')
        bad_map['vector.test.|DS']['answers'][0] = ' '.join(parts)
        bad_path = os.path.join(td, 'bad.json')
        open(bad_path, 'w').write(json.dumps(bad_map))
        work2 = os.path.join(td, 'bad')
        os.makedirs(work2)
        p2, j2, _ = run_report(bin_dir, bad_path, work2, '--zone-file', SIGNED)
        if p2.returncode != 1:
            fail('bad DS report should exit 1, got %s\n%s' % (p2.returncode, p2.stdout))
        d2 = json.load(open(j2))
        if d2['parent']['ds_records'][0]['matches_served_key']:
            fail('bad DS was marked matched')
        if not any('does not match any served zone key' in x for x in d2['summary']['issues']):
            fail('bad DS issue missing: %s' % d2['summary']['issues'])
        checks += 2

        # Live-only mode with no zone file still reports DS/DNSKEY/NS/SOA/resolvers and a live expiry.
        work3 = os.path.join(td, 'live')
        os.makedirs(work3)
        p3, j3, _ = run_report(bin_dir, map_path, work3)
        if p3.returncode != 0:
            fail('live-only report failed:\n%s\n%s' % (p3.stdout, p3.stderr))
        d3 = json.load(open(j3))
        if not d3['signatures'].get('checked') or d3['signatures'].get('source') != 'live-query (www.vector.test.)':
            fail('live-only signature fallback bad: %s' % d3['signatures'])
        if not any('offline cryptographic validity' in x for x in d3['summary']['not_checked']):
            fail('live-only not_checked missing: %s' % d3['summary'])
        checks += 2

        # Inventory JSON: a missing expected SSHFP record must fail with 0/N served.
        inv = {'domain': 'vector.test', 'records': [
            {'name': 'kenzie.vector.test', 'type': 'SSHFP', 'content': '4 2 AABB'}]}
        inv_path = os.path.join(td, 'inventory.json')
        open(inv_path, 'w').write(json.dumps(inv))
        work4 = os.path.join(td, 'inv-missing')
        os.makedirs(work4)
        p4, j4, _ = run_report(bin_dir, map_path, work4, '--inventory', inv_path)
        if p4.returncode != 1:
            fail('missing inventory record should exit 1, got %s\n%s' % (p4.returncode, p4.stdout))
        d4 = json.load(open(j4))
        if not d4['inventory']['checked'] or d4['inventory']['ok']:
            fail('inventory should be checked and failed: %s' % d4['inventory'])
        rec = d4['inventory']['records'][0]
        if rec['served_count'] != 0 or rec['nameserver_count'] != 1 or rec['status'] != 'missing':
            fail('missing inventory served count wrong: %s' % rec)
        if not any('inventory:' in x and 'missing from' in x for x in d4['summary']['issues']):
            fail('inventory issue missing: %s' % d4['summary']['issues'])
        checks += 4

        # Explicit --sshfp-owner with no record must fail.
        work5 = os.path.join(td, 'owner-missing')
        os.makedirs(work5)
        p5, j5, _ = run_report(bin_dir, map_path, work5,
                               '--sshfp-owner', 'kenzie.vector.test')
        if p5.returncode != 1:
            fail('missing explicit owner should exit 1, got %s\n%s' % (p5.returncode, p5.stdout))
        d5 = json.load(open(j5))
        if not any('not served by any nameserver' in x for x in d5['summary']['issues']):
            fail('missing explicit owner issue absent: %s' % d5['summary']['issues'])
        req = d5['service_auth']['requests'][0]
        if req['status'] != 'missing' or req['records_found'] != 0:
            fail('missing explicit owner request bad: %s' % req)
        checks += 3

        # Explicit owner served by two delegated nameservers reports 2/2.
        live_map = json.loads(json.dumps(good_map))
        live_map['vector.test.|NS']['answers'] = [
            'vector.test.\t300\tIN\tNS\tns1.vector.test.',
            'vector.test.\t300\tIN\tNS\tns2.vector.test.']
        live_map['kenzie.vector.test.|SSHFP'] = {
            'status': 'NOERROR',
            'flags': ['qr', 'aa', 'rd', 'ra', 'ad'],
            'answers': ['kenzie.vector.test.\t300\tIN\tSSHFP\t4 2 ' + 'AB' * 32]}
        smimea_owner = (hashlib.sha256(b'showme').digest()[:28].hex()
                        + '._smimecert.vector.test.')
        live_map[smimea_owner + '|SMIMEA'] = {
            'status': 'NOERROR',
            'flags': ['qr', 'aa', 'rd', 'ra', 'ad'],
            'answers': [smimea_owner + '\t300\tIN\tSMIMEA\t3 1 1 ' + 'CD' * 32]}
        two_path = os.path.join(td, 'two-ns.json')
        open(two_path, 'w').write(json.dumps(live_map))
        work6 = os.path.join(td, 'owner-two-ns')
        os.makedirs(work6)
        p6, j6, _ = run_report(bin_dir, two_path, work6,
                               '--sshfp-owner', 'kenzie.vector.test',
                               '--smimea-email', 'showme@vector.test',
                               '--resolver', 'cloudflare=[2606:4700:4700::1111]')
        if p6.returncode != 0:
            fail('served explicit owner failed:\n%s\n%s' % (p6.stdout, p6.stderr))
        d6 = json.load(open(j6))
        reqs = {r['type']: r for r in d6['service_auth']['requests']}
        req = reqs['SSHFP']
        if req['status'] != 'ok' or req['records_found'] != 1 or req['nameserver_count'] != 2:
            fail('two-NS request bad: %s' % req)
        entry = d6['service_auth']['sshfp'][0]
        if (entry['served_count'] != 2 or entry['nameserver_count'] != 2
                or sorted(entry['served_by']) != ['ns1.vector.test', 'ns2.vector.test']
                or entry['missing_from']):
            fail('two-NS served_by wrong: %s' % entry)
        sreq = reqs['SMIMEA']
        if sreq['owner'] != smimea_owner or sreq['status'] != 'ok' or sreq['records_found'] != 1:
            fail('SMIMEA email request bad: %s' % sreq)
        sentry = d6['service_auth']['smimea'][0]
        if (sentry['type'] != 'SMIMEA' or sentry['served_count'] != 2
                or sentry['nameserver_count'] != 2 or not sentry['dnssec_verified']):
            fail('SMIMEA service auth bad: %s' % sentry)
        if d6['inputs']['resolvers'][0]['server'] != '2606:4700:4700::1111':
            fail('IPv6 resolver parse bad: %s' % d6['inputs']['resolvers'])
        checks += 8

        # Explicit SMIMEA owner missing must fail.
        work7 = os.path.join(td, 'smimea-missing')
        os.makedirs(work7)
        p7, j7, _ = run_report(bin_dir, map_path, work7,
                               '--smimea-email', 'absent@vector.test')
        if p7.returncode != 1:
            fail('missing SMIMEA email should exit 1, got %s\n%s' % (p7.returncode, p7.stdout))
        d7 = json.load(open(j7))
        if not any('requested SMIMEA owner' in x and 'not served by any nameserver' in x
                   for x in d7['summary']['issues']):
            fail('missing SMIMEA issue absent: %s' % d7['summary']['issues'])
        checks += 2

    print(f'PASS {checks} checks')


if __name__ == '__main__':
    try:
        main()
    except AssertionError as exc:
        print('FAIL:', exc)
        sys.exit(1)
