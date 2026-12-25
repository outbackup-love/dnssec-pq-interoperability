#!/usr/bin/env python3
"""Offline checks for Operator-Report using the committed algorithm-19 vector.

A fake `dig` serves DS, NS, SOA, DNSKEY, A and RRSIG answers from the fixture
through PATH. The report runs Assay and ZonedUp against the signed zone file,
checks exact DS/DNSKEY identity, resolver expectations and service-auth checks.
"""
import argparse
import base64
import hashlib
import json
import os
import struct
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
entry = dict(d.get(key, {'status': 'NOERROR', 'flags': [], 'answers': []}))
if '+ignore' in args and 'udp' in entry:
    entry.update(entry['udp'])
elif '+tcp' in args and 'tcp' in entry:
    entry.update(entry['tcp'])
status = entry.get('status', 'NOERROR')
flags = list(entry.get('flags', []))
if entry.get('tc') and 'tc' not in flags:
    flags.append('tc')
print(';; ->>HEADER<<- opcode: QUERY, status: %s, id: 1' % status)
print(';; flags: %s; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 1' %
      (' '.join(flags), len(entry.get('answers', []))))
print()
print(';; QUESTION SECTION:')
print(';%s IN %s' % (name, rtype))
print()
for ede in entry.get('ede', []):
    print(';; EDE: %s' % ede)
if entry.get('answers'):
    print(';; ANSWER SECTION:')
    for line in entry['answers']:
        print(line)
    print()
size = entry.get('size')
if size:
    print(';; MSG SIZE  rcvd: %d' % size)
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


def dnskey_tag(rdata):
    ac = 0
    for i, b in enumerate(rdata):
        ac += b << 8 if (i % 2) == 0 else b
    return (ac + (ac >> 16)) & 0xFFFF


def decoy_same_tag_dnskey(line):
    parts = line.split()
    owner = parts[0]
    flags, proto, alg = int(parts[4]), int(parts[5]), int(parts[6])
    real = base64.b64decode(''.join(parts[7:]))
    prefix = struct.pack('>HBB', flags, proto, alg)
    target = dnskey_tag(prefix + real)
    raw = bytearray((i * 37 + 11) & 0xFF for i in range(1312))
    for x in range(65536):
        raw[-2:] = struct.pack('>H', x)
        if dnskey_tag(prefix + bytes(raw)) == target:
            break
    else:
        raise AssertionError('could not construct same-tag decoy DNSKEY')
    return (f'{owner}\t300\tIN\tDNSKEY {flags} {proto} {alg} '
            f'{base64.b64encode(bytes(raw)).decode("ascii")}')


def run_report(bin_dir, map_path, work_dir, *extra):
    env = dict(os.environ)
    env['PATH'] = bin_dir + os.pathsep + env.get('PATH', '')
    env['FAKE_DIG_MAP'] = map_path
    out_json = os.path.join(work_dir, 'report.json')
    out_md = os.path.join(work_dir, 'report.md')
    cmd = [sys.executable, REPORT, 'vector.test',
           '--work-dir', os.path.join(work_dir, 'work'),
           '--out-json', out_json, '--out-md', out_md,
           '--mtl-draft', '05', '--at-time', '20261220000000'] + list(extra)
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

        # EDE parsing (named code, pending draft text) and transport probe.
        probe_map = json.loads(json.dumps(good_map))
        probe_map['www.vector.test.|A']['udp'] = {
            'flags': ['qr', 'tc', 'rd', 'ra'], 'answers': [], 'size': 50}
        probe_map['www.vector.test.|A']['tcp'] = {'size': 5378}
        probe_map['www.vector.test.|A']['ede'] = ['15 (Blocked)', 'Signatures Omitted']
        probe_path = os.path.join(td, 'probe.json')
        open(probe_path, 'w').write(json.dumps(probe_map))
        workp = os.path.join(td, 'probe')
        os.makedirs(workp)
        pp, jp, mp = run_report(bin_dir, probe_path, workp)
        if pp.returncode != 0:
            fail('probe report failed:\n%s\n%s' % (pp.stdout, pp.stderr))
        dp = json.load(open(jp))
        r0 = next(iter(dp['resolvers']['results'].values()))
        t = r0.get('transport')
        if (not t or not t.get('udp_tc') or t.get('udp_size') != 50
                or t.get('tcp_size') != 5378 or not t.get('stream_required')):
            fail('transport probe bad: %s' % t)
        edes = r0.get('ede_detail') or []
        if not edes or edes[0].get('code') != 15 or edes[0].get('name') != 'Blocked':
            fail('EDE numeric parse bad: %s' % edes)
        if not any(e.get('code') is None and e.get('name') == 'Signatures Omitted'
                   for e in edes):
            fail('pending EDE text parse bad: %s' % edes)
        mdp = open(mp).read()
        if '## Transport' not in mdp or '| 50 B |' not in mdp:
            fail('transport markdown missing')
        checks += 4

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
            {'name': 'host.vector.test', 'type': 'SSHFP', 'content': '4 2 AABB'}]}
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
                               '--sshfp-owner', 'host.vector.test')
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
        live_map['host.vector.test.|SSHFP'] = {
            'status': 'NOERROR',
            'flags': ['qr', 'aa', 'rd', 'ra', 'ad'],
            'answers': ['host.vector.test.\t300\tIN\tSSHFP\t4 2 ' + 'AB' * 32]}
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
                               '--sshfp-owner', 'host.vector.test',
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

        # Exact key identity: a same-tag decoy DNSKEY must not inherit the
        # real key's DS match.
        dnskey_lines = good_map['vector.test.|DNSKEY']['answers']
        real_ksk_line = next(line for line in dnskey_lines
                             if line.split()[4] == '257')
        kp = real_ksk_line.split()
        real_key = base64.b64decode(''.join(kp[7:]))
        real_rdata = struct.pack('>HBB', int(kp[4]), int(kp[5]), int(kp[6])) + real_key
        real_tag = dnskey_tag(real_rdata)
        real_key_id = hashlib.sha256(real_rdata).hexdigest()
        decoy_line = decoy_same_tag_dnskey(real_ksk_line)
        if dnskey_tag(struct.pack('>HBB', int(kp[4]), int(kp[5]), int(kp[6])) +
                      base64.b64decode(''.join(decoy_line.split()[7:]))) != real_tag:
            fail('decoy DNSKEY tag construction failed')
        same_tag_map = json.loads(json.dumps(good_map))
        same_tag_map['vector.test.|DNSKEY']['answers'] = [decoy_line] + dnskey_lines
        same_tag_path = os.path.join(td, 'same-tag.json')
        open(same_tag_path, 'w').write(json.dumps(same_tag_map))
        work8 = os.path.join(td, 'same-tag')
        os.makedirs(work8)
        p8, j8, _ = run_report(bin_dir, same_tag_path, work8)
        if p8.returncode != 0:
            fail('same-tag report failed:\n%s\n%s' % (p8.stdout, p8.stderr))
        d8 = json.load(open(j8))
        same_tag_keys = d8['dnskeys']['records']
        real_dnskey_count = sum(1 for line in dnskey_lines
                                if len(line.split()) >= 4
                                and line.split()[3].upper() == 'DNSKEY')
        if len(same_tag_keys) != real_dnskey_count + 1:
            fail('same-tag key count wrong: %s' % same_tag_keys)
        matched_keys = [k for k in same_tag_keys if k.get('matched_by_ds')]
        if len(matched_keys) != 1 or matched_keys[0].get('key_id') != real_key_id:
            fail('same-tag decoy marked matched: %s' % matched_keys)
        if not any(d.get('matched_key_ids') == [real_key_id]
                   for d in d8['parent']['ds_records']):
            fail('DS matched_key_ids wrong: %s' % d8['parent']['ds_records'])
        checks += 3

        # Explicit resolver expectations: agreement is not success, and an
        # expected failure is reported as a pass.
        work9 = os.path.join(td, 'expect-good')
        os.makedirs(work9)
        p9, j9, _ = run_report(bin_dir, map_path, work9,
                               '--expect-resolver', 'all=NOERROR,ad')
        if p9.returncode != 0:
            fail('resolver expectation pass should exit 0:\n%s\n%s' % (p9.stdout, p9.stderr))
        d9 = json.load(open(j9))
        if (d9['resolvers']['expectation_summary']['checked'] != 3
                or d9['resolvers']['expectation_summary']['passed'] != 3
                or d9['resolvers']['expectation_summary']['failed'] != 0
                or not all(r['assessment'] == 'pass'
                           for r in d9['resolvers']['results'].values())):
            fail('resolver expectation pass summary bad: %s' % d9['resolvers'])
        checks += 2
        work10 = os.path.join(td, 'expect-no-ad-fail')
        os.makedirs(work10)
        p10, j10, _ = run_report(bin_dir, map_path, work10,
                                 '--expect-resolver', 'all=NOERROR,no-ad')
        if p10.returncode != 1:
            fail('resolver expectation mismatch should exit 1, got %s' % p10.returncode)
        d10 = json.load(open(j10))
        if (d10['resolvers']['expectation_summary']['failed'] != 3
                or not any('expectation failed' in x for x in d10['summary']['issues'])):
            fail('resolver expectation failure missing: %s' % d10['summary'])
        checks += 2
        fail_map = json.loads(json.dumps(good_map))
        for key in ('www.vector.test.|A', 'vector.test.|A'):
            fail_map[key] = {'status': 'SERVFAIL', 'flags': ['qr', 'rd'],
                             'answers': []}
        fail_path = os.path.join(td, 'all-servfail.json')
        open(fail_path, 'w').write(json.dumps(fail_map))
        work11 = os.path.join(td, 'expect-fail-expected')
        os.makedirs(work11)
        p11, j11, _ = run_report(bin_dir, fail_path, work11,
                                 '--expect-resolver', 'all=SERVFAIL')
        if p11.returncode != 0:
            fail('expected SERVFAIL should pass:\n%s\n%s' % (p11.stdout, p11.stderr))
        d11 = json.load(open(j11))
        if (not d11['resolvers']['consistent']
                or d11['resolvers']['expectation_summary']['passed'] != 3):
            fail('expected SERVFAIL assessment bad: %s' % d11['resolvers'])
        checks += 2
        work12 = os.path.join(td, 'same-failure-not-success')
        os.makedirs(work12)
        p12, j12, _ = run_report(bin_dir, fail_path, work12,
                                 '--expect-resolver', 'all=NOERROR,ad')
        if p12.returncode != 1:
            fail('consistent failure with NOERROR expectation should exit 1')
        d12 = json.load(open(j12))
        if (not d12['resolvers']['consistent']
                or d12['resolvers']['expectation_summary']['failed'] != 3
                or not any('expectation failed' in x for x in d12['summary']['issues'])):
            fail('consistent failure confusion: %s' % d12['summary'])
        checks += 2

    print(f'PASS {checks} checks')


if __name__ == '__main__':
    try:
        main()
    except AssertionError as exc:
        print('FAIL:', exc)
        sys.exit(1)
