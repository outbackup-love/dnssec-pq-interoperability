#!/usr/bin/env python3
"""Validate staged rollover fixtures with stock NSD and patched Unbound."""
import argparse
import base64
import importlib.machinery
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
SIGNER = os.path.join(REPO, 'Mint')


def load_signer():
    spec = importlib.util.spec_from_loader('mtl19_signer', importlib.machinery.SourceFileLoader('mtl19_signer', SIGNER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()


def rdata_lines(output):
    """Yield logical non-comment DNS RR lines, joining parenthesized wraps."""
    buf = ''
    depth = 0
    for raw in output.splitlines():
        line = raw.split(';', 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if not buf:
            if len(parts) < 4 or parts[2] != 'IN':
                continue
        depth += line.count('(') - line.count(')')
        line = line.replace('(', ' ').replace(')', ' ')
        buf = (buf + ' ' + line).strip()
        if depth <= 0:
            yield buf
            buf = ''
            depth = 0
    if buf:
        yield buf


def parse_dig(output):
    status = None
    ad = False
    for line in output.splitlines():
        if '->>HEADER<<-' in line and 'status:' in line:
            status = line.split('status:')[1].split(',')[0].strip()
        if line.startswith(';; flags:'):
            flags = line.split('flags:')[1].strip().split(';')[0].split()
            ad = 'ad' in flags
    return status, ad


def dig(dig_bin, port, name, rtype):
    p = subprocess.run([dig_bin, '@127.0.0.1', '-p', str(port), name, rtype,
                        '+dnssec', '+tcp', '+time=2', '+tries=1'],
                       capture_output=True, text=True)
    out = p.stdout + p.stderr
    status, ad = parse_dig(out)
    return status, ad, out


def parse_dnskeys(out):
    tags = []
    for line in rdata_lines(out):
        p = line.split()
        if len(p) < 5 or p[3] != 'DNSKEY':
            continue
        try:
            flags, proto, alg = int(p[4]), int(p[5]), int(p[6])
        except (IndexError, ValueError):
            continue
        key = base64.b64decode(''.join(p[7:]))
        rdata = struct.pack('>HBB', flags, proto, alg) + key
        tags.append(mod.key_tag(rdata))
    return sorted(tags)


def parse_dnskey_rrsig_tags(out):
    tags = []
    for line in rdata_lines(out):
        m = re.search(r'RRSIG\s+DNSKEY\s+19\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+', line)
        if m:
            tags.append(int(m.group(1)))
    return sorted(tags)


def parse_ds_tags(out):
    tags = []
    for line in rdata_lines(out):
        p = line.split()
        if len(p) < 7 or p[3] != 'DS':
            continue
        if p[5] == '19' and p[6] == '2':
            tags.append(int(p[4]))
    return sorted(tags)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stages', required=True)
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--report', required=True)
    ap.add_argument('--base-port', type=int, default=15600)
    args = ap.parse_args()
    manifest = json.load(open(os.path.join(args.stages, 'manifest.json')))
    os.makedirs(args.work_dir, exist_ok=True)
    results = []
    failures = 0
    for idx, name in enumerate(sorted(manifest['stages'])):
        stage = manifest['stages'][name]
        td = os.path.join(args.work_dir, name)
        os.makedirs(td, exist_ok=True)
        nsd_port = args.base_port + idx * 2
        ub_port = nsd_port + 1
        child_zone = os.path.abspath(os.path.join(args.stages, stage['child_zone_file']))
        parent_zone = os.path.abspath(os.path.join(args.stages, stage['parent_zone_file']))
        nsd_conf = os.path.join(td, 'nsd.conf')
        with open(nsd_conf, 'w') as f:
            f.write(f'''server:
    ip-address: 127.0.0.1@{nsd_port}
    username: ""
    zonesdir: "{td}"
    database: ""
    zonelistfile: "{td}/nsd-zone.list"
    xfrdfile: "{td}/nsd-xfrd.state"
    xfrdir: "{td}/nsd-xfrd"
    pidfile: "{td}/nsd.pid"
    logfile: "{td}/nsd.log"
    verbosity: 1
    hide-version: yes
zone:
    name: "polkadot"
    zonefile: "{parent_zone}"
zone:
    name: "rollover19.polkadot"
    zonefile: "{child_zone}"
''')
        ub_conf = os.path.join(td, 'unbound.conf')
        with open(ub_conf, 'w') as f:
            f.write(f'''server:
    interface: 127.0.0.1
    port: {ub_port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{td}"
    pidfile: "{td}/unbound.pid"
    logfile: "{td}/unbound.log"
    verbosity: 2
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
    access-control: 127.0.0.1/32 allow
    trust-anchor: "{stage['trust_anchor']}"
forward-zone:
    name: "polkadot."
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
forward-zone:
    name: "rollover19.polkadot."
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
''')
        nsd_log = open(os.path.join(td, 'nsd.stdout'), 'w')
        ub_log = open(os.path.join(td, 'unbound.stdout'), 'w')
        nsd = subprocess.Popen([args.nsd, '-d', '-c', nsd_conf],
                               stdout=nsd_log, stderr=subprocess.STDOUT)
        ub = None
        try:
            time.sleep(1)
            ub = subprocess.Popen([args.unbound, '-d', '-c', ub_conf],
                                  stdout=ub_log, stderr=subprocess.STDOUT)
            time.sleep(1.5)
            www_status, www_ad, www_out = dig('dig', ub_port, 'www.rollover19.polkadot.', 'A')
            dk_status, dk_ad, dk_out = dig('dig', ub_port, 'rollover19.polkadot.', 'DNSKEY')
            ds_status, ds_ad, ds_out = dig('dig', ub_port, 'rollover19.polkadot.', 'DS')
            got_key_tags = parse_dnskeys(dk_out)
            got_sig_tags = parse_dnskey_rrsig_tags(dk_out)
            got_ds_tags = parse_ds_tags(ds_out)
            checks = {
                'www_secure': www_status == 'NOERROR' and www_ad,
                'dnskey_secure': dk_status == 'NOERROR' and dk_ad,
                'child_key_tags': got_key_tags == sorted(stage['child_key_tags']),
                'dnskey_rrsig_tags': got_sig_tags == sorted(stage['dnskey_rrsig_tags']),
                'ds_tags': got_ds_tags == sorted(stage['ds_tags']),
            }
            ok = all(checks.values())
            results.append({
                'stage': name, 'description': stage['description'],
                'ok': ok, 'checks': checks,
                'expected': {
                    'child_key_tags': sorted(stage['child_key_tags']),
                    'dnskey_rrsig_tags': sorted(stage['dnskey_rrsig_tags']),
                    'ds_tags': sorted(stage['ds_tags']),
                },
                'got': {
                    'child_key_tags': got_key_tags,
                    'dnskey_rrsig_tags': got_sig_tags,
                    'ds_tags': got_ds_tags,
                    'www_status': www_status, 'www_ad': www_ad,
                    'dnskey_status': dk_status, 'dnskey_ad': dk_ad,
                    'ds_status': ds_status, 'ds_ad': ds_ad,
                },
                'raw': {'www': www_out, 'dnskey': dk_out, 'ds': ds_out},
            })
            failures += 0 if ok else 1
        finally:
            for p in (ub, nsd):
                if p is not None:
                    p.terminate()
            for p in (ub, nsd):
                if p is not None:
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
            nsd_log.close()
            ub_log.close()
    out = {'stages': len(results), 'failures': failures, 'results': results}
    with open(args.report, 'w') as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write('\n')
    for r in results:
        print(('PASS' if r['ok'] else 'FAIL') + ' ' + r['stage'] + ': ' + str(r['checks']))
    print(f"{len(results)} stages, {failures} failed")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
