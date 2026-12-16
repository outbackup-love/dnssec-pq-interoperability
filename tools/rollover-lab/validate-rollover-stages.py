#!/usr/bin/env python3
"""Validate local staged algorithm-19 rollover fixtures with NSD/Unbound."""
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
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
SIGNER = os.path.join(REPO, 'Mint')
STAGES_DIR = os.path.join(REPO, 'fixtures', 'rollover-lab', 'stages')


def load_signer():
    spec = importlib.util.spec_from_loader('mtl19_signer', importlib.machinery.SourceFileLoader('mtl19_signer', SIGNER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load_signer()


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


def parse_dnskey_tags(out):
    tags = []
    for line in out.splitlines():
        if line.startswith(';'):
            continue
        line = line.split(';', 1)[0]
        p = line.split()
        if len(p) >= 8 and p[3] == 'DNSKEY':
            try:
                flags, proto, alg = int(p[4]), int(p[5]), int(p[6])
            except ValueError:
                continue
            key = base64.b64decode(''.join(p[7:]))
            rdata = struct.pack('>HBB', flags, proto, alg) + key
            tags.append(mod.key_tag(rdata))
    return sorted(tags)


def parse_rrsig_dnskey_tags(out):
    tags = []
    for line in out.splitlines():
        if line.startswith(';'):
            continue
        m = re.search(r'RRSIG\s+DNSKEY\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+', line)
        if m:
            tags.append(int(m.group(2)))
    return sorted(tags)


def parse_ds_tags(out):
    tags = []
    for line in out.splitlines():
        if line.startswith(';'):
            continue
        m = re.search(r'\bDS\s+(\d+)\s+19\s+2\s+', line)
        if m:
            tags.append(int(m.group(1)))
    return sorted(tags)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stages', default=STAGES_DIR)
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--dig', default='dig')
    ap.add_argument('--work-dir')
    ap.add_argument('--report', default=os.path.join(REPO, 'fixtures', 'rollover-lab', 'validation-report.json'))
    args = ap.parse_args()
    manifest = json.load(open(os.path.join(args.stages, 'manifest.json')))
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
        temp_obj = None
        root_td = args.work_dir
    else:
        temp_obj = tempfile.TemporaryDirectory(prefix='mtl19-rollover-validate-')
        root_td = temp_obj.name
    results = []
    failures = 0
    try:
        for idx, (name, stage) in enumerate(sorted(manifest['stages'].items())):
            td = os.path.join(root_td, name)
            os.makedirs(td, exist_ok=True)
            nsd_port = 15510 + idx * 2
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
                www_status, www_ad, www_out = dig(args.dig, ub_port, 'www.rollover19.polkadot.', 'A')
                dk_status, dk_ad, dk_out = dig(args.dig, ub_port, 'rollover19.polkadot.', 'DNSKEY')
                ds_status, ds_ad, ds_out = dig(args.dig, ub_port, 'rollover19.polkadot.', 'DS')
                got_key_tags = parse_dnskey_tags(dk_out)
                got_sig_tags = parse_rrsig_dnskey_tags(dk_out)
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
                    'expected': {'child_key_tags': sorted(stage['child_key_tags']),
                                 'dnskey_rrsig_tags': sorted(stage['dnskey_rrsig_tags']),
                                 'ds_tags': sorted(stage['ds_tags'])},
                    'got': {'child_key_tags': got_key_tags,
                            'dnskey_rrsig_tags': got_sig_tags,
                            'ds_tags': got_ds_tags},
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
    finally:
        if temp_obj is not None:
            temp_obj.cleanup()
    out = {'stages': len(results), 'failures': failures, 'results': results}
    with open(args.report, 'w') as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write('\n')
    for r in results:
        print(f"{'PASS' if r['ok'] else 'FAIL'} {r['stage']}: {r['checks']}")
    print(f"{len(results)} stages, {failures} failed")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
