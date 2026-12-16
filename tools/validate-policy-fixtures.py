#!/usr/bin/env python3
"""Validate mixed-algorithm policy fixtures with patched NSD and Unbound."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def parse_dig(output):
    status = None
    ad = False
    for line in output.splitlines():
        if '->>HEADER<<-' in line and 'status:' in line:
            status = line.split('status:')[1].split(',')[0].strip()
        if line.startswith(';; flags:'):
            flags = line.split('flags:')[1].strip().split(';')[0].split()
            ad = 'ad' in flags
    return {'status': status, 'ad': ad, 'raw': output}


def dig(dig_bin, port, name, rtype):
    cmd = [dig_bin, '@127.0.0.1', '-p', str(port), name, rtype,
           '+dnssec', '+tcp', '+time=2', '+tries=1']
    p = subprocess.run(cmd, capture_output=True, text=True)
    return parse_dig(p.stdout + p.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--fixtures', default=os.path.join(REPO, 'fixtures', 'policy'))
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--dig', default='dig')
    ap.add_argument('--nsd-port', type=int, default=15466)
    ap.add_argument('--unbound-port-yes', type=int, default=15467)
    ap.add_argument('--unbound-port-no', type=int, default=15468)
    ap.add_argument('--work-dir')
    ap.add_argument('--report')
    args = ap.parse_args()
    manifest = json.load(open(os.path.join(args.fixtures, 'manifest.json')))
    scenarios = []
    for name, s in sorted(manifest['scenarios'].items()):
        s = dict(s)
        s['name'] = name
        s['zone_path'] = os.path.abspath(os.path.join(args.fixtures, s['zone']))
        s['ds_path'] = os.path.abspath(os.path.join(args.fixtures, s['ds']))
        scenarios.append(s)
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
        temp_obj = None
        td = args.work_dir
    else:
        temp_obj = tempfile.TemporaryDirectory(prefix='mtl19-policy-run-')
        td = temp_obj.name
    try:
        nsd_conf = os.path.join(td, 'nsd.conf')
        with open(nsd_conf, 'w') as f:
            f.write(f'''server:
    ip-address: 127.0.0.1@{args.nsd_port}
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
''')
            for s in scenarios:
                f.write(f'''zone:
    name: "{s['apex'].rstrip('.')}"
    zonefile: "{s['zone_path']}"
''')
        ub_confs = {}
        for mode, port in (('yes', args.unbound_port_yes), ('no', args.unbound_port_no)):
            conf = os.path.join(td, f'unbound-{mode}.conf')
            with open(conf, 'w') as f:
                f.write(f'''server:
    interface: 127.0.0.1
    port: {port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{td}"
    pidfile: "{td}/unbound-{mode}.pid"
    logfile: "{td}/unbound-{mode}.log"
    verbosity: 2
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: {mode}
    access-control: 127.0.0.1/32 allow
''')
                for s in scenarios:
                    for line in open(s['ds_path']).read().splitlines():
                        if line.strip():
                            f.write(f'    trust-anchor: "{line.strip()}"\n')
                for s in scenarios:
                    f.write(f'''forward-zone:
    name: "{s['apex']}"
    forward-addr: 127.0.0.1@{args.nsd_port}
    forward-tcp-upstream: yes
''')
            ub_confs[mode] = (conf, port)
        nsd_log = open(os.path.join(td, 'nsd.stdout'), 'w')
        nsd = subprocess.Popen([args.nsd, '-d', '-c', nsd_conf],
                               stdout=nsd_log, stderr=subprocess.STDOUT)
        ub_procs = []
        results = []
        failures = 0
        try:
            time.sleep(1)
            for mode in ('yes', 'no'):
                conf, port = ub_confs[mode]
                log = open(os.path.join(td, f'unbound-{mode}.stdout'), 'w')
                ub_procs.append((subprocess.Popen(
                    [args.unbound, '-d', '-c', conf],
                    stdout=log, stderr=subprocess.STDOUT), log))
            time.sleep(2)
            for s in scenarios:
                report = {'name': s['name'], 'algorithms': s['algorithms'],
                          'faults': s['faults'], 'checks': {}}
                for mode in ('yes', 'no'):
                    port = ub_confs[mode][1]
                    got = dig(args.dig, port, s['query'], 'A')
                    expect = s['expect'][f'harden_{mode}']
                    ok = ((got['status'] == 'NOERROR' and got['ad']) if expect == 'secure'
                          else (got['status'] == 'SERVFAIL' and not got['ad']))
                    report['checks'][f'harden_{mode}'] = {
                        'expect': expect, 'got': got, 'ok': ok}
                    failures += 0 if ok else 1
                results.append(report)
        finally:
            for p, log in ub_procs:
                p.terminate()
            nsd.terminate()
            for p, log in ub_procs:
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                log.close()
            try:
                nsd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                nsd.kill()
            nsd_log.close()
    finally:
        if temp_obj is not None:
            temp_obj.cleanup()
    out = {'fixtures': args.fixtures, 'scenarios': len(results),
           'failures': failures, 'results': results}
    if args.report:
        with open(args.report, 'w') as f:
            json.dump(out, f, indent=2, sort_keys=True)
            f.write('\n')
    for r in results:
        ok = all(c['ok'] for c in r['checks'].values())
        marks = ', '.join(
            f"{k}: expect={c['expect']} got={c['got']['status']}/ad={c['got']['ad']}"
            for k, c in r['checks'].items())
        print(f"{'PASS' if ok else 'FAIL'} {r['name']}: {marks}")
    print(f"{len(results)} policy scenarios, {failures} failed checks")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
