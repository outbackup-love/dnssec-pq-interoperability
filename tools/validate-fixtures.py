#!/usr/bin/env python3
"""Validate generated algorithm 7-23 failure fixtures with NSD and patched Unbound."""
import argparse
import json
import os
import shlex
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
    ap.add_argument('--fixtures', default=os.path.join(REPO, 'fixtures', 'algorithms'))
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--dig', default='dig')
    ap.add_argument('--nsd-port', type=int, default=15456)
    ap.add_argument('--unbound-port', type=int, default=15457)
    ap.add_argument('--work-dir')
    ap.add_argument('--report')
    args = ap.parse_args()
    manifest = json.load(open(os.path.join(args.fixtures, 'manifest.json')))
    scenarios = []
    for alg_key, group in sorted(manifest['scenarios'].items()):
        for name, s in sorted(group.items()):
            s = dict(s)
            s['alg_key'] = alg_key
            s['scenario'] = name
            s['zone_path'] = os.path.abspath(os.path.join(args.fixtures, s['zone']))
            s['ds_path'] = os.path.abspath(os.path.join(args.fixtures, s['ds']))
            scenarios.append(s)
    if args.work_dir:
        os.makedirs(args.work_dir, exist_ok=True)
        temp_obj = None
        td = args.work_dir
    else:
        temp_obj = tempfile.TemporaryDirectory(prefix='mtl19-suite-run-')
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
                zone_name = s['apex'].rstrip('.')
                f.write(f'''zone:
    name: "{zone_name}"
    zonefile: "{s['zone_path']}"
''')
        ub_conf = os.path.join(td, 'unbound.conf')
        with open(ub_conf, 'w') as f:
            f.write(f'''server:
    interface: 127.0.0.1
    port: {args.unbound_port}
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
''')
            for s in scenarios:
                ds = open(s['ds_path']).read().strip()
                if ds:
                    f.write(f'    trust-anchor: "{ds}"\n')
            for s in scenarios:
                f.write(f'''forward-zone:
    name: "{s['apex']}"
    forward-addr: 127.0.0.1@{args.nsd_port}
    forward-tcp-upstream: yes
''')
        nsd_log = open(os.path.join(td, 'nsd.stdout'), 'w')
        ub_log = open(os.path.join(td, 'unbound.stdout'), 'w')
        nsd = subprocess.Popen([args.nsd, '-d', '-c', nsd_conf],
                               stdout=nsd_log, stderr=subprocess.STDOUT)
        ub = None
        results = []
        failures = 0
        try:
            time.sleep(1)
            ub = subprocess.Popen([args.unbound, '-d', '-c', ub_conf],
                                  stdout=ub_log, stderr=subprocess.STDOUT)
            time.sleep(2)
            for s in scenarios:
                apex = s['apex']
                exp = s['expect']
                report = {'alg': s['alg_key'], 'scenario': s['scenario'], 'apex': apex,
                          'checks': {}}
                www = dig(args.dig, args.unbound_port, 'www.' + apex, 'A')
                check_www_ok = ((www['status'] == 'NOERROR' and www['ad']) if exp['www'] == 'secure'
                                else (www['status'] == 'SERVFAIL' and not www['ad']))
                report['checks']['www'] = {'expect': exp['www'], 'got': www, 'ok': check_www_ok}
                failures += 0 if check_www_ok else 1
                if 'apex-a' in exp:
                    apex_a = dig(args.dig, args.unbound_port, apex, 'A')
                    check_a_ok = ((apex_a['status'] == 'NOERROR' and apex_a['ad']) if exp['apex-a'] == 'secure'
                                  else (apex_a['status'] == 'SERVFAIL' and not apex_a['ad']))
                    report['checks']['apex-a'] = {'expect': exp['apex-a'], 'got': apex_a, 'ok': check_a_ok}
                    failures += 0 if check_a_ok else 1
                if 'nxdomain' in exp:
                    nx = dig(args.dig, args.unbound_port, 'nope.' + apex, 'A')
                    check_nx_ok = nx['status'] == 'NXDOMAIN' and nx['ad']
                    if s['scenario'] == 'nsec3':
                        check_nx_ok = check_nx_ok and ('NSEC3' in nx['raw'])
                    else:
                        check_nx_ok = check_nx_ok and ('NSEC ' in nx['raw'] or '\tNSEC\t' in nx['raw'])
                    report['checks']['nxdomain'] = {'expect': exp['nxdomain'], 'got': nx, 'ok': check_nx_ok}
                    failures += 0 if check_nx_ok else 1
                if 'wildcard_query' in exp:
                    wq = dig(args.dig, args.unbound_port, exp['wildcard_name'], 'A')
                    check_wq_ok = (wq['status'] == 'NOERROR' and wq['ad'] and
                                   '192.0.2.99' in wq['raw'])
                    report['checks']['wildcard'] = {'expect': exp['wildcard_query'], 'got': wq, 'ok': check_wq_ok}
                    failures += 0 if check_wq_ok else 1
                results.append(report)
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
    out = {'fixtures': args.fixtures, 'checks': len(results), 'failures': failures,
           'results': results}
    if args.report:
        with open(args.report, 'w') as f:
            json.dump(out, f, indent=2, sort_keys=True)
            f.write('\n')
    for r in results:
        ok = all(c['ok'] for c in r['checks'].values())
        marks = ', '.join(f"{k}={c['ok']}" for k, c in r['checks'].items())
        print(f"{'PASS' if ok else 'FAIL'} {r['alg']} {r['scenario']}: {marks}")
    print(f"{len(results)} scenarios, {failures} failed checks")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
