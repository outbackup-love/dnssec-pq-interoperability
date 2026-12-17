#!/usr/bin/env python3
"""Isolated draft 07 server check: stock NSD serves Mint draft 07 and draft 05 zones to patched Unbound.

Runs only on loopback high ports in the supplied work and evidence directories.
The draft 07 zone must validate with AD; the draft 05 zone must fail under the
draft 07 parser. Both servers are stopped before the script returns.
"""
import argparse
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MINT = os.path.join(REPO, 'Mint')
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


def zone_text(apex):
    return f'''$ORIGIN {apex}
$TTL 300
@ IN SOA ns1.{apex} hostmaster.{apex} 2026121701 300 60 86400 300
@ IN NS ns1.{apex}
ns1 IN A 127.0.0.1
www IN A 192.0.2.80
'''


def sign_zone(work, apex, draft, ksk, zsk):
    zone = os.path.join(work, f'{apex}zone')
    signed = os.path.join(work, f'{apex}signed')
    ds = os.path.join(work, f'{apex}ds')
    open(zone, 'w').write(zone_text(apex))
    run([sys.executable, MINT, zone, '--algorithm', '19',
         '--ksk', ksk, '--zsk', zsk, '--mtl-draft', draft,
         '--inception', INCEPTION, '--expiration', EXPIRATION,
         '--deterministic', '--seed-hex', SIGN_SEED,
         '--out', signed, '--ds-out', ds,
         '--work-dir', os.path.join(work, 'mint-' + draft), '--quiet'])
    return zone, signed, ds


def wait_dig(port, name, want_status='NOERROR'):
    last = ''
    for _ in range(40):
        p = subprocess.run(['dig', '@127.0.0.1', '-p', str(port), name, 'SOA',
                            '+time=1', '+tries=1'], capture_output=True, text=True)
        last = p.stdout + p.stderr
        if f'status: {want_status}' in p.stdout:
            return
        time.sleep(0.25)
    raise RuntimeError(f'resolver on {port} did not answer {name}: {last}')


def port_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(('127.0.0.1', port)) == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--evidence-dir', required=True)
    ap.add_argument('--nsd-port', type=int, default=15490)
    ap.add_argument('--unbound-port', type=int, default=15491)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(args.evidence_dir, exist_ok=True)
    w = args.work_dir
    e = args.evidence_dir

    ksk = os.path.join(w, 'draft07-ksk.pem')
    zsk = os.path.join(w, 'draft07-zsk.pem')
    gen_key(ksk, KSK_SEED)
    gen_key(zsk, ZSK_SEED)
    apex07 = 'draft07.suite.sk8scott.love.'
    apex05 = 'draft05.suite.sk8scott.love.'
    z07, signed07, ds07 = sign_zone(w, apex07, '07', ksk, zsk)
    z05, signed05, ds05 = sign_zone(w, apex05, '05', ksk, zsk)

    os.makedirs(os.path.join(w, 'nsd-xfrd'), exist_ok=True)
    nsd_conf = os.path.join(w, 'nsd.conf')
    open(nsd_conf, 'w').write(f'''server:
    ip-address: 127.0.0.1@{args.nsd_port}
    username: ""
    zonesdir: "{w}"
    database: ""
    zonelistfile: "{w}/nsd-zone.list"
    xfrdfile: "{w}/nsd-xfrd.state"
    xfrdir: "{w}/nsd-xfrd"
    pidfile: "{w}/nsd.pid"
    logfile: "{w}/nsd.log"
    verbosity: 1
    hide-version: yes
zone:
    name: "{apex07.rstrip('.')}"
    zonefile: "{signed07}"
zone:
    name: "{apex05.rstrip('.')}"
    zonefile: "{signed05}"
''')
    ds07_line = open(ds07).read().strip()
    ds05_line = open(ds05).read().strip()
    ub_conf = os.path.join(w, 'unbound.conf')
    open(ub_conf, 'w').write(f'''server:
    interface: 127.0.0.1
    port: {args.unbound_port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{w}"
    pidfile: "{w}/unbound.pid"
    logfile: "{w}/unbound.log"
    verbosity: 4
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
    access-control: 127.0.0.1/32 allow
    trust-anchor: "{ds07_line}"
    trust-anchor: "{ds05_line}"
forward-zone:
    name: "{apex07}"
    forward-addr: 127.0.0.1@{args.nsd_port}
    forward-tcp-upstream: yes
forward-zone:
    name: "{apex05}"
    forward-addr: 127.0.0.1@{args.nsd_port}
    forward-tcp-upstream: yes
''')

    nsd_log = open(os.path.join(w, 'nsd.stdout'), 'w')
    ub_log = open(os.path.join(w, 'unbound.stdout'), 'w')
    nsd = None
    ub = None
    try:
        nsd = subprocess.Popen([args.nsd, '-d', '-c', nsd_conf], stdout=nsd_log,
                               stderr=subprocess.STDOUT)
        wait_dig(args.nsd_port, 'www.' + apex07, 'NOERROR')
        ub = subprocess.Popen([args.unbound, '-d', '-c', ub_conf], stdout=ub_log,
                              stderr=subprocess.STDOUT)
        wait_dig(args.unbound_port, 'www.' + apex07, 'NOERROR')

        q07 = subprocess.run(['dig', '@127.0.0.1', '-p', str(args.unbound_port),
                              'www.' + apex07, 'A', '+dnssec', '+tcp', '+time=5',
                              '+tries=1'], capture_output=True, text=True)
        open(os.path.join(e, 'draft07-query.txt'), 'w').write(q07.stdout + q07.stderr)
        if 'status: NOERROR' not in q07.stdout or not any('flags:' in l and ' ad' in l for l in q07.stdout.splitlines()):
            raise AssertionError('draft 07 query did not return NOERROR with ad\n' + q07.stdout)
        if 'RRSIG\tA 19 ' not in q07.stdout and 'RRSIG A 19 ' not in q07.stdout:
            raise AssertionError('draft 07 query missing algorithm 19 RRSIG\n' + q07.stdout)

        q05 = subprocess.run(['dig', '@127.0.0.1', '-p', str(args.unbound_port),
                              'www.' + apex05, 'A', '+dnssec', '+tcp', '+time=5',
                              '+tries=1'], capture_output=True, text=True)
        open(os.path.join(e, 'draft05-under-draft07-query.txt'), 'w').write(q05.stdout + q05.stderr)
        if 'status: SERVFAIL' not in q05.stdout:
            raise AssertionError('draft 05 zone was not rejected by draft 07 validator\n' + q05.stdout)

        qn = subprocess.run(['dig', '@127.0.0.1', '-p', str(args.nsd_port),
                             'www.' + apex07, 'A', '+dnssec', '+tcp', '+time=5',
                             '+tries=1'], capture_output=True, text=True)
        open(os.path.join(e, 'nsd-draft07-query.txt'), 'w').write(qn.stdout + qn.stderr)

        # Give Unbound time to write the log lines.
        time.sleep(0.5)
        log_text = open(os.path.join(w, 'unbound.log')).read()
        open(os.path.join(e, 'unbound.log'), 'w').write(log_text)
        if 'MTL signature (19) - Full Signature Verification SUCCESS!' not in log_text:
            raise AssertionError('draft 07 Unbound log missing full-signature success line\n' + log_text[-4000:])

        nsd_version = subprocess.run([args.nsd, '-v'], capture_output=True, text=True)
        ub_version = subprocess.run([args.unbound, '-V'], capture_output=True, text=True)
        def sha(path):
            h = hashlib.sha256()
            with open(path, 'rb') as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b''):
                    h.update(chunk)
            return h.hexdigest()
        build = f'''captured_utc: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
nsd: {args.nsd}
nsd_sha256: {sha(args.nsd)}
{nsd_version.stdout}{nsd_version.stderr}
unbound: {args.unbound}
unbound_sha256: {sha(args.unbound)}
{ub_version.stdout}{ub_version.stderr}
'''
        open(os.path.join(e, 'build.txt'), 'w').write(build)

        for name, src in (
            ('draft07.suite.sk8scott.love.zone', z07),
            ('draft07.suite.sk8scott.love.signed', signed07),
            ('draft07.suite.sk8scott.love.ds', ds07),
            ('draft05.suite.sk8scott.love.zone', z05),
            ('draft05.suite.sk8scott.love.signed', signed05),
            ('draft05.suite.sk8scott.love.ds', ds05),
            ('nsd.conf', nsd_conf),
            ('unbound.conf', ub_conf),
            ('nsd.log', os.path.join(w, 'nsd.log')),
        ):
            if os.path.exists(src):
                shutil.copyfile(src, os.path.join(e, name))
    finally:
        rollback = []
        for label, proc, port in (('unbound', ub, args.unbound_port),
                                  ('nsd', nsd, args.nsd_port)):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                rollback.append(f'{label} pid={proc.pid} stopped rc={proc.returncode}')
            else:
                rollback.append(f'{label} was not started')
            rollback.append(f'{label} port {port} open after stop: {port_open(port)}')
        nsd_log.close()
        ub_log.close()
        open(os.path.join(e, 'rollback.txt'), 'w').write('\n'.join(rollback) + '\n')
        for label, proc in (('nsd', nsd), ('unbound', ub)):
            if proc is not None and proc.poll() is None:
                proc.kill()

    print('PASS draft 07 server check')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
