#!/usr/bin/env python3
"""Run isolated R710 algorithm-19 ZSK/KSK rollover lab trial."""
import argparse
import base64
import datetime
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
SIGNER = os.path.join(REPO, 'valkyrie', 'alg19-independent', 'sign-mtl19.py')
sys.path.insert(0, HERE)
import validate_stages as vs  # noqa: E402

mod = vs.mod


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def gen_ml(seed_hex, path):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed_hex}', '-out', path])
    os.chmod(path, 0o600)


def gen_ec(path):
    run(['openssl', 'genpkey', '-algorithm', 'EC',
         '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path])
    os.chmod(path, 0o600)


def ds_line(apex, ksk_path):
    k = mod.SignerKey(ksk_path, 257, 19)
    digest = hashlib.sha256(mod.wire_name(apex) + k.rdata).hexdigest().upper()
    return f'{k.tag} 19 2 {digest}', k.tag


def wrong_ds(line):
    parts = line.split()
    parts[3] = hashlib.sha256(b'wrong-ds' + bytes.fromhex(parts[3])).hexdigest().upper()
    return ' '.join(parts)


def wait_query(port, name, rtype, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        st, ad, out = vs.dig('dig', port, name, rtype)
        if st not in (None, 'ERR'):
            return st, ad, out
        time.sleep(0.1)
    return None, False, ''


def parent_zone(serial, ds_lines):
    out = [
        '$ORIGIN polkadot.',
        '$TTL 5',
        f'@ IN SOA ns1.polkadot. hostmaster.polkadot. {serial} 5 5 5 5',
        '@ IN NS ns1.polkadot.',
        'ns1 IN A 127.0.0.1',
        'rollover19 IN NS ns1.rollover19.polkadot.',
        'ns1.rollover19.polkadot. IN A 192.0.2.1',
    ]
    for line in ds_lines:
        out.append(f'rollover19 IN DS {line}')
    return '\n'.join(out) + '\n'


CHILD_ZONE = """$ORIGIN rollover19.polkadot.
$TTL 5
@ IN SOA ns1.rollover19.polkadot. hostmaster.rollover19.polkadot. 2026121501 5 5 5 5
@ IN NS ns1.rollover19.polkadot.
ns1 IN A 192.0.2.1
www IN A 192.0.2.80
"""


def sign_child(args, stage, name, work, out_dir, base, exp):
    unsigned = os.path.join(work, name + '-child.unsigned')
    with open(unsigned, 'w') as f:
        f.write(CHILD_ZONE)
    signed = os.path.join(out_dir, name + '.child.zone')
    ds_out = os.path.join(out_dir, name + '.child.ds')
    cmd = [sys.executable, SIGNER, unsigned, '--inception', base,
           '--expiration', exp, '--work-dir', work, '--deterministic',
           '--seed-hex', 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
           '--out', signed, '--ds-out', ds_out, '--quiet',
           '--alg-key', f'19:{stage["ksk"]}:{stage["zsk"]}']
    for kpath, sign in stage.get('extra_ksks', []):
        cmd += ['--extra-ksk', f'19:{kpath}' + (':sign' if sign else '')]
    for zpath in stage.get('extra_zsks', []):
        cmd += ['--extra-zsk', f'19:{zpath}']
    run(cmd)
    return signed, ds_out


def sign_parent(args, name, work, out_dir, serial, ds_lines, base, exp):
    unsigned = os.path.join(work, name + '-parent.unsigned')
    with open(unsigned, 'w') as f:
        f.write(parent_zone(serial, ds_lines))
    signed = os.path.join(out_dir, name + '.parent.zone')
    ds_out = os.path.join(out_dir, name + '.parent.ds')
    run([sys.executable, SIGNER, unsigned, '--algorithm', '13',
         '--ksk', args.parent_ksk, '--zsk', args.parent_zsk,
         '--inception', base, '--expiration', exp, '--work-dir', work,
         '--out', signed, '--ds-out', ds_out, '--quiet'])
    return signed


def parse_rrsig_a_tags(out):
    tags = []
    for line in vs.rdata_lines(out):
        m = re.search(r'RRSIG\s+A\s+19\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+', line)
        if m:
            tags.append(int(m.group(1)))
    return sorted(tags)


def stop_proc(p):
    if p is None:
        return
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)


def start_nsd(args, work, active, port, log_path):
    conf = os.path.join(work, 'nsd.conf')
    with open(conf, 'w') as f:
        f.write(f'''server:
    ip-address: 127.0.0.1@{port}
    username: ""
    zonesdir: "{active}"
    database: ""
    zonelistfile: "{work}/nsd-zone.list"
    xfrdfile: "{work}/nsd-xfrd.state"
    xfrdir: "{work}/nsd-xfrd"
    pidfile: "{work}/nsd.pid"
    logfile: "{log_path}"
    verbosity: 1
    hide-version: yes
zone:
    name: "polkadot"
    zonefile: "{active}/parent.zone"
zone:
    name: "rollover19.polkadot"
    zonefile: "{active}/child.zone"
''')
    p = subprocess.Popen([args.nsd, '-d', '-c', conf],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_query(port, 'polkadot.', 'SOA', timeout=5)
    return p


def write_unbound_conf(path, work_sub, port, nsd_port, anchor, ttl=5):
    os.makedirs(work_sub, exist_ok=True)
    with open(path, 'w') as f:
        f.write(f'''server:
    interface: 127.0.0.1
    port: {port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{work_sub}"
    pidfile: "{work_sub}/unbound.pid"
    logfile: ""
    verbosity: 2
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
    val-bogus-ttl: {ttl}
    access-control: 127.0.0.1/32 allow
    trust-anchor: "{anchor}"
forward-zone:
    name: "polkadot."
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
forward-zone:
    name: "rollover19.polkadot."
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
''')


def start_unbound(args, conf, port, log_path):
    log = open(log_path, 'w')
    p = subprocess.Popen([args.unbound, '-d', '-c', conf],
                         stdout=log, stderr=subprocess.STDOUT)
    wait_query(port, 'rollover19.polkadot.', 'A', timeout=5)
    return p, log


def check_stage(args, evidence_dir, name, stage, active, anchor, work, cached_ub_port, fresh_port):
    # active parent/child files are already installed
    nsd = start_nsd(args, work, active, args.nsd_port, os.path.join(work, 'nsd.log'))
    try:
        time.sleep(args.ttl + 2)
        use_cached = stage.get('use_cached', True)
        queries = {}
        def collect(port):
            out = {}
            for qname, qtype in (('www', 'www.rollover19.polkadot.'), ('dnskey', 'rollover19.polkadot.'), ('ds', 'rollover19.polkadot.')):
                rtype = 'A' if qname == 'www' else ('DNSKEY' if qname == 'dnskey' else 'DS')
                st, ad, raw = vs.dig('dig', port, qtype, rtype)
                out[qname] = {'status': st, 'ad': ad, 'raw': raw}
            return out
        if use_cached:
            queries['cached'] = collect(cached_ub_port)
        # fresh validator per stage
        fresh_sub = os.path.join(work, 'fresh', name)
        os.makedirs(fresh_sub, exist_ok=True)
        fresh_conf = os.path.join(fresh_sub, 'unbound.conf')
        write_unbound_conf(fresh_conf, fresh_sub, fresh_port, args.nsd_port, anchor, args.ttl)
        fresh_log = os.path.join(evidence_dir, 'stages', name, 'fresh-unbound.log')
        os.makedirs(os.path.dirname(fresh_log), exist_ok=True)
        ub, log = start_unbound(args, fresh_conf, fresh_port, fresh_log)
        try:
            queries['fresh'] = collect(fresh_port)
        finally:
            stop_proc(ub)
            log.close()
        primary = queries['cached'] if use_cached else queries['fresh']
        got_key_tags = vs.parse_dnskeys(primary['dnskey']['raw'])
        got_sig_tags = vs.parse_dnskey_rrsig_tags(primary['dnskey']['raw'])
        got_ds_tags = vs.parse_ds_tags(primary['ds']['raw'])
        got_a_tags = parse_rrsig_a_tags(primary['www']['raw'])
        expect = stage['expect']
        def status_ok(q):
            w = q['www']
            if expect == 'secure':
                return w['status'] == 'NOERROR' and w['ad'] and q['dnskey']['status'] == 'NOERROR' and q['dnskey']['ad']
            if expect == 'insecure':
                return w['status'] == 'NOERROR' and not w['ad']
            return w['status'] == 'SERVFAIL' and not w['ad']
        ok = status_ok(queries['fresh'])
        if use_cached:
            ok = ok and status_ok(queries['cached'])
        if expect != 'bogus':
            if stage.get('expected_child_tags') is not None:
                ok = ok and got_key_tags == sorted(stage['expected_child_tags'])
            if stage.get('expected_sig_tags') is not None:
                ok = ok and got_sig_tags == sorted(stage['expected_sig_tags'])
            if stage.get('expected_ds_tags') is not None:
                ok = ok and got_ds_tags == sorted(stage['expected_ds_tags'])
            if stage.get('expected_a_tags') is not None:
                ok = ok and got_a_tags == sorted(stage['expected_a_tags'])
        qdir = os.path.join(evidence_dir, 'queries')
        os.makedirs(qdir, exist_ok=True)
        with open(os.path.join(qdir, name + '.txt'), 'w') as f:
            for label in sorted(queries):
                for q in sorted(queries[label]):
                    x = queries[label][q]
                    f.write(f'=== {label} {q} status={x["status"]} ad={x["ad"]} ===\n')
                    f.write(x['raw'].rstrip() + '\n')
        return {
            'name': name, 'description': stage.get('description', ''),
            'expect': expect, 'ok': ok,
            'used_cached': use_cached,
            'got': {'child_key_tags': got_key_tags,
                    'dnskey_rrsig_tags': got_sig_tags,
                    'ds_tags': got_ds_tags,
                    'a_rrsig_tags': got_a_tags,
                    'www_status': primary['www']['status'],
                    'www_ad': primary['www']['ad'],
                    'cached_www_status': queries.get('cached', {}).get('www', {}).get('status'),
                    'cached_www_ad': queries.get('cached', {}).get('www', {}).get('ad'),
                    'fresh_www_status': queries['fresh']['www']['status'],
                    'fresh_www_ad': queries['fresh']['www']['ad']},
            'expected': {'child_key_tags': stage.get('expected_child_tags'),
                         'dnskey_rrsig_tags': stage.get('expected_sig_tags'),
                         'ds_tags': stage.get('expected_ds_tags'),
                         'a_rrsig_tags': stage.get('expected_a_tags')},
        }
    finally:
        stop_proc(nsd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--evidence-dir', required=True)
    ap.add_argument('--nsd-port', type=int, default=15620)
    ap.add_argument('--unbound-port', type=int, default=15621)
    ap.add_argument('--fresh-port', type=int, default=15622)
    ap.add_argument('--ttl', type=int, default=5)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'stages'), exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'queries'), exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'logs'), exist_ok=True)

    # Keys: test-only deterministic ML-DSA-44 seeds; parent EC keys.
    keys = {}
    for counter, (name, start) in enumerate([('k1', 0x00), ('k2', 0x20), ('z1', 0x40), ('z2', 0x60)]):
        p = os.path.join(args.work_dir, f'{name}.pem')
        gen_ml(bytes(range(start, start + 0x20)).hex(), p)
        keys[name] = p
    args.parent_ksk = os.path.join(args.work_dir, 'parent-ksk.pem')
    args.parent_zsk = os.path.join(args.work_dir, 'parent-zsk.pem')
    gen_ec(args.parent_ksk)
    gen_ec(args.parent_zsk)

    apex = 'rollover19.polkadot.'
    ds1, tag1 = ds_line(apex, keys['k1'])
    ds2, tag2 = ds_line(apex, keys['k2'])
    ds2_wrong = wrong_ds(ds2)
    parent_anchor_key = mod.SignerKey(args.parent_ksk, 257, 13)
    anchor = ('polkadot. IN DNSKEY 257 3 13 ' +
              base64.b64encode(parent_anchor_key.pub).decode())
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    base = (now - datetime.timedelta(seconds=120)).strftime('%Y%m%d%H%M%S')
    exp = (now + datetime.timedelta(hours=2)).strftime('%Y%m%d%H%M%S')
    k1, k2, z1, z2 = (keys[n] for n in ('k1', 'k2', 'z1', 'z2'))
    stages = [
        dict(name='z0-baseline', ksk=k1, zsk=z1, ds=[ds1],
             expected_child_tags=[tag1, vs.mod.SignerKey(z1, 256, 19).tag],
             expected_sig_tags=[tag1], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z1, 256, 19).tag],
             expect='secure', description='baseline K1/Z1, DS1'),
        dict(name='z1-prepublish-z2', ksk=k1, zsk=z1, extra_zsks=[z2], ds=[ds1],
             expected_child_tags=[tag1, vs.mod.SignerKey(z1, 256, 19).tag, vs.mod.SignerKey(z2, 256, 19).tag],
             expected_sig_tags=[tag1], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z1, 256, 19).tag],
             expect='secure', description='Z2 published; Z1 still signs'),
        dict(name='z2-activate-z2', ksk=k1, zsk=z2, extra_zsks=[z1], ds=[ds1],
             expected_child_tags=[tag1, vs.mod.SignerKey(z1, 256, 19).tag, vs.mod.SignerKey(z2, 256, 19).tag],
             expected_sig_tags=[tag1], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='Z2 signs; Z1 still published'),
        dict(name='z2-rollback-z1', ksk=k1, zsk=z1, extra_zsks=[z2], ds=[ds1],
             expected_child_tags=[tag1, vs.mod.SignerKey(z1, 256, 19).tag, vs.mod.SignerKey(z2, 256, 19).tag],
             expected_sig_tags=[tag1], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z1, 256, 19).tag],
             expect='secure', description='rollback to Z1 signing'),
        dict(name='z3-retire-z1', ksk=k1, zsk=z2, ds=[ds1],
             expected_child_tags=[tag1, vs.mod.SignerKey(z2, 256, 19).tag],
             expected_sig_tags=[tag1], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='Z1 removed; Z2 only'),
        dict(name='k1-prepublish-k2', ksk=k1, zsk=z2, extra_ksks=[(k2, False)], ds=[ds1],
             expected_child_tags=sorted([tag1, tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag1], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='K2 published; K1 signs DNSKEY'),
        dict(name='k2-double-ds', ksk=k1, zsk=z2, extra_ksks=[(k2, False)], ds=[ds1, ds2],
             expected_child_tags=sorted([tag1, tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag1], expected_ds_tags=sorted([tag1, tag2]),
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='DS1 and DS2 published; K1 signs DNSKEY'),
        dict(name='k3-activate-k2', ksk=k1, zsk=z2, extra_ksks=[(k2, True)], ds=[ds1, ds2],
             expected_child_tags=sorted([tag1, tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=sorted([tag1, tag2]), expected_ds_tags=sorted([tag1, tag2]),
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='K1 and K2 sign DNSKEY; double DS'),
        dict(name='k4-remove-ds1', ksk=k1, zsk=z2, extra_ksks=[(k2, True)], ds=[ds2],
             expected_child_tags=sorted([tag1, tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=sorted([tag1, tag2]), expected_ds_tags=[tag2],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='DS1 removed; DS2 only; both KSK sign'),
        dict(name='k5-retire-k1', ksk=k2, zsk=z2, ds=[ds2],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[tag2],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='K1 removed; K2 signs DNSKEY; DS2'),
        dict(name='n1-no-ds', use_cached=False, ksk=k2, zsk=z2, ds=[],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='insecure', description='negative: no DS at parent'),
        dict(name='n2-restore-ds2', use_cached=False, ksk=k2, zsk=z2, ds=[ds2],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[tag2],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='restore DS2; ad returns'),
        dict(name='n3-wrong-ds2', use_cached=False, ksk=k2, zsk=z2, ds=[ds2_wrong],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[tag2],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='bogus', description='negative: wrong DS2 digest'),
        dict(name='n4-restore-ds2', use_cached=False, ksk=k2, zsk=z2, ds=[ds2],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[tag2],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='restore DS2 after wrong digest'),
        dict(name='n5-old-ds-with-k2', use_cached=False, ksk=k2, zsk=z2, ds=[ds1],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[tag1],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='bogus', description='negative: old DS1 with K2 only'),
        dict(name='n6-final-ds2-k2', use_cached=False, ksk=k2, zsk=z2, ds=[ds2],
             expected_child_tags=sorted([tag2, vs.mod.SignerKey(z2, 256, 19).tag]),
             expected_sig_tags=[tag2], expected_ds_tags=[tag2],
             expected_a_tags=[vs.mod.SignerKey(z2, 256, 19).tag],
             expect='secure', description='final: K2/Z2 with DS2'),
    ]
    active = os.path.join(args.work_dir, 'active')
    os.makedirs(active, exist_ok=True)
    active_parent = os.path.join(active, 'parent.zone')
    active_child = os.path.join(active, 'child.zone')
    cached_sub = os.path.join(args.work_dir, 'cached-unbound')
    cached_conf = os.path.join(cached_sub, 'unbound.conf')
    write_unbound_conf(cached_conf, cached_sub, args.unbound_port, args.nsd_port, anchor, args.ttl)
    cached_log_path = os.path.join(args.evidence_dir, 'logs', 'cached-unbound.log')
    cached_log = open(cached_log_path, 'w')
    cached_ub = subprocess.Popen([args.unbound, '-d', '-c', cached_conf],
                                 stdout=cached_log, stderr=subprocess.STDOUT)
    results = []
    failures = 0
    manifest = {
        'description': 'Lab-first algorithm 19 ZSK/KSK rollover trial',
        'parent_zone': 'polkadot.',
        'child_zone': 'rollover19.polkadot.',
        'ttl': args.ttl,
        'inception': base,
        'expiration': exp,
        'trust_anchor': anchor,
        'keys': {'k1': k1, 'k2': k2, 'z1': z1, 'z2': z2},
        'ds': {'k1': ds1, 'k2': ds2, 'k2_wrong': ds2_wrong},
        'stages': [],
    }
    try:
        wait_query(args.unbound_port, 'rollover19.polkadot.', 'A', timeout=5)
        for idx, stage in enumerate(stages):
            name = stage['name']
            stage_dir = os.path.join(args.evidence_dir, 'stages', name)
            os.makedirs(stage_dir, exist_ok=True)
            child_signed, child_ds = sign_child(args, stage, name, args.work_dir, stage_dir, base, exp)
            parent_signed = sign_parent(args, name, args.work_dir, stage_dir,
                                        2026121501 + idx, stage['ds'], base, exp)
            shutil.copyfile(parent_signed, active_parent)
            shutil.copyfile(child_signed, active_child)
            res = check_stage(args, args.evidence_dir, name, stage, active, anchor,
                              args.work_dir, args.unbound_port, args.fresh_port + idx)
            res['parent_ds'] = stage['ds']
            res['stage_dir'] = os.path.relpath(stage_dir, REPO)
            results.append(res)
            manifest['stages'].append(res)
            if not res['ok']:
                failures += 1
            print(('PASS' if res['ok'] else 'FAIL') + ' ' + name +
                  ' expect=' + stage['expect'] +
                  ' www=' + str(res['got']['www_status']) + '/ad=' + str(res['got']['www_ad']) +
                  ' fresh=' + str(res['got']['fresh_www_status']) + '/ad=' + str(res['got']['fresh_www_ad']) +
                  ' tags=' + str(res['got']['child_key_tags']) +
                  ' sig=' + str(res['got']['dnskey_rrsig_tags']) +
                  ' ds=' + str(res['got']['ds_tags']) +
                  ' a=' + str(res['got']['a_rrsig_tags']))
            sys.stdout.flush()
            time.sleep(0.1)
    finally:
        stop_proc(cached_ub)
        cached_log.close()
    out = {
        'stages': len(results), 'failures': failures, 'results': results,
        'manifest': manifest,
    }
    with open(os.path.join(args.evidence_dir, 'report.json'), 'w') as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write('\n')
    print(f"{len(results)} stages, {failures} failed")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
