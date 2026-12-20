#!/usr/bin/env python3
"""Reproduce cached bogus recovery in patched Unbound and test recovery paths.

Loopback lab only: stock NSD, patched Unbound, algorithm-19 test keys.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, HERE)
import run_lab as lab  # noqa: E402
import validate_stages as vs  # noqa: E402


def write_unbound(path, work_sub, port, nsd_port, anchor, bogus_ttl, control_port=None):
    os.makedirs(work_sub, exist_ok=True)
    extra = ''
    if control_port is not None:
        extra = f'''remote-control:
    control-enable: yes
    control-interface: 127.0.0.1
    control-port: {control_port}
    control-use-cert: no
'''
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
    val-bogus-ttl: {bogus_ttl}
    access-control: 127.0.0.1/32 allow
    trust-anchor: "{anchor}"
{extra}forward-zone:
    name: "polkadot."
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
forward-zone:
    name: "rollover19.polkadot."
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
''')


def wait_ready(port, timeout=5.0):
    end = time.time() + timeout
    last = (None, False, '')
    while time.time() < end:
        last = vs.dig('dig', port, 'polkadot.', 'SOA')
        if last[0] not in (None, 'ERR'):
            return last
        time.sleep(0.1)
    return last


def start_ub(binary, conf, port, log_path):
    log = open(log_path, 'w')
    p = subprocess.Popen([binary, '-d', '-c', conf], stdout=log, stderr=subprocess.STDOUT)
    wait_ready(port, 5.0)
    return p, log


def query(port, name, rtype):
    st, ad, raw = vs.dig('dig', port, name, rtype)
    return {'status': st, 'ad': ad, 'raw': raw}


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--evidence-dir', default=os.path.join(
        REPO, 'evidence', 'alg19-cached-unbound-recovery-20261215'))
    ap.add_argument('--work-dir', default=os.environ.get(
        'ROLLOVER_WORK_DIR', os.path.join(REPO, 'work', 'cached-recovery')))
    ap.add_argument('--ttl', type=int, default=5)
    ap.add_argument('--bogus-ttl', type=int, default=8)
    ap.add_argument('--nsd-port', type=int, default=15640)
    ap.add_argument('--wait-port', type=int, default=15641)
    ap.add_argument('--fresh-port', type=int, default=15642)
    ap.add_argument('--flush-port', type=int, default=15643)
    ap.add_argument('--flush-control-port', type=int, default=15649)
    ap.add_argument('--zone-port', type=int, default=15644)
    ap.add_argument('--zone-control-port', type=int, default=15650)
    ap.add_argument('--nsd', default=os.environ.get(
        'ROLLOVER_NSD', os.path.join(REPO, 'work', 'bin', 'nsd')))
    ap.add_argument('--unbound', default=os.environ.get(
        'ROLLOVER_UNBOUND', os.path.join(REPO, 'work', 'bin', 'unbound')))
    ap.add_argument('--unbound-control', default=os.environ.get(
        'ROLLOVER_UNBOUND_CONTROL', os.path.join(REPO, 'work', 'bin', 'unbound-control')))
    args = ap.parse_args()

    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(args.evidence_dir, exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'logs'), exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'queries'), exist_ok=True)
    active = os.path.join(args.work_dir, 'active')
    os.makedirs(active, exist_ok=True)
    # reset active files to deterministic state
    for fn in ('parent.zone', 'child.zone'):
        p = os.path.join(active, fn)
        if os.path.exists(p):
            os.remove(p)

    creds = os.environ.get(
        'ROLLOVER_KEY_DIR', os.path.join(REPO, 'work', 'rollover-keys'))
    k1 = os.path.join(creds, 'k1.pem')
    z1 = os.path.join(creds, 'z1.pem')
    parent_ksk = os.path.join(creds, 'parent-ksk.pem')
    parent_zsk = os.path.join(creds, 'parent-zsk.pem')
    sign_args = SimpleNamespace(parent_ksk=parent_ksk, parent_zsk=parent_zsk)

    apex = 'rollover19.polkadot.'
    ksk = lab.mod.SignerKey(k1, 257, 19)
    digest = hashlib.sha256(lab.mod.wire_name(apex) + ksk.rdata).hexdigest().upper()
    ds_good = f'{ksk.tag} 19 2 {digest}'
    ds_bad = lab.wrong_ds(ds_good)
    parent_anchor_key = lab.mod.SignerKey(parent_ksk, 257, 13)
    anchor = ('polkadot. IN DNSKEY 257 3 13 ' +
              base64.b64encode(parent_anchor_key.pub).decode())
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    base = (now - datetime.timedelta(seconds=120)).strftime('%Y%m%d%H%M%S')
    exp = (now + datetime.timedelta(hours=2)).strftime('%Y%m%d%H%M%S')

    stage = {'ksk': k1, 'zsk': z1}
    os.makedirs(os.path.join(args.evidence_dir, 'stages'), exist_ok=True)
    child_signed, _ = lab.sign_child(
        sign_args, stage, 'cached-probe', args.work_dir,
        os.path.join(args.evidence_dir, 'stages'), base, exp)
    parent_bad = lab.sign_parent(
        sign_args, 'wrong-ds', args.work_dir, os.path.join(args.evidence_dir, 'stages'),
        2026121501, [ds_bad], base, exp)
    parent_good = lab.sign_parent(
        sign_args, 'right-ds', args.work_dir, os.path.join(args.evidence_dir, 'stages'),
        2026121502, [ds_good], base, exp)
    shutil.copyfile(child_signed, os.path.join(active, 'child.zone'))
    shutil.copyfile(parent_bad, os.path.join(active, 'parent.zone'))

    nsd = None
    procs = []
    logs = []
    try:
        nsd = lab.start_nsd(SimpleNamespace(nsd=args.nsd), args.work_dir, active,
                            args.nsd_port, os.path.join(args.evidence_dir, 'logs', 'nsd.log'))
        wait_conf = os.path.join(args.work_dir, 'wait-unbound.conf')
        flush_conf = os.path.join(args.work_dir, 'flush-unbound.conf')
        fresh_conf = os.path.join(args.work_dir, 'fresh-unbound.conf')
        write_unbound(wait_conf, os.path.join(args.work_dir, 'wait-unbound'), args.wait_port,
                      args.nsd_port, anchor, args.bogus_ttl)
        write_unbound(flush_conf, os.path.join(args.work_dir, 'flush-unbound'), args.flush_port,
                      args.nsd_port, anchor, args.bogus_ttl, args.flush_control_port)
        zone_conf = os.path.join(args.work_dir, 'zone-unbound.conf')
        write_unbound(zone_conf, os.path.join(args.work_dir, 'zone-unbound'), args.zone_port,
                      args.nsd_port, anchor, args.bogus_ttl, args.zone_control_port)
        write_unbound(fresh_conf, os.path.join(args.work_dir, 'fresh-unbound'), args.fresh_port,
                      args.nsd_port, anchor, args.bogus_ttl)
        wait_log = open(os.path.join(args.evidence_dir, 'logs', 'unbound-wait.log'), 'w')
        flush_log = open(os.path.join(args.evidence_dir, 'logs', 'unbound-flush.log'), 'w')
        zone_log = open(os.path.join(args.evidence_dir, 'logs', 'unbound-zone.log'), 'w')
        logs.extend([wait_log, flush_log, zone_log])
        wait_ub = subprocess.Popen([args.unbound, '-d', '-c', wait_conf],
                                   stdout=wait_log, stderr=subprocess.STDOUT)
        flush_ub = subprocess.Popen([args.unbound, '-d', '-c', flush_conf],
                                    stdout=flush_log, stderr=subprocess.STDOUT)
        zone_ub = subprocess.Popen([args.unbound, '-d', '-c', zone_conf],
                                   stdout=zone_log, stderr=subprocess.STDOUT)
        procs.extend([wait_ub, flush_ub, zone_ub])
        wait_ready(args.wait_port, 5.0)
        wait_ready(args.flush_port, 5.0)
        wait_ready(args.zone_port, 5.0)

        # 1. bogus state under wrong DS
        bad_ds_auth = query(args.nsd_port, apex, 'DS')
        bad_wait = query(args.wait_port, 'www.' + apex, 'A')
        bad_flush = query(args.flush_port, 'www.' + apex, 'A')
        bad_zone = query(args.zone_port, 'www.' + apex, 'A')
        t_bad = time.time()

        # 2. correct parent DS, reload authoritative
        shutil.copyfile(parent_good, os.path.join(active, 'parent.zone'))
        stop_proc(nsd)
        nsd = lab.start_nsd(SimpleNamespace(nsd=args.nsd), args.work_dir, active,
                            args.nsd_port, os.path.join(args.evidence_dir, 'logs', 'nsd.log'))
        good_ds_auth = query(args.nsd_port, apex, 'DS')
        t_fix = time.time()

        # 3. fresh validator gets ad straight away
        fresh_ub, fresh_log_handle = start_ub(args.unbound, fresh_conf, args.fresh_port,
                                              os.path.join(args.evidence_dir, 'logs', 'fresh-validator.log'))
        procs.append(fresh_ub)
        logs.append(fresh_log_handle)
        fresh_secure = query(args.fresh_port, 'www.' + apex, 'A')

        # 4. warm validators still hold bogus state
        immediate_wait = query(args.wait_port, 'www.' + apex, 'A')
        immediate_flush = query(args.flush_port, 'www.' + apex, 'A')
        immediate_zone = query(args.zone_port, 'www.' + apex, 'A')
        t_immediate = time.time()

        # 5a. flush_bogus alone while the wrong DS RRset is still cached
        p = subprocess.run([args.unbound_control, '-c', flush_conf, 'flush_bogus'],
                           capture_output=True, text=True)
        flush_cmd_immediate = {'returncode': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}
        flush_after_immediate = query(args.flush_port, 'www.' + apex, 'A')

        # 5b. flush_zone removes both cached DS RRset and bad key entry
        p = subprocess.run([args.unbound_control, '-c', zone_conf, 'flush_zone', apex],
                           capture_output=True, text=True)
        zone_cmd = {'returncode': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}
        zone_after = query(args.zone_port, 'www.' + apex, 'A')

        # 6. untouched warm validator; wait past DS TTL, then flush_bogus
        wait_series = []
        recovered_at = None
        flush_after_wait = None
        flush_cmd_after_wait = None
        wait_for_ds = t_fix + args.ttl + 2
        while time.time() < wait_for_ds:
            q = query(args.wait_port, 'www.' + apex, 'A')
            ts = time.time()
            wait_series.append({'elapsed': round(ts - t_immediate, 3),
                                'status': q['status'], 'ad': q['ad']})
            if q['status'] == 'NOERROR' and q['ad'] and recovered_at is None:
                recovered_at = ts
            time.sleep(0.5)
        p = subprocess.run([args.unbound_control, '-c', flush_conf, 'flush_bogus'],
                           capture_output=True, text=True)
        flush_cmd_after_wait = {'returncode': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}
        flush_after_wait = query(args.flush_port, 'www.' + apex, 'A')

        # 7. untouched validator recovers when hardcoded BOGUS_KEY_TTL (60 s) expires
        deadline = time.time() + 75
        while time.time() < deadline and recovered_at is None:
            q = query(args.wait_port, 'www.' + apex, 'A')
            ts = time.time()
            wait_series.append({'elapsed': round(ts - t_immediate, 3),
                                'status': q['status'], 'ad': q['ad']})
            if q['status'] == 'NOERROR' and q['ad']:
                recovered_at = ts
                break
            time.sleep(0.5)

        def digest_present(raw, ds):
            norm = re.sub(r'\s+', '', raw).upper()
            return ds.split()[3].upper() in norm

        ok = (
            bad_ds_auth['status'] == 'NOERROR' and digest_present(bad_ds_auth['raw'], ds_bad)
            and bad_wait['status'] == 'SERVFAIL' and not bad_wait['ad']
            and bad_flush['status'] == 'SERVFAIL' and not bad_flush['ad']
            and bad_zone['status'] == 'SERVFAIL' and not bad_zone['ad']
            and good_ds_auth['status'] == 'NOERROR' and digest_present(good_ds_auth['raw'], ds_good)
            and fresh_secure['status'] == 'NOERROR' and fresh_secure['ad']
            and immediate_wait['status'] == 'SERVFAIL' and not immediate_wait['ad']
            and immediate_flush['status'] == 'SERVFAIL' and not immediate_flush['ad']
            and immediate_zone['status'] == 'SERVFAIL' and not immediate_zone['ad']
            and flush_cmd_immediate['returncode'] == 0
            and flush_after_immediate['status'] == 'SERVFAIL' and not flush_after_immediate['ad']
            and zone_cmd['returncode'] == 0
            and zone_after['status'] == 'NOERROR' and zone_after['ad']
            and flush_cmd_after_wait['returncode'] == 0
            and flush_after_wait['status'] == 'NOERROR' and flush_after_wait['ad']
            and recovered_at is not None
        )
        report = {
            'description': 'Cached bogus SERVFAIL recovery probe for patched Unbound 1.21.0',
            'binary': args.unbound,
            'val_bogus_ttl_seconds': args.bogus_ttl,
            'default_val_bogus_ttl_seconds': 60,
            'default_evidence': 'unbound src/doc/example.conf.in line `# val-bogus-ttl: 60`',
            'ds_wrong': ds_bad,
            'ds_correct': ds_good,
            'timestamps': {
                'bogus_observed_epoch': round(t_bad, 3),
                'parent_fixed_epoch': round(t_fix, 3),
                'immediate_query_epoch': round(t_immediate, 3),
                'recovered_epoch': round(recovered_at, 3) if recovered_at else None,
                'recovery_elapsed_seconds': round(recovered_at - t_immediate, 3) if recovered_at else None,
            },
            'key_cache_note': 'BOGUS_KEY_TTL is hardcoded 60 s in unbound src/validator/validator.h; val-bogus-ttl covers RRset/message bogus TTL only',
            'checks': {
                'authoritative_wrong_ds_served': bad_ds_auth['status'] == 'NOERROR' and digest_present(bad_ds_auth['raw'], ds_bad),
                'all_warm_validators_bogus_before_fix': bad_wait['status'] == 'SERVFAIL' and bad_flush['status'] == 'SERVFAIL' and bad_zone['status'] == 'SERVFAIL',
                'authoritative_correct_ds_served': good_ds_auth['status'] == 'NOERROR' and digest_present(good_ds_auth['raw'], ds_good),
                'fresh_validator_secure_after_fix': fresh_secure['status'] == 'NOERROR' and fresh_secure['ad'],
                'warm_validators_still_bogus_immediately_after_fix': immediate_wait['status'] == 'SERVFAIL' and immediate_flush['status'] == 'SERVFAIL' and immediate_zone['status'] == 'SERVFAIL',
                'flush_bogus_immediate_still_bogus_while_wrong_ds_cached': flush_cmd_immediate['returncode'] == 0 and flush_after_immediate['status'] == 'SERVFAIL' and not flush_after_immediate['ad'],
                'flush_zone_recovers_immediately': zone_cmd['returncode'] == 0 and zone_after['status'] == 'NOERROR' and zone_after['ad'],
                'flush_bogus_recovers_after_wrong_ds_ttl_expiry': flush_cmd_after_wait['returncode'] == 0 and flush_after_wait['status'] == 'NOERROR' and flush_after_wait['ad'],
                'untouched_warm_validator_recovers_when_bogus_key_ttl_expires': recovered_at is not None,
            },
            'ok': ok,
            'flush_command_immediate': flush_cmd_immediate,
            'zone_flush_command': zone_cmd,
            'flush_command_after_wait': flush_cmd_after_wait,
            'wait_series': wait_series,
            'queries': {
                'authoritative_wrong_ds': bad_ds_auth,
                'authoritative_correct_ds': good_ds_auth,
                'cached_wait_bogus': bad_wait,
                'cached_flush_bogus': bad_flush,
                'cached_zone_bogus': bad_zone,
                'fresh_secure': fresh_secure,
                'cached_wait_immediate_after_fix': immediate_wait,
                'cached_flush_immediate_after_fix': immediate_flush,
                'cached_zone_immediate_after_fix': immediate_zone,
                'cached_flush_after_flush_bogus_immediate': flush_after_immediate,
                'cached_zone_after_flush_zone': zone_after,
                'cached_flush_after_wait_and_flush_bogus': flush_after_wait,
            },
        }
        with open(os.path.join(args.evidence_dir, 'report.json'), 'w') as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write('\n')
        with open(os.path.join(args.evidence_dir, 'queries', 'probe.txt'), 'w') as f:
            for label, q in report['queries'].items():
                f.write(f'=== {label} status={q["status"]} ad={q["ad"]} ===\n')
                f.write(q['raw'].rstrip() + '\n')
        print('PASS cached recovery probe' if ok else 'FAIL cached recovery probe', flush=True)
        print('recovery_elapsed_seconds=' + str(report['timestamps']['recovery_elapsed_seconds']), flush=True)
        print('checks=' + json.dumps(report['checks'], sort_keys=True), flush=True)
        return 0 if ok else 1
    finally:
        stop_proc(nsd)
        for p in procs:
            stop_proc(p)
        for h in logs:
            h.close()


if __name__ == '__main__':
    sys.exit(main())
