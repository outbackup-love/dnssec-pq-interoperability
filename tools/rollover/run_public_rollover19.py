#!/usr/bin/env python3
"""Public rollover19.sk8scott.love S1-S5 staged KSK rollover controller.

Uses patched ldns-signzone on a remote lab host, Porkbun DNS API for DS
edits, and a configured patched Unbound validator plus the independent
verifier. Remote target, paths and credentials come from environment
variables:
  ROLLOVER_SSH_TARGET, ROLLOVER_SSH_KEY, ROLLOVER_SSH_CERT,
  ROLLOVER_REMOTE_USER, ROLLOVER_REMOTE_BACKUP, ROLLOVER_PB_CREDS,
  ROLLOVER_AUTH_SERVER, ROLLOVER_VALIDATOR, ROLLOVER_VALIDATOR_PORT.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, HERE)
import validate_stages as vs  # noqa: E402

REMOTE_USER = os.environ.get('ROLLOVER_REMOTE_USER', 'lab')
SSH_KEY = os.environ.get('ROLLOVER_SSH_KEY', '')
SSH_CERT = os.environ.get('ROLLOVER_SSH_CERT', '')
SSH_TARGET = os.environ.get('ROLLOVER_SSH_TARGET', 'lab-host')
VERIFY = os.path.join(REPO, 'Assay')
PB_BASE = 'https://api.porkbun.com/api/json/v3'
PB_DOMAIN = 'sk8scott.love'
PB_CREDS = os.environ.get(
    'ROLLOVER_PB_CREDS', os.path.join(REPO, 'work', 'porkbun-credentials.txt'))
ZONE = 'rollover19.sk8scott.love.'
K1 = 'Krollover19.sk8scott.love.+019+12597'
K2 = 'Krollover19.sk8scott.love.+019+22027'
Z1 = 'Krollover19.sk8scott.love.+019+33421'
TAG1, TAG2, ZTAG = 12597, 22027, 33421
DS1 = '12597 19 2 67903D5479903F0CA0BA5EC4A610638C1EE5C81F8E687457B9196EC810B2E1CE'
DS2 = '22027 19 2 64EAF2B29B9AA30058DB3F6614AA009E68C8375E89666115D1390D7626D26487'
BACKUP = os.environ.get('ROLLOVER_REMOTE_BACKUP', '/var/tmp/rollover19-cycle')
AUTH_CHILD = os.environ.get('ROLLOVER_AUTH_SERVER', '127.0.0.1')
VALIDATOR_SERVER = os.environ.get('ROLLOVER_VALIDATOR', '127.0.0.1')
VALIDATOR_PORT = int(os.environ.get('ROLLOVER_VALIDATOR_PORT', '5357'))


def run(cmd, check=True, input_text=None):
    p = subprocess.run(cmd, input=input_text, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def ssh_cmd():
    cmd = ['ssh', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes']
    if SSH_KEY:
        cmd += ['-i', SSH_KEY]
    if SSH_CERT:
        cmd += ['-o', f'CertificateFile={SSH_CERT}']
    cmd.append(SSH_TARGET)
    return cmd


def ssh(script, check=True, input_text=None):
    p = run(ssh_cmd() + ['bash -s'], check=check,
            input_text=script if input_text is None else input_text)
    return p


def kssh(script):
    return ssh(script)


def kssh_worker(script):
    return run(ssh_cmd() + [f'sudo -n -u {REMOTE_USER} bash -s'],
               input_text=script)


def remote_cat(path):
    p = ssh(f'sudo -n cat {path}')
    out = p.stdout
    host = SSH_TARGET.split('@')[-1]
    if out.startswith(host + '\n'):
        out = out.split('\n', 1)[1]
    return out


def pb_creds():
    key = sec = None
    for raw in open(PB_CREDS):
        s = raw.strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith('api key:') and ':' in s:
            key = s.split(':', 1)[1].strip()
        elif low.startswith('secret key:') and ':' in s:
            sec = s.split(':', 1)[1].strip()
        elif s.startswith('pk1_'):
            key = s
        elif s.startswith('sk1_'):
            sec = s
    if not (key and sec):
        raise RuntimeError('no Porkbun credentials')
    return key, sec


def pb_call(path, payload=None):
    key, sec = pb_creds()
    body = {'apikey': key, 'secretapikey': sec}
    body.update(payload or {})
    req = urllib.request.Request(
        PB_BASE + path, data=json.dumps(body).encode(),
        headers={'Content-Type': 'application/json', 'Idempotency-Key': str(uuid.uuid4())},
        method='POST')
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as exc:
        return json.loads(exc.read().decode())


def pb_records():
    r = pb_call(f'/dns/retrieve/{PB_DOMAIN}')
    if r.get('status') != 'SUCCESS':
        raise RuntimeError(f'Porkbun retrieve failed: {r}')
    return r.get('records', [])


def pb_stage_records(stage_dir, name):
    r = pb_call(f'/dns/retrieve/{PB_DOMAIN}')
    open(os.path.join(stage_dir, name), 'w').write(json.dumps(r, indent=2, sort_keys=True) + '\n')
    return r.get('records', [])


def porkbun_stage_records(records):
    return [(r.get('name'), r.get('type'), r.get('content'), r.get('id'))
            for r in records if (r.get('name') or '') == ZONE.rstrip('.') or r.get('name') == 'rollover19.sk8scott.love']


def parse_a_tags(out):
    tags = []
    for line in vs.rdata_lines(out):
        m = re.search(r'RRSIG\s+A\s+19\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+', line)
        if m:
            tags.append(int(m.group(1)))
    return sorted(tags)


def check_full_alg19(path):
    sigs = []
    for raw in open(path):
        p = raw.split(';', 1)[0].split()
        if len(p) > 12 and p[3] == 'RRSIG' and p[5] == '19':
            sig = base64.b64decode(p[12])
            sigs.append(sig[0])
    return len(sigs), all(x == 1 for x in sigs), sorted(set(sigs))


def verify_zone(zone_path, ds_digest, signers):
    ds_digest = ds_digest.split()[-1]
    cmd = [sys.executable, VERIFY, zone_path, ds_digest,
           '--require-algorithms', '19', '--require-dnskey-signers', signers]
    p = run(cmd, check=False)
    return p.returncode == 0 and 'PASS' in p.stdout, p.stdout + p.stderr


def query_dig(name, rtype, server, port=None):
    args = ['dig', '@' + server]
    if port is not None:
        args += ['-p', str(port)]
    args += [name, rtype, '+dnssec', '+tcp', '+time=3', '+tries=1']
    out = ''
    status, ad = None, False
    for attempt in range(3):
        p = run(args, check=False)
        out = p.stdout + p.stderr
        status, ad = vs.parse_dig(out)
        if status not in (None, 'ERR'):
            break
        time.sleep(2)
    return status, ad, out


def wait_secure(name, rtype, timeout=60):
    end = time.time() + timeout
    last = (None, False, '')
    while time.time() < end:
        last = query_dig(name, rtype, VALIDATOR_SERVER, VALIDATOR_PORT)
        if last[0] == 'NOERROR' and last[1]:
            return last
        time.sleep(1)
    return last


def sign_stage(stage_name, mode, wait_seconds):
    now = int(time.time())
    inc = now - 300
    exp = now + 30 * 86400
    src = f'{BACKUP}/{stage_name}-unsigned-with-dnskeys.zone' if mode == 's1' else ''
    if mode == 's1':
        script = f'''set -euo pipefail
cd /opt/alg19/zone
export LD_LIBRARY_PATH=/opt/alg19/lib
python3 - <<'PY'
import re
p='rollover19.sk8scott.love.zone'
s=open(p).read()
m=re.search(r'(?m)^(\\s*)(\\d+)(\\s*; serial)', s)
if not m:
    raise SystemExit('no serial')
open(p,'w').write(s[:m.start(2)] + str(int(m.group(2))+1) + s[m.end(2):])
PY
cat rollover19.sk8scott.love.zone {K1}.key {K2}.key {Z1}.key > {BACKUP}/{stage_name}-unsigned-with-dnskeys.zone
/opt/alg19/bin/ldns-signzone -d -i {inc} -e {exp} -f rollover19.sk8scott.love.signed.new -o rollover19.sk8scott.love. {BACKUP}/{stage_name}-unsigned-with-dnskeys.zone {K1} {Z1}
/opt/alg19/bin/ldns-verify-zone rollover19.sk8scott.love.signed.new
mv rollover19.sk8scott.love.signed.new rollover19.sk8scott.love.signed
'''
    else:
        keys = f'{K1} {K2} {Z1}' if mode == 's3' else f'{K2} {Z1}'
        script = f'''set -euo pipefail
cd /opt/alg19/zone
export LD_LIBRARY_PATH=/opt/alg19/lib
python3 - <<'PY'
import re
p='rollover19.sk8scott.love.zone'
s=open(p).read()
m=re.search(r'(?m)^(\\s*)(\\d+)(\\s*; serial)', s)
if not m:
    raise SystemExit('no serial')
open(p,'w').write(s[:m.start(2)] + str(int(m.group(2))+1) + s[m.end(2):])
PY
/opt/alg19/bin/ldns-signzone -i {inc} -e {exp} -f rollover19.sk8scott.love.signed.new -o rollover19.sk8scott.love. rollover19.sk8scott.love.zone {keys}
/opt/alg19/bin/ldns-verify-zone rollover19.sk8scott.love.signed.new
mv rollover19.sk8scott.love.signed.new rollover19.sk8scott.love.signed
'''
    p = kssh_worker(script)
    ssh('sudo -n systemctl restart alg19-nsd.service; sleep 1; systemctl is-active alg19-nsd.service')
    return p.stdout + p.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--evidence-dir', default=os.path.join(REPO, 'evidence', 'alg19-rollover19-cycle-20261215'))
    ap.add_argument('--wait', type=int, default=330)
    ap.add_argument('--start-index', type=int, default=0)
    args = ap.parse_args()
    ev = args.evidence_dir
    os.makedirs(os.path.join(ev, 'stages'), exist_ok=True)
    progress = open(os.path.join(ev, 'progress.log'), 'a')

    def log(msg):
        line = f'{datetime.datetime.now(datetime.timezone.utc).isoformat()} {msg}'
        print(line, flush=True)
        progress.write(line + '\n')
        progress.flush()

    # Pre-cycle backup on the remote lab host (only on a fresh run)
    if args.start_index == 0:
        kssh_worker(f'''set -euo pipefail
mkdir -p {BACKUP}/s0
cd /opt/alg19/zone
cp -a rollover19.sk8scott.love.signed rollover19.sk8scott.love.zone {K1}.key {K1}.private {K1}.ds {K2}.key {K2}.private {K2}.ds {Z1}.key {Z1}.private {BACKUP}/s0/
''')
    stages = [
        dict(name='s1-prepublish-k2', mode='s1', ds_edit=None,
             expected_tags=sorted([TAG1, TAG2, ZTAG]), expected_sig=[TAG1],
             expected_ds=[TAG1], expected_a=[ZTAG], verify_ds=DS1,
             signers=f'19:{TAG1}'),
        dict(name='s2-double-ds', mode='none', ds_edit='add-ds2',
             expected_tags=sorted([TAG1, TAG2, ZTAG]), expected_sig=[TAG1],
             expected_ds=sorted([TAG1, TAG2]), expected_a=[ZTAG], verify_ds=DS1,
             signers=f'19:{TAG1}'),
        dict(name='s3-activate-k2', mode='s3', ds_edit=None,
             expected_tags=sorted([TAG1, TAG2, ZTAG]), expected_sig=sorted([TAG1, TAG2]),
             expected_ds=sorted([TAG1, TAG2]), expected_a=[ZTAG], verify_ds=DS1,
             signers=f'19:{TAG1},19:{TAG2}'),
        dict(name='s4-remove-ds1', mode='none', ds_edit='remove-ds1',
             expected_tags=sorted([TAG1, TAG2, ZTAG]), expected_sig=sorted([TAG1, TAG2]),
             expected_ds=[TAG2], expected_a=[ZTAG], verify_ds=DS1,
             signers=f'19:{TAG1},19:{TAG2}'),
        dict(name='s5-retire-k1', mode='s5', ds_edit=None,
             expected_tags=sorted([TAG2, ZTAG]), expected_sig=[TAG2],
             expected_ds=[TAG2], expected_a=[ZTAG], verify_ds=DS2,
             signers=f'19:{TAG2}'),
    ]
    results = []
    try:
        for idx, stage in enumerate(stages):
            name = stage['name']
            sd = os.path.join(ev, 'stages', name)
            os.makedirs(sd, exist_ok=True)
            if idx < args.start_index:
                prior = os.path.join(sd, 'result.json')
                if not os.path.exists(prior):
                    raise RuntimeError(f'cannot resume: missing {prior}')
                results.append(json.loads(open(prior).read()))
                log(f'{name}: loaded prior result')
                continue
            if stage['mode'] != 'none':
                log(f'{name}: signing')
                out = sign_stage(name, stage['mode'], args.wait)
                open(os.path.join(sd, 'sign.out'), 'w').write(out)
            else:
                log(f'{name}: child unchanged')
            if stage['ds_edit'] == 'add-ds2':
                recs = pb_records()
                existing = [r for r in recs if (r.get('name') or '') == 'rollover19.sk8scott.love'
                            and r.get('type') == 'DS' and r.get('content', '').lower().startswith('22027 19 2 ')]
                if not existing:
                    ds2_lower = DS2.lower()
                    r = pb_call(f'/dns/create/{PB_DOMAIN}', {
                        'name': 'rollover19', 'type': 'DS', 'content': ds2_lower,
                        'ttl': 300, 'prio': 0})
                    open(os.path.join(sd, 'porkbun-add-ds2.json'), 'w').write(json.dumps(r, indent=2) + '\n')
                    if r.get('status') != 'SUCCESS':
                        raise RuntimeError(f'add DS2 failed: {r}')
                log(f'{name}: DS2 published')
            elif stage['ds_edit'] == 'remove-ds1':
                recs = pb_records()
                ds1 = [r for r in recs if (r.get('name') or '') == 'rollover19.sk8scott.love'
                       and r.get('type') == 'DS' and r.get('content', '').lower().startswith('12597 19 2 ')]
                for rec in ds1:
                    r = pb_call(f'/dns/delete/{PB_DOMAIN}/{rec["id"]}')
                    open(os.path.join(sd, f'porkbun-delete-{rec["id"]}.json'), 'w').write(json.dumps(r, indent=2) + '\n')
                    if r.get('status') != 'SUCCESS':
                        raise RuntimeError(f'delete DS1 {rec["id"]} failed: {r}')
                log(f'{name}: DS1 deleted ({[r["id"] for r in ds1]})')
            recs = pb_stage_records(sd, 'porkbun-records-after.json')
            log(f'{name}: waiting {args.wait}s')
            time.sleep(args.wait)
            # download current signed zone and unsigned base
            signed_text = remote_cat('/opt/alg19/zone/rollover19.sk8scott.love.signed')
            signed_path = os.path.join(sd, 'rollover19.sk8scott.love.signed')
            open(signed_path, 'w').write(signed_text)
            open(os.path.join(sd, 'rollover19.sk8scott.love.zone'), 'w').write(
                remote_cat('/opt/alg19/zone/rollover19.sk8scott.love.zone'))
            # queries
            qtext = []
            auth = {}
            for label, server, port, qname, rtype in [
                ('auth-child', AUTH_CHILD, None, ZONE, 'DNSKEY'),
                ('auth-child', AUTH_CHILD, None, 'www.' + ZONE, 'A'),
                ('auth-parent', 'maceio.ns.porkbun.com', None, ZONE, 'DS'),
                ('auth-parent', 'curitiba.ns.porkbun.com', None, ZONE, 'DS'),
                ('patched-unbound', VALIDATOR_SERVER, VALIDATOR_PORT, 'www.' + ZONE, 'A'),
                ('patched-unbound', VALIDATOR_SERVER, VALIDATOR_PORT, ZONE, 'DNSKEY'),
                ('patched-unbound', VALIDATOR_SERVER, VALIDATOR_PORT, ZONE, 'DS'),
                ('cloudflare', '1.1.1.1', None, 'www.' + ZONE, 'A'),
                ('google', '8.8.8.8', None, 'www.' + ZONE, 'A'),
                ('quad9', '9.9.9.9', None, 'www.' + ZONE, 'A'),
            ]:
                st, ad, raw = query_dig(qname, rtype, server, port)
                if label == 'patched-unbound' and not (st == 'NOERROR' and ad):
                    st, ad, raw = wait_secure(qname, rtype)
                auth.setdefault(label, []).append({'name': qname, 'type': rtype, 'status': st, 'ad': ad})
                qtext.append(f'=== {label} {qname} {rtype} status={st} ad={ad} ===')
                qtext.append(raw.rstrip())
            open(os.path.join(sd, 'queries.txt'), 'w').write('\n'.join(qtext) + '\n')
            pu = {q['type'] if q['name'] == ZONE else 'www': q for q in auth['patched-unbound']}
            # fetch raw outputs again from qtext? we kept auth only summary; parse from last queries by re-running quick
            _, _, dk_raw = query_dig(ZONE, 'DNSKEY', VALIDATOR_SERVER, VALIDATOR_PORT)
            _, _, www_raw = query_dig('www.' + ZONE, 'A', VALIDATOR_SERVER, VALIDATOR_PORT)
            _, _, ds_raw = query_dig(ZONE, 'DS', VALIDATOR_SERVER, VALIDATOR_PORT)
            got_tags = vs.parse_dnskeys(dk_raw)
            got_sig = vs.parse_dnskey_rrsig_tags(dk_raw)
            got_ds = vs.parse_ds_tags(ds_raw)
            got_a = parse_a_tags(www_raw)
            vok, vout = verify_zone(signed_path, stage['verify_ds'], stage['signers'])
            open(os.path.join(sd, 'verifier.txt'), 'w').write(vout)
            full_n, full_ok, full_types = check_full_alg19(signed_path)
            # parent DS tags from authoritative
            _, _, parent_ds_raw = query_dig(ZONE, 'DS', 'maceio.ns.porkbun.com')
            auth_ds_tags = vs.parse_ds_tags(parent_ds_raw)
            pb_state = porkbun_stage_records(recs)
            checks = {
                'child_dnskeys': got_tags == stage['expected_tags'],
                'dnskey_rrsig': got_sig == stage['expected_sig'],
                'parent_ds': sorted(auth_ds_tags) == sorted(stage['expected_ds']) and got_ds == stage['expected_ds'],
                'a_rrsig': got_a == stage['expected_a'],
                'patched_unbound_secure': all(q['status'] == 'NOERROR' and q['ad'] for q in auth['patched-unbound']),
                'public_no_ad': all(q['status'] == 'NOERROR' and not q['ad'] for q in auth['cloudflare'] + auth['google'] + auth['quad9']),
                'verifier_pass': vok,
                'full_alg19_signatures': full_ok,
            }
            ok = all(checks.values())
            log(f'{name}: ' + ('PASS ' if ok else 'FAIL ') + json.dumps(checks, sort_keys=True))
            result = {
                'stage': name,
                'ok': ok,
                'checks': checks,
                'got': {'child_dnskeys': got_tags, 'dnskey_rrsig': got_sig,
                        'parent_ds': sorted(auth_ds_tags), 'a_rrsig': got_a,
                        'full_alg19_count': full_n, 'full_alg19_first_bytes': full_types},
                'expected': {'child_dnskeys': stage['expected_tags'], 'dnskey_rrsig': stage['expected_sig'],
                             'parent_ds': sorted(stage['expected_ds']), 'a_rrsig': stage['expected_a']},
                'resolver_status': auth,
                'porkbun_records': pb_state,
                'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            open(os.path.join(sd, 'result.json'), 'w').write(json.dumps(result, indent=2, sort_keys=True) + '\n')
            results.append(result)
            if not ok:
                raise RuntimeError(f'stage failed: {name}')
        # final backup keys and summary
        kssh_worker(f'''set -euo pipefail
mkdir -p {BACKUP}/final
cd /opt/alg19/zone
cp -a rollover19.sk8scott.love.signed rollover19.sk8scott.love.zone {K1}.key {K1}.private {K1}.ds {K2}.key {K2}.private {K2}.ds {Z1}.key {Z1}.private {BACKUP}/final/
''')
        summary = {
            'description': 'Public rollover19.sk8scott.love KSK rollover S1-S5',
            'zone': ZONE, 'wait_seconds': args.wait,
            'stages': results, 'failures': sum(0 if r['ok'] else 1 for r in results),
            'canary_complete_cycle': len(results) == 5 and all(r['ok'] for r in results),
            'final': results[-1]['got'] if results else None,
            'keys_retained': [K1, K2, Z1],
            'backups': BACKUP,
        }
        open(os.path.join(ev, 'report.json'), 'w').write(json.dumps(summary, indent=2, sort_keys=True) + '\n')
        log(f"complete stages={len(results)} failures={summary['failures']} canary={summary['canary_complete_cycle']}")
        return 0 if summary['failures'] == 0 else 1
    finally:
        progress.close()


if __name__ == '__main__':
    sys.exit(main())
