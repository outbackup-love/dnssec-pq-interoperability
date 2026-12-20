#!/usr/bin/env python3
"""Live lab-first algorithm 19 KSK rollover through registry EPP + lab host.

Private lab only: rollover19.polkadot under .polkadot.
No public zones or registrar records are changed. Remote host, paths and EPP
settings come from environment variables (POLKADOT_SSH_HOST,
POLKADOT_REMOTE_USER, POLKADOT_REMOTE_HOME, POLKADOT_REMOTE_BACKUP,
POLKADOT_REMOTE_LIVE, POLKADOT_REMOTE_PARENT, POLKADOT_REMOTE_PARENT_KEYS,
POLKADOT_EPP_CREDS, POLKADOT_EPP_ADDR, POLKADOT_EPP_PORT, POLKADOT_EPP_HOST,
POLKADOT_EPP_CLIENT, POLKADOT_KEY_DIR, POLKADOT_WRITER_ZONE,
POLKADOT_REGISTRY_USER, POLKADOT_REGISTRY_WRITER).
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
SIGNER = os.path.join(REPO, 'Mint')
sys.path.insert(0, HERE)
import validate_stages as vs  # noqa: E402

mod = vs.mod
SSH_HOST = os.environ.get('POLKADOT_SSH_HOST', 'lab-host')
SSH_BASE = ['ssh', '-o', 'BatchMode=yes']
REMOTE_USER = os.environ.get('POLKADOT_REMOTE_USER', 'lab')
REMOTE_HOME = os.environ.get('POLKADOT_REMOTE_HOME', f'/home/{REMOTE_USER}')
REMOTE_BACKUP = os.environ.get(
    'POLKADOT_REMOTE_BACKUP', f'{REMOTE_HOME}/pre-rollover19-20261215')
REMOTE_LIVE = os.environ.get(
    'POLKADOT_REMOTE_LIVE', f'{REMOTE_HOME}/alg18/rollover-live')
REMOTE_PARENT = os.environ.get(
    'POLKADOT_REMOTE_PARENT', f'{REMOTE_HOME}/alg18')
REMOTE_PARENT_KEYS = os.environ.get(
    'POLKADOT_REMOTE_PARENT_KEYS', f'{REMOTE_HOME}/polkadot/parent-keys')
REMOTE_WRITER_ZONE = os.environ.get(
    'POLKADOT_WRITER_ZONE', '/var/lib/bind/polkadot.zone')
REGISTRY_USER = os.environ.get('POLKADOT_REGISTRY_USER', 'registry')
REGISTRY_WRITER = os.environ.get(
    'POLKADOT_REGISTRY_WRITER', '/opt/registry/automation/write-zone.php')
EPP_CREDS = os.environ.get(
    'POLKADOT_EPP_CREDS', os.path.join(REPO, 'work', 'polkadot-epp-password.txt'))
EPP_ADDR = os.environ.get('POLKADOT_EPP_ADDR', '127.0.0.1')
EPP_PORT = int(os.environ.get('POLKADOT_EPP_PORT', '700'))
EPP_HOST = os.environ.get('POLKADOT_EPP_HOST', 'epp.example.invalid')
EPP_CLIENT = os.environ.get('POLKADOT_EPP_CLIENT', 'lab-reg')
NSD_PORT = 15356
UB_PORT = 15357
FRESH_PORT = 15358
TUNNEL_PORT = 15355


def ssh(script, check=True):
    p = subprocess.run(SSH_BASE + [SSH_HOST, 'bash -s'], input=script, text=True,
                       capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f'remote failed:\n{p.stdout}\n{p.stderr}')
    return p


def ssh_cat(path, check=True):
    return ssh(f'cat {path}', check=check)


def local_write_remote(path, text):
    p = subprocess.run(SSH_BASE + [SSH_HOST, f'cat > {path}'],
                       input=text, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f'upload failed: {p.stdout}\n{p.stderr}')


def run(cmd, check=True, input_text=None):
    p = subprocess.run(cmd, input=input_text, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


class EPP:
    def __init__(self):
        self.pw = open(EPP_CREDS).read().strip()
        self.sock = socket.create_connection((EPP_ADDR, EPP_PORT), timeout=10)
        self.sock.settimeout(10)
        self.s = ssl.create_default_context().wrap_socket(
            self.sock, server_hostname=EPP_HOST)
        self.seq = 0
        self.greeting = self.recv()

    def recv(self):
        h = b''
        while len(h) < 4:
            d = self.s.recv(4 - len(h))
            if not d:
                raise EOFError('closed')
            h += d
        n = struct.unpack('>I', h)[0] - 4
        b = b''
        while len(b) < n:
            d = self.s.recv(n - len(b))
            if not d:
                raise EOFError('closed')
            b += d
        return b.decode('utf-8', 'replace')

    def cmd(self, body, tag):
        self.seq += 1
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                '<epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><command>%s'
                '<clTRID>rollover19-%s-%d-%d</clTRID></command></epp>'
                % (body, tag, int(time.time()), self.seq))

    def run(self, name, body, expect=('1000',)):
        data = self.cmd(body, name).encode()
        self.s.sendall(struct.pack('>I', len(data) + 4) + data)
        reply = self.recv()
        codes = re.findall(r'<result code="(\d+)"', reply)
        ok = any(c in expect for c in codes)
        return ok, codes, reply

    def login(self):
        body = ('<login><clID>%s</clID><pw>%s</pw>'
                '<options><version>1.0</version><lang>en</lang></options>'
                '<svcs><objURI>urn:ietf:params:xml:ns:domain-1.0</objURI>'
                '<objURI>urn:ietf:params:xml:ns:contact-1.0</objURI>'
                '<objURI>urn:ietf:params:xml:ns:host-1.0</objURI>'
                '<svcExtension><extURI>urn:ietf:params:xml:ns:secDNS-1.1</extURI>'
                '</svcExtension></svcs></login>' % (EPP_CLIENT, self.pw))
        ok, codes, _ = self.run('login', body)
        if not ok:
            raise RuntimeError(f'EPP login failed {codes}')

    def logout(self):
        try:
            self.run('logout', '<logout/>', ('1500',))
        finally:
            self.s.close()

    def check_domain(self, domain):
        ok, codes, reply = self.run(
            'check', '<check><domain:check xmlns:domain="urn:ietf:params:xml:ns:domain-1.0">'
            f'<domain:name>{domain}</domain:name></domain:check></check>')
        return 'avail="1"' in reply, reply

    def create(self, domain, ds):
        body = ('<create><domain:create xmlns:domain="urn:ietf:params:xml:ns:domain-1.0">'
                f'<domain:name>{domain}</domain:name>'
                '<domain:period unit="y">1</domain:period>'
                '<domain:registrant>POLKADOT1</domain:registrant>'
                '<domain:authInfo><domain:pw>Rollover19-2026</domain:pw></domain:authInfo>'
                '</domain:create></create>'
                '<extension><secDNS:create xmlns:secDNS="urn:ietf:params:xml:ns:secDNS-1.1">'
                f'{ds}</secDNS:create></extension>')
        return self.run('create', body)

    def secdns(self, domain, payload):
        body = ('<update><domain:update xmlns:domain="urn:ietf:params:xml:ns:domain-1.0">'
                f'<domain:name>{domain}</domain:name></domain:update>'
                '<extension><secDNS:update xmlns:secDNS="urn:ietf:params:xml:ns:secDNS-1.1">'
                f'{payload}</secDNS:update></extension></update>')
        return self.run('secdns', body)


def dsdata(tag, digest):
    return ('<secDNS:dsData><secDNS:keyTag>%s</secDNS:keyTag>'
            '<secDNS:alg>19</secDNS:alg><secDNS:digestType>2</secDNS:digestType>'
            '<secDNS:digest>%s</secDNS:digest></secDNS:dsData>' % (tag, digest))


def ds_line(apex, key_path):
    k = mod.SignerKey(key_path, 257, 19)
    digest = hashlib.sha256(mod.wire_name(apex) + k.rdata).hexdigest().upper()
    return k.tag, digest


def child_zone_text(serial=2026121501, ttl=30):
    return f'''$ORIGIN rollover19.polkadot.
$TTL {ttl}
@ IN SOA ns1.rollover19.polkadot. hostmaster.rollover19.polkadot. {serial} {ttl} {ttl} {ttl*4} {ttl}
@ IN NS ns1.rollover19.polkadot.
ns1 IN A 192.0.2.1
www IN A 192.0.2.80
'''


def sign_child(work, stage_dir, name, ksk, zsk, extra_ksk_sign, ttl, base, exp):
    unsigned = os.path.join(work, name + '.child.unsigned')
    with open(unsigned, 'w') as f:
        f.write(child_zone_text(ttl=ttl))
    signed = os.path.join(stage_dir, 'child.zone')
    ds_out = os.path.join(stage_dir, 'child.ds')
    cmd = [sys.executable, SIGNER, unsigned, '--inception', base, '--expiration', exp,
           '--work-dir', work, '--deterministic',
           '--seed-hex', 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
           '--out', signed, '--ds-out', ds_out, '--quiet',
           '--alg-key', f'19:{ksk}:{zsk}']
    for kpath, sign in extra_ksk_sign:
        cmd += ['--extra-ksk', f'19:{kpath}' + (':sign' if sign else '')]
    run(cmd)
    return signed


def start_nsd(work, active_dir, log_path):
    conf = os.path.join(work, 'nsd.conf')
    with open(conf, 'w') as f:
        f.write(f'''server:
    ip-address: 127.0.0.1@{NSD_PORT}
    username: ""
    zonesdir: "{active_dir}"
    database: ""
    zonelistfile: "{work}/nsd-zone.list"
    xfrdfile: "{work}/nsd-xfrd.state"
    xfrdir: "{work}/nsd-xfrd"
    pidfile: "{work}/nsd.pid"
    logfile: "{log_path}"
    verbosity: 1
    hide-version: yes
zone:
    name: "rollover19.polkadot"
    zonefile: "{active_dir}/child.zone"
''')
    p = subprocess.Popen([NSD, '-d', '-c', conf],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        st, ad, out = vs.dig('dig', NSD_PORT, 'rollover19.polkadot.', 'SOA')
        if st:
            return p
        time.sleep(0.1)
    raise RuntimeError('local NSD did not answer')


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


def unbound_conf(path, work_sub, port, anchor):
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
    access-control: 0.0.0.0/0 allow
    trust-anchor: "{anchor}"
forward-zone:
    name: "polkadot."
    forward-addr: 127.0.0.1@{TUNNEL_PORT}
    forward-tcp-upstream: yes
forward-zone:
    name: "rollover19.polkadot."
    forward-addr: 127.0.0.1@{NSD_PORT}
    forward-tcp-upstream: yes
''')


def start_unbound(conf, port, log_path):
    log = open(log_path, 'w')
    p = subprocess.Popen([UB, '-d', '-c', conf],
                         stdout=log, stderr=subprocess.STDOUT)
    for _ in range(60):
        st, ad, out = vs.dig('dig', port, 'polkadot.', 'SOA')
        if st:
            return p, log
        time.sleep(0.1)
    raise RuntimeError('Unbound did not answer')


def parse_rrsig_a_tags(out):
    tags = []
    for line in vs.rdata_lines(out):
        m = re.search(r'RRSIG\s+A\s+19\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+', line)
        if m:
            tags.append(int(m.group(1)))
    return sorted(tags)


def query_all(port):
    out = {}
    for key, name, rtype in (('www', 'www.rollover19.polkadot.', 'A'),
                             ('dnskey', 'rollover19.polkadot.', 'DNSKEY'),
                             ('ds', 'rollover19.polkadot.', 'DS')):
        t0 = time.monotonic()
        st, ad, raw = vs.dig('dig', port, name, rtype)
        out[key] = {'status': st, 'ad': ad, 'raw': raw,
                    'elapsed_ms': round((time.monotonic() - t0) * 1000, 2)}
    return out


def build_parent(orig_zone, serial, ds_lines, ttl, writer_zone):
    lines = []
    for raw in orig_zone.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith('$') or ' IN SOA ' in s or s.startswith(';'):
            continue
        if s.startswith('rollover19.polkadot.'):
            continue
        lines.append(s)
    out = ['$ORIGIN polkadot.', '$TTL 3600',
           f'@ IN SOA ns1.polkadot. hostmaster.polkadot. {serial} 900 1800 3600000 3600']
    out += lines
    out.append(f'rollover19.polkadot. {ttl} IN NS ns.sk8scott.love.')
    out.append(f'rollover19.polkadot. {ttl} IN NS pqpostie.sk8scott.love.')
    writer_ds = []
    for raw in writer_zone.splitlines():
        m = re.match(r'^rollover19\.polkadot\.\s+(?:IN\s+)?DS\s+(.+)$', raw.strip())
        if m:
            writer_ds.append(m.group(1).strip())
    expected = sorted(ds_lines)
    got = sorted(writer_ds)
    if sorted(x.lower() for x in expected) != sorted(x.lower() for x in got):
        raise RuntimeError(f'parent writer DS mismatch: expected {expected}, got {got}')
    for rdata in writer_ds:
        out.append(f'rollover19.polkadot. {ttl} IN DS {rdata}')
    return '\n'.join(out) + '\n', writer_ds


def remote_parent_update(name, local_parent, stage_dir):
    local_write_remote(f'{REMOTE_LIVE}/polkadot.zone', local_parent)
    script = f'''set -e
cd {REMOTE_LIVE}
/usr/local/bin/dnssec-signzone921 -S -z -K keys -o polkadot -f polkadot.signed polkadot.zone >/dev/null
/opt/bind921/bin/named-checkzone polkadot polkadot.signed >/dev/null
sudo -n install -m 0644 -o root -g root polkadot.zone {REMOTE_PARENT}/polkadot.zone
sudo -n install -m 0644 -o root -g root polkadot.signed {REMOTE_PARENT}/polkadot.signed
sudo -n systemctl restart alg18-auth.service
sleep 1
systemctl is-active alg18-auth.service
'''
    ssh(script)
    signed = ssh_cat(f'{REMOTE_LIVE}/polkadot.signed').stdout
    open(os.path.join(stage_dir, 'parent.signed'), 'w').write(signed)
    # save active parent zone too
    open(os.path.join(stage_dir, 'polkadot.zone'), 'w').write(local_parent)
    return signed


def preserved_parent_records(orig_zone, parent_text):
    def records(zone, apex):
        return sorted(line.strip() for line in zone.splitlines()
                      if line.strip().startswith(apex))
    return all(records(orig_zone, apex) == records(parent_text, apex)
               for apex in ('probe.polkadot.', 'alg18.polkadot.', 'nineteen.polkadot.'))


def remote_monitor():
    script = '''set -e
echo "auth=$(systemctl is-active alg18-auth.service || true)"
echo "validator=$(systemctl is-active alg18-validator.service || true)"
echo -n "parent_serial="
dig @127.0.0.1 -p 5355 polkadot SOA +short +tcp +time=2 +tries=1 | head -1 | awk '{print $3}'
for z in alg18.polkadot probe.polkadot; do
  echo "===$z==="
  dig @127.0.0.1 -p 5354 $z A +dnssec +tcp +time=2 +tries=1 | grep -E 'status:|flags:'
done
'''
    p = ssh(script)
    out = {'services': {}, 'parent_serial': None, 'regression_raw': p.stdout}
    for line in p.stdout.splitlines():
        if line.startswith('auth='):
            out['services']['auth'] = line.split('=', 1)[1].strip()
        elif line.startswith('validator='):
            out['services']['validator'] = line.split('=', 1)[1].strip()
        elif line.startswith('parent_serial='):
            raw = line.split('=', 1)[1].strip()
            out['parent_serial'] = int(raw) if raw.isdigit() else None
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_db_ds(db_text):
    out = []
    for line in db_text.splitlines():
        parts = line.strip().split('\t')
        if len(parts) == 4:
            out.append(f'{parts[0]} {parts[1]} {parts[2]} {parts[3]}')
    return out


def main():
    global NSD, UB
    ap = argparse.ArgumentParser()
    ap.add_argument('--evidence-dir', default=os.path.join(REPO, 'evidence', 'alg19-polkadot-rollover-20261215'))
    ap.add_argument('--work-dir', default=os.environ.get(
        'POLKADOT_WORK_DIR', os.path.join(REPO, 'work', 'polkadot-rollover-live')))
    ap.add_argument('--ttl', type=int, default=30)
    ap.add_argument('--nsd', default=os.environ.get(
        'POLKADOT_NSD', os.path.join(REPO, 'work', 'bin', 'nsd')))
    ap.add_argument('--unbound', default=os.environ.get(
        'POLKADOT_UNBOUND', os.path.join(REPO, 'work', 'bin', 'unbound')))
    ap.add_argument('--resume-existing', action='store_true',
                    help='resume a failed run where rollover19.polkadot already exists with DS1')
    args = ap.parse_args()
    NSD, UB = args.nsd, args.unbound
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(args.evidence_dir, exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'stages'), exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'logs'), exist_ok=True)
    os.makedirs(os.path.join(args.evidence_dir, 'queries'), exist_ok=True)

    # Keys and DS identity are needed for both fresh and resume preflight.
    keys_dir = os.environ.get(
        'POLKADOT_KEY_DIR', os.path.join(REPO, 'work', 'rollover-keys'))
    k1, k2, z1 = (os.path.join(keys_dir, n) for n in ('k1.pem', 'k2.pem', 'z1.pem'))
    key_hashes_before = {os.path.basename(p): sha256_file(p) for p in (k1, k2, z1)}
    apex = 'rollover19.polkadot.'
    tag1, dig1 = ds_line(apex, k1)
    tag2, dig2 = ds_line(apex, k2)
    ztag = mod.SignerKey(z1, 256, 19).tag
    ds1 = f'{tag1} 19 2 {dig1}'
    ds2 = f'{tag2} 19 2 {dig2}'
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    base = (now - datetime.timedelta(seconds=120)).strftime('%Y%m%d%H%M%S')
    exp = (now + datetime.timedelta(hours=2)).strftime('%Y%m%d%H%M%S')

    # Preflight and remote workspace/keys
    check = ssh(f"sudo -n mariadb registry -N -e \"select name from domain where name='rollover19.polkadot';\"")
    exists = bool(check.stdout.strip())
    if exists and not args.resume_existing:
        raise RuntimeError('rollover19.polkadot already exists in lab registry; use --resume-existing')
    if args.resume_existing and not exists:
        raise RuntimeError('--resume-existing set but rollover19.polkadot is absent')
    if args.resume_existing:
        ssh(f'''set -e
for f in registry.sql polkadot.zone.active polkadot.signed.active polkadot.zone.writer; do
  sudo -n test -s {REMOTE_BACKUP}/$f
done
''')
    ssh(f'''set -e
sudo -n mkdir -p {REMOTE_BACKUP}
if [ ! -s {REMOTE_BACKUP}/registry.sql ]; then sudo -n sh -c "mariadb-dump registry > {REMOTE_BACKUP}/registry.sql"; fi
for f in polkadot.zone polkadot.signed; do
  if [ ! -f {REMOTE_BACKUP}/${{f}}.active ]; then sudo -n cp -a {REMOTE_PARENT}/$f {REMOTE_BACKUP}/${{f}}.active; fi
done
if [ ! -f {REMOTE_BACKUP}/polkadot.zone.writer ]; then sudo -n cp -a {REMOTE_WRITER_ZONE} {REMOTE_BACKUP}/polkadot.zone.writer; fi
rm -rf {REMOTE_LIVE}
mkdir -p {REMOTE_LIVE}/keys
sudo -n cp -a {REMOTE_PARENT_KEYS}/Kpolkadot.+013+44276.key {REMOTE_PARENT_KEYS}/Kpolkadot.+013+44276.private {REMOTE_LIVE}/keys/
sudo -n chown -R {REMOTE_USER}:{REMOTE_USER} {REMOTE_LIVE}
''')
    orig_zone = ssh_cat(f'{REMOTE_BACKUP}/polkadot.zone.active').stdout
    if 'rollover19.polkadot.' in orig_zone:
        raise RuntimeError('pre-rollover parent backup already contains rollover19')
    orig_serial = int(re.search(r'IN SOA\s+\S+\s+\S+\s+(\d+)', orig_zone).group(1))

    if args.resume_existing:
        db = ssh("sudo -n mariadb registry -N -e \"select s.keytag,s.alg,s.digesttype,s.digest from secdns s join domain d on d.id=s.domain_id where d.name='rollover19.polkadot' order by s.keytag;\"").stdout
        if sorted(x.lower() for x in parse_db_ds(db)) != sorted(x.lower() for x in [ds1]):
            raise RuntimeError(f'resume state mismatch: DB DS {parse_db_ds(db)} != DS1')

    stages = [
        dict(name='s0-baseline', ds=[ds1], ksk=k1, extra_ksk=[], expected_tags=sorted([tag1, ztag]),
             expected_sig=[tag1], expected_ds=[tag1], expected_a=[ztag], desc='create domain with DS1; baseline K1/Z1'),
        dict(name='s1-prepublish-k2', ds=[ds1], ksk=k1, extra_ksk=[(k2, False)],
             expected_tags=sorted([tag1, tag2, ztag]), expected_sig=[tag1], expected_ds=[tag1],
             expected_a=[ztag], desc='publish K2 in DNSKEY; K1 signs DNSKEY; DS1 only'),
        dict(name='s2-double-ds', ds=[ds1, ds2], ksk=k1, extra_ksk=[(k2, False)],
             expected_tags=sorted([tag1, tag2, ztag]), expected_sig=[tag1], expected_ds=sorted([tag1, tag2]),
             expected_a=[ztag], desc='EPP add DS2; parent DS1+DS2; K1 signs DNSKEY'),
        dict(name='s3-activate-k2', ds=[ds1, ds2], ksk=k1, extra_ksk=[(k2, True)],
             expected_tags=sorted([tag1, tag2, ztag]), expected_sig=sorted([tag1, tag2]),
             expected_ds=sorted([tag1, tag2]), expected_a=[ztag], desc='K1 and K2 sign DNSKEY; double DS'),
        dict(name='s4-remove-ds1', ds=[ds2], ksk=k1, extra_ksk=[(k2, True)],
             expected_tags=sorted([tag1, tag2, ztag]), expected_sig=sorted([tag1, tag2]),
             expected_ds=[tag2], expected_a=[ztag], desc='EPP remove DS1; parent DS2 only'),
        dict(name='s5-retire-k1', ds=[ds2], ksk=k2, extra_ksk=[],
             expected_tags=sorted([tag2, ztag]), expected_sig=[tag2], expected_ds=[tag2],
             expected_a=[ztag], desc='retire K1; K2 signs DNSKEY; DS2 only'),
        dict(name='s6-rollback-s4', ds=[ds2], ksk=k1, extra_ksk=[(k2, True)],
             expected_tags=sorted([tag1, tag2, ztag]), expected_sig=sorted([tag1, tag2]),
             expected_ds=[tag2], expected_a=[ztag], desc='rollback child to S4 K1+K2 signing using retained K1; parent unchanged DS2',
             no_parent_update=True),
        dict(name='s7-restore-s5', ds=[ds2], ksk=k2, extra_ksk=[],
             expected_tags=sorted([tag2, ztag]), expected_sig=[tag2], expected_ds=[tag2],
             expected_a=[ztag], desc='restore final S5 K2-only child after rollback; parent unchanged DS2',
             no_parent_update=True),
    ]

    # local services
    tunnel_log = open(os.path.join(args.evidence_dir, 'logs', 'tunnel.log'), 'w')
    tunnel = subprocess.Popen(SSH_BASE + ['-o', 'ExitOnForwardFailure=yes',
                                          '-N', '-L',
                                          f'127.0.0.1:{TUNNEL_PORT}:127.0.0.1:5355',
                                          SSH_HOST],
                              stdout=tunnel_log, stderr=subprocess.STDOUT)
    for _ in range(50):
        st, ad, out = vs.dig('dig', TUNNEL_PORT, 'polkadot.', 'SOA')
        if st:
            break
        time.sleep(0.1)
    else:
        raise RuntimeError('SSH tunnel to remote lab host did not answer')
    cached_ub = None
    cached_log = None
    nsd_proc = None
    try:
        epp = None
        if args.resume_existing:
            print('PASS resume existing EPP domain with DS1', flush=True)
        else:
            epp = EPP()
            epp.login()
            avail, raw = epp.check_domain(apex.rstrip('.'))
            if not avail:
                raise RuntimeError('rollover19.polkadot not available at EPP check')
            # Create with embedded DS1 in S0, then close the session.
            ok, codes, raw = epp.create(apex.rstrip('.'), dsdata(tag1, dig1))
            epp.logout()
            epp = None
            if not ok:
                raise RuntimeError(f'EPP create failed {codes}: {raw[:500]}')
            print('PASS EPP create with DS1', flush=True)
        results = []
        cached_started = False
        cached_log_path = os.path.join(args.evidence_dir, 'logs', 'unbound-cached.log')
        cached_log_off = 0
        current_parent_text = None
        current_parent_serial = None
        for idx, stage in enumerate(stages):
            name = stage['name']
            stage_dir = os.path.join(args.evidence_dir, 'stages', name)
            os.makedirs(stage_dir, exist_ok=True)
            if idx in (2, 4):
                epp = EPP()
                epp.login()
                if idx == 2:
                    ok, codes, raw = epp.secdns(apex.rstrip('.'), f'<secDNS:add>{dsdata(tag2, dig2)}</secDNS:add>')
                else:
                    ok, codes, raw = epp.secdns(apex.rstrip('.'), f'<secDNS:rem>{dsdata(tag1, dig1)}</secDNS:rem>')
                epp.logout()
                epp = None
                if not ok:
                    raise RuntimeError(f'EPP update at {name} failed {codes}: {raw[:500]}')
                print(f'PASS EPP update {name}', flush=True)
            db_query = ("sudo -n mariadb registry -N -e \"select s.keytag,s.alg,s.digesttype,s.digest "
                        "from secdns s join domain d on d.id=s.domain_id where d.name='rollover19.polkadot' order by s.keytag;\"")
            if stage.get('no_parent_update'):
                db = ssh(db_query).stdout
                open(os.path.join(stage_dir, 'db-secdns.txt'), 'w').write(db)
                got_ds = parse_db_ds(db)
                if sorted(x.lower() for x in got_ds) != sorted(x.lower() for x in stage['ds']):
                    raise RuntimeError(f'{name}: DB DS {got_ds} != expected {stage["ds"]}')
                parent_signed = ssh_cat(f'{REMOTE_PARENT}/polkadot.signed').stdout
                open(os.path.join(stage_dir, 'parent.signed'), 'w').write(parent_signed)
                remote_parent_zone = ssh_cat(f'{REMOTE_PARENT}/polkadot.zone').stdout
                open(os.path.join(stage_dir, 'polkadot.zone'), 'w').write(remote_parent_zone)
                if current_parent_text is None:
                    current_parent_text = remote_parent_zone
                parent_text = current_parent_text
                expected_serial = current_parent_serial
            else:
                # run parent writer and verify DB
                ssh(f'sudo -n -u {REGISTRY_USER} /usr/bin/php8.5 {REGISTRY_WRITER} >/dev/null 2>&1')
                writer_zone = ssh_cat(REMOTE_WRITER_ZONE).stdout
                open(os.path.join(stage_dir, 'writer.zone'), 'w').write(writer_zone)
                db = ssh(db_query).stdout
                open(os.path.join(stage_dir, 'db-secdns.txt'), 'w').write(db)
                got_ds = parse_db_ds(db)
                if sorted(x.lower() for x in got_ds) != sorted(x.lower() for x in stage['ds']):
                    raise RuntimeError(f'{name}: DB DS {got_ds} != expected {stage["ds"]}')
                expected_serial = orig_serial + 10 + idx * 10
                parent_text, writer_ds = build_parent(orig_zone, expected_serial,
                                                      stage['ds'], args.ttl, writer_zone)
                remote_parent_update(name, parent_text, stage_dir)
                current_parent_text = parent_text
                current_parent_serial = expected_serial
            # child signed zone
            child_signed = sign_child(args.work_dir, stage_dir, name, stage['ksk'], z1,
                                      stage['extra_ksk'], args.ttl, base, exp)
            active_dir = os.path.join(args.work_dir, 'active')
            os.makedirs(active_dir, exist_ok=True)
            shutil.copyfile(child_signed, os.path.join(active_dir, 'child.zone'))
            if nsd_proc:
                stop_proc(nsd_proc)
            nsd_proc = start_nsd(args.work_dir, active_dir, os.path.join(args.evidence_dir, 'logs', 'nsd.log'))
            if not cached_started:
                cached_conf = os.path.join(args.work_dir, 'unbound-cached.conf')
                anchor = 'polkadot. IN DNSKEY 257 3 13 7Alg4tlGtEuWydZunwoR5EYJnwlBhrkCJDXb/m65CtmAul0PDbXqdfMQa8pJXPLSHZ3wOdMrwrfUtU823m4/yQ=='
                unbound_conf(cached_conf, os.path.join(args.work_dir, 'cached-unbound'), UB_PORT, anchor)
                cached_ub, cached_log = start_unbound(
                    cached_conf, UB_PORT, cached_log_path)
                cached_started = True
            # fresh validator
            fresh_conf = os.path.join(args.work_dir, f'fresh-{name}.conf')
            anchor = 'polkadot. IN DNSKEY 257 3 13 7Alg4tlGtEuWydZunwoR5EYJnwlBhrkCJDXb/m65CtmAul0PDbXqdfMQa8pJXPLSHZ3wOdMrwrfUtU823m4/yQ=='
            unbound_conf(fresh_conf, os.path.join(args.work_dir, f'fresh-{name}'), FRESH_PORT, anchor)
            fresh_log_path = os.path.join(stage_dir, 'fresh-unbound.log')
            fresh_ub, fresh_log = start_unbound(fresh_conf, FRESH_PORT, fresh_log_path)
            try:
                # wait startup and query fresh; then wait TTL before cached
                time.sleep(2)
                fresh_q = query_all(FRESH_PORT)
            finally:
                stop_proc(fresh_ub)
                fresh_log.close()
            if idx == 0:
                time.sleep(2)
            else:
                time.sleep(args.ttl + 5)
            cached_q = query_all(UB_PORT)
            time.sleep(0.1)
            with open(cached_log_path, 'rb') as f:
                f.seek(cached_log_off)
                chunk = f.read()
                cached_log_off = f.tell()
            logtext = chunk.decode('utf-8', 'replace')
            logmon = {
                'mtl_success_lines': logtext.count('Full Signature Verification SUCCESS!'),
                'mtl_failure_lines': logtext.count('Full Signature Verification FAILED!'),
                'bogus_lines': logtext.count('thus bogus'),
            }
            # verify fresh and cached
            def expect_ok(q):
                return (q['www']['status'] == 'NOERROR' and q['www']['ad']
                        and q['dnskey']['status'] == 'NOERROR' and q['dnskey']['ad']
                        and q['ds']['status'] == 'NOERROR' and q['ds']['ad'])
            got_tags = vs.parse_dnskeys(cached_q['dnskey']['raw'])
            got_sig = vs.parse_dnskey_rrsig_tags(cached_q['dnskey']['raw'])
            got_ds = vs.parse_ds_tags(cached_q['ds']['raw'])
            got_a = parse_rrsig_a_tags(cached_q['www']['raw'])
            mon = remote_monitor()
            open(os.path.join(stage_dir, 'regression.txt'), 'w').write(mon['regression_raw'].strip() + '\n')
            parent_records_ok = preserved_parent_records(orig_zone, parent_text)
            services_ok = (mon['services'].get('auth') == 'active'
                           and mon['services'].get('validator') == 'active')
            parent_serial_ok = mon['parent_serial'] == expected_serial
            mtl_ok = (logmon['mtl_success_lines'] >= 1
                      and logmon['mtl_failure_lines'] == 0
                      and logmon['bogus_lines'] == 0)
            monitoring = {
                'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'remote': mon,
                'expected_parent_serial': expected_serial,
                'parent_serial_matches': parent_serial_ok,
                'existing_parent_records_preserved': parent_records_ok,
                'cached_unbound_log': logmon,
                'fresh_query_ms': {k: fresh_q[k]['elapsed_ms'] for k in sorted(fresh_q)},
                'cached_query_ms': {k: cached_q[k]['elapsed_ms'] for k in sorted(cached_q)},
            }
            open(os.path.join(stage_dir, 'monitoring.json'), 'w').write(
                json.dumps(monitoring, indent=2, sort_keys=True) + '\n')
            checks = {
                'fresh_secure': expect_ok(fresh_q),
                'cached_secure': expect_ok(cached_q),
                'child_key_tags': got_tags == stage['expected_tags'],
                'dnskey_rrsig_tags': got_sig == stage['expected_sig'],
                'ds_tags': got_ds == stage['expected_ds'],
                'a_rrsig_tags': got_a == stage['expected_a'],
                'monitoring_services_active': services_ok,
                'parent_soa_serial_matches': parent_serial_ok,
                'existing_parent_records_preserved': parent_records_ok,
                'mtl_validation_logged': mtl_ok,
                'alg18_probe_regression_ad': (
                    mon['regression_raw'].count('status: NOERROR') == 2
                    and mon['regression_raw'].count(' ad;') == 2),
            }
            ok = all(checks.values())
            print(('PASS' if ok else 'FAIL') + ' ' + name + ' ' + str(checks), flush=True)
            # save queries
            qtext = []
            for label, q in (('fresh', fresh_q), ('cached', cached_q)):
                for qn in sorted(q):
                    qtext.append(f'=== {label} {qn} status={q[qn]["status"]} ad={q[qn]["ad"]} ===')
                    qtext.append(q[qn]['raw'].rstrip())
            open(os.path.join(args.evidence_dir, 'queries', name + '.txt'), 'w').write('\n'.join(qtext) + '\n')
            results.append({'stage': name, 'description': stage['desc'], 'ok': ok,
                            'checks': checks, 'parent_ds': stage['ds'],
                            'parent_updated': not stage.get('no_parent_update', False),
                            'parent_serial': mon['parent_serial'],
                            'monitoring': monitoring,
                            'got': {'child_key_tags': got_tags, 'dnskey_rrsig_tags': got_sig,
                                    'ds_tags': got_ds, 'a_rrsig_tags': got_a,
                                    'cached_www': cached_q['www']['status'],
                                    'cached_www_ad': cached_q['www']['ad'],
                                    'fresh_www': fresh_q['www']['status'],
                                    'fresh_www_ad': fresh_q['www']['ad']}})
            if not ok:
                raise RuntimeError(f'stage failed: {name}')
        # final old-key/backup and complete-cycle checks
        backup_raw = ssh(f"sudo -n stat -c '%n %s' {REMOTE_BACKUP}/*").stdout.strip()
        backup_sizes = {}
        for line in backup_raw.splitlines():
            if ' ' not in line:
                continue
            path, size = line.rsplit(' ', 1)
            if size.isdigit():
                backup_sizes[os.path.basename(path)] = int(size)
        backups = sorted(backup_sizes)
        key_hashes_after = {os.path.basename(p): sha256_file(p) for p in (k1, k2, z1)}
        keys_present = all(os.path.exists(p) for p in (k1, k2, z1))
        keys_unchanged = key_hashes_before == key_hashes_after
        backups_nonempty = all(v > 0 for v in backup_sizes.values())
        by_name = {r['stage']: r for r in results}
        final = by_name.get('s7-restore-s5') or (results[-1] if results else None)
        rollback = by_name.get('s6-rollback-s4')
        final_tags = final['got']['child_key_tags'] if final else []
        final_ds = final['got']['ds_tags'] if final else []
        final_k1_absent = tag1 not in final_tags
        rollback_used_k1 = bool(rollback and rollback['ok']
                                and tag1 in rollback['got']['child_key_tags']
                                and tag1 in rollback['got']['dnskey_rrsig_tags'])
        all_monitoring_ok = all(
            r['checks']['monitoring_services_active']
            and r['checks']['parent_soa_serial_matches']
            and r['checks']['existing_parent_records_preserved']
            and r['checks']['mtl_validation_logged']
            and r['checks']['alg18_probe_regression_ad']
            for r in results)
        failures = sum(0 if r['ok'] else 1 for r in results)
        canary_complete = (failures == 0 and len(results) == 8
                           and rollback_used_k1
                           and final_tags == sorted([tag2, ztag])
                           and final_ds == [tag2] and final_k1_absent
                           and keys_present and keys_unchanged
                           and backups_nonempty and all_monitoring_ok)
        summary = {
            'description': 'Live registry/lab-host .polkadot algorithm-19 KSK rollover drill with rollback and restore',
            'domain': apex, 'ttl': args.ttl, 'base_time': base, 'expiration': exp,
            'parent_zone': 'polkadot.', 'child_zone': apex,
            'trust_anchor_parent_dnskey': '7Alg4tlGtEuWydZunwoR5EYJnwlBhrkCJDXb/m65CtmAul0PDbXqdfMQa8pJXPLSHZ3wOdMrwrfUtU823m4/yQ==',
            'ds': {'k1': ds1, 'k2': ds2},
            'planned_stages': [r['stage'] for r in results[:6]],
            'rollback_stages': [r['stage'] for r in results[6:]],
            'stages': results, 'failures': failures,
            'backups': backups, 'backup_sizes': backup_sizes,
            'pre_rollover_backup_excludes_rollover19': 'rollover19.polkadot.' not in orig_zone,
            'old_key_retention': {
                'k1_present': os.path.exists(k1),
                'k2_present': os.path.exists(k2),
                'z1_present': os.path.exists(z1),
                'hashes_before': key_hashes_before,
                'hashes_after': key_hashes_after,
                'unchanged': keys_unchanged,
                'rollback_used_retained_k1': rollback_used_k1,
                'final_dnskey_omits_k1': final_k1_absent,
            },
            'monitoring': {
                'all_stages_services_active': all(r['checks']['monitoring_services_active'] for r in results),
                'all_stages_parent_serial_matches': all(r['checks']['parent_soa_serial_matches'] for r in results),
                'all_stages_parent_records_preserved': all(r['checks']['existing_parent_records_preserved'] for r in results),
                'all_stages_mtl_validation_logged': all(r['checks']['mtl_validation_logged'] for r in results),
                'all_stages_alg18_probe_regression_ad': all(r['checks']['alg18_probe_regression_ad'] for r in results),
            },
            'final_state': {
                'stage': final['stage'] if final else None,
                'child_key_tags': final_tags,
                'ds_tags': final_ds,
                'k1_absent': final_k1_absent,
                'kept': bool(final and final['ok']),
            },
            'canary_complete_cycle': canary_complete,
        }
        with open(os.path.join(args.evidence_dir, 'report.json'), 'w') as f:
            json.dump(summary, f, indent=2, sort_keys=True)
            f.write('\n')
        print(f"live drill {len(results)} stages, {failures} failed; canary_complete_cycle={canary_complete}", flush=True)
        return 0 if failures == 0 else 1
    finally:
        try:
            if 'epp' in locals() and epp is not None:
                try:
                    epp.logout()
                except Exception:
                    pass
        except Exception:
            pass
        stop_proc(nsd_proc)
        stop_proc(cached_ub)
        if cached_log:
            cached_log.close()
        stop_proc(tunnel)
        tunnel_log.close()


if __name__ == '__main__':
    sys.exit(main())
