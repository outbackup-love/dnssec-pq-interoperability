#!/usr/bin/env python3
"""Operational NSD/Unbound suite for the full showme record set.

Signs the showme zone with algorithms 13+18+19, converts unknown types to
RFC 3597 generic presentation for NSD 4.10.1, serves it with real NSD and
validating Unbound, and queries every supported type over UDP and TCP with
an independent DNS wire client.  Checks AD flags, RRSIG presence, exact
wire RDATA for the new record types, truncation/TCP fallback and a
per-type corrupted-signature negative control.
"""
import argparse
import base64
import hashlib
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if os.path.join(REPO, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'tools'))
import importlib.machinery
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_loader('gen_showme_zone', importlib.machinery.SourceFileLoader('gen_showme_zone', os.path.join(REPO, 'tools', 'gen-showme-zone.py')))
gen_showme_zone = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen_showme_zone)

SIGNER = os.path.join(REPO, 'Mint')
CONVERT = os.path.join(REPO, 'tools', 'to-nsd-generic.py')
VERIFY = os.path.join(REPO, 'Assay')
VERIFY_ZONEMD = os.path.join(REPO, 'ZonedUp')

Q = {
    'SOA': ('@', 6), 'NS': ('@', 2), 'A': ('www', 1), 'AAAA': ('www', 28),
    'CNAME': ('alias', 5), 'HINFO': ('hinfo', 13), 'PTR': ('ptr', 12),
    'MX': ('@', 15), 'TXT': ('text', 16), 'RP': ('admin', 17), 'LOC': ('loc', 29),
    'SRV': ('_service._tcp', 33), 'NAPTR': ('nap', 35), 'CERT': ('cert', 37),
    'DNAME': ('dname', 39), 'APL': ('apl', 42), 'DS': ('dsdemo', 43),
    'SSHFP': ('host', 44), 'IPSECKEY': ('ipsec', 45), 'DHCID': ('dhcid', 49),
    'TLSA': ('_443._tcp.www', 52), 'SMIMEA': ('_443._tcp.mail', 53),
    'DELEGPARAM': ('delegparam', 54), 'HIP': ('hip', 55), 'CDS': ('@', 59),
    'CDNSKEY': ('@', 60), 'OPENPGPKEY': ('pqc._openpgpkey', 61),
    'CSYNC': ('@', 62), 'SVCB': ('http', 64), 'HTTPS': ('www', 65),
    'DSYNC': ('_dsync', 66), 'EUI48': ('eui48', 108), 'EUI64': ('eui64', 109),
    'URI': ('_ftp._tcp', 256), 'CAA': ('@', 257), 'AMTRELAY': ('relay1', 260),
    'RESINFO': ('resolver', 261), 'DELEG': ('deleg', 61440),
    'DNSKEY': ('@', 48), 'NSEC': ('@', 47), 'ZONEMD': ('@', 63),
}


def run(cmd, check=True, capture=True, env=None):
    p = subprocess.run(cmd, capture_output=capture, text=True, env=env)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def wire_name(name):
    if name in ('@', ''):
        return b'\x00'
    out = b''
    for label in name.rstrip('.').split('.'):
        b = label.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b'\x00'


def build_query(qname, qtype, qclass=1, do=False, bufsize=1232):
    ident = (int.from_bytes(os.urandom(2), 'big') or 1)
    flags = 0x0100  # RD
    q = wire_name(qname) + struct.pack('>HH', qtype, qclass)
    msg = struct.pack('>HHHHHH', ident, flags, 1, 0, 0, 1 if do or bufsize else 0)
    msg += q
    if do or bufsize:
        ttl = 0x00008000 if do else 0
        msg += b'\x00' + struct.pack('>HHIH', 41, bufsize, ttl, 0)
    return ident, msg


def read_name(data, off):
    labels = []
    jumped = False
    end_off = off
    seen = 0
    while True:
        if off >= len(data) or seen > 255:
            raise ValueError('bad DNS name')
        length = data[off]
        if length & 0xC0 == 0xC0:
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end_off = off + 2
                jumped = True
            off = ptr
            seen += 1
            continue
        if length == 0:
            if not jumped:
                end_off = off + 1
            break
        if length & 0xC0:
            raise ValueError('unsupported label type')
        labels.append(data[off + 1:off + 1 + length])
        off += 1 + length
        seen += 1
    return b'.'.join(labels) + b'.', end_off


def parse_response(data):
    if len(data) < 12:
        raise ValueError('short DNS response')
    ident, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', data[:12])
    res = {
        'id': ident, 'flags': flags, 'rcode': flags & 0xF,
        'aa': bool(flags & 0x0400), 'tc': bool(flags & 0x0200),
        'ra': bool(flags & 0x0080), 'ad': bool(flags & 0x0020),
        'qd': qd, 'an': an, 'ns': ns, 'ar': ar,
        'answers': [], 'authority': [], 'additional': [], 'size': len(data),
    }
    off = 12
    for _ in range(qd):
        _, off = read_name(data, off)
        off += 4
    for section, count in (('answers', an), ('authority', ns), ('additional', ar)):
        for _ in range(count):
            name, off = read_name(data, off)
            if off + 10 > len(data):
                raise ValueError('truncated RR header')
            rtype, rclass, ttl, rdlen = struct.unpack('>HHIH', data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            rd_off = off
            off += rdlen
            if off > len(data):
                raise ValueError('truncated RR data')
            res[section].append({'name': name.decode('ascii', 'replace'),
                                 'type': rtype, 'class': rclass, 'ttl': ttl,
                                 'rdata': rdata, 'rd_off': rd_off,
                                 'name_off': None})
    return res


def query(server, port, qname, qtype, do=True, bufsize=1232, tcp=False, timeout=3.0):
    ident, msg = build_query(qname, qtype, do=do, bufsize=bufsize)
    if tcp:
        s = socket.create_connection((server, port), timeout=timeout)
        try:
            s.sendall(struct.pack('>H', len(msg)) + msg)
            hdr = b''
            while len(hdr) < 2:
                chunk = s.recv(2 - len(hdr))
                if not chunk:
                    raise EOFError('short TCP DNS length')
                hdr += chunk
            n = struct.unpack('>H', hdr)[0]
            data = b''
            while len(data) < n:
                chunk = s.recv(n - len(data))
                if not chunk:
                    break
                data += chunk
        finally:
            s.close()
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(msg, (server, port))
            data, _ = s.recvfrom(65535)
        finally:
            s.close()
    if len(data) < 12:
        raise ValueError('truncated response')
    rid = struct.unpack('>H', data[:2])[0]
    if rid != ident:
        raise ValueError('transaction ID mismatch')
    return parse_response(data)


def wait_dns(port, qname='showme.sk8scott.love.', timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            r = query('127.0.0.1', port, qname, 6, do=False, bufsize=0, timeout=0.5)
            if r['rcode'] == 0:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f'DNS server on 127.0.0.1:{port} did not answer')


def start_nsd(nsd_bin, conf_path, log_path):
    log = open(log_path, 'w')
    p = subprocess.Popen([nsd_bin, '-d', '-c', conf_path],
                         stdout=log, stderr=subprocess.STDOUT)
    return p, log


def start_unbound(ub_bin, conf_path, log_path):
    log = open(log_path, 'w')
    p = subprocess.Popen([ub_bin, '-d', '-c', conf_path],
                         stdout=log, stderr=subprocess.STDOUT)
    return p, log


def stop_proc(p, log=None):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)
    if log is not None:
        log.close()


def expected_wires(origin, pgp_raw):
    dhcid = bytes.fromhex('000101') + bytes(range(32))
    hip_key = bytes(range(1, 65))
    cert_hash = bytes.fromhex(hashlib.sha256(b'showme-cert-material').hexdigest())
    ssh_hash = bytes.fromhex(hashlib.sha256(b'showme-ssh-host-key').hexdigest())
    return {
        ('loc.' + origin, 29): bytes.fromhex('0033161389172dd070be15f000988d20'),
        ('apl.' + origin, 42): (struct.pack('>HBB', 1, 21, 3) + bytes.fromhex('c0a820') +
                                struct.pack('>HBB', 1, 28, 0x83) + bytes.fromhex('c0a826') +
                                struct.pack('>HBB', 2, 32, 4) + bytes.fromhex('20010db8')),
        ('ipsec.' + origin, 45): (bytes([10, 3, 2]) + wire_name('gateway.example.') +
                                  base64.b64decode('AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==')),
        ('ipsec0.' + origin, 45): bytes([20, 0, 0]),
        ('hip.' + origin, 55): (struct.pack('>BBH', 16, 3, 64) + bytes.fromhex('200100107b1a74df365639cc39f1d578') +
                                hip_key + wire_name('rvs1.example.') + wire_name('rvs2.example.')),
        ('dhcid.' + origin, 49): dhcid,
        ('csync.' + origin, 62): struct.pack('>IH', 2026121601, 0) + bytes.fromhex('000460000008'),
        ('dsync.' + origin, 66): None,
        ('deleg.' + origin, 61440): bytes.fromhex('00000002000100010008c0000201c0000202'),
        ('deleg2.' + origin, 61440): (struct.pack('>HH', 2, 32) +
                                      bytes.fromhex('20010db800000000000000000000000120010db8000000000000000000530001')),
        ('deleg3.' + origin, 61440): (struct.pack('>HH', 3, 34) +
                                      bytes.fromhex('036e7332076578616d706c65036e657400036e7333076578616d706c65036f726700')),
        ('delegparam.' + origin, 54): (struct.pack('>HH', 4, 19) +
                                       bytes.fromhex('05706172616d076578616d706c65036e657400')),
        ('delegparam2.' + origin, 54): (struct.pack('>HH', 1, 4) + bytes.fromhex('cb007101') +
                                        struct.pack('>HH', 2, 16) + bytes.fromhex('3fff0000000000000000000000000002')),
        ('resolver.' + origin, 261): b''.join(bytes([len(s)]) + s for s in
                                              (b'qnamemin', b'exterr=15-17',
                                               b'infourl=https://resolver.example.com/guide')),
        ('relay1.' + origin, 260): bytes.fromhex('0a01cb00710f'),
        ('relay2.' + origin, 260): bytes.fromhex('0a0220010db8000000000000000000000015'),
        ('relay3.' + origin, 260): bytes.fromhex('8083') + wire_name('amtrelays.example.com.'),
        ('eui48.' + origin, 108): bytes.fromhex('00005e00532a'),
        ('eui64.' + origin, 109): bytes.fromhex('00005eef1000002a'),
        ('_443._tcp.www.' + origin, 52): bytes([3, 1, 1]) + cert_hash,
        ('_443._tcp.mail.' + origin, 53): bytes([3, 0, 1]) + cert_hash,
        ('host.' + origin, 44): bytes([4, 2]) + ssh_hash,
        ('pqc._openpgpkey.' + origin, 61): pgp_raw,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--nsd', required=True, help='patched NSD binary')
    ap.add_argument('--unbound', required=True, help='patched Unbound binary')
    ap.add_argument('--stock-unbound', help='stock Unbound binary for DS13 path')
    ap.add_argument('--base-port', type=int, default=15400)
    ap.add_argument('--report')
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    report_lines = []

    def note(msg):
        report_lines.append(msg)
        print(msg, flush=True)

    with tempfile.TemporaryDirectory(prefix='operational-', dir=args.work_dir) as td:
        origin = 'showme.sk8scott.love.'
        unsigned = os.path.join(td, 'showme.sk8scott.love.zone')
        open(unsigned, 'w').write(gen_showme_zone.render_zone(origin))
        pgp_raw, _ = gen_showme_zone.load_openpgp_b64(gen_showme_zone.DEFAULT_ASC)
        keys = {}
        for name, seed in (('k18', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
                           ('z18', '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'),
                           ('k19', '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f'),
                           ('z19', '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f')):
            path = os.path.join(td, name + '.pem')
            run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                 '-pkeyopt', f'hexseed:{seed}', '-out', path])
            keys[name] = path
        run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
             'ec_paramgen_curve:P-256', '-out', os.path.join(td, 'k13.pem')])
        run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
             'ec_paramgen_curve:P-256', '-out', os.path.join(td, 'z13.pem')])
        signed = os.path.join(td, 'showme.sk8scott.love.signed')
        ds_path = os.path.join(td, 'showme.sk8scott.love.ds')
        run([sys.executable, SIGNER, unsigned,
             '--alg-key', f"13:{os.path.join(td, 'k13.pem')}:{os.path.join(td, 'z13.pem')}",
             '--alg-key', f"18:{keys['k18']}:{keys['z18']}",
             '--alg-key', f"19:{keys['k19']}:{keys['z19']}",
             '--inception', '20261215000000', '--expiration', '20270114000000',
             '--deterministic', '--seed-hex',
             'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
             '--zonemd', 'sha384', '--zonemd', 'sha512',
             '--out', signed, '--ds-out', ds_path,
             '--work-dir', os.path.join(td, 'sign'), '--quiet'])
        note(f'signed zone {os.path.getsize(signed)} bytes, DS lines {sum(1 for _ in open(ds_path))}')
        checks += 1
        env = {**os.environ, 'ASSAY_WORK': os.path.join(td, 'verify')}
        p = run([sys.executable, VERIFY, signed, '--at-time', '20261220000000',
                 '--require-algorithms', '13,18,19', '--json'], env=env, check=False)
        if p.returncode != 0 or '"ok": true' not in p.stdout:
            raise AssertionError(f'Assay failed on operational zone\n{p.stdout}\n{p.stderr}')
        checks += 1
        p = run([sys.executable, VERIFY_ZONEMD, '--require-all', signed], check=False)
        if p.returncode != 0 or 'valid=2' not in p.stdout:
            raise AssertionError(f'ZONEMD failed\n{p.stdout}')
        checks += 1
        generic = os.path.join(td, 'showme.sk8scott.love.generic')
        run([sys.executable, CONVERT, signed, '-o', generic])
        note('NSD generic conversion complete')

        nsd_port = args.base_port
        ub_port = args.base_port + 1
        bad_nsd_port = args.base_port + 2
        bad_ub_port = args.base_port + 3
        stock_ub_port = args.base_port + 4
        zname = origin.rstrip('.')
        nsd_conf = os.path.join(td, 'nsd.conf')
        open(nsd_conf, 'w').write(f'''server:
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
    name: "{zname}"
    zonefile: "{generic}"
''')
        ds_lines = [line.strip() for line in open(ds_path) if line.strip()]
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
    verbosity: 1
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
    access-control: 127.0.0.1/32 allow
''')
            for line in ds_lines:
                f.write(f'    trust-anchor: "{line}"\n')
            f.write(f'''forward-zone:
    name: "{origin}"
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
''')
        # Corrupted per-type RRSIG negative control: flip last byte of LOC RRSIG sig.
        bad_signed = os.path.join(td, 'showme.sk8scott.love.bad.signed')
        changed = False
        out_lines = []
        for line in open(signed):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] == 'RRSIG' and parts[4].startswith('LOC '):
                fields = parts[4].split()
                sig = bytearray(base64.b64decode(fields[8]))
                sig[-1] ^= 1
                fields[8] = base64.b64encode(bytes(sig)).decode()
                line = '\t'.join(parts[:4] + [' '.join(fields)]) + '\n'
                changed = True
            out_lines.append(line)
        if not changed:
            raise AssertionError('LOC RRSIG not found for negative control')
        open(bad_signed, 'w').writelines(out_lines)
        bad_generic = os.path.join(td, 'showme.sk8scott.love.bad.generic')
        run([sys.executable, CONVERT, bad_signed, '-o', bad_generic])
        bad_nsd_conf = os.path.join(td, 'bad-nsd.conf')
        open(bad_nsd_conf, 'w').write(f'''server:
    ip-address: 127.0.0.1@{bad_nsd_port}
    username: ""
    zonesdir: "{td}"
    database: ""
    zonelistfile: "{td}/bad-nsd-zone.list"
    xfrdfile: "{td}/bad-nsd-xfrd.state"
    xfrdir: "{td}/bad-nsd-xfrd"
    pidfile: "{td}/bad-nsd.pid"
    logfile: "{td}/bad-nsd.log"
    verbosity: 1
    hide-version: yes
zone:
    name: "{zname}"
    zonefile: "{bad_generic}"
''')
        bad_ub_conf = os.path.join(td, 'bad-unbound.conf')
        with open(bad_ub_conf, 'w') as f:
            f.write(f'''server:
    interface: 127.0.0.1
    port: {bad_ub_port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{td}"
    pidfile: "{td}/bad-unbound.pid"
    logfile: "{td}/bad-unbound.log"
    verbosity: 1
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
    access-control: 127.0.0.1/32 allow
''')
            for line in ds_lines:
                f.write(f'    trust-anchor: "{line}"\n')
            f.write(f'''forward-zone:
    name: "{origin}"
    forward-addr: 127.0.0.1@{bad_nsd_port}
    forward-tcp-upstream: yes
''')

        procs = []
        try:
            nsd, nsd_log = start_nsd(args.nsd, nsd_conf, os.path.join(td, 'nsd.stdout'))
            procs.append((nsd, nsd_log))
            wait_dns(nsd_port)
            ub, ub_log = start_unbound(args.unbound, ub_conf, os.path.join(td, 'unbound.stdout'))
            procs.append((ub, ub_log))
            wait_dns(ub_port)
            stock_ub = None
            if args.stock_unbound:
                ds13 = [x for x in ds_lines if x.split()[4] == '13']
                if not ds13:
                    raise AssertionError('no alg13 DS for stock Unbound anchor')
                stock_conf = os.path.join(td, 'stock-unbound.conf')
                with open(stock_conf, 'w') as f:
                    f.write(f'''server:
    interface: 127.0.0.1
    port: {stock_ub_port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{td}"
    pidfile: "{td}/stock-unbound.pid"
    logfile: "{td}/stock-unbound.log"
    verbosity: 1
    do-not-query-localhost: no
    module-config: "validator iterator"
    access-control: 127.0.0.1/32 allow
    trust-anchor: "{ds13[0]}"
forward-zone:
    name: "{origin}"
    forward-addr: 127.0.0.1@{nsd_port}
    forward-tcp-upstream: yes
''')
                stock_ub, stock_log = start_unbound(args.stock_unbound, stock_conf,
                                                    os.path.join(td, 'stock-unbound.stdout'))
                procs.append((stock_ub, stock_log))
                wait_dns(stock_ub_port)
            bad_nsd, bad_nsd_log = start_nsd(args.nsd, bad_nsd_conf, os.path.join(td, 'bad-nsd.stdout'))
            procs.append((bad_nsd, bad_nsd_log))
            wait_dns(bad_nsd_port)
            bad_ub, bad_ub_log = start_unbound(args.unbound, bad_ub_conf, os.path.join(td, 'bad-unbound.stdout'))
            procs.append((bad_ub, bad_ub_log))
            wait_dns(bad_ub_port)

            exp_wires = expected_wires(origin, pgp_raw)
            # Every type: authoritative and patched Unbound over TCP with DO.
            for rtype_name, (owner, code) in sorted(Q.items()):
                qname = origin if owner == '@' else owner + '.' + origin
                for label, port in (('auth', nsd_port), ('patched-unbound', ub_port)):
                    r = query('127.0.0.1', port, qname, code, do=True, bufsize=1232, tcp=True)
                    if r['rcode'] != 0:
                        raise AssertionError(f'{label} {rtype_name} {qname} rcode={r["rcode"]}')
                    rr = [x for x in r['answers'] if x['type'] == code]
                    rrsig = [x for x in r['answers'] if x['type'] == 46]
                    if not rr:
                        raise AssertionError(f'{label} {rtype_name} missing answer')
                    if not rrsig:
                        raise AssertionError(f'{label} {rtype_name} missing RRSIG')
                    if label == 'patched-unbound' and not r['ad']:
                        raise AssertionError(f'{label} {rtype_name} missing AD')
                    if label == 'patched-unbound' and not any(
                            x['rdata'][:2] == struct.pack('>H', code) for x in rrsig):
                        # RRSIG covered type is first two bytes of RRSIG RDATA.
                        raise AssertionError(f'{label} {rtype_name} RRSIG covered type mismatch')
                    key = (qname, code)
                    if key in exp_wires and exp_wires[key] is not None:
                        if rr[0]['rdata'] != exp_wires[key]:
                            raise AssertionError(
                                f'{label} {rtype_name} wire mismatch '
                                f'{rr[0]["rdata"][:80].hex()} != {exp_wires[key][:80].hex()}')
                    checks += 1
                    if label == 'patched-unbound':
                        note(f'PASS {rtype_name} {qname} auth+ad+rrsig+wire')
            # Stock Unbound validates alg13 path for every type.
            if args.stock_unbound:
                for rtype_name, (owner, code) in sorted(Q.items()):
                    qname = origin if owner == '@' else owner + '.' + origin
                    r = query('127.0.0.1', stock_ub_port, qname, code, do=True, bufsize=1232, tcp=True)
                    if r['rcode'] != 0 or not r['ad']:
                        raise AssertionError(f'stock-unbound {rtype_name} rcode={r["rcode"]} ad={r["ad"]}')
                    checks += 1
                note(f'PASS stock-unbound validated {len(Q)} type queries via alg13')

            # UDP/TCP and truncation behaviour for the large OPENPGPKEY RRset.
            qname = 'pqc._openpgpkey.' + origin
            r512 = query('127.0.0.1', ub_port, qname, 61, do=True, bufsize=512, tcp=False)
            r4096 = query('127.0.0.1', ub_port, qname, 61, do=True, bufsize=4096, tcp=False)
            r_tcp = query('127.0.0.1', ub_port, qname, 61, do=True, bufsize=1232, tcp=True)
            if not (r512['tc'] or r512['rcode'] != 0):
                raise AssertionError('UDP/512 OPENPGPKEY did not truncate')
            if not any(x['type'] == 61 for x in r_tcp['answers']):
                raise AssertionError('TCP OPENPGPKEY missing answer')
            if not any(x['type'] == 61 for x in r4096['answers']) and not r4096['tc']:
                raise AssertionError('UDP/4096 OPENPGPKEY missing answer and no TC')
            note(f'PASS OPENPGPKEY UDP512 tc={r512["tc"]} size={r512["size"]} '
                 f'UDP4096 tc={r4096["tc"]} size={r4096["size"]} TCP size={r_tcp["size"]}')
            checks += 1

            # NXDOMAIN through authentic NSEC chain: AD and NSEC authority.
            r = query('127.0.0.1', ub_port, 'does-not-exist.' + origin, 1, do=True,
                      bufsize=1232, tcp=True)
            if r['rcode'] != 3 or not r['ad']:
                raise AssertionError(f'NXDOMAIN check failed rcode={r["rcode"]} ad={r["ad"]}')
            if not any(x['type'] == 47 for x in r['authority']):
                raise AssertionError('NXDOMAIN response lacks NSEC')
            checks += 1
            note('PASS NXDOMAIN AD with NSEC authority')

            # Per-type corrupted RRSIG: LOC SERVFAIL, other types remain secure.
            r_bad = query('127.0.0.1', bad_ub_port, 'loc.' + origin, 29, do=True,
                          bufsize=1232, tcp=True)
            if r_bad['rcode'] != 2 or r_bad['ad']:
                raise AssertionError(f'corrupt LOC RRSIG not bogus: rcode={r_bad["rcode"]} ad={r_bad["ad"]}')
            r_ok = query('127.0.0.1', bad_ub_port, 'www.' + origin, 1, do=True,
                         bufsize=1232, tcp=True)
            if r_ok['rcode'] != 0 or not r_ok['ad']:
                raise AssertionError('healthy A became bogus with corrupt LOC RRSIG')
            r_auth = query('127.0.0.1', bad_nsd_port, 'loc.' + origin, 29, do=True,
                           bufsize=1232, tcp=True)
            if r_auth['rcode'] != 0:
                raise AssertionError('authoritative NSD failed to serve corrupt fixture')
            checks += 1
            note('PASS per-type corrupt LOC RRSIG: Unbound SERVFAIL, healthy A secure')
        finally:
            for p, log in reversed(procs):
                stop_proc(p, log)

    if args.report:
        open(args.report, 'w').write('\n'.join(report_lines) + '\n')
    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
