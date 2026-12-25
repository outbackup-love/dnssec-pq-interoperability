#!/usr/bin/env python3
"""Loopback experiment: selective RRSIG omission over UDP vs TCP.

Runs a local TCP DNS responder serving a synthetic 13+19 signed answer,
starts tools/selective-rrsig-proxy.py in front of it, and compares the
UDP (reduced) and TCP (full) responses. No external network or authority
is touched.
"""
import importlib.util
import os
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SRR = load_mod('srr', os.path.join(REPO, 'tools', 'selective-rrsig-proxy.py'))
TS = load_mod('ts', os.path.join(REPO, 'tests', 'test-selective-rrsig.py'))

APEX = 'multialg.test.'
msg = TS.TestSelectiveRRSIGOmission().make_rrset_msg(
    {13: 1, 19: 1}, apex_name=APEX, include_dnskey=False)

UPSTREAM_PORT = 11054
PROXY_PORT = 11055
stop = threading.Event()


def upstream_server(srv):
    while not stop.is_set():
        try:
            srv.settimeout(0.2)
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            hdr = conn.recv(2)
            if len(hdr) < 2:
                continue
            n = struct.unpack('>H', hdr)[0]
            data = b''
            while len(data) < n:
                chunk = conn.recv(n - len(data))
                if not chunk:
                    break
                data += chunk
            m = dict(msg)
            m['id'] = struct.unpack('>H', data[:2])[0]
            m['flags'] = m.get('flags', 0) | 0x8400  # QR + AA
            wire = SRR.build_response_wire(m)
            conn.sendall(struct.pack('>H', len(wire)) + wire)
        except Exception as exc:
            print('upstream error:', exc, file=sys.stderr)
        finally:
            conn.close()


def query_wire(qid=0x2222):
    body = TS.wire_name(APEX) + struct.pack('>HH', 1, 1)
    opt = b'\x00' + struct.pack('>HHIH', 41, 1232, 0x00008000, 0)
    return struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 1) + body + opt


def algs_of(wire):
    m = SRR.unpack_dns_message(wire)
    algs = []
    for rr in m.get('answers', []):
        if rr['rtype'] == 46:
            info = SRR.extract_rrsig_info(rr['rdata'])
            algs.append(info['algorithm'])
    return m, sorted(algs)


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', UPSTREAM_PORT))
    srv.listen(5)
    th = threading.Thread(target=upstream_server, args=(srv,), daemon=True)
    th.start()

    log_path = os.path.join(HERE, 'proxy.log')
    logf = open(log_path, 'w')
    proxy = subprocess.Popen(
        [sys.executable, os.path.join(REPO, 'tools', 'selective-rrsig-proxy.py'),
         '--upstream', '127.0.0.1', '--upstream-port', str(UPSTREAM_PORT),
         '--listen-address', '127.0.0.1', '--listen-port', str(PROXY_PORT),
         '--reference-alg', '13', '19', '--log'],
        stdout=logf, stderr=logf)
    # wait for the proxy UDP socket
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(1.0)
    for _ in range(40):
        try:
            udp.sendto(query_wire(), ('127.0.0.1', PROXY_PORT))
            udp_resp, _ = udp.recvfrom(65535)
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise SystemExit('proxy did not answer')

    udp_msg, udp_algs = algs_of(udp_resp)
    print('UDP response bytes: %d' % len(udp_resp))
    print('UDP RRSIG algorithms: %s' % udp_algs)
    print('UDP TC bit: %s' % bool(udp_msg['flags'] & 0x0200))

    tcp = socket.create_connection(('127.0.0.1', PROXY_PORT), timeout=5)
    q = query_wire(0x3333)
    tcp.sendall(struct.pack('>H', len(q)) + q)
    hdr = tcp.recv(2)
    n = struct.unpack('>H', hdr)[0]
    data = b''
    while len(data) < n:
        chunk = tcp.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    tcp.close()
    tcp_msg, tcp_algs = algs_of(data)
    print('TCP response bytes: %d' % len(data))
    print('TCP RRSIG algorithms: %s' % tcp_algs)
    print('TCP TC bit: %s' % bool(tcp_msg['flags'] & 0x0200))

    # dig presentation view over UDP (TC ignored)
    dg = subprocess.run(
        ['dig', '@127.0.0.1', '-p', str(PROXY_PORT), APEX, 'A', '+dnssec',
         '+ignore', '+bufsize=1232', '+time=2', '+tries=1'],
        capture_output=True, text=True)
    print('--- dig UDP (first 40 lines) ---')
    print('\n'.join(dg.stdout.splitlines()[:40]))

    proxy.terminate()
    proxy.wait(timeout=5)
    stop.set()
    srv.close()
    logf.close()
    print('proxy log:')
    print(open(log_path).read().strip())


if __name__ == '__main__':
    main()
