#!/usr/bin/env python3
"""Probe encrypted DNS stream transports against the Kenzie validator.

Usage:
  python3 dns-probe-dot.py --host kenzie.outbackup.love --name algorithm-apostle.com --type SOA --mode dot
  python3 dns-probe-dot.py --host kenzie.outbackup.love --name zone-zealot.net --type A --mode doh

Modes: dot (DNS over TLS, port 853), doh (DNS over HTTPS POST, port 4443 path /dns-query).
Stdlib only.
"""
import argparse
import base64
import os
import socket
import ssl
import struct
import subprocess
import urllib.request


def wire_name(name):
    out = b''
    for part in name.rstrip('.').split('.'):
        if part:
            enc = part.encode('ascii')
            out += bytes([len(enc)]) + enc
    return out + b'\x00'


def build_query(name, qtype, bufsize=1232):
    qtype_code = {'A': 1, 'NS': 2, 'SOA': 6, 'TXT': 16, 'DS': 43,
                  'DNSKEY': 48}.get(qtype.upper())
    if qtype_code is None:
        raise SystemExit('unsupported qtype')
    qid = 0x4B21
    header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 1)
    q = wire_name(name) + struct.pack('>HH', qtype_code, 1)
    opt = b'\x00' + struct.pack('>HHIH', 41, bufsize, 0x00008000, 0)
    return header + q + opt


def parse_header(resp):
    if len(resp) < 12:
        raise SystemExit('short response (%d bytes)' % len(resp))
    qid, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', resp[:12])
    rcode = flags & 0xF
    return {
        'id': qid, 'flags': flags, 'rcode': rcode,
        'qr': bool(flags & 0x8000), 'aa': bool(flags & 0x0400),
        'tc': bool(flags & 0x0200), 'rd': bool(flags & 0x0100),
        'ra': bool(flags & 0x0080), 'ad': bool(flags & 0x0020),
        'qd': qd, 'an': an, 'ns': ns, 'ar': ar, 'size': len(resp),
    }


def query_dot(host, port, query):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(['dot'])
    raw = socket.create_connection((host, port), timeout=8)
    with ctx.wrap_socket(raw, server_hostname=host) as tls:
        tls.sendall(struct.pack('>H', len(query)) + query)
        hdr = tls.recv(2)
        if len(hdr) < 2:
            raise SystemExit('no length from DoT')
        n = struct.unpack('>H', hdr)[0]
        data = b''
        while len(data) < n:
            chunk = tls.recv(n - len(data))
            if not chunk:
                break
            data += chunk
        return data


def query_doh(url, query):
    # The dnsdist DoH frontend accepts HTTP/2 (HTTP/1.1 returns 505); use curl.
    p = subprocess.run(
        ['curl', '--http2', '-sS', '--max-time', '10',
         '-H', 'accept: application/dns-message',
         '-H', 'content-type: application/dns-message',
         '--data-binary', '@-', url],
        input=query, capture_output=True)
    if p.returncode != 0:
        raise SystemExit('curl failed: %s' % p.stderr.decode(errors='replace'))
    return p.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='kenzie.outbackup.love')
    ap.add_argument('--port', type=int, default=None)
    ap.add_argument('--name', default='algorithm-apostle.com')
    ap.add_argument('--type', default='SOA')
    ap.add_argument('--mode', choices=('dot', 'doh'), default='dot')
    ap.add_argument('--url', default=None)
    ap.add_argument('--dump-query', default=None)
    args = ap.parse_args()

    q = build_query(args.name, args.type)
    if args.dump_query:
        open(args.dump_query, 'wb').write(q)
        print('wrote %d bytes' % len(q))
        return
    if args.mode == 'dot':
        port = args.port or 853
        resp = query_dot(args.host, port, q)
        print('DoT %s:%d %s %s' % (args.host, port, args.name, args.type))
    else:
        url = args.url or ('https://%s:4443/dns-query' % args.host)
        resp = query_doh(url, q)
        print('DoH %s %s %s' % (url, args.name, args.type))
    info = parse_header(resp)
    print('  bytes=%d rcode=%d qr=%d tc=%d ra=%d ad=%d answers=%d' % (
        info['size'], info['rcode'], info['qr'], info['tc'],
        info['ra'], info['ad'], info['an']))


if __name__ == '__main__':
    main()
