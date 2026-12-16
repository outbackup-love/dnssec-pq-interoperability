#!/usr/bin/env python3
"""Minimal authoritative DNS responder for RFC 9824 compact denial of existence.

Loads a Mint-signed zone (static records, DNSKEY, NSEC chain) and signs a
compact NSEC response on demand for queries at nonexistent names or missing
types using the zone's ECDSA P-256 ZSK. Returns NODATA with a single NSEC
whose owner is QNAME, next name is the epsilon successor (zero-octet label
prefixed to QNAME), and bitmap RRSIG NSEC NXNAME (or the available types for
an existing owner). Explicit NXNAME queries return FORMERR.
"""
import argparse
import base64
import datetime
import importlib.machinery
import importlib.util
import os
import socket
import struct
import sys
import threading

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
_spec = importlib.util.spec_from_loader('zone_codecs', importlib.machinery.SourceFileLoader('zone_codecs', os.path.join(REPO, 'Zone-Codecs')))
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

TYPE_NSEC = 47
TYPE_RRSIG = 46
TYPE_OPT = 41
TYPE_NXNAME = 128


def wire_name(name):
    return R.wire_name(name)


def read_name(data, off):
    labels = []
    jumped = False
    end = off
    seen = 0
    while True:
        if off >= len(data) or seen > 255:
            raise ValueError('bad name')
        l = data[off]
        if l & 0xC0 == 0xC0:
            ptr = ((l & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
                jumped = True
            off = ptr
            seen += 1
            continue
        if l & 0xC0:
            raise ValueError('bad label')
        if l == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(data[off + 1:off + 1 + l])
        off += 1 + l
        seen += 1
    return b'.'.join(labels).lower() + b'.', end


def type_bitmap(types_numeric):
    by_win = {}
    for t in types_numeric:
        by_win.setdefault(t >> 8, set()).add(t & 0xff)
    out = b''
    for win in sorted(by_win):
        bits = bytearray(32)
        for low in by_win[win]:
            bits[low >> 3] |= 0x80 >> (low & 7)
        while bits and bits[-1] == 0:
            bits.pop()
        out += bytes([win, len(bits)]) + bytes(bits)
    return out


class CompactAuth:
    def __init__(self, signed_path, zsk_path, origin, ttl=300):
        self.origin = origin.lower().rstrip('.') + '.'
        self.ttl = ttl
        self.rrsets = {}
        self.sigs = {}
        self.types_at = {}
        self._load_zone(signed_path)
        self.key = serialization.load_pem_private_key(open(zsk_path, 'rb').read(), password=None)
        if not isinstance(self.key, ec.EllipticCurvePrivateKey):
            raise SystemExit('compact-auth-server currently needs an ECDSA P-256 ZSK')
        pub = self.key.public_key().public_numbers()
        pubbytes = pub.x.to_bytes(32, 'big') + pub.y.to_bytes(32, 'big')
        self.zsk_tag = self._key_tag(struct.pack('>HBB', 256, 3, 13) + pubbytes)
        self.inc = int(datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc).timestamp())
        self.exp = int(datetime.datetime(2027, 1, 14, tzinfo=datetime.timezone.utc).timestamp())

    @staticmethod
    def _key_tag(rdata):
        s = 0
        for i, b in enumerate(rdata):
            s += b if i & 1 else b << 8
        s += (s >> 16) & 0xffff
        return s & 0xffff

    def _load_zone(self, path):
        for raw in open(path):
            line = raw.strip()
            if not line or line.startswith(';'):
                continue
            toks = R.tokenize_zone_line(line)
            owner = toks[0].lower().rstrip('.') + '.'
            ttl = int(toks[1])
            rtype = toks[3]
            rdata = R.rdata_wire(rtype, toks[4:])
            code = R.TYPE_CODES[rtype]
            if rtype == 'RRSIG':
                covered = R.TYPE_CODES[toks[4]]
                self.sigs.setdefault((owner, covered), []).append((owner, code, ttl, rdata))
            else:
                self.rrsets.setdefault((owner, code), []).append((owner, code, ttl, rdata))
                self.types_at.setdefault(owner, set()).add(code)

    def _sign_nsec(self, qname, bitmap_types):
        next_name = b'\x01\x00' + wire_name(qname)
        rdata = next_name + type_bitmap(bitmap_types)
        labels = qname.rstrip('.').count('.') + 1 if qname != '.' else 0
        unsigned = struct.pack('>HBBIIIH', TYPE_NSEC, 13, labels, self.ttl,
                               self.exp, self.inc, self.zsk_tag) + wire_name(self.origin)
        canonical = (wire_name(qname) + struct.pack('>HHIH', TYPE_NSEC, 1, self.ttl, len(rdata))
                     + rdata)
        der = self.key.sign(unsigned + canonical, ec.ECDSA(hashes.SHA256()))
        # DER ECDSA -> raw r||s
        def tlv(b, off):
            tag = b[off]; ln = b[off + 1]; start = off + 2
            if ln & 0x80:
                n = ln & 0x7f; ln = int.from_bytes(b[start:start + n], 'big'); start += n
            return tag, b[start:start + ln], start + ln
        _, body, _ = tlv(der, 0)
        _, rb, off = tlv(body, 0)
        _, sb, off = tlv(body, off)
        sig = int.from_bytes(rb, 'big').to_bytes(32, 'big') + int.from_bytes(sb, 'big').to_bytes(32, 'big')
        return (qname, TYPE_NSEC, self.ttl, rdata), (qname, TYPE_RRSIG, self.ttl, unsigned + sig)

    @staticmethod
    def _rr_wire(rec):
        owner, rtype, ttl, rdata = rec
        return wire_name(owner) + struct.pack('>HHIH', rtype, 1, ttl, len(rdata)) + rdata

    def respond(self, query):
        if len(query) < 12:
            return b''
        ident, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', query[:12])
        if qd != 1:
            return b''
        qname_b, off = read_name(query, 12)
        if off + 4 > len(query):
            return b''
        qtype, qclass = struct.unpack('>HH', query[off:off + 4])
        question = query[12:off + 4]
        qname = qname_b.decode('ascii')
        rd = bool(flags & 0x0100)
        if not qname.endswith(self.origin) or qclass != 1:
            rcode = 5  # REFUSED
            return struct.pack('>HHHHHH', ident, 0x8000 | (0x0100 if rd else 0) | rcode, 1, 0, 0, 0) + question
        if qtype == TYPE_NXNAME:
            return struct.pack('>HHHHHH', ident, 0x8000 | 0x0400 | (0x0100 if rd else 0) | 1, 1, 0, 0, 0) + question
        if (qname, qtype) in self.rrsets:
            ans = list(self.rrsets[(qname, qtype)]) + list(self.sigs.get((qname, qtype), []))
            hdr = struct.pack('>HHHHHH', ident, 0x8000 | 0x0400 | (0x0100 if rd else 0), 1, len(ans), 0, 0)
            return hdr + question + b''.join(self._rr_wire(r) for r in ans)
        # Compact NODATA: one dynamically signed NSEC at QNAME.
        if qname in self.types_at:
            types = set(self.types_at[qname]) | {TYPE_NSEC, TYPE_RRSIG}
        else:
            types = {TYPE_NSEC, TYPE_RRSIG, TYPE_NXNAME}
        nsec, sig = self._sign_nsec(qname, types)
        auth = [nsec, sig]
        hdr = struct.pack('>HHHHHH', ident, 0x8000 | 0x0400 | (0x0100 if rd else 0), 1, 0, len(auth), 0)
        return hdr + question + b''.join(self._rr_wire(r) for r in auth)


def udp_loop(srv, sock, host, port):
    while True:
        try:
            data, addr = sock.recvfrom(65535)
            resp = srv.respond(data)
            if resp:
                sock.sendto(resp, addr)
        except Exception as exc:
            print('udp error', exc, file=sys.stderr, flush=True)


def tcp_accept(srv, sock):
    while True:
        try:
            conn, _ = sock.accept()
            threading.Thread(target=tcp_conn, args=(srv, conn), daemon=True).start()
        except Exception as exc:
            print('tcp accept error', exc, file=sys.stderr, flush=True)


def tcp_conn(srv, conn):
    try:
        conn.settimeout(10)
        hdr = b''
        while len(hdr) < 2:
            chunk = conn.recv(2 - len(hdr))
            if not chunk:
                return
            hdr += chunk
        n = struct.unpack('>H', hdr)[0]
        data = b''
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                return
            data += chunk
        resp = srv.respond(data)
        if resp:
            conn.sendall(struct.pack('>H', len(resp)) + resp)
    except Exception as exc:
        print('tcp error', exc, file=sys.stderr, flush=True)
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--zone-file', required=True)
    ap.add_argument('--zsk', required=True)
    ap.add_argument('--origin', required=True)
    ap.add_argument('--address', action='append', default=[])
    ap.add_argument('--port', type=int, default=53)
    args = ap.parse_args()
    srv = CompactAuth(args.zone_file, args.zsk, args.origin)
    addrs = args.address or ['0.0.0.0', '::']
    socks = []
    for addr in addrs:
        fam = socket.AF_INET6 if ':' in addr else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            try:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        s.bind((addr, args.port))
        socks.append(s)
        t = socket.socket(fam, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            try:
                t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        t.bind((addr, args.port))
        t.listen(32)
        threading.Thread(target=tcp_accept, args=(srv, t), daemon=True).start()
    print('compact-auth listening on', addrs, args.port, 'origin', args.origin, flush=True)
    for s in socks:
        threading.Thread(target=udp_loop, args=(srv, s, s.getsockname()[0], args.port), daemon=True).start()
    # Main thread waits forever while daemon threads serve.
    threading.Event().wait()


if __name__ == '__main__':
    main()
