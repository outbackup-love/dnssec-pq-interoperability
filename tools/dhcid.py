#!/usr/bin/env python3
"""Compute an RFC 4701 DHCID RDATA value from a DHCP client identity.

Client identifier kinds:
  auto   0xff + IAID + DUID (RFC 4361 DHCPv4 option) -> type 0x0002, DUID only;
         otherwise type 0x0001 with the option data.
  option type 0x0001 with the option data (type and identifier octets).
  duid   type 0x0002 with the DUID octets (strip 0xff + 4-octet IAID if present).
  chaddr type 0x0000 with htype octet followed by chaddr octets.

The digest is SHA-256(identifier || canonical FQDN wire).  Output is the
base64 presentation form of the DHCID RDATA (type 2 + digest type 1 + digest).
"""
import argparse
import base64
import hashlib
import json
import struct


def wire_name(name):
    name = name.rstrip('.').lower()
    if not name:
        return b'\x00'
    return b''.join(bytes([len(l)]) + l.encode('ascii') for l in name.split('.')) + b'\x00'


def compute(client_id_hex, fqdn, kind='auto'):
    raw = bytes.fromhex(client_id_hex.replace(':', '').replace(' ', ''))
    if kind == 'auto':
        kind = 'duid' if raw and raw[0] == 0xff else 'option'
    if kind == 'duid':
        # RFC 4361 DHCPv4 option: 0xff || IAID (4 octets) || DUID.
        ident_type = 0x0002
        ident = raw[5:] if len(raw) >= 5 and raw[0] == 0xff else raw
    elif kind == 'option':
        ident_type = 0x0001
        ident = raw
    elif kind == 'chaddr':
        ident_type = 0x0000
        ident = raw
    else:
        raise ValueError('unknown identifier kind: %s' % kind)
    digest = hashlib.sha256(ident + wire_name(fqdn)).digest()
    rdata = struct.pack('>HB', ident_type, 1) + digest
    return rdata, ident_type, ident, digest


def lease_client_id(path, family='auto'):
    """Return (family, client-id) from the newest dnsmasq lease line."""
    lines = []
    for line in open(path):
        line = line.strip()
        if not line or line.startswith('duid '):
            continue
        fields = line.split()
        if len(fields) < 5:
            continue
        is_v6 = ':' in fields[2]
        if family == '4' and is_v6:
            continue
        if family == '6' and not is_v6:
            continue
        lines.append((int(fields[0]), '6' if is_v6 else '4', fields[-1]))
    if not lines:
        raise ValueError('no lease for family %s in %s' % (family, path))
    lines.sort(key=lambda x: x[0])
    _, fam, client_id = lines[-1]
    return fam, client_id


def main():
    ap = argparse.ArgumentParser(description='Compute an RFC 4701 DHCID RDATA')
    ap.add_argument('--client-id', help='DHCP client-id or DUID as hex/colons')
    ap.add_argument('--lease-file', help='dnsmasq lease file to read a client id from')
    ap.add_argument('--family', choices=('auto', '4', '6'), default='auto')
    ap.add_argument('--fqdn', required=True, help='FQDN associated with the lease')
    ap.add_argument('--identifier-kind', default='auto',
                    choices=('auto', 'option', 'duid', 'chaddr'))
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()
    kind = args.identifier_kind
    client_id = args.client_id
    if args.lease_file:
        fam, client_id = lease_client_id(args.lease_file, args.family)
        if kind == 'auto' and fam == '6':
            kind = 'duid'
    if not client_id:
        raise SystemExit('supply --client-id or --lease-file')
    rdata, ident_type, ident, digest = compute(client_id, args.fqdn, kind)
    b64 = base64.b64encode(rdata).decode()
    if args.json:
        print(json.dumps({
            'client_id': client_id, 'fqdn': args.fqdn,
            'identifier_type': ident_type, 'identifier_hex': ident.hex().upper(),
            'digest_sha256': digest.hex().upper(), 'rdata_base64': b64,
        }, indent=2, sort_keys=True))
    else:
        print(b64)


if __name__ == '__main__':
    main()
