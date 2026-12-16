#!/usr/bin/env python3
"""Generate the full showme record suite unsigned zone.

The showme family publishes every supported zone-input record type with
valid RDATA under one apex, plus the RFC 9980 OpenPGP v6/PQC key and the
RFC 9824 test material. Sign with Mint/ldns and convert unsupported types
with tools/to-nsd-generic.py for NSD 4.10.1.
"""
import argparse
import base64
import hashlib
import json
import struct
import importlib.machinery
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_ASC = os.path.join(REPO, 'fixtures', 'openpgp-rfc9980',
                           'rfc9980-mldsa65-ed25519.pub.asc')


def load_openpgp_b64(path):
    lines = open(path).read().splitlines()
    raw = base64.b64decode(''.join(l for l in lines if not l.startswith('-----')))
    return raw, base64.b64encode(raw).decode('ascii')


def _load_mint():
    path = os.path.join(REPO, 'Mint')
    spec = importlib.util.spec_from_loader('showme_mint', importlib.machinery.SourceFileLoader('showme_mint', path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def compute_cds_lines(origin, ksk_specs):
    if not ksk_specs:
        return None, None
    mod = _load_mint()
    cds = []
    cdnskey = []
    for spec in ksk_specs:
        alg_s, path = spec.split(':', 1)
        alg = int(alg_s)
        key = mod.SignerKey(path, 257, alg)
        digest = hashlib.sha256(mod.wire_name(origin) + key.rdata).hexdigest().upper()
        cds.append(f'@ IN CDS {key.tag} {alg} 2 {digest}')
        cdnskey.append('@ IN CDNSKEY 257 3 %d %s' %
                       (alg, base64.b64encode(key.pub).decode('ascii')))
    return cds, cdnskey


def compute_cds_from_ldns_keys(origin, key_paths):
    if not key_paths:
        return None, None
    mod = _load_mint()
    cds = []
    cdnskey = []
    for path in key_paths:
        line = next(l for l in open(path) if l.strip() and not l.strip().startswith(';'))
        p = line.split(';')[0].split()
        if len(p) < 7 or p[2] != 'DNSKEY':
            raise SystemExit(f'not a DNSKEY file: {path}')
        flags, proto, alg = int(p[3]), int(p[4]), int(p[5])
        pub_b64 = ''.join(p[6:])
        rdata = struct.pack('>HBB', flags, proto, alg) + base64.b64decode(pub_b64)
        s = 0
        for i, byte in enumerate(rdata):
            s += byte if i & 1 else byte << 8
        s += (s >> 16) & 0xffff
        tag = s & 0xffff
        digest = hashlib.sha256(mod.wire_name(origin) + rdata).hexdigest().upper()
        cds.append(f'@ IN CDS {tag} {alg} 2 {digest}')
        cdnskey.append(f'@ IN CDNSKEY {flags} {proto} {alg} {pub_b64}')
    return cds, cdnskey


def render_zone(origin, ns='ns-mtl.sk8scott.love.',
                contact='hostmaster.sk8scott.love.',
                serial=2026121601, ttl=300, openpgp_asc=DEFAULT_ASC,
                ksk_specs=None, ldns_ksks=None, app_profile=None):
    origin = origin.rstrip('.') + '.'
    ns = ns.rstrip('.') + '.'
    contact = contact.rstrip('.') + '.'
    raw, pgp_b64 = load_openpgp_b64(openpgp_asc)
    cert_hash = hashlib.sha256(b'showme-cert-material').hexdigest()
    ssh_hash = hashlib.sha256(b'showme-ssh-host-key').hexdigest()
    dhcid = base64.b64encode(bytes.fromhex('000101') + bytes(range(32))).decode()
    hip_key = base64.b64encode(bytes(range(1, 65))).decode()
    cds_digest = '3187EABD932A80A433ED3B421F1B48DA4A7E8C548DAE69F1C4FB7129A681352F'
    computed_cds, computed_cdnskey = compute_cds_lines(origin, ksk_specs or [])
    if computed_cds is None and ldns_ksks:
        computed_cds, computed_cdnskey = compute_cds_from_ldns_keys(origin, ldns_ksks)
    cds_lines = computed_cds if computed_cds is not None else [
        f'@ IN CDS 65115 19 2 {cds_digest}']
    cdnskey_lines = computed_cdnskey if computed_cdnskey is not None else [
        '@ IN CDNSKEY 257 3 19 AQID']
    lines = [
        f'$ORIGIN {origin}',
        f'$TTL {ttl}',
        f'@ IN SOA {ns} {contact} {serial} {ttl} 60 86400 {ttl} ; serial',
        f'@ IN NS {ns}',
        '@ IN A 192.0.2.10',
        '@ IN AAAA 2001:db8::10',
        '@ IN CAA 0 issue "letsencrypt.org"',
        f'@ IN CSYNC {serial} 0 A NS AAAA',
        *cds_lines,
        *cdnskey_lines,
        'ns-mtl IN A 148.113.58.240',
        'ns-mtl IN AAAA 2402:1f00:8303::7ae',
        'www IN A 192.0.2.80',
        'www IN AAAA 2001:db8::80',
        'www IN HTTPS 1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.80 ipv6hint=2001:db8::80 ech=AQIDBA==',
        'alias IN CNAME www',
        'mail IN A 192.0.2.25',
        '@ IN MX 10 mail',
        'text IN TXT "v=showme; suite=records"',
        'hinfo IN HINFO "x86_64" "Linux"',
        'ptr IN PTR www.example.',
        'admin IN RP hostmaster.sk8scott.love. txt.example.',
        'loc IN LOC 42 21 54 N 71 06 18 W -24m 30m',
        'apl IN APL 1:192.168.32.0/21 !1:192.168.38.0/28 2:2001:db8::/32',
        '_service._tcp IN SRV 0 1 443 www',
        'nap IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example.',
        'cert IN CERT 1 12345 13 AQIDBA==',
        'dname IN DNAME other.example.',
        'dsdemo IN NS ns.example.',
        f'dsdemo IN DS 65115 19 2 {cds_digest}',
        f'host IN SSHFP 4 2 {ssh_hash}',
        'ipsec IN IPSECKEY 10 3 2 gateway.example. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==',
        'ipsec0 IN IPSECKEY 20 0 2 . AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==',
        f'dhcid IN DHCID {dhcid}',
        f'_443._tcp.www IN TLSA 3 1 1 {cert_hash}',
        f'_443._tcp.mail IN SMIMEA 3 0 1 {cert_hash}',
        f'pqc._openpgpkey IN OPENPGPKEY {pgp_b64}',
        'deleg IN DELEG mandatory=server-ipv4 server-ipv4=192.0.2.1,192.0.2.2',
        'deleg2 IN DELEG server-ipv6=2001:db8::1,2001:db8::53:1',
        'deleg3 IN DELEG server-name=ns2.example.net.,ns3.example.org.',
        'delegparam IN DELEGPARAM include-delegparam=param.example.net.',
        'delegparam2 IN DELEGPARAM server-ipv4=203.0.113.1 server-ipv6=3fff::2',
        'hip IN HIP 3 200100107B1A74DF365639CC39F1D578 '
        f'{hip_key} rvs1.example. rvs2.example.',
        'http IN SVCB 1 dns.example. alpn=dot port=853 mandatory=alpn,port',
        '_dsync IN DSYNC CDS NOTIFY 5359 cds-scanner.example.net.',
        '_dsync IN DSYNC CSYNC NOTIFY 5360 csync-scanner.example.net.',
        'eui48 IN EUI48 00-00-5e-00-53-2a',
        'eui64 IN EUI64 00-00-5e-ef-10-00-00-2a',
        '_ftp._tcp IN URI 10 1 "ftp://ftp.example.com/public"',
        'relay1 IN AMTRELAY 10 0 1 203.0.113.15',
        'relay2 IN AMTRELAY 10 0 2 2001:db8::15',
        'relay3 IN AMTRELAY 128 1 3 amtrelays.example.com.',
        'resolver IN RESINFO qnamemin exterr=15-17 infourl=https://resolver.example.com/guide',
    ]
    if app_profile:
        prof = json.load(open(app_profile)) if isinstance(app_profile, str) else app_profile
        for key in prof.get('replace', []):
            token = key.split()
            if len(token) != 2:
                raise SystemExit(f'app-profile replace key must be OWNER TYPE: {key!r}')
            owner, rtype = token
            lines = [line for line in lines
                     if not (line.split()[:3] == [owner, 'IN', rtype])]
        lines.extend(prof.get('lines', []))
        per_zone = prof.get('zone_lines', {})
        for key, extra in per_zone.items():
            if key.rstrip('.').lower() + '.' == origin.lower():
                lines.extend(extra)
    return '\n'.join(lines) + '\n'


def rewrite_cds(path, ksk_specs):
    lines = open(path).read().splitlines()
    origin = None
    for line in lines:
        if line.strip().upper().startswith('$ORIGIN'):
            origin = line.split()[1].lower()
            break
    if not origin:
        raise SystemExit('zone lacks $ORIGIN')
    origin = origin.rstrip('.') + '.'
    cds, cdnskey = compute_cds_lines(origin, ksk_specs)
    if cds is None:
        raise SystemExit('--rewrite requires at least one --ksk ALG:PATH')
    out = []
    inserted = False
    for line in lines:
        s = line.strip()
        if s.upper().startswith('@ IN CDS ') or s.upper().startswith('@ IN CDNSKEY '):
            if not inserted:
                out.extend(cds + cdnskey)
                inserted = True
            continue
        out.append(line)
    if not inserted:
        out.extend(cds + cdnskey)
    open(path, 'w').write('\n'.join(out) + '\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--origin', help='zone apex, e.g. 9teen-showme.sk8scott.love.')
    ap.add_argument('--ns', default='ns-mtl.sk8scott.love.')
    ap.add_argument('--contact', default='hostmaster.sk8scott.love.')
    ap.add_argument('--serial', type=int, default=2026121601)
    ap.add_argument('--ttl', type=int, default=300)
    ap.add_argument('--openpgp-asc', default=DEFAULT_ASC)
    ap.add_argument('--ksk', action='append', default=[], metavar='ALG:PATH',
                    help='compute matching CDS/CDNSKEY lines from KSK PEM(s)')
    ap.add_argument('--ldns-ksk', action='append', default=[], metavar='PATH',
                    help='compute matching CDS/CDNSKEY lines from ldns/BIND .key KSK file(s)')
    ap.add_argument('--app-profile', metavar='JSON',
                    help='append application records from JSON profile; replace keys of form "OWNER TYPE"')
    ap.add_argument('--rewrite', metavar='ZONEFILE',
                    help='rewrite CDS/CDNSKEY lines in an existing zone in place')
    ap.add_argument('-o', '--out', help='output unsigned zone file (default stdout)')
    args = ap.parse_args()
    if args.rewrite:
        rewrite_cds(args.rewrite, args.ksk)
        return 0
    if not args.origin:
        ap.error('--origin is required unless --rewrite is used')
    text = render_zone(args.origin, args.ns, args.contact, args.serial,
                       args.ttl, args.openpgp_asc, args.ksk, args.ldns_ksk,
                       args.app_profile)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
