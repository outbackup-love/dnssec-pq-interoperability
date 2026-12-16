#!/usr/bin/env python3
"""Generate the full showme record suite unsigned zone.

The showme family publishes every supported zone-input record type with
valid RDATA under one apex, plus the RFC 9980 OpenPGP v6/PQC key and the
RFC 9824 test material. Sign with Mint/ldns and convert unsupported types
with mint/to-nsd-generic.py for NSD 4.10.1.
"""
import argparse
import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DEFAULT_ASC = os.path.join(REPO, 'mint', 'openpgp-rfc9980',
                           'rfc9980-mldsa65-ed25519.pub.asc')


def load_openpgp_b64(path):
    lines = open(path).read().splitlines()
    raw = base64.b64decode(''.join(l for l in lines if not l.startswith('-----')))
    return raw, base64.b64encode(raw).decode('ascii')


def render_zone(origin, ns='ns-mtl.sk8scott.love.',
                contact='hostmaster.sk8scott.love.',
                serial=2026121601, ttl=300, openpgp_asc=DEFAULT_ASC):
    origin = origin.rstrip('.') + '.'
    ns = ns.rstrip('.') + '.'
    contact = contact.rstrip('.') + '.'
    raw, pgp_b64 = load_openpgp_b64(openpgp_asc)
    cert_hash = hashlib.sha256(b'showme-cert-material').hexdigest()
    ssh_hash = hashlib.sha256(b'showme-ssh-host-key').hexdigest()
    dhcid = base64.b64encode(bytes.fromhex('000101') + bytes(range(32))).decode()
    hip_key = base64.b64encode(bytes(range(1, 65))).decode()
    cds_digest = '3187EABD932A80A433ED3B421F1B48DA4A7E8C548DAE69F1C4FB7129A681352F'
    lines = [
        f'$ORIGIN {origin}',
        f'$TTL {ttl}',
        f'@ IN SOA {ns} {contact} {serial} {ttl} 60 86400 {ttl} ; serial',
        f'@ IN NS {ns}',
        '@ IN A 192.0.2.10',
        '@ IN AAAA 2001:db8::10',
        '@ IN CAA 0 issue "letsencrypt.org"',
        f'@ IN CSYNC {serial} 0 A NS AAAA',
        f'@ IN CDS 65115 19 2 {cds_digest}',
        '@ IN CDNSKEY 257 3 19 AQID',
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
    return '\n'.join(lines) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--origin', required=True, help='zone apex, e.g. 9teen-showme.sk8scott.love.')
    ap.add_argument('--ns', default='ns-mtl.sk8scott.love.')
    ap.add_argument('--contact', default='hostmaster.sk8scott.love.')
    ap.add_argument('--serial', type=int, default=2026121601)
    ap.add_argument('--ttl', type=int, default=300)
    ap.add_argument('--openpgp-asc', default=DEFAULT_ASC)
    ap.add_argument('-o', '--out', help='output unsigned zone file (default stdout)')
    args = ap.parse_args()
    text = render_zone(args.origin, args.ns, args.contact, args.serial,
                       args.ttl, args.openpgp_asc)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
