#!/usr/bin/env python3
"""Service-authentication record codec and signed-zone checks.

Signs a zone containing TLSA, SMIMEA, SSHFP, OPENPGPKEY, CERT, DNAME, NAPTR,
URI, HINFO, RP, HTTPS and SVCB records with Mint, verifies it with Assay and
ZonedUp, checks exact wire bytes against hand-built expectations, and
rejects malformed presentations. Optional --bind-bin / --ldns-verify run the
same signed zone through those independent verifiers.
"""
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import shlex
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if os.path.join(REPO, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'tools'))
import test_ec_keys
_spec = importlib.util.spec_from_loader('zone_codecs', importlib.machinery.SourceFileLoader('zone_codecs', os.path.join(REPO, 'Zone-Codecs')))
zone_codecs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zone_codecs)

SIGNER = os.path.join(REPO, 'Mint')
VERIFY = os.path.join(REPO, 'Assay')
VERIFY_ZONEMD = os.path.join(REPO, 'ZonedUp')


def dn(name):
    return zone_codecs.wire_name(name)


def char(s):
    b = s.encode('utf-8')
    return bytes([len(b)]) + b


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def build_zone(tag='auth.test.'):
    cert_hash = hashlib.sha256(b'device-cert-material').hexdigest()
    pgp = b'\x99\x01\x0d\x04' + (b'test-openpgp-material' * 3)
    cert = b'\x30\x82\x00\x10device-cert-test'
    pgp_b64 = base64.b64encode(pgp).decode()
    cert_b64 = base64.b64encode(cert).decode()
    zone = f'''$ORIGIN {tag}
$TTL 300
@ IN SOA ns1.{tag} hostmaster.{tag} 2026121601 300 60 86400 300
@ IN NS ns1.{tag}
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
@ IN CAA 0 issue "letsencrypt.org"
@ IN MX 10 mail.{tag}
mail IN A 192.0.2.25
_service._tcp IN SRV 0 1 443 www.{tag}
_443._tcp.www IN TLSA 3 1 1 {cert_hash}
_443._tcp.mail IN SMIMEA 3 0 1 {cert_hash}
host IN SSHFP 4 2 {cert_hash}
openpgp IN OPENPGPKEY {pgp_b64}
cert IN CERT 1 12345 13 {cert_b64}
alias IN DNAME other.example.
nap IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example.
_ftp._tcp IN URI 10 1 "ftp://ftp.example.com/public"
host IN HINFO "x86_64" "Linux"
admin IN RP hostmaster.example. txt.example.
www IN HTTPS 1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1 ech=AQIDBA==
_dns IN SVCB 1 dns.example. alpn=dot port=853 mandatory=alpn,port
'''
    return zone, cert_hash, pgp, cert


def expected_wires(cert_hash, pgp, cert):
    cert_bytes = bytes.fromhex(cert_hash)
    return {
        'TLSA': bytes([3, 1, 1]) + cert_bytes,
        'SMIMEA': bytes([3, 0, 1]) + cert_bytes,
        'SSHFP': bytes([4, 2]) + cert_bytes,
        'OPENPGPKEY': pgp,
        'CERT': struct.pack('>HHB', 1, 12345, 13) + cert,
        'DNAME': dn('other.example.'),
        'NAPTR': (struct.pack('>HH', 100, 10) + char('S') + char('SIP+D2U') +
                  char('') + dn('_sip._udp.example.')),
        'URI': struct.pack('>HH', 10, 1) + b'ftp://ftp.example.com/public',
        'HINFO': char('x86_64') + char('Linux'),
        'RP': dn('hostmaster.example.') + dn('txt.example.'),
        'HTTPS': (struct.pack('>H', 1) + dn('.') +
                  struct.pack('>HH', 1, 6) + bytes([2]) + b'h2' + bytes([2]) + b'h3' +
                  struct.pack('>HH', 3, 2) + struct.pack('>H', 443) +
                  struct.pack('>HH', 4, 8) +
                  ipaddress.IPv4Address('192.0.2.1').packed +
                  ipaddress.IPv4Address('192.0.2.2').packed +
                  struct.pack('>HH', 5, 4) + bytes([1, 2, 3, 4]) +
                  struct.pack('>HH', 6, 16) +
                  ipaddress.IPv6Address('2001:db8::1').packed),
        'SVCB': (struct.pack('>H', 1) + dn('dns.example.') +
                 struct.pack('>HH', 0, 4) + struct.pack('>HH', 1, 3) +
                 struct.pack('>HH', 1, 4) + bytes([3]) + b'dot' +
                 struct.pack('>HH', 3, 2) + struct.pack('>H', 853)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--bind-bin')
    ap.add_argument('--ldns-verify')
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='service-auth-', dir=args.work_dir) as td:
        zone, cert_hash, pgp, cert = build_zone()
        zone_path = os.path.join(td, 'auth.test.zone')
        open(zone_path, 'w').write(zone)
        ksk = os.path.join(td, 'ed25519-ksk.pem')
        zsk = os.path.join(td, 'ed25519-zsk.pem')
        open(ksk, 'w').write(test_ec_keys.ED25519_KSK_PEM)
        open(zsk, 'w').write(test_ec_keys.ED25519_ZSK_PEM)
        signed = os.path.join(td, 'auth.test.signed')
        ds = os.path.join(td, 'auth.test.ds')
        p = run([sys.executable, SIGNER, zone_path, '--algorithm', '15',
                 '--ksk', ksk, '--zsk', zsk, '--out', signed, '--ds-out', ds,
                 '--inception', '20261215000000', '--expiration', '20270114000000',
                 '--zonemd', 'sha384', '--zonemd', 'sha512',
                 '--work-dir', os.path.join(td, 'sign'), '--quiet'])
        if p.returncode != 0:
            raise AssertionError(f'Mint failed on service-auth zone\n{p.stdout}\n{p.stderr}')
        checks += 1

        env = {**os.environ, 'ASSAY_WORK': os.path.join(td, 'assay-work')}
        p = run([sys.executable, VERIFY, signed, '--at-time', '20261220000000',
                 '--require-algorithms', '15', '--json'], env=env)
        if p.returncode != 0:
            raise AssertionError(f'Assay failed\n{p.stdout}\n{p.stderr}')
        result = json.loads(p.stdout.strip().splitlines()[-1])
        if not (result.get('ok') and result.get('crypto_ok') and
                result.get('coverage_ok') and result.get('ds_ok')):
            raise AssertionError(f'Assay JSON result: {result}')
        checks += 1
        p = run([sys.executable, VERIFY_ZONEMD, '--require-all', signed])
        if p.returncode != 0 or 'valid=2' not in p.stdout:
            raise AssertionError(f'ZONEMD verify failed\n{p.stdout}\n{p.stderr}')
        checks += 1

        expected = expected_wires(cert_hash, pgp, cert)
        present = set()
        for line in open(signed):
            if not line.strip() or line.lstrip().startswith(';'):
                continue
            p = shlex.split(line, comments=True)
            if len(p) >= 5 and p[2] == 'IN' and p[3] in expected:
                rtype = p[3]
                tokens = p[4:]
                # Strip DNSSEC-signed formatting only where needed: master-file
                # tokens for these types are already unquoted by the signer.
                got = zone_codecs.rdata_wire(rtype, tokens)
                if got != expected[rtype]:
                    raise AssertionError(
                        f'{rtype} wire mismatch: {got.hex()} != {expected[rtype].hex()}')
                if rtype not in present:
                    present.add(rtype)
                    checks += 1
        missing = set(expected) - present
        if missing:
            raise AssertionError(f'record types missing from signed zone: {sorted(missing)}')

        if args.bind_bin:
            env_b = dict(os.environ)
            env_b['LD_LIBRARY_PATH'] = os.path.join(args.bind_bin, 'lib64')
            p = run([os.path.join(args.bind_bin, 'bin', 'dnssec-verify'),
                     '-o', 'auth.test.', signed], env=env_b)
            if p.returncode != 0:
                raise AssertionError(f'BIND dnssec-verify failed\n{p.stdout}\n{p.stderr}')
            checks += 1
        if args.ldns_verify:
            p = run([args.ldns_verify, '-ZZ', signed])
            if p.returncode != 0:
                raise AssertionError(f'ldns-verify-zone failed\n{p.stdout}\n{p.stderr}')
            checks += 1

        # Malformed presentations must fail at Mint parse/validation time.
        bad_records = [
            '_443._tcp.www IN TLSA 3 1 1 ABC',
            '_443._tcp.www IN SMIMEA 3 1 1 XYZ',
            'host IN SSHFP 4 2 ZZZZ',
            'openpgp IN OPENPGPKEY !!!notbase64',
            'cert IN CERT 1 12345 13 !!!',
            'nap IN NAPTR 100 10 "S" "SIP+D2U"',
            '_ftp._tcp IN URI 10 1',
            'host IN HINFO "x86_64"',
            'admin IN RP hostmaster.example.',
            'bad IN HTTPS 1 . port=443 port=8443',
            'bad IN HTTPS 1 . port=70000',
            'bad IN SVCB 1 . alpn=',
            'bad IN HTTPS 1 . unknown=1',
        ]
        for idx, rec in enumerate(bad_records):
            bad_zone = os.path.join(td, f'bad{idx}.zone')
            open(bad_zone, 'w').write(
                '$ORIGIN bad.test.\n$TTL 300\n'
                '@ IN SOA ns1.bad.test. hostmaster.bad.test. 1 300 60 86400 300\n'
                '@ IN NS ns1.bad.test.\n' + rec + '\n')
            p = run([sys.executable, SIGNER, bad_zone, '--algorithm', '15',
                     '--ksk', ksk, '--zsk', zsk, '--out', os.path.join(td, f'bad{idx}.signed'),
                     '--work-dir', os.path.join(td, 'bad-sign'), '--quiet'])
            if p.returncode == 0:
                raise AssertionError(f'malformed record accepted: {rec}')
            checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
