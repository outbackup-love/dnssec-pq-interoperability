#!/usr/bin/env python3
"""Application-layer checks against live public suite zones.

Fetches TLSA, SSHFP, SMIMEA, OPENPGPKEY, MX/CAA/HTTPS and addresses from the
patched Unbound validator (AD + RRSIG required), then checks them against the
live TLS/SMTP/IMAPS services, SSH host keys, S/MIME certificate, OpenPGP keys
and independent certificate/key tools.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import importlib.util

_spec = importlib.util.spec_from_file_location('op_suite', os.path.join(HERE, 'operational-suite.py'))
op = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(op)

ZONES = ['thirteen.sk8scott.love', 'eighteen.sk8scott.love', 'nineteen.sk8scott.love',
         '3teen-9teen.sk8scott.love', 'quanta-classic.sk8scott.love',
         'quantum-jewels.sk8scott.love']
SHOWME_HASH = hashlib.sha256(b'showme').digest()[:28].hex()
PQC_HASH = hashlib.sha256(b'pqc').digest()[:28].hex()


def run(cmd, input_bytes=None, timeout=30, env=None):
    p = subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def dn_q(host, port, qname, qtype, tcp=True):
    return op.query(host, port, qname, qtype, do=True, bufsize=1232, tcp=tcp, timeout=8)


def require_rrset(res, qname, qtype, label):
    if res['rcode'] != 0:
        raise AssertionError(f'{label}: {qname} rcode={res["rcode"]}')
    if not res['ad']:
        raise AssertionError(f'{label}: {qname} lacks AD')
    rrs = [x for x in res['answers'] if x['type'] == qtype]
    sig = [x for x in res['answers'] if x['type'] == 46]
    if not rrs or not sig:
        raise AssertionError(f'{label}: {qname} missing RRset or RRSIG')
    return rrs


def tlsa_spki_hex(cert_pem_path):
    rc, out, err = run(['openssl', 'x509', '-in', cert_pem_path, '-pubkey', '-noout'])
    if rc != 0:
        raise AssertionError(err.decode())
    rc, der, err = run(['openssl', 'pkey', '-pubin', '-outform', 'der'], input_bytes=out)
    if rc != 0:
        raise AssertionError(err.decode())
    return hashlib.sha256(der).hexdigest().upper()


def cert_pem_from_der(der, path):
    p = subprocess.run(['openssl', 'x509', '-inform', 'der', '-out', path],
                       input=der, capture_output=True)
    if p.returncode != 0:
        raise AssertionError(p.stderr.decode())


def cert_der_hash(der):
    return hashlib.sha256(der).hexdigest().upper()


def get_live_cert(host, port, work):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
            tlsver = s.version()
    path = os.path.join(work, f'{host}-{port}.pem')
    cert_pem_from_der(der, path)
    return der, path, tlsver


def parse_tlsa(rdata):
    usage, selector, matching = rdata[0], rdata[1], rdata[2]
    digest = rdata[3:].hex().upper()
    return usage, selector, matching, digest


def check_openssl_dane(args, connect_args, host, port, tlsa_text, label):
    base = ['openssl', 's_client', '-connect', f'{host}:{port}',
            '-servername', host, '-dane_tlsa_domain', host,
            '-dane_tlsa_rrdata', tlsa_text, '-verify_return_error']
    if 'starttls' in connect_args:
        base += ['-starttls', 'smtp']
    cmd = base + ['-verify_hostname', host]
    rc, out, err = run(cmd, input_bytes=b'QUIT\r\n', timeout=15)
    text = (out + err).decode('latin-1', 'replace')
    if 'Verify return code: 0 (ok)' not in text and 'DANE' not in text:
        # s_client may not print verify return code with -dane_tlsa_rrdata
        if rc != 0 or 'Verification error' in text:
            raise AssertionError(f'{label} openssl DANE failed rc={rc}\n{text[-1000:]}')
    if 'Verification error' in text:
        raise AssertionError(f'{label} openssl DANE verification error\n{text[-1000:]}')
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--validator', default=os.environ.get('LIVE_VALIDATOR', '1.1.1.1'))
    ap.add_argument('--validator-port', type=int,
                    default=int(os.environ.get('LIVE_VALIDATOR_PORT', '53')))
    ap.add_argument('--report')
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    prof = json.load(open(os.path.join(REPO, 'fixtures', 'showme', 'showme-app-profile.json')))
    prof_lines = prof['lines']
    smime_cert_path = os.path.join(REPO, 'fixtures', 'showme', 'showme-app-smime-cert.pem')
    smime_der = open(smime_cert_path, 'rb').read()
    smime_der = subprocess.run(['openssl', 'x509', '-in', smime_cert_path, '-outform', 'der'],
                               capture_output=True, check=True).stdout
    smime_cert_sha = cert_der_hash(smime_der)
    smime_spki_sha = tlsa_spki_hex(smime_cert_path)
    rfc9980_raw = subprocess.run(
        ['openssl', 'enc', '-d', '-base64', '-A',
         os.path.join(REPO, 'fixtures', 'openpgp-rfc9980', 'rfc9980-mldsa65-ed25519.pub.asc')],
        capture_output=True)
    # simpler base64 decode of armor
    armor = open(os.path.join(REPO, 'fixtures', 'openpgp-rfc9980', 'rfc9980-mldsa65-ed25519.pub.asc')).read().splitlines()
    rfc9980_raw = base64.b64decode(''.join(l for l in armor if not l.startswith('-----')))
    pgp_raw = None
    for line in prof_lines:
        if line.startswith(SHOWME_HASH + '._openpgpkey'):
            pgp_raw = base64.b64decode(line.split()[-1])
            break
    if pgp_raw is None:
        raise AssertionError('profile has no showme OPENPGPKEY')
    checks = 0
    lines = []

    def note(msg):
        lines.append(msg)
        print(msg, flush=True)

    for zone in ZONES:
        apex = zone + '.'
        # addresses, MX, CAA, HTTPS record via validator
        app_a = require_rrset(dn_q(args.validator, args.validator_port, 'app.' + apex, 1), 'app.' + apex, 1, zone)
        if not any(x['rdata'] == socket.inet_aton('139.99.222.241') for x in app_a):
            raise AssertionError(f'{zone}: app A not server IPv4')
        mx = require_rrset(dn_q(args.validator, args.validator_port, apex, 15), apex, 15, zone)
        mx_rd = mx[0]['rdata']
        # rdata may compress the target name back to the question at offset 12
        if mx_rd[2:] == b'\x04smtp\xc0\x0c':
            mx_text = f'smtp.{apex}'
        else:
            mx_text = op.read_name(mx_rd + b'\x00' * 12, 2)[0].decode()
        if mx_text != f'smtp.{apex}':
            raise AssertionError(f'{zone}: MX {mx_text} not smtp.{apex}')
        checks += 1
        caa = require_rrset(dn_q(args.validator, args.validator_port, apex, 257), apex, 257, zone)
        if b'letsencrypt.org' not in caa[0]['rdata']:
            raise AssertionError(f'{zone}: CAA missing letsencrypt.org')
        https_res = dn_q(args.validator, args.validator_port, 'app.' + apex, 65)
        require_rrset(https_res, 'app.' + apex, 65, zone)
        checks += 1
        note(f'PASS {zone} A/MX/CAA/HTTPS AD+RRSIG')

        # TLSA HTTPS
        tlsa_rr = require_rrset(dn_q(args.validator, args.validator_port, '_443._tcp.app.' + apex, 52),
                                '_443._tcp.app.' + apex, 52, zone)
        tlsa_present = [parse_tlsa(x['rdata']) for x in tlsa_rr]
        der, pem, tlsver = get_live_cert('app.' + zone, 443, args.work_dir)
        spki = tlsa_spki_hex(pem)
        if (3, 1, 1, spki) not in tlsa_present:
            raise AssertionError(f'{zone}: TLSA does not match live app SPKI {spki}')
        text = check_openssl_dane(args, [], 'app.' + zone, 443, f'3 1 1 {spki}', zone + ' HTTPS')
        checks += 3
        note(f'PASS {zone} TLSA 3 1 1 matches live HTTPS SPKI; openssl DANE ok; TLS={tlsver}')

        # SMTP / IMAPS TLSA and live services
        for port, proto in ((25, 'starttls'), (465, 'tls'), (993, 'tls')):
            owner = f'_{port}._tcp.smtp.' + apex
            rr = require_rrset(dn_q(args.validator, args.validator_port, owner, 52), owner, 52, zone)
            vals = [parse_tlsa(x['rdata']) for x in rr]
            if (3, 1, 1, spki) not in vals:
                raise AssertionError(f'{zone}: {owner} TLSA mismatch')
            connect_args = ['-starttls', 'smtp'] if port == 25 else []
            check_openssl_dane(args, connect_args, 'smtp.' + zone, port, f'3 1 1 {spki}',
                               f'{zone} SMTP {port}')
            checks += 2
        note(f'PASS {zone} TLSA _25/_465/_993 match live SMTP/IMAPS cert; openssl DANE ok')
        # SMTP end-to-end via smtplib with certificate verification
        import smtplib
        s = smtplib.SMTP('smtp.' + zone, 25, timeout=10)
        try:
            s.ehlo()
            ctx = ssl.create_default_context()
            s.starttls(context=ctx)
            s.ehlo()
            code, _ = s.mail('sender@example.invalid')
            if code != 250:
                raise AssertionError(f'{zone}: SMTP MAIL {code}')
            code, _ = s.rcpt(f'showme@{zone}')
            if code != 250:
                raise AssertionError(f'{zone}: SMTP RCPT {code}')
            code, _ = s.data('Subject: showme\r\n\r\nhello from live check\r\n')
            if code != 250:
                raise AssertionError(f'{zone}: SMTP DATA {code}')
            s.quit()
        finally:
            try:
                s.close()
            except Exception:
                pass
        checks += 1
        note(f'PASS {zone} smtplib STARTTLS verified cert + MAIL/RCPT/DATA accepted')

        # SSHFP: live host keys match DNS
        sshfp_rr = require_rrset(dn_q(args.validator, args.validator_port, 'ssh.' + apex, 44),
                                 'ssh.' + apex, 44, zone)
        dns_fps = {(x['rdata'][0], x['rdata'][1], x['rdata'][2:].hex().upper()) for x in sshfp_rr}
        rc, out, err = run(['ssh-keyscan', '-T', '5', '-t', 'rsa,ecdsa,ed25519', 'ssh.' + zone], timeout=20)
        if rc != 0 or not out:
            raise AssertionError(f'{zone}: ssh-keyscan failed: {err.decode()}')
        algmap = {'ssh-rsa': 1, 'ecdsa-sha2-nistp256': 3, 'ssh-ed25519': 4}
        scan_fps = set()
        for line in out.decode().splitlines():
            if line.startswith('#') or not line.strip():
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            kt, b64 = parts[1], parts[2]
            if kt not in algmap:
                continue
            blob = base64.b64decode(b64)
            scan_fps.add((algmap[kt], 2, hashlib.sha256(blob).hexdigest().upper()))
        if scan_fps != dns_fps:
            raise AssertionError(f'{zone}: SSHFP mismatch dns={dns_fps} scan={scan_fps}')
        checks += 2
        note(f'PASS {zone} SSHFP 3 host keys match live ssh-keyscan')

        # SMIMEA
        owner = f'{SHOWME_HASH}._smimecert.' + apex
        rr = require_rrset(dn_q(args.validator, args.validator_port, owner, 53), owner, 53, zone)
        vals = [parse_tlsa(x['rdata']) for x in rr]
        if (3, 0, 1, smime_cert_sha) not in vals or (3, 1, 1, smime_spki_sha) not in vals:
            raise AssertionError(f'{zone}: SMIMEA does not match S/MIME cert')
        # check SAN includes the zone address
        rc, xout, _ = run(['openssl', 'x509', '-in', smime_cert_path, '-noout', '-ext', 'subjectAltName'])
        if f'showme@{zone}'.encode() not in xout:
            raise AssertionError(f'zone {zone}: S/MIME cert lacks email SAN')
        checks += 2
        note(f'PASS {zone} SMIMEA 3 0 1 / 3 1 1 match S/MIME cert and SAN')

        # OPENPGPKEY standard key
        owner = f'{SHOWME_HASH}._openpgpkey.' + apex
        rr = require_rrset(dn_q(args.validator, args.validator_port, owner, 61), owner, 61, zone)
        got = rr[0]['rdata']
        if got != pgp_raw:
            raise AssertionError(f'{zone}: OPENPGPKEY bytes differ from profile key')
        path = os.path.join(args.work_dir, f'openpgp-{zone}.bin')
        open(path, 'wb').write(got)
        rc, out, err = run(['sq', 'packet', 'dump', path], timeout=20)
        if rc != 0 or f'showme@{zone}'.encode() not in out:
            raise AssertionError(f'{zone}: sq packet dump mismatch: {err.decode()[:300]}')
        # OPENPGPKEY RFC 9980 key at hashed owner
        owner2 = f'{PQC_HASH}._openpgpkey.' + apex
        rr2 = require_rrset(dn_q(args.validator, args.validator_port, owner2, 61), owner2, 61, zone)
        if rr2[0]['rdata'] != rfc9980_raw:
            raise AssertionError(f'{zone}: RFC 9980 OPENPGPKEY bytes differ')
        path2 = os.path.join(args.work_dir, f'openpgp-pqc-{zone}.bin')
        open(path2, 'wb').write(rfc9980_raw)
        rc, out, err = run(['sq', 'packet', 'dump', path2], timeout=20)
        if rc != 0 or b'ML-DSA-65+Ed25519' not in out or b'A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F' not in out:
            raise AssertionError(f'{zone}: sq RFC 9980 parse failed')
        checks += 4
        note(f'PASS {zone} OPENPGPKEY standard + RFC 9980 bytes and sq packet parse')

    # GnuPG DANE OPENPGPKEY path through the host resolver (alg13 path).
    gpg_home = os.path.join(args.work_dir, 'gpg-dane')
    os.makedirs(gpg_home, mode=0o700, exist_ok=True)
    open(os.path.join(gpg_home, 'gpg.conf'), 'w').write('batch\n')
    env_gpg = dict(os.environ)
    env_gpg['GNUPGHOME'] = gpg_home
    env_gpg['RES_OPTIONS'] = 'edns0 trust-ad'
    rc, out, err = run(['gpg', '--auto-key-locate', 'dane', '--locate-key',
                        'showme@thirteen.sk8scott.love'], timeout=40, env=env_gpg)
    gout = (out + err).decode('latin-1', 'replace')
    if rc != 0 or 'showme@thirteen.sk8scott.love' not in gout or 'EC8671C0B1E436AED412B7519B08DBE86ADD7D72' not in gout:
        raise AssertionError('GnuPG DANE OPENPGPKEY fetch failed\n' + gout[-1200:])
    checks += 1
    note('PASS GnuPG --auto-key-locate dane located showme@thirteen.sk8scott.love (Ed25519)')

    # OpenSSH VerifyHostKeyDNS path through the host resolver (alg13 path).
    env = dict(os.environ)
    env['RES_OPTIONS'] = 'edns0 trust-ad'
    rc, out, err = run(['ssh', '-v', '-o', 'VerifyHostKeyDNS=yes', '-o', 'StrictHostKeyChecking=yes',
                        '-o', 'UserKnownHostsFile=/dev/null', '-o', 'GlobalKnownHostsFile=/dev/null',
                        '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
                        '-o', 'PreferredAuthentications=none', '-o', 'PubkeyAuthentication=no',
                        '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
                        'ubuntu@ssh.thirteen.sk8scott.love', 'true'], timeout=20, env=env)
    dbg = err.decode('latin-1', 'replace')
    if 'found 3 secure fingerprints in DNS' not in dbg or 'Host key verification failed' in dbg:
        raise AssertionError('OpenSSH VerifyHostKeyDNS did not accept DNS SSHFP\n' + dbg[-1200:])
    checks += 1
    note('PASS OpenSSH VerifyHostKeyDNS found 3 secure fingerprints for ssh.thirteen.sk8scott.love')

    lines.append(f'PASS {checks} application-layer checks')
    if args.report:
        open(args.report, 'w').write('\n'.join(lines) + '\n')
    print(lines[-1])
    return 0


if __name__ == '__main__':
    sys.exit(main())
