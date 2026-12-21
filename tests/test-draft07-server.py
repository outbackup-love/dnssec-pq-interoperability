#!/usr/bin/env python3
"""Isolated draft 07 server check: stock NSD serves draft 07 zones to patched Unbound.

Runs only on loopback high ports in the supplied work and evidence directories.
The valid draft 07 zone and a deduplicated negative response must validate with
AD. Draft 05, trailing-octet, nonzero-Flags and truncated signature controls must
fail under the draft 07 validator. Both servers are stopped before the script
returns.
"""
import argparse
import base64
import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
MINT = os.path.join(REPO, 'Mint')
KSK_SEED = bytes(range(0x00, 0x20)).hex()
ZSK_SEED = bytes(range(0x20, 0x40)).hex()
SIGN_SEED = bytes(range(0xa0, 0xe0)).hex()
SIGNER_A_KSK_SEED = bytes(range(0x40, 0x60)).hex()
SIGNER_A_ZSK_SEED = bytes(range(0x60, 0x80)).hex()
SIGNER_B_KSK_SEED = bytes(range(0x80, 0xa0)).hex()
SIGNER_B_ZSK_SEED = bytes(range(0xe0, 0x100)).hex()
INCEPTION = '20261217000000'
EXPIRATION = '20270116000000'
SUITE = 'suite.sk8scott.love.'


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p


def gen_key(path, seed):
    run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
         '-pkeyopt', f'hexseed:{seed}', '-out', path])


def zone_text(apex, reuse=False, multi=False):
    extra = ''.join(f'r{i} IN A 192.0.2.{i}\n' for i in range(1, 11)) if reuse else ''
    if multi:
        extra += f'''multi IN A 192.0.2.81
multi IN AAAA 2001:db8::81
multi IN TXT "one"
multi IN MX 10 www.{apex}
multi IN CAA 0 issue "letsencrypt.org"
multi IN HINFO "cpu" "os"
multi IN RP hostmaster.{apex} txt.{apex}
multi IN LOC 42 21 54 N 71 06 18 W -24m 30m
multi IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example.
multi IN SRV 0 1 443 www.{apex}
'''
    return f'''$ORIGIN {apex}
$TTL 300
@ IN SOA ns1.{apex} hostmaster.{apex} 2026121701 300 60 86400 300
@ IN NS ns1.{apex}
ns1 IN A 127.0.0.1
www IN A 192.0.2.80
{extra}'''


def sign_zone(work, apex, draft, ksk, zsk, dedup=False, reuse=False, multi=False):
    zone = os.path.join(work, f'{apex}zone')
    signed = os.path.join(work, f'{apex}signed')
    ds = os.path.join(work, f'{apex}ds')
    open(zone, 'w').write(zone_text(apex, reuse, multi))
    cmd = [sys.executable, MINT, zone, '--algorithm', '19',
           '--ksk', ksk, '--zsk', zsk, '--mtl-draft', draft,
           '--inception', INCEPTION, '--expiration', EXPIRATION,
           '--deterministic', '--seed-hex', SIGN_SEED,
           '--out', signed, '--ds-out', ds,
           '--work-dir', os.path.join(work, 'mint-' + draft + ('-dedup' if dedup else '')),
           '--quiet']
    if dedup:
        cmd.append('--mtl-dedup')
    run(cmd)
    return zone, signed, ds


def sign_zone_text(work, apex, draft, ksk, zsk, text, dedup=False, suffix=''):
    base = f'{apex}{suffix}'
    zone = os.path.join(work, base + 'zone')
    signed = os.path.join(work, base + 'signed')
    ds = os.path.join(work, base + 'ds')
    open(zone, 'w').write(text)
    cmd = [sys.executable, MINT, zone, '--algorithm', '19',
           '--ksk', ksk, '--zsk', zsk, '--mtl-draft', draft,
           '--inception', INCEPTION, '--expiration', EXPIRATION,
           '--deterministic', '--seed-hex', SIGN_SEED,
           '--out', signed, '--ds-out', ds,
           '--work-dir', os.path.join(work, 'mint-' + suffix),
           '--quiet']
    if dedup:
        cmd.append('--mtl-dedup')
    run(cmd)
    return zone, signed, ds


def cname_chain_text(apex, count=20):
    lines = [f'$ORIGIN {apex}', '$TTL 300',
             f'@ IN SOA ns1.{apex} hostmaster.{apex} 2026121701 300 60 86400 300',
             f'@ IN NS ns1.{apex}',
             'ns1 IN A 127.0.0.1',
             'target IN A 192.0.2.90']
    for i in range(1, count + 1):
        target = f'c{i + 1}.{apex}' if i < count else f'target.{apex}'
        lines.append(f'c{i} IN CNAME {target}')
    return '\n'.join(lines) + '\n'


def multi_signer_a_text(apex_a, apex_b):
    return f'''$ORIGIN {apex_a}
$TTL 300
@ IN SOA ns1.{apex_a} hostmaster.{apex_a} 2026121701 300 60 86400 300
@ IN NS ns1.{apex_a}
ns1 IN A 127.0.0.1
www IN A 192.0.2.10
c1 IN CNAME c1b.{apex_a}
c1b IN CNAME mid.{apex_b}
'''


def multi_signer_b_text(apex_b):
    return f'''$ORIGIN {apex_b}
$TTL 300
@ IN SOA ns1.{apex_b} hostmaster.{apex_b} 2026121701 300 60 86400 300
@ IN NS ns1.{apex_b}
ns1 IN A 127.0.0.1
www IN A 192.0.2.20
mid IN CNAME www.{apex_b}
'''


def budget_text(apex):
    return f'''$ORIGIN {apex}
$TTL 300
@ IN SOA ns1.{apex} hostmaster.{apex} 2026121701 300 60 86400 300
@ IN NS ns1.{apex}
ns1 IN A 127.0.0.1
www IN A 192.0.2.30
'''


def rewrite_dedup_carrier(src, dst, apex, carrier_owner, carrier_covered):
    """Condense every ZSK RRSIG except one full carrier on the named RRset."""
    lines = open(src).readlines()
    zsk_tag = None
    tail = None
    for line in lines:
        p = line.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[11].lower() == apex.lower()
                and p[4].upper() != 'DNSKEY'):
            raw = base64.b64decode(p[-1])
            c = condensed_len(raw)
            if len(raw) > c:
                zsk_tag = int(p[10])
                tail = raw[c:]
                break
    if tail is None:
        raise RuntimeError('dedup zone has no full ZSK ladder carrier')
    out = []
    carrier = 0
    for line in lines:
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[11].lower() == apex.lower()
                and int(p[10]) == zsk_tag):
            raw = base64.b64decode(p[-1])
            prefix = raw[:condensed_len(raw)]
            if (p[0].lower() == carrier_owner.lower()
                    and p[4].upper() == carrier_covered.upper()):
                new = prefix + tail
                carrier += 1
            else:
                new = prefix
            p[-1] = base64.b64encode(new).decode('ascii')
            line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
        out.append(line)
    if carrier != 1:
        raise RuntimeError(f'expected one dedup carrier, got {carrier}')
    open(dst, 'w').writelines(out)


def decode_sig(lines, covered, owner):
    for line in lines:
        p = line.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == covered and p[0] == owner):
            return p, base64.b64decode(p[-1])
    raise RuntimeError(f'missing RRSIG {covered} {owner}')


def rewrite_sig(src, dst, mutate):
    out = []
    changed = 0
    for line in open(src):
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == 'A' and p[0].startswith('www.')):
            raw = base64.b64decode(p[-1])
            raw2, did = mutate(raw)
            if did:
                p[-1] = base64.b64encode(raw2).decode('ascii')
                line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
                changed += 1
        out.append(line)
    if changed != 1:
        raise RuntimeError(f'expected one www A RRSIG change, got {changed}')
    open(dst, 'w').writelines(out)


def marked_trailing(raw):
    return raw + b'\x00', True


def marked_flags(raw):
    b = bytearray(raw)
    b[0] = 0
    b[1] = 1
    return bytes(b), True


def marked_truncated(raw):
    return raw[:-1], True


def marked_bad_rungs(raw):
    c = condensed_len(raw)
    rung_count = struct.unpack('>H', raw[c + 34:c + 36])[0]
    if rung_count < 2:
        raise RuntimeError('zone RRSIG ladder has fewer than two rungs')
    b = bytearray(raw)
    # Point the second rung's left index at the first rung, overlapping it.
    b[c + 36 + 32:c + 36 + 40] = b'\x00' * 8
    return bytes(b), True


def marked_sibling_count(raw):
    b = bytearray(raw)
    b[74:76] = struct.pack('>H', 65)
    return bytes(b), True


def marked_dedup_condensed(raw):
    c = condensed_len(raw)
    if c <= 76:
        raise RuntimeError('condensed RRSIG has no sibling hash to tamper')
    b = bytearray(raw)
    b[c - 1] ^= 0x01
    return bytes(b), True


def condensed_len(raw):
    sib = struct.unpack('>H', raw[74:76])[0]
    return 76 + 16 * sib


def build_dedup_response_zone(src, dst, apex):
    """Put the shared signed ladder on the apex NSEC RRSIG and leave SOA condensed."""
    lines = open(src).readlines()
    nsec_p, nsec_raw = decode_sig(lines, 'NSEC', apex)
    nsec_tag = nsec_p[10]
    nsec_sid = nsec_raw[2:34]
    carrier = None
    for line in lines:
        p = line.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[0] == apex and p[10] == nsec_tag):
            raw = base64.b64decode(p[-1])
            if len(raw) > condensed_len(raw) and raw[2:34] == nsec_sid:
                carrier = raw
                break
    if carrier is None:
        raise RuntimeError('dedup zone has no full ladder carrier for NSEC')
    tail = carrier[condensed_len(carrier):]
    out = []
    changed = False
    for line in lines:
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == 'NSEC' and p[0] == apex):
            raw, _ = decode_sig([line], 'NSEC', apex)
            p[-1] = base64.b64encode(nsec_raw + tail).decode('ascii')
            line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
            changed = True
        out.append(line)
    if not changed:
        raise RuntimeError('could not rewrite NSEC RRSIG')
    open(dst, 'w').writelines(out)


def build_condensed_first_zone(src, dst, apex):
    """Put the shared signed ladder on the SOA RRSIG; leave NSEC condensed.

    The NXDOMAIN authority section lists NSEC before SOA, so NSEC's condensed
    signature arrives before the carrier ladder.
    """
    lines = open(src).readlines()
    soa_p, soa_raw = decode_sig(lines, 'SOA', apex)
    sid = soa_raw[2:34]
    tail = None
    for line in lines:
        p = line.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[0] == apex):
            raw = base64.b64decode(p[-1])
            if (len(raw) > condensed_len(raw) and raw[2:34] == sid):
                tail = raw[condensed_len(raw):]
                break
    if tail is None:
        raise RuntimeError('dedup zone has no carrier ladder for SOA SID')
    out = []
    changed = 0
    for line in lines:
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == 'SOA' and p[0] == apex):
            p[-1] = base64.b64encode(soa_raw + tail).decode('ascii')
            line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
            changed += 1
        out.append(line)
    if changed != 1:
        raise RuntimeError(f'expected one SOA RRSIG rewrite, got {changed}')
    open(dst, 'w').writelines(out)


def wait_dig(port, name, want_status='NOERROR'):
    last = ''
    for _ in range(40):
        p = subprocess.run(['dig', '@127.0.0.1', '-p', str(port), name, 'SOA',
                            '+time=1', '+tries=1'], capture_output=True, text=True)
        last = p.stdout + p.stderr
        if f'status: {want_status}' in p.stdout:
            return
        time.sleep(0.25)
    raise RuntimeError(f'resolver on {port} did not answer {name}: {last}')


def port_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(('127.0.0.1', port)) == 0


def query(port, name, qtype='A'):
    p = subprocess.run(['dig', '@127.0.0.1', '-p', str(port), name, qtype,
                        '+dnssec', '+tcp', '+time=5', '+tries=1'],
                       capture_output=True, text=True)
    return p.stdout + p.stderr


def status_of(out):
    for line in out.splitlines():
        if 'status:' in line:
            return line.strip()
    return ''


def has_ad(out):
    return any('flags:' in l and ' ad' in l for l in out.splitlines())


def dig_records(out):
    records = []
    cur = None
    for line in out.splitlines():
        if not line.strip() or line.lstrip().startswith(';'):
            if cur is not None:
                records.append(cur)
                cur = None
            continue
        if line[0] in ' \t':
            if cur is not None:
                cur += ' ' + line.strip()
            continue
        if cur is not None:
            records.append(cur)
        cur = line.strip()
    if cur is not None:
        records.append(cur)
    return records


def rrsig_sigs(out, covered, owner):
    sigs = []
    for rec in dig_records(out):
        p = rec.split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[4] == covered
                and p[5] == '19' and p[0] == owner):
            sigs.append(base64.b64decode(''.join(p[12:])))
    return sigs


def require_full_rrsigs(out, covered, owner):
    sigs = rrsig_sigs(out, covered, owner)
    if not sigs:
        raise AssertionError(f'missing RRSIG {covered} {owner}')
    for sig in sigs:
        if len(sig) <= condensed_len(sig):
            raise AssertionError(
                f'condensed signature without ladder in response: {covered} {owner} len={len(sig)}')


def read_log_since(path, offset):
    with open(path, 'r', errors='replace') as f:
        f.seek(offset)
        text = f.read()
        end = f.tell()
    return text, end


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--nsd', required=True)
    ap.add_argument('--unbound', required=True)
    ap.add_argument('--unbound-control')
    ap.add_argument('--control-port', type=int)
    ap.add_argument('--work-dir', required=True)
    ap.add_argument('--evidence-dir', required=True)
    ap.add_argument('--nsd-port', type=int, default=15490)
    ap.add_argument('--unbound-port', type=int, default=15491)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(args.evidence_dir, exist_ok=True)
    w = args.work_dir
    e = args.evidence_dir

    ksk = os.path.join(w, 'draft07-ksk.pem')
    zsk = os.path.join(w, 'draft07-zsk.pem')
    gen_key(ksk, KSK_SEED)
    gen_key(zsk, ZSK_SEED)
    apex07 = 'draft07.' + SUITE
    apex05 = 'draft05.' + SUITE
    apex_trail = 'trailing.' + SUITE
    apex_flags = 'flags.' + SUITE
    apex_trunc = 'truncated.' + SUITE
    apex_dedup = 'dedup.' + SUITE
    apex_rungs = 'rungs.' + SUITE
    apex_sibs = 'siblings.' + SUITE
    apex_dedupbad = 'dedupbad.' + SUITE
    apex_deduprev = 'deduprev.' + SUITE
    apex_reuse = 'reuse.' + SUITE
    apex_suspend = 'suspend.' + SUITE
    apex_budget = 'budget.' + SUITE
    apex_signer_a = 'signera.' + SUITE
    apex_signer_b = 'signerb.' + SUITE
    z07, signed07, ds07 = sign_zone(w, apex07, '07', ksk, zsk)
    z05, signed05, ds05 = sign_zone(w, apex05, '05', ksk, zsk)
    ztr, signed_tr, ds_tr = sign_zone(w, apex_trail, '07', ksk, zsk)
    zfl, signed_fl, ds_fl = sign_zone(w, apex_flags, '07', ksk, zsk)
    ztc, signed_tc, ds_tc = sign_zone(w, apex_trunc, '07', ksk, zsk)
    zd, signed_dedup, ds_dedup = sign_zone(w, apex_dedup, '07', ksk, zsk, dedup=True)
    zru, signed_ru, ds_ru = sign_zone(w, apex_rungs, '07', ksk, zsk)
    zsb, signed_sb, ds_sb = sign_zone(w, apex_sibs, '07', ksk, zsk)
    zdb, signed_db, ds_db = sign_zone(w, apex_dedupbad, '07', ksk, zsk, dedup=True)
    zdr, signed_dr, ds_dr = sign_zone(w, apex_deduprev, '07', ksk, zsk, dedup=True)
    zreuse, signed_reuse, ds_reuse = sign_zone(w, apex_reuse, '07', ksk, zsk, reuse=True)
    ksk_a = os.path.join(w, 'signera-ksk.pem')
    zsk_a = os.path.join(w, 'signera-zsk.pem')
    ksk_b = os.path.join(w, 'signerb-ksk.pem')
    zsk_b = os.path.join(w, 'signerb-zsk.pem')
    gen_key(ksk_a, SIGNER_A_KSK_SEED)
    gen_key(zsk_a, SIGNER_A_ZSK_SEED)
    gen_key(ksk_b, SIGNER_B_KSK_SEED)
    gen_key(zsk_b, SIGNER_B_ZSK_SEED)
    z_sus, signed_sus, ds_suspend = sign_zone_text(w, apex_suspend, '07', ksk, zsk,
                                                   cname_chain_text(apex_suspend, 20),
                                                   dedup=True, suffix='suspend')
    suspend_zone = os.path.join(w, 'suspend-response.signed')
    rewrite_dedup_carrier(signed_sus, suspend_zone, apex_suspend,
                          f'target.{apex_suspend}', 'A')
    z_bud, signed_bud, ds_budget = sign_zone_text(w, apex_budget, '07', ksk, zsk,
                                                  budget_text(apex_budget),
                                                  suffix='budget')
    z_multi_a, signed_multi_a, ds_multi_a = sign_zone_text(
        w, apex_signer_a, '07', ksk_a, zsk_a,
        multi_signer_a_text(apex_signer_a, apex_signer_b),
        dedup=True, suffix='signera')
    signera_zone = os.path.join(w, 'signera-response.signed')
    rewrite_dedup_carrier(signed_multi_a, signera_zone, apex_signer_a,
                          f'c1b.{apex_signer_a}', 'CNAME')
    z_multi_b, signed_multi_b, ds_multi_b = sign_zone_text(
        w, apex_signer_b, '07', ksk_b, zsk_b,
        multi_signer_b_text(apex_signer_b), dedup=True, suffix='signerb')
    signerb_zone = os.path.join(w, 'signerb-response.signed')
    rewrite_dedup_carrier(signed_multi_b, signerb_zone, apex_signer_b,
                          f'www.{apex_signer_b}', 'A')
    trailing_zone = os.path.join(w, 'trailing.signed')
    flags_zone = os.path.join(w, 'flags.signed')
    truncated_zone = os.path.join(w, 'truncated.signed')
    dedup_zone = os.path.join(w, 'dedup-response.signed')
    rungs_zone = os.path.join(w, 'rungs.signed')
    sibs_zone = os.path.join(w, 'siblings.signed')
    dedupbad_src = os.path.join(w, 'dedupbad-response.signed')
    dedupbad_zone = os.path.join(w, 'dedupbad-response-tampered.signed')
    deduprev_zone = os.path.join(w, 'deduprev-response.signed')
    rewrite_sig(signed_tr, trailing_zone, marked_trailing)
    rewrite_sig(signed_fl, flags_zone, marked_flags)
    rewrite_sig(signed_tc, truncated_zone, marked_truncated)
    rewrite_sig(signed_ru, rungs_zone, marked_bad_rungs)
    rewrite_sig(signed_sb, sibs_zone, marked_sibling_count)
    build_dedup_response_zone(signed_dedup, dedup_zone, apex_dedup)
    build_dedup_response_zone(signed_db, dedupbad_src, apex_dedupbad)
    build_condensed_first_zone(signed_dr, deduprev_zone, apex_deduprev)
    out = []
    changed = 0
    for line in open(dedupbad_src):
        p = line.rstrip('\n').split()
        if (len(p) >= 13 and p[3] == 'RRSIG' and p[5] == '19'
                and p[4] == 'SOA' and p[0] == apex_dedupbad):
            raw = base64.b64decode(p[-1])
            raw2, did = marked_dedup_condensed(raw)
            if did:
                p[-1] = base64.b64encode(raw2).decode('ascii')
                line = '\t'.join(p[:4] + [' '.join(p[4:])]) + '\n'
                changed += 1
        out.append(line)
    if changed != 1:
        raise RuntimeError(f'expected one SOA RRSIG tamper, got {changed}')
    open(dedupbad_zone, 'w').writelines(out)

    os.makedirs(os.path.join(w, 'nsd-xfrd'), exist_ok=True)
    nsd_conf = os.path.join(w, 'nsd.conf')
    zones = (
        (apex07, signed07),
        (apex05, signed05),
        (apex_trail, trailing_zone),
        (apex_flags, flags_zone),
        (apex_trunc, truncated_zone),
        (apex_dedup, dedup_zone),
        (apex_rungs, rungs_zone),
        (apex_sibs, sibs_zone),
        (apex_dedupbad, dedupbad_zone),
        (apex_deduprev, deduprev_zone),
        (apex_reuse, signed_reuse),
        (apex_suspend, suspend_zone),
        (apex_budget, signed_bud),
        (apex_signer_a, signera_zone),
        (apex_signer_b, signerb_zone),
    )
    zone_conf = '\n'.join(f'''zone:
    name: "{apex.rstrip('.')}"
    zonefile: "{path}"
''' for apex, path in zones)
    open(nsd_conf, 'w').write(f'''server:
    ip-address: 127.0.0.1@{args.nsd_port}
    username: ""
    zonesdir: "{w}"
    database: ""
    zonelistfile: "{w}/nsd-zone.list"
    xfrdfile: "{w}/nsd-xfrd.state"
    xfrdir: "{w}/nsd-xfrd"
    pidfile: "{w}/nsd.pid"
    logfile: "{w}/nsd.log"
    verbosity: 1
    hide-version: yes
{zone_conf}''')
    ds07_line = open(ds07).read().strip()
    ds05_line = open(ds05).read().strip()
    ds_tr_line = open(ds_tr).read().strip()
    ds_fl_line = open(ds_fl).read().strip()
    ds_tc_line = open(ds_tc).read().strip()
    ds_dedup_line = open(ds_dedup).read().strip()
    ds_ru_line = open(ds_ru).read().strip()
    ds_sb_line = open(ds_sb).read().strip()
    ds_db_line = open(ds_db).read().strip()
    ds_dr_line = open(ds_dr).read().strip()
    ds_reuse_line = open(ds_reuse).read().strip()
    ds_suspend_line = open(ds_suspend).read().strip()
    ds_budget_line = open(ds_budget).read().strip()
    ds_signer_a_line = open(ds_multi_a).read().strip()
    ds_signer_b_line = open(ds_multi_b).read().strip()
    if args.unbound_control is None:
        args.unbound_control = os.path.join(os.path.dirname(args.unbound), 'unbound-control')
    if args.control_port is None:
        args.control_port = args.unbound_port + 1000
    ub_conf = os.path.join(w, 'unbound.conf')
    open(ub_conf, 'w').write(f'''server:
    interface: 127.0.0.1
    port: {args.unbound_port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{w}"
    pidfile: "{w}/unbound.pid"
    logfile: "{w}/unbound.log"
    verbosity: 4
    extended-statistics: yes
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
    access-control: 127.0.0.1/32 allow
    trust-anchor: "{ds07_line}"
    trust-anchor: "{ds05_line}"
    trust-anchor: "{ds_tr_line}"
    trust-anchor: "{ds_fl_line}"
    trust-anchor: "{ds_tc_line}"
    trust-anchor: "{ds_dedup_line}"
    trust-anchor: "{ds_reuse_line}"
    trust-anchor: "{ds_sb_line}"
    trust-anchor: "{ds_db_line}"
    trust-anchor: "{ds_dr_line}"
    trust-anchor: "{ds_ru_line}"
    trust-anchor: "{ds_signer_a_line}"
    trust-anchor: "{ds_signer_b_line}"
forward-zone:
    name: "{SUITE}"
    forward-addr: 127.0.0.1@{args.nsd_port}
    forward-tcp-upstream: yes
remote-control:
    control-enable: yes
    control-interface: 127.0.0.1
    control-port: {args.control_port}
    control-use-cert: no
''')

    nsd_log = open(os.path.join(w, 'nsd.stdout'), 'w')
    ub_log = open(os.path.join(w, 'unbound.stdout'), 'w')
    nsd = None
    ub = None
    extra_procs = []
    checks = []
    log_path = os.path.join(w, 'unbound.log')
    log_pos = 0
    try:
        nsd = subprocess.Popen([args.nsd, '-d', '-c', nsd_conf], stdout=nsd_log,
                               stderr=subprocess.STDOUT)
        wait_dig(args.nsd_port, 'www.' + apex07, 'NOERROR')
        ub = subprocess.Popen([args.unbound, '-d', '-c', ub_conf], stdout=ub_log,
                              stderr=subprocess.STDOUT)
        wait_dig(args.unbound_port, 'www.' + apex07, 'NOERROR')

        def control(cmd):
            p = subprocess.run([args.unbound_control, '-c', ub_conf, cmd],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f'unbound-control {cmd} failed: {p.stdout}{p.stderr}')
            return p.stdout

        def stats():
            out = control('stats_noreset')
            vals = {}
            for line in out.splitlines():
                if '=' not in line:
                    continue
                k, v = line.split('=', 1)
                try:
                    vals[k] = int(v)
                except ValueError:
                    pass
            return vals, out

        def wait_control():
            for _ in range(40):
                p = subprocess.run([args.unbound_control, '-c', ub_conf, 'stats_noreset'],
                                   capture_output=True, text=True)
                if p.returncode == 0:
                    return
                time.sleep(0.25)
            raise RuntimeError('unbound-control did not become ready')

        def extra_control(conf, cmd):
            p = subprocess.run([args.unbound_control, '-c', conf, cmd],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f'unbound-control {cmd} failed: {p.stdout}{p.stderr}')
            return p.stdout

        def extra_stats(conf):
            out = extra_control(conf, 'stats_noreset')
            vals = {}
            for line in out.splitlines():
                if '=' not in line:
                    continue
                k, v = line.split('=', 1)
                try:
                    vals[k] = int(v)
                except ValueError:
                    pass
            return vals, out

        def start_extra_unbound(name, port, ctrl_port, trust_anchor, extra_opts=''):
            conf = os.path.join(w, f'{name}-unbound.conf')
            logf = os.path.join(w, f'{name}-unbound.log')
            stdout = open(os.path.join(w, f'{name}-unbound.stdout'), 'w')
            open(conf, 'w').write(f'''server:
    interface: 127.0.0.1
    port: {port}
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{w}"
    pidfile: "{w}/{name}-unbound.pid"
    logfile: "{logf}"
    verbosity: 4
    extended-statistics: yes
    do-not-query-localhost: no
    module-config: "validator iterator"
    harden-algo-downgrade: yes
{extra_opts}    access-control: 127.0.0.1/32 allow
    trust-anchor: "{trust_anchor}"
forward-zone:
    name: "{SUITE}"
    forward-addr: 127.0.0.1@{args.nsd_port}
    forward-tcp-upstream: yes
remote-control:
    control-enable: yes
    control-interface: 127.0.0.1
    control-port: {ctrl_port}
    control-use-cert: no
''')
            proc = subprocess.Popen([args.unbound, '-d', '-c', conf],
                                    stdout=stdout, stderr=subprocess.STDOUT)
            extra_procs.append((name, proc, port, stdout))
            for _ in range(80):
                p = subprocess.run([args.unbound_control, '-c', conf, 'stats_noreset'],
                                   capture_output=True, text=True)
                if p.returncode == 0:
                    return conf, logf, proc
                if proc.poll() is not None:
                    raise RuntimeError(f'{name} unbound exited early with {proc.returncode}')
                time.sleep(0.25)
            raise RuntimeError(f'{name} unbound-control did not become ready')

        def record(name, out, check_fn, log_markers=()):
            nonlocal log_pos
            open(os.path.join(e, name + '-query.txt'), 'w').write(out)
            check_fn(out)
            time.sleep(0.4)
            segment, log_pos = read_log_since(log_path, log_pos)
            open(os.path.join(e, name + '-log.txt'), 'w').write(segment)
            for marker in log_markers:
                if marker not in segment:
                    raise AssertionError(f'{name} log missing {marker!r}\n{segment[-3000:]}')
            checks.append('PASS ' + name)

        wait_control()
        q07 = query(args.unbound_port, 'www.' + apex07, 'A')
        def check_draft07(out):
            if ('status: NOERROR' not in out or not has_ad(out)
                    or ('RRSIG\tA 19 ' not in out and 'RRSIG A 19 ' not in out)):
                raise AssertionError('bad draft07 query')
            require_full_rrsigs(out, 'A', 'www.' + apex07)
        record('draft07', q07, check_draft07,
               ('MTL signature (19) - Full Signature Verification SUCCESS!',))

        q05 = query(args.unbound_port, 'www.' + apex05, 'A')
        record('draft05-under-draft07', q05,
               lambda out: (_ for _ in ()).throw(AssertionError('draft05 zone was not rejected')) if 'status: SERVFAIL' not in out else None)

        for label, apex in (('trailing', apex_trail), ('flags', apex_flags),
                            ('truncated', apex_trunc), ('rungs', apex_rungs),
                            ('siblings', apex_sibs)):
            out = query(args.unbound_port, 'www.' + apex, 'A')
            record(label, out,
                   lambda o, label=label: (_ for _ in ()).throw(
                       AssertionError(f'{label} zone was not rejected\n{o}')) if 'status: SERVFAIL' not in o else None,
                   ('Draft 07 signature format invalid',))

        qd_direct = subprocess.run(['dig', '@127.0.0.1', '-p', str(args.nsd_port),
                                    'nothere.' + apex_dedup, 'SOA', '+dnssec', '+tcp',
                                    '+time=5', '+tries=1'], capture_output=True, text=True)
        open(os.path.join(e, 'nsd-dedup-query.txt'), 'w').write(qd_direct.stdout + qd_direct.stderr)
        qd = query(args.unbound_port, 'nothere.' + apex_dedup, 'SOA')
        record('dedup', qd,
               lambda out: (_ for _ in ()).throw(AssertionError('dedup negative response failed')) if (
                   'status: NXDOMAIN' not in out or not has_ad(out)
                   or ('RRSIG\tNSEC 19 ' not in out and 'RRSIG NSEC 19 ' not in out)
                   or ('RRSIG\tSOA 19 ' not in out and 'RRSIG SOA 19 ' not in out))
               else None,
               ('Full Signature Verification SUCCESS!',
                'MTL signature (19) - No Full Signature',
                'Condensed Signature Verification SUCCESS!'))

        qdb = query(args.unbound_port, 'nothere.' + apex_dedupbad, 'SOA')
        record('dedupbad', qdb,
               lambda out: (_ for _ in ()).throw(
                   AssertionError('tampered condensed signature was not rejected')) if 'status: SERVFAIL' not in out else None,
               ('Condensed Signature Verification FAILED, signature BOGUS.',))
        db_log = open(os.path.join(e, 'dedupbad-log.txt')).read()
        if 'Condensed Signature needs full ladder' in db_log:
            raise AssertionError('cached-ladder proof failure requested another ladder')

        # A validated condensed RRSIG remains verifiable after the ladder
        # cache is flushed, and a retained unrelated ladder cannot substitute
        # for the authenticated tail in the cached response.
        original_dedup_sigs = (
            rrsig_sigs(qd, 'NSEC', apex_dedup),
            rrsig_sigs(qd, 'SOA', apex_dedup),
        )
        control('flush_ladder')
        qec = query(args.unbound_port, 'nothere.' + apex_dedup, 'SOA')
        def check_evicted_condensed(out):
            if 'status: NXDOMAIN' not in out or not has_ad(out):
                raise AssertionError('condensed cached reply failed after flush_ladder')
            require_full_rrsigs(out, 'NSEC', apex_dedup)
            require_full_rrsigs(out, 'SOA', apex_dedup)
            if (rrsig_sigs(out, 'NSEC', apex_dedup),
                    rrsig_sigs(out, 'SOA', apex_dedup)) != original_dedup_sigs:
                raise AssertionError('condensed cached reply signature changed')
        record('evicted-condensed', qec, check_evicted_condensed)
        # Populate the global ladder cache from another zone with the same
        # key/signer/SID, then query the cached condensed response again.
        control('flush_ladder')
        qother = query(args.unbound_port, 'ns1.' + apex07, 'A')
        if 'status: NOERROR' not in qother or not has_ad(qother):
            raise AssertionError('unrelated ladder prime failed')
        require_full_rrsigs(qother, 'A', 'ns1.' + apex07)
        qsub = query(args.unbound_port, 'nothere.' + apex_dedup, 'SOA')
        def check_no_substitution(out):
            if 'status: NXDOMAIN' not in out or not has_ad(out):
                raise AssertionError('cached reply failed with unrelated ladder retained')
            require_full_rrsigs(out, 'NSEC', apex_dedup)
            require_full_rrsigs(out, 'SOA', apex_dedup)
            if (rrsig_sigs(out, 'NSEC', apex_dedup),
                    rrsig_sigs(out, 'SOA', apex_dedup)) != original_dedup_sigs:
                raise AssertionError('unrelated ladder substituted in cached response')
        record('no-ladder-substitution', qsub, check_no_substitution)

        # Repeated independent queries sharing one authenticated ladder: after
        # the first full signature, later full signatures reuse the exact tail
        # and verify only the Merkle proof.
        # Warm up the trust anchor/DNSKEY cache for the reuse zone.
        warm = query(args.unbound_port, 'www.' + apex_reuse, 'A')
        if 'status: NOERROR' not in warm or not has_ad(warm):
            raise AssertionError('reuse zone warmup failed')
        control('flush_ladder')
        before_vals, before_text = stats()
        open(os.path.join(e, 'reuse-stats-before.txt'), 'w').write(before_text)
        reuse_outs = []
        for i in range(1, 11):
            owner = f'r{i}.' + apex_reuse
            out = query(args.unbound_port, owner, 'A')
            if 'status: NOERROR' not in out or not has_ad(out):
                raise AssertionError(f'reuse query failed for {owner}')
            require_full_rrsigs(out, 'A', owner)
            reuse_outs.append(out)
        open(os.path.join(e, 'reuse-queries.txt'), 'w').write('\n\n'.join(reuse_outs))
        after_vals, after_text = stats()
        open(os.path.join(e, 'reuse-stats-after.txt'), 'w').write(after_text)
        delta = {k: after_vals.get(k, 0) - before_vals.get(k, 0)
                 for k in set(before_vals) | set(after_vals)}
        open(os.path.join(e, 'reuse-delta.txt'), 'w').write(
            ''.join(f'{k} {v}\n' for k, v in sorted(delta.items()) if v))
        if delta.get('mtl.ladder.full', 0) != 10:
            raise AssertionError(f'unexpected full ladder checks: {delta}')
        if delta.get('mtl.ladder.cached', 0) != 9:
            raise AssertionError(f'unexpected cached ladder hits: {delta}')
        if delta.get('mtl.ladder.inner', 0) != 1:
            raise AssertionError(f'unexpected inner ML-DSA verifications: {delta}')
        if delta.get('mtl.proof.verify', 0) < 10:
            raise AssertionError(f'unexpected proof verifications: {delta}')
        checks.append('PASS reuse-ladder (10 full checks, 1 inner, 9 cache hits)')

        # Cached full signatures remain independently verifiable after the
        # ladder cache is flushed.
        control('flush_ladder')
        qev = query(args.unbound_port, 'www.' + apex07, 'A')
        def check_evicted(out):
            if 'status: NOERROR' not in out or not has_ad(out):
                raise AssertionError('cached reply failed after flush_ladder')
            require_full_rrsigs(out, 'A', 'www.' + apex07)
        record('evicted-full', qev, check_evicted)

        # Condensed-before-carrier: NSEC is condensed and SOA carries the
        # ladder; NSEC appears first in the authority section.
        control('flush_ladder')
        before_vals, _ = stats()
        qdr = query(args.unbound_port, 'nothere.' + apex_deduprev, 'SOA')
        def check_deduprev(out):
            if 'status: NXDOMAIN' not in out or not has_ad(out):
                raise AssertionError('condensed-first negative response failed')
            require_full_rrsigs(out, 'NSEC', apex_deduprev)
            require_full_rrsigs(out, 'SOA', apex_deduprev)
        record('deduprev', qdr, check_deduprev,
               ('MTL signature (19) - Full Signature Verification SUCCESS!',
                'MTL signature (19) - Condensed Signature Verification SUCCESS!'))
        after_vals, after_text = stats()
        open(os.path.join(e, 'deduprev-stats.txt'), 'w').write(after_text)
        ddr = {k: after_vals.get(k, 0) - before_vals.get(k, 0)
               for k in set(before_vals) | set(after_vals)}
        open(os.path.join(e, 'deduprev-delta.txt'), 'w').write(
            ''.join(f'{k} {v}\n' for k, v in sorted(ddr.items()) if v))
        if ddr.get('mtl.preverify.scan', 0) < 1 or ddr.get('mtl.preverify.carriers', 0) < 1:
            raise AssertionError(f'pre-scan counters missing: {ddr}')

        # Candidate inspections and inner crypto attempts are distinct: reuse a
        # cached ladder to inspect the full carrier without an inner ladder
        # signature verification. Deadline/zone flush clears RRsets and keys
        # while retaining the authenticated ladder cache.
        control('flush_zone ' + apex_deduprev.rstrip('.'))
        before_vals, _ = stats()
        qci = query(args.unbound_port, 'nothere.' + apex_deduprev, 'SOA')
        def check_candidate_cache(out):
            if 'status: NXDOMAIN' not in out or not has_ad(out):
                raise AssertionError('candidate-inspection cache warm reply failed')
            require_full_rrsigs(out, 'NSEC', apex_deduprev)
            require_full_rrsigs(out, 'SOA', apex_deduprev)
        record('candidate-inspection-cache', qci, check_candidate_cache)
        after_vals, after_text = stats()
        open(os.path.join(e, 'candidate-inspection-cache-stats.txt'), 'w').write(after_text)
        dci = {k: after_vals.get(k, 0) - before_vals.get(k, 0)
               for k in set(before_vals) | set(after_vals)}
        open(os.path.join(e, 'candidate-inspection-cache-delta.txt'), 'w').write(
            ''.join(f'{k} {v}\n' for k, v in sorted(dci.items()) if v))
        if dci.get('mtl.preverify.scan', 0) < 1:
            raise AssertionError(f'candidate check did not pre-scan: {dci}')
        if dci.get('mtl.preverify.carriers', 0) < 1 or dci.get('mtl.preverify.candidates', 0) < 1:
            raise AssertionError(f'candidate inspection counters missing: {dci}')
        if dci.get('mtl.ladder.inner', 0) != 0:
            raise AssertionError(f'cached ladder candidate ran inner crypto: {dci}')
        if dci.get('mtl.ladder.cached', 0) < 1 or dci.get('mtl.proof.verify', 0) < 1:
            raise AssertionError(f'cached ladder reuse counters missing: {dci}')

        # Multi-signer CNAME chain: both signer A and signer B stages carry a
        # condensed signature before their own full-ladder carrier. Each stage
        # must receive its own message pre-scan; reusing the first stage's
        # completion flag would skip signer B's carrier and fail.
        control('flush_ladder')
        before_vals, _ = stats()
        qms = query(args.unbound_port, 'c1.' + apex_signer_a, 'A')
        def check_multi_signer(out):
            if 'status: NOERROR' not in out or not has_ad(out):
                raise AssertionError('multi-signer CNAME chain failed')
            require_full_rrsigs(out, 'CNAME', 'c1.' + apex_signer_a)
            require_full_rrsigs(out, 'CNAME', 'c1b.' + apex_signer_a)
            require_full_rrsigs(out, 'CNAME', 'mid.' + apex_signer_b)
            require_full_rrsigs(out, 'A', 'www.' + apex_signer_b)
        record('multi-signer-cname', qms, check_multi_signer)
        after_vals, after_text = stats()
        open(os.path.join(e, 'multi-signer-cname-stats.txt'), 'w').write(after_text)
        dms = {k: after_vals.get(k, 0) - before_vals.get(k, 0)
               for k in set(before_vals) | set(after_vals)}
        open(os.path.join(e, 'multi-signer-cname-delta.txt'), 'w').write(
            ''.join(f'{k} {v}\n' for k, v in sorted(dms.items()) if v))
        if dms.get('mtl.preverify.scan', 0) != 2:
            raise AssertionError(f'expected one pre-scan per signer stage: {dms}')
        if dms.get('mtl.preverify.carriers', 0) != 2 or dms.get('mtl.preverify.candidates', 0) != 2:
            raise AssertionError(f'expected two signer-stage carriers and candidates: {dms}')
        ms_log = open(os.path.join(e, 'multi-signer-cname-log.txt')).read()
        if 'Condensed Signature needs full ladder' in ms_log:
            raise AssertionError('multi-signer stage reused stale pre-scan state')

        # Force two real validation suspends on the same stage with a 20-step
        # CNAME chain whose only full carrier follows the condensed signatures.
        # The MTL pre-scan must run once for that stage and survive resumes.
        suspend_port = args.unbound_port + 200
        suspend_ctrl = suspend_port + 1000
        su_conf, su_log, su_proc = start_extra_unbound(
            'suspend', suspend_port, suspend_ctrl, ds_suspend_line,
            '    harden-cname-follow: no\n')
        su_before, _ = extra_stats(su_conf)
        qsu = query(suspend_port, 'c1.' + apex_suspend, 'A')
        time.sleep(0.4)
        su_after, su_after_text = extra_stats(su_conf)
        open(os.path.join(e, 'suspended-validation-query.txt'), 'w').write(qsu)
        open(os.path.join(e, 'suspended-validation-stats.txt'), 'w').write(su_after_text)
        su_delta = {k: su_after.get(k, 0) - su_before.get(k, 0)
                    for k in set(su_before) | set(su_after)}
        open(os.path.join(e, 'suspended-validation-delta.txt'), 'w').write(
            ''.join(f'{k} {v}\n' for k, v in sorted(su_delta.items()) if v))
        su_text = open(su_log, errors='replace').read()
        open(os.path.join(e, 'suspended-validation-log.txt'), 'w').write(su_text)
        if 'status: NOERROR' not in qsu or not has_ad(qsu):
            raise AssertionError('suspended validation query failed')
        for owner, covered in ([(f'c{i}.{apex_suspend}', 'CNAME') for i in range(1, 21)]
                               + [(f'target.{apex_suspend}', 'A')]):
            require_full_rrsigs(qsu, covered, owner)
        suspends = su_text.count('msg signature validation suspended')
        resumes = su_text.count('validate_suspend timer, continue')
        if suspends < 2 or resumes < 2:
            raise AssertionError(f'expected real suspension/resume, got suspends={suspends} resumes={resumes}')
        if su_delta.get('mtl.preverify.scan', 0) != 1:
            raise AssertionError(f'pre-scan did not stay per-stage across suspension: {su_delta}')
        if su_delta.get('mtl.preverify.carriers', 0) < 1 or su_delta.get('mtl.preverify.candidates', 0) < 1:
            raise AssertionError(f'suspension pre-scan counters missing: {su_delta}')
        if su_delta.get('mtl.condensed.verify', 0) < 20 or su_delta.get('mtl.ladder.inner', 0) < 1:
            raise AssertionError(f'suspension verification counters missing: {su_delta}')
        checks.append(f'PASS suspended-validation ({suspends} suspends, 1 pre-scan)')

        # Cold key cache with restricted budget: actual algorithm-19 DNSKEY
        # authentication charges the validator query context, so the query
        # exhausts a budget of 1 and fails rather than validating the answer.
        budget_port = args.unbound_port + 300
        budget_ctrl = budget_port + 1000
        bu_conf, bu_log, bu_proc = start_extra_unbound(
            'budget', budget_port, budget_ctrl, ds_budget_line,
            '    val-validation-attempts: 1\n')
        bu_before, _ = extra_stats(bu_conf)
        qbu = query(budget_port, 'www.' + apex_budget, 'A')
        time.sleep(0.4)
        bu_after, bu_after_text = extra_stats(bu_conf)
        open(os.path.join(e, 'cold-dnskey-budget-query.txt'), 'w').write(qbu)
        open(os.path.join(e, 'cold-dnskey-budget-stats.txt'), 'w').write(bu_after_text)
        bu_delta = {k: bu_after.get(k, 0) - bu_before.get(k, 0)
                    for k in set(bu_before) | set(bu_after)}
        open(os.path.join(e, 'cold-dnskey-budget-delta.txt'), 'w').write(
            ''.join(f'{k} {v}\n' for k, v in sorted(bu_delta.items()) if v))
        bu_text = open(bu_log, errors='replace').read()
        open(os.path.join(e, 'cold-dnskey-budget-log.txt'), 'w').write(bu_text)
        if 'status: SERVFAIL' not in qbu or has_ad(qbu):
            raise AssertionError('restricted cold-key-cache DNSKEY budget was not enforced')
        for marker in ('DS matched DNSKEY.',
                       'Successfully primed trust anchor ' + apex_budget.rstrip('.'),
                       'MTL signature (19) - Full Signature Verification SUCCESS!',
                       'MTL signature (19) - Full Signature Verification FAILED!'):
            if marker not in bu_text:
                raise AssertionError(f'cold DNSKEY budget log missing {marker!r}')
        if bu_delta.get('mtl.ladder.inner', 0) < 1 or bu_delta.get('mtl.proof.verify', 0) < 1:
            raise AssertionError(f'cold DNSKEY authentication did not run MTL crypto: {bu_delta}')
        if bu_delta.get('num.answer.rcode.SERVFAIL', 0) < 1:
            raise AssertionError(f'cold DNSKEY budget outcome missing: {bu_delta}')
        checks.append('PASS cold-dnskey-budget (alg-19 DNSKEY auth charged budget)')

        qn = query(args.nsd_port, 'www.' + apex07, 'A')
        open(os.path.join(e, 'nsd-draft07-query.txt'), 'w').write(qn)

        log_text = open(log_path).read()
        open(os.path.join(e, 'unbound.log'), 'w').write(log_text)

        nsd_version = subprocess.run([args.nsd, '-v'], capture_output=True, text=True)
        ub_version = subprocess.run([args.unbound, '-V'], capture_output=True, text=True)
        def sha(path):
            h = hashlib.sha256()
            with open(path, 'rb') as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b''):
                    h.update(chunk)
            return h.hexdigest()
        build = f'''captured_utc: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
nsd: {args.nsd}
nsd_sha256: {sha(args.nsd)}
{nsd_version.stdout}{nsd_version.stderr}
unbound: {args.unbound}
unbound_sha256: {sha(args.unbound)}
{ub_version.stdout}{ub_version.stderr}
'''
        open(os.path.join(e, 'build.txt'), 'w').write(build)
        open(os.path.join(e, 'checks.txt'), 'w').write('\n'.join(checks) + '\n')

        for name, src in (
            ('draft07.suite.sk8scott.love.zone', z07),
            ('draft07.suite.sk8scott.love.signed', signed07),
            ('draft07.suite.sk8scott.love.ds', ds07),
            ('draft05.suite.sk8scott.love.zone', z05),
            ('draft05.suite.sk8scott.love.signed', signed05),
            ('draft05.suite.sk8scott.love.ds', ds05),
            ('trailing.signed', trailing_zone),
            ('trailing.ds', ds_tr),
            ('flags.signed', flags_zone),
            ('flags.ds', ds_fl),
            ('truncated.signed', truncated_zone),
            ('truncated.ds', ds_tc),
            ('dedup-zone.signed', signed_dedup),
            ('dedup-response.signed', dedup_zone),
            ('dedup-zone.ds', ds_dedup),
            ('rungs.signed', rungs_zone),
            ('rungs.ds', ds_ru),
            ('siblings.signed', sibs_zone),
            ('siblings.ds', ds_sb),
            ('dedupbad-zone.signed', signed_db),
            ('dedupbad-response.signed', dedupbad_zone),
            ('dedupbad-zone.ds', ds_db),
            ('deduprev-zone.signed', signed_dr),
            ('deduprev-response.signed', deduprev_zone),
            ('deduprev-zone.ds', ds_dr),
            ('reuse.suite.sk8scott.love.zone', zreuse),
            ('reuse.suite.sk8scott.love.signed', signed_reuse),
            ('reuse.suite.sk8scott.love.ds', ds_reuse),
            ('suspend-zone.signed', signed_sus),
            ('suspend-response.signed', suspend_zone),
            ('suspend.ds', ds_suspend),
            ('budget-zone.signed', signed_bud),
            ('budget.ds', ds_budget),
            ('signera-zone.signed', signed_multi_a),
            ('signera-response.signed', signera_zone),
            ('signera.ds', ds_multi_a),
            ('signerb-zone.signed', signed_multi_b),
            ('signerb-response.signed', signerb_zone),
            ('signerb.ds', ds_multi_b),
            ('nsd.conf', nsd_conf),
            ('unbound.conf', ub_conf),
            ('nsd.log', os.path.join(w, 'nsd.log')),
        ):
            if os.path.exists(src):
                shutil.copyfile(src, os.path.join(e, name))
    finally:
        rollback = []
        for label, proc, port, stdout in extra_procs:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                rollback.append(f'{label} pid={proc.pid} stopped rc={proc.returncode}')
            else:
                rollback.append(f'{label} was not started')
            rollback.append(f'{label} port {port} open after stop: {port_open(port)}')
            if stdout is not None:
                stdout.close()
        for label, proc, port in (('unbound', ub, args.unbound_port),
                                  ('nsd', nsd, args.nsd_port)):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                rollback.append(f'{label} pid={proc.pid} stopped rc={proc.returncode}')
            else:
                rollback.append(f'{label} was not started')
            rollback.append(f'{label} port {port} open after stop: {port_open(port)}')
        nsd_log.close()
        ub_log.close()
        open(os.path.join(e, 'rollback.txt'), 'w').write('\n'.join(rollback) + '\n')
        for label, proc in (('nsd', nsd), ('unbound', ub)):
            if proc is not None and proc.poll() is None:
                proc.kill()
        for label, proc, port, stdout in extra_procs:
            if proc is not None and proc.poll() is None:
                proc.kill()

    print(f'PASS draft 07 server check ({len(checks)} checks)')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
