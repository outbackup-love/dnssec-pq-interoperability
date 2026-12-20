#!/usr/bin/env python3
"""Monitor the public draft 07 lab zone: expiry, serial parity, DS and optional validator AD."""
import argparse
import datetime
import os
import subprocess
import sys


def dig(server, name, rtype, port=53, dnssec=False):
    cmd = ['dig', '@' + server, '-p', str(port), name, rtype, '+time=5', '+tries=1']
    if dnssec:
        cmd += ['+dnssec', '+tcp']
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.stdout + p.stderr


def parse_soa_serial(out):
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 7 and parts[3] == 'SOA':
            return parts[6]
    return None


def parse_rrsig19(out):
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 9 and parts[3] == 'RRSIG' and parts[4] == 'A' and parts[5] == '19':
            exp = datetime.datetime.strptime(parts[8], '%Y%m%d%H%M%S').replace(tzinfo=datetime.timezone.utc)
            return exp
    return None


def status_line(out):
    for line in out.splitlines():
        if 'status:' in line:
            return line.strip()
    return ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--zone', default='draft07.postquantum.love')
    ap.add_argument('--primary', default=os.environ.get('DRAFT07_PRIMARY', 'ns.postquantum.love'))
    ap.add_argument('--secondary', default='ns-global.kjsl.com')
    ap.add_argument('--resolver', default=None, help='optional draft 07 validator host')
    ap.add_argument('--resolver-port', type=int, default=15492)
    ap.add_argument('--min-hours', type=float, default=24.0)
    args = ap.parse_args()
    fails = 0
    now = datetime.datetime.now(datetime.timezone.utc)
    print(f"zone {args.zone} now {now.strftime('%Y-%m-%dT%H:%M:%SZ')}")

    p_soa = dig(args.primary, args.zone, 'SOA')
    s_soa = dig(args.secondary, args.zone, 'SOA')
    p_serial = parse_soa_serial(p_soa)
    s_serial = parse_soa_serial(s_soa)
    if p_serial and p_serial == s_serial:
        print(f'OK serial parity {p_serial}')
    else:
        print(f'FAIL serial mismatch primary={p_serial} secondary={s_serial}')
        fails += 1

    r_sig = dig(args.secondary, 'www.' + args.zone, 'A', dnssec=True)
    exp = parse_rrsig19(r_sig)
    if exp is None:
        print('FAIL no algorithm-19 RRSIG for www A at secondary')
        fails += 1
    else:
        hours = (exp - now).total_seconds() / 3600
        if hours < args.min_hours:
            print(f'FAIL RRSIG A 19 expires in {hours:.1f} hours at {exp.strftime("%Y-%m-%dT%H:%M:%SZ")}')
            fails += 1
        else:
            print(f'OK RRSIG A 19 expires in {hours:.1f} hours at {exp.strftime("%Y-%m-%dT%H:%M:%SZ")}')

    ds = dig('1.1.1.1', args.zone, 'DS')
    ds_lines = [l for l in ds.splitlines() if l.strip() and not l.startswith(';')]
    if any('DS' in l and ' 19 ' in l for l in ds_lines) or '60998 19 2' in ds:
        print('OK parent DS present')
    else:
        print('FAIL parent DS missing')
        fails += 1

    if args.resolver:
        res = dig(args.resolver, 'www.' + args.zone, 'A', args.resolver_port, dnssec=True)
        flags = next((l for l in res.splitlines() if 'flags:' in l), '')
        if 'status: NOERROR' in status_line(res) and ' ad' in flags and parse_rrsig19(res):
            print(f'OK draft 07 validator {args.resolver}:{args.resolver_port} NOERROR ad alg19')
        else:
            print(f'FAIL draft 07 validator {args.resolver}:{args.resolver_port} {status_line(res)} {flags}')
            fails += 1

    print('RESULT PASS' if fails == 0 else 'RESULT FAIL')
    return 1 if fails else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
