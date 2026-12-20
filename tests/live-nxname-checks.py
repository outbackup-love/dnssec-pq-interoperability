#!/usr/bin/env python3
"""Live RFC 9824 NXNAME compact-denial checks on nxname.thirteen.sk8scott.love."""
import argparse
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('op_suite', os.path.join(HERE, 'operational-suite.py'))
op = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(op)

ZONE = 'nxname.thirteen.sk8scott.love.'


def q(host, port, name, qtype, do=True):
    return op.query(host, port, name, qtype, do=do, bufsize=1232, tcp=True, timeout=8)


def decode_name(data, off):
    labels = []
    while True:
        l = data[off]
        if l == 0:
            off += 1
            break
        labels.append(data[off + 1:off + 1 + l])
        off += 1 + l
    return b'.'.join(labels) + b'.', off


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--report')
    ap.add_argument('--auth', default=os.environ.get('LIVE_AUTH', 'ns-mtl.sk8scott.love'))
    ap.add_argument('--validator', default=os.environ.get('LIVE_VALIDATOR', '1.1.1.1'))
    ap.add_argument('--validator-port', type=int,
                    default=int(os.environ.get('LIVE_VALIDATOR_PORT', '53')))
    args = ap.parse_args()
    AUTH = args.auth
    VALIDATOR = (args.validator, args.validator_port)
    lines = []
    checks = 0

    def note(s):
        lines.append(s)
        print(s, flush=True)

    # Authoritative response: NODATA NOERROR with dynamically signed compact NSEC.
    qname = 'nothere.nxname.thirteen.sk8scott.love.'
    r = q(AUTH, 53, qname, 1, do=True)
    nsec = [x for x in r['authority'] if x['type'] == 47]
    rsig = [x for x in r['authority'] if x['type'] == 46]
    if r['rcode'] != 0 or not r['aa'] or len(nsec) != 1 or len(rsig) != 1 or r['answers']:
        raise AssertionError(f'authoritative compact response wrong: {r}')
    rd = nsec[0]['rdata']
    # next name must be a single zero-octet label prefixed to QNAME
    next_name, off = decode_name(rd, 0)
    if next_name != b'\x00.' + qname.encode() or rd[off] != 0 or rd[off + 1] != 17:
        raise AssertionError(f'compact NSEC next name/bitmap malformed: {rd.hex()}')
    bitmap = rd[off + 2:]
    if not (bitmap[5] & 0x03 == 0x03 and bitmap[16] & 0x80):
        raise AssertionError(f'compact NSEC bitmap missing RRSIG/NSEC/NXNAME: {bitmap.hex()}')
    checks += 1
    note('PASS auth nothere.nxname.thirteen.sk8scott.love A NOERROR AA NSEC+RRSIG NXNAME bitmap')

    # Tagged validator: parent DS, child DNSKEY/SOA, positive A, compact NODATA for multiple names.
    for qn, qt, label in (
            (ZONE, 43, 'parent DS'),
            (ZONE, 48, 'child DNSKEY'),
            (ZONE, 6, 'child SOA'),
            ('www.' + ZONE, 1, 'positive A'),
    ):
        r = q(*VALIDATOR, qn, qt)
        if r['rcode'] != 0 or not r['ad'] or not [x for x in r['answers'] if x['type'] == qt]:
            raise AssertionError(f'validator {label} failed: rcode={r["rcode"]} ad={r["ad"]}')
        checks += 1
        note(f'PASS validator {qn} {qt} {label} AD+RRSIG')

    for qn, qt in (('nothere.' + ZONE, 1), ('anything.' + ZONE, 1),
                   ('another.' + ZONE, 28), ('missing.deep.' + ZONE, 16)):
        r = q(*VALIDATOR, qn, qt)
        if r['rcode'] != 0 or not r['ad'] or r['answers']:
            raise AssertionError(f'validator compact {qn} {qt}: rcode={r["rcode"]} ad={r["ad"]} ans={len(r["answers"])}')
        nsec = [x for x in r['authority'] if x['type'] == 47]
        rsig = [x for x in r['authority'] if x['type'] == 46]
        if len(nsec) != 1 or len(rsig) != 1 or nsec[0]['name'].lower() != qn:
            raise AssertionError(f'validator compact {qn} {qt}: authority wrong')
        checks += 1
        note(f'PASS validator {qn} {qt} NOERROR NODATA AD compact NSEC+RRSIG')

    # Explicit query for meta-type NXNAME (128) must be FORMERR.
    r = q(*VALIDATOR, 'nothere.' + ZONE, 128)
    if r['rcode'] != 1:
        raise AssertionError(f'explicit NXNAME query rcode={r["rcode"]}, expected FORMERR')
    checks += 1
    note('PASS validator explicit NXNAME (128) query returns FORMERR')

    # Public resolvers: record observed class for compact NODATA.
    for resolver in ('1.1.1.1', '8.8.8.8', '9.9.9.9'):
        r = q(resolver, 53, 'nothere.' + ZONE, 1)
        has_nsec = any(x['type'] == 47 for x in r['authority'])
        note(f'OBSERVE public {resolver} nothere.{ZONE} A rcode={r["rcode"]} ad={r["ad"]} nsec={has_nsec}')
        checks += 1

    lines.append(f'PASS {checks} compact-denial/authentication checks')
    if args.report:
        open(args.report, 'w').write('\n'.join(lines) + '\n')
    print(lines[-1])
    return 0


if __name__ == '__main__':
    sys.exit(main())
