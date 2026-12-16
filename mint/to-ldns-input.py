#!/usr/bin/env python3
"""Convert a named unsigned zone into RFC 3597 generic input for ldns-signzone.

Keeps SOA/NS/CNAME/DNAME native for zone structure and represents every other
RRset as TYPE<code> \\# <len> <hex> wire RDATA. Patched ldns-signzone signs the
wire bytes and includes the type codes in NSEC bitmaps.
"""
import argparse
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)
import dns_rdata

KEEP_NATIVE = {'SOA', 'NS', 'CNAME', 'DNAME'}


def load_mint():
    path = os.path.join(HERE, 'sign-mtl19.py')
    spec = importlib.util.spec_from_file_location('ldns_input_mint', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zone')
    ap.add_argument('-o', '--out')
    args = ap.parse_args()
    mint = load_mint()
    records, apex, default_ttl = mint.parse_zone(args.zone)
    lines = [f'$ORIGIN {apex}', f'$TTL {default_ttl}']
    for rr in records:
        if rr['type'] in KEEP_NATIVE:
            text = dns_rdata.rdata_to_text(rr['type'], rr['rdata'])
            lines.append(f"{rr['owner']}\t{rr['ttl']}\tIN\t{rr['type']}\t{text}")
        else:
            wire = dns_rdata.rdata_wire(rr['type'], rr['rdata'])
            code = dns_rdata.TYPE_CODES[rr['type']]
            lines.append(f"{rr['owner']}\t{rr['ttl']}\tIN\tTYPE{code}\t\\# {len(wire)} {wire.hex()}")
    out = '\n'.join(lines) + '\n'
    if args.out:
        open(args.out, 'w').write(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
