#!/usr/bin/env python3
"""Convert new/unknown RR mnemonics to RFC 3597 generic TYPE form for NSD 4.10.1.

Mint signs and Assay verifies the named presentation. Older NSD parsers
re-encode some known types from presentation (observed with APL) and do not
know newer mnemonics such as DSYNC, RESINFO, DELEG or DELEGPARAM. Serve the
same signed wire RDATA using TYPE<code> \\# <length> <hex> for non-structural
records. RRSIG covered types and NSEC/NSEC3 bitmaps keep native names for
types NSD knows and TYPE<code> only for unknown ones.
"""
import argparse
import importlib.machinery
import importlib.util
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
_spec = importlib.util.spec_from_loader('zone_codecs', importlib.machinery.SourceFileLoader('zone_codecs', os.path.join(REPO, 'Zone-Codecs')))
zone_codecs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zone_codecs)

# Types understood natively by the NSD 4.10.1 parser.
KNOWN_NSD = {
    'A', 'NS', 'CNAME', 'SOA', 'HINFO', 'PTR', 'MX', 'TXT', 'RP', 'AAAA',
    'LOC', 'SRV', 'NAPTR', 'CERT', 'DNAME', 'APL', 'DS', 'SSHFP',
    'IPSECKEY', 'RRSIG', 'NSEC', 'DNSKEY', 'DHCID', 'NSEC3', 'NSEC3PARAM',
    'TLSA', 'SMIMEA', 'HIP', 'CDS', 'CDNSKEY', 'OPENPGPKEY', 'CSYNC',
    'ZONEMD', 'SVCB', 'HTTPS', 'URI', 'CAA',
}
# Keep zone-structural and DNSSEC RRsets in native presentation.
NATIVE_RR = {
    'NS', 'CNAME', 'DNAME', 'SOA', 'RRSIG', 'NSEC', 'NSEC3',
    'NSEC3PARAM', 'DNSKEY',
}


def generic_type(t):
    return f'TYPE{zone_codecs.TYPE_CODES[t]}'


def convert_line(line):
    try:
        tokens = zone_codecs.tokenize_zone_line(line)
    except Exception:
        return line
    if len(tokens) < 4:
        return line
    owner, ttl, klass, rtype = tokens[:4]
    rdata_tokens = tokens[4:]
    changed = False
    if rtype not in NATIVE_RR and rtype in zone_codecs.TYPE_CODES:
        wire = zone_codecs.rdata_wire(rtype, rdata_tokens)
        rtype = generic_type(rtype)
        rdata_tokens = [f'\\# {len(wire)} {wire.hex()}']
        changed = True
    elif rtype == 'RRSIG' and rdata_tokens:
        if rdata_tokens[0] not in KNOWN_NSD and rdata_tokens[0] in zone_codecs.TYPE_CODES:
            rdata_tokens[0] = generic_type(rdata_tokens[0])
            changed = True
    elif rtype in ('NSEC', 'NSEC3'):
        start = 1 if rtype == 'NSEC' else 5
        for i in range(start, len(rdata_tokens)):
            if rdata_tokens[i] not in KNOWN_NSD and rdata_tokens[i] in zone_codecs.TYPE_CODES:
                rdata_tokens[i] = generic_type(rdata_tokens[i])
                changed = True
    if not changed:
        return line
    return '\t'.join([owner, ttl, klass, rtype] + [' '.join(rdata_tokens)]) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('zone')
    ap.add_argument('-o', '--out')
    args = ap.parse_args()
    out = ''.join(convert_line(line) for line in open(args.zone))
    if args.out:
        open(args.out, 'w').write(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
