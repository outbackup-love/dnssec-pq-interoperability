#!/usr/bin/env python3
"""Independent RFC 8976 ZONEMD verifier (SIMPLE scheme, SHA-384 and SHA-512).

Reads a presentation-format zone file, canonicalizes it per RFC 4034
sections 6.1-6.3 with RRsets ordered by numeric RR type (RFC 8976 section
3.3.1), excludes apex ZONEMD RRs and the RRSIG covering them, recomputes the
digest, and checks each apex ZONEMD record.

No ldns, NSD, Unbound or Mint code is used.
"""
import argparse
import base64
import datetime
import hashlib
import ipaddress
import shlex
import struct
import sys


TYPE_CODES = {
    'A': 1, 'NS': 2, 'CNAME': 5, 'SOA': 6, 'PTR': 12, 'MX': 15, 'TXT': 16,
    'AAAA': 28, 'SRV': 33, 'DS': 43, 'RRSIG': 46, 'NSEC': 47, 'DNSKEY': 48,
    'NSEC3': 50, 'NSEC3PARAM': 51, 'TLSA': 52, 'CDS': 59, 'CDNSKEY': 60,
    'ZONEMD': 63, 'CAA': 257,
}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
HASH_NAMES = {1: 'sha384', 2: 'sha512'}
HASH_PARAMS = {1: (hashlib.sha384, 48), 2: (hashlib.sha512, 64)}


def wire_name(name):
    name = name.rstrip('.').lower()
    if not name:
        return b'\x00'
    out = b''
    for label in name.split('.'):
        b = label.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b'\x00'


def canonical_owner_key(name):
    return tuple(label.encode('ascii')
                 for label in name.rstrip('.').lower().split('.'))[::-1]


def abs_name(name, origin):
    name = name.strip()
    if name == '@':
        return origin
    if name.endswith('.'):
        return name.lower()
    return (name + '.' + origin).lower()


def type_bitmap(type_names):
    codes = sorted(TYPE_CODES[x.upper()] for x in type_names)
    windows = {}
    for c in codes:
        windows.setdefault(c >> 8, set()).add(c & 0xff)
    out = b''
    for win in sorted(windows):
        bits = bytearray(32)
        for low in sorted(windows[win]):
            bits[low >> 3] |= 0x80 >> (low & 7)
        while bits and bits[-1] == 0:
            bits.pop()
        out += bytes([win, len(bits)]) + bytes(bits)
    return out


def txt_wire(tokens):
    out = b''
    for token in tokens:
        b = token.encode('utf-8')
        if not b:
            out += b'\x00'
            continue
        while b:
            chunk, b = b[:255], b[255:]
            out += bytes([len(chunk)]) + chunk
    return out


def b32hex_decode(text):
    t = text.upper()
    if len(t) % 8:
        t += '=' * (8 - len(t) % 8)
    return base64.b32hexdecode(t)


def rdata_wire(rr, origin):
    t = rr['type']
    r = rr['rdata']
    if t == 'A':
        return ipaddress.IPv4Address(r[0]).packed
    if t == 'AAAA':
        return ipaddress.IPv6Address(r[0]).packed
    if t in ('NS', 'CNAME', 'PTR'):
        return wire_name(abs_name(r[0], origin))
    if t == 'SOA':
        return (wire_name(abs_name(r[0], origin)) +
                wire_name(abs_name(r[1], origin)) +
                struct.pack('>IIIII', *[int(x) for x in r[2:7]]))
    if t in ('DS', 'CDS'):
        return struct.pack('>HBB', int(r[0]), int(r[1]), int(r[2])) + bytes.fromhex(r[3])
    if t == 'MX':
        return struct.pack('>H', int(r[0])) + wire_name(abs_name(r[1], origin))
    if t == 'TXT':
        return txt_wire(r)
    if t == 'SRV':
        return (struct.pack('>HHH', int(r[0]), int(r[1]), int(r[2])) +
                wire_name(abs_name(r[3], origin)))
    if t == 'CAA':
        tag = r[1].encode('ascii')
        return struct.pack('>B', int(r[0])) + bytes([len(tag)]) + tag + r[2].encode('utf-8')
    if t in ('DNSKEY', 'CDNSKEY'):
        return (struct.pack('>HBB', int(r[0]), int(r[1]), int(r[2])) +
                base64.b64decode(''.join(r[3:])))
    if t == 'NSEC':
        return wire_name(abs_name(r[0], origin)) + type_bitmap(r[1:])
    if t == 'NSEC3PARAM':
        salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
        return struct.pack('>BBH', int(r[0]), int(r[1]), int(r[2])) + bytes([len(salt)]) + salt
    if t == 'NSEC3':
        salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
        next_hash = b32hex_decode(r[4])
        return (struct.pack('>BBH', int(r[0]), int(r[1]), int(r[2])) +
                bytes([len(salt)]) + salt + bytes([len(next_hash)]) + next_hash +
                type_bitmap(r[5:]))
    if t == 'ZONEMD':
        digest_hex = ''.join(r[3:])
        return (struct.pack('>IBB', int(r[0]), int(r[1]), int(r[2])) +
                bytes.fromhex(digest_hex))
    if t == 'TLSA':
        return (bytes([int(r[0]), int(r[1]), int(r[2])]) +
                bytes.fromhex(''.join(r[3:])))
    if t == 'RRSIG':
        covered = TYPE_CODES[r[0].upper()]
        labels = int(r[2])
        ottl = int(r[3])
        exp = int(datetime.datetime.strptime(r[4], '%Y%m%d%H%M%S')
                  .replace(tzinfo=datetime.timezone.utc).timestamp())
        inc = int(datetime.datetime.strptime(r[5], '%Y%m%d%H%M%S')
                  .replace(tzinfo=datetime.timezone.utc).timestamp())
        tag = int(r[6])
        signer = abs_name(r[7], origin)
        sig = base64.b64decode(r[8])
        return (struct.pack('>HBBIIIH', covered, int(r[1]), labels, ottl,
                            exp, inc, tag) +
                wire_name(signer) + sig)
    raise ValueError(f'unsupported RR type {t}')


def strip_paren_join(text):
    """Join parenthesized records; strip comments outside quoted strings."""
    records = []
    cur = []
    depth = 0
    quote = None
    for raw in text.splitlines():
        line = []
        i = 0
        while i < len(raw):
            ch = raw[i]
            if quote:
                line.append(ch)
                if ch == '\\' and i + 1 < len(raw):
                    i += 1
                    line.append(raw[i])
                elif ch == quote:
                    quote = None
            elif ch in ('"', "'"):
                quote = ch
                line.append(ch)
            elif ch == ';':
                break
            elif ch == '(':
                depth += 1
                line.append(' ')
            elif ch == ')':
                depth -= 1
                line.append(' ')
            else:
                line.append(ch)
            i += 1
        cur.append(''.join(line))
        if depth == 0 and quote is None:
            joined = ' '.join(cur).strip()
            if joined:
                records.append(joined)
            cur = []
    if depth != 0 or quote is not None:
        raise ValueError('unbalanced parentheses or quotes')
    if cur:
        joined = ' '.join(cur).strip()
        if joined:
            records.append(joined)
    return records


def lex_record(line):
    lex = shlex.shlex(line, posix=True)
    lex.whitespace_split = True
    lex.commenters = ''
    return list(lex)


def parse_zone(path):
    lines = strip_paren_join(open(path).read())
    default_origin = None
    for line in lines:
        p = lex_record(line)
        if p and p[0].startswith('$'):
            if p[0].upper() == '$ORIGIN':
                default_origin = abs_name(p[1], '.' if default_origin is None else default_origin)
            continue
        # find SOA owner in this raw line
        for idx, token in enumerate(p):
            if token.upper() == 'IN':
                continue
            if token.upper() == 'SOA':
                owner = p[0]
                if owner.upper() in CODE_TYPES or owner.isdigit() or owner.upper() == 'IN':
                    break
                if owner != '@' and not owner.endswith('.'):
                    # SOA relative owner needs $ORIGIN; fall back to a trailing dot
                    owner = owner + '.'
                default_origin = owner.lower()
                break
        if default_origin:
            break
    if not default_origin:
        raise ValueError('no SOA or $ORIGIN found')
    origin = default_origin
    apex = None
    default_ttl = 300
    last_owner = None
    records = []
    for line in lines:
        p = lex_record(line)
        if not p:
            continue
        if p[0].startswith('$'):
            d = p[0].upper()
            if d == '$ORIGIN':
                origin = abs_name(p[1], origin)
            elif d == '$TTL':
                default_ttl = int(p[1])
            else:
                raise ValueError(f'unsupported directive {d}')
            continue
        tokens = list(p)
        first = tokens[0]
        if first == '@':
            owner = origin
            tokens.pop(0)
            last_owner = owner
        elif first.endswith('.'):
            owner = first.lower()
            tokens.pop(0)
            last_owner = owner
        elif (not first.isdigit() and first.upper() != 'IN'
              and first.upper() not in TYPE_CODES):
            owner = abs_name(first, origin)
            tokens.pop(0)
            last_owner = owner
        else:
            if last_owner is None:
                raise ValueError(f'missing owner: {line}')
            owner = last_owner
        ttl = default_ttl
        if tokens and tokens[0].isdigit():
            ttl = int(tokens.pop(0))
        if tokens and tokens[0].upper() == 'IN':
            tokens.pop(0)
        if not tokens:
            raise ValueError(f'missing type: {line}')
        rtype = tokens.pop(0).upper()
        if rtype not in TYPE_CODES:
            raise ValueError(f'unsupported RR type {rtype}: {line}')
        if rtype == 'RRSIG' and len(tokens) >= 9:
            tokens[7] = abs_name(tokens[7], origin)
        if rtype == 'SOA' and apex is None:
            apex = owner
        records.append({'owner': owner, 'ttl': ttl, 'type': rtype, 'rdata': tokens})
    if apex is None:
        raise ValueError('no SOA found')
    return records, apex


def is_in_zone(owner, apex):
    return owner == apex or owner.endswith('.' + apex)


def canonical_wire(rr, apex_origin):
    rd = rdata_wire(rr, apex_origin)
    owner = wire_name(rr['owner'])
    t = TYPE_CODES[rr['type']]
    return (owner + struct.pack('>HHIH', t, 1, rr['ttl'], len(rd)) + rd,
            (canonical_owner_key(rr['owner']), t, rd))


def main():
    ap = argparse.ArgumentParser(description='Independent RFC 8976 ZONEMD verifier')
    ap.add_argument('zone')
    ap.add_argument('--require-all', action='store_true',
                    help='fail unless every apex ZONEMD is supported and valid')
    args = ap.parse_args()
    records, apex = parse_zone(args.zone)
    soa = [r for r in records if r['type'] == 'SOA' and r['owner'] == apex]
    if len(soa) != 1:
        raise SystemExit('missing or multiple apex SOA')
    soa_serial = int(soa[0]['rdata'][2])
    in_zone = [r for r in records if is_in_zone(r['owner'], apex)]
    zonemds = [r for r in in_zone if r['owner'] == apex and r['type'] == 'ZONEMD']
    if not zonemds:
        raise SystemExit('no apex ZONEMD record')

    digest_records = []
    seen = set()
    for r in in_zone:
        if r['owner'] == apex and r['type'] == 'ZONEMD':
            continue
        if r['owner'] == apex and r['type'] == 'RRSIG' and r['rdata'][0].upper() == 'ZONEMD':
            continue
        wire, key = canonical_wire(r, apex)
        dedupe = (r['owner'], r['type'], key[2])
        if dedupe in seen:
            continue
        seen.add(dedupe)
        digest_records.append((key, wire))
    digest_records.sort(key=lambda x: x[0])
    payload = b''.join(w for _, w in digest_records)

    digests = {}
    for alg, (fn, _) in HASH_PARAMS.items():
        digests[alg] = fn(payload).digest()

    tuple_counts = {}
    for r in zonemds:
        z = r['rdata']
        serial, scheme, halg = int(z[0]), int(z[1]), int(z[2])
        digest = bytes.fromhex(''.join(z[3:]))
        tuple_counts[(scheme, halg)] = tuple_counts.get((scheme, halg), 0) + 1

    valid = 0
    all_ok = True
    for r in zonemds:
        z = r['rdata']
        serial, scheme, halg = int(z[0]), int(z[1]), int(z[2])
        digest = bytes.fromhex(''.join(z[3:]))
        reasons = []
        if serial != soa_serial:
            reasons.append(f'serial {serial} != SOA {soa_serial}')
        if scheme != 1:
            reasons.append(f'unsupported scheme {scheme}')
        if tuple_counts.get((scheme, halg), 0) != 1:
            reasons.append('duplicate scheme/hash tuple')
        if halg not in HASH_PARAMS:
            reasons.append(f'unsupported hash {halg}')
        else:
            _, want_len = HASH_PARAMS[halg]
            if len(digest) != want_len:
                reasons.append(f'digest length {len(digest)} != {want_len}')
            elif digest != digests[halg]:
                reasons.append('digest mismatch')
        if reasons:
            all_ok = False
            print(f'ZONEMD serial={serial} scheme={scheme} hash={HASH_NAMES.get(halg, halg)} '
                  f'INVALID: {"; ".join(reasons)}')
        else:
            valid += 1
            print(f'ZONEMD serial={serial} scheme={scheme} hash={HASH_NAMES[halg]} VALID '
                  f'digest={digest.hex()}')
    print(f'zonemd_records={len(zonemds)} valid={valid} payload_bytes={len(payload)}')
    if valid == 0 or (args.require_all and not all_ok):
        sys.exit(1)


if __name__ == '__main__':
    main()
