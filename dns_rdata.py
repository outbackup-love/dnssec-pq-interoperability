#!/usr/bin/env python3
"""Shared DNSSEC canonical RDATA wire codec for Mint and Assay.

Presentation-format RDATA tokens come from DNS master-file parsing. All name
fields are canonicalised and made absolute by the caller's parser or by the
optional origin argument. The codec covers DNSSEC, service-authentication,
delegation-synchronisation, compact-denial and operational record types used
by the lab and its interoperability tests.

NXNAME is a bitmap-only meta-type (RFC 9824) and is not accepted as zone
input RDATA. DELEG/DELEGPARAM use temporary IANA code points from
draft-ietf-deleg-12 and are marked experimental in the documentation.
"""
import base64
import ipaddress
import re
import struct

TYPE_CODES = {
    'A': 1, 'NS': 2, 'CNAME': 5, 'SOA': 6, 'HINFO': 13, 'PTR': 12,
    'MX': 15, 'TXT': 16, 'RP': 17, 'AAAA': 28, 'LOC': 29, 'SRV': 33,
    'NAPTR': 35, 'CERT': 37, 'DNAME': 39, 'APL': 42,
    'DS': 43, 'SSHFP': 44, 'IPSECKEY': 45, 'RRSIG': 46, 'NSEC': 47,
    'DNSKEY': 48, 'DHCID': 49, 'NSEC3': 50, 'NSEC3PARAM': 51,
    'TLSA': 52, 'SMIMEA': 53, 'DELEGPARAM': 54, 'HIP': 55,
    'CDS': 59, 'CDNSKEY': 60, 'OPENPGPKEY': 61, 'CSYNC': 62,
    'ZONEMD': 63, 'SVCB': 64, 'HTTPS': 65, 'DSYNC': 66,
    'EUI48': 108, 'EUI64': 109, 'NXNAME': 128,
    'URI': 256, 'CAA': 257, 'AMTRELAY': 260, 'RESINFO': 261,
    'DELEG': 61440,
}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
META_TYPES = {'NXNAME'}
RDATA_TYPES = set(TYPE_CODES) - {'RRSIG'} - META_TYPES

SVC_PARAM_KEYS = {
    'mandatory': 0, 'alpn': 1, 'no-default-alpn': 2, 'port': 3,
    'ipv4hint': 4, 'ech': 5, 'ipv6hint': 6, 'dohpath': 7, 'ohttp': 8,
}
SVC_KEY_NAMES = {v: k for k, v in SVC_PARAM_KEYS.items()}


class RdataError(ValueError):
    pass


def split_labels(name):
    """Parse a presentation DNS name into wire labels, decoding escapes."""
    name = name.strip()
    if not name:
        return []
    if name == '.':
        return []
    labels = []
    cur = bytearray()
    i = 0
    trailing_dot = False
    while i < len(name):
        c = name[i]
        if c == '.':
            if not cur:
                raise RdataError(f'empty label in name {name!r}')
            labels.append(bytes(cur))
            cur.clear()
            i += 1
            if i == len(name):
                trailing_dot = True
                break
        elif c == '\\':
            if i + 1 >= len(name):
                raise RdataError(f'trailing backslash in name {name!r}')
            if (i + 3 < len(name) and name[i + 1:i + 4].isdigit()):
                val = int(name[i + 1:i + 4])
                if not 0 <= val <= 255:
                    raise RdataError(f'bad decimal escape in name {name!r}')
                cur.append(val)
                i += 4
            else:
                ch = name[i + 1]
                if ord(ch) > 127:
                    raise RdataError(f'non-ASCII escape in name {name!r}')
                cur.append(ord(ch))
                i += 2
        else:
            if ord(c) > 127:
                raise RdataError(f'non-ASCII name {name!r}')
            cur.append(ord(c))
            i += 1
    if cur:
        labels.append(bytes(cur))
    elif not trailing_dot and labels:
        raise RdataError(f'empty trailing label in name {name!r}')
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise RdataError(f'invalid label length {len(label)} in {name!r}')
    wire_len = sum(1 + len(x) for x in labels) + 1
    if wire_len > 255:
        raise RdataError(f'name too long: {name}')
    return labels


def _lower_label(label):
    return bytes(b + 32 if 65 <= b <= 90 else b for b in label)


def labels_to_text(labels):
    if not labels:
        return '.'
    out = []
    for label in labels:
        pieces = []
        for b in label:
            if 33 <= b <= 126 and chr(b) not in '.\\;"()@':
                pieces.append(chr(b))
            else:
                pieces.append(f'\\{b:03d}')
        out.append(''.join(pieces))
    return '.'.join(out) + '.'


def canonical_name(name):
    """Return lower-cased canonical presentation text, preserving escapes."""
    return labels_to_text([_lower_label(x) for x in split_labels(name)])


def is_absolute_name(name):
    name = name.strip()
    if name in ('', '.'):
        return True
    # count trailing backslashes before the final dot
    if not name.endswith('.'):
        return False
    bs = 0
    i = len(name) - 2
    while i >= 0 and name[i] == '\\':
        bs += 1
        i -= 1
    return bs % 2 == 0


def wire_name(name):
    labels = [_lower_label(x) for x in split_labels(name)]
    return b''.join(bytes([len(x)]) + x for x in labels) + b'\x00'


def abs_name(name, origin):
    name = name.strip()
    if name == '@':
        if not origin:
            raise RdataError('@ used without origin')
        return canonical_name(origin)
    if is_absolute_name(name):
        return canonical_name(name)
    if not origin:
        raise RdataError(f'relative name {name!r} without origin')
    return canonical_name(name + '.' + origin)


def canonical_owner_key(name):
    labels = [_lower_label(x) for x in split_labels(name)]
    return tuple(labels[::-1])


def name_labels_count(name):
    labels = split_labels(name)
    if labels and _lower_label(labels[0]) == b'*':
        return len(labels) - 1
    return len(labels)


def tokenize_zone_line(line):
    """Tokenize one master-file record, preserving DNS backslash escapes."""
    tokens = []
    cur = []
    active = False
    in_quotes = False
    i = 0
    while i < len(line):
        c = line[i]
        if in_quotes:
            if c == '"':
                in_quotes = False
                active = True
                i += 1
            elif c == '\\':
                if i + 1 >= len(line):
                    raise RdataError('trailing backslash in quoted string')
                cur.append(c)
                cur.append(line[i + 1])
                active = True
                i += 2
            else:
                cur.append(c)
                active = True
                i += 1
        else:
            if c in ' \t\r\n':
                if active:
                    tokens.append(''.join(cur))
                    cur = []
                    active = False
                i += 1
            elif c == ';':
                break
            elif c == '"':
                in_quotes = True
                active = True
                i += 1
            elif c == '\\':
                if i + 1 >= len(line):
                    raise RdataError('trailing backslash in record')
                cur.append(c)
                cur.append(line[i + 1])
                active = True
                i += 2
            else:
                cur.append(c)
                active = True
                i += 1
    if in_quotes:
        raise RdataError('unterminated quoted string')
    if active:
        tokens.append(''.join(cur))
    return tokens


def type_name_from_token(token):
    """Return the canonical mnemonic for a name or RFC 3597 TYPE<code> token."""
    up = str(token).upper()
    if up in TYPE_CODES:
        return up
    m = re.fullmatch(r'TYPE([0-9]+)', up)
    if m:
        code = int(m.group(1))
        if code in CODE_TYPES:
            return CODE_TYPES[code]
    raise RdataError(f'unsupported type token {token!r}')


def parse_generic_rdata(tokens):
    """Parse RFC 3597 generic RDATA tokens into wire bytes."""
    if len(tokens) < 3 or tokens[0] not in ('\\#', '#'):
        raise RdataError('generic RDATA must be \\# length hex')
    try:
        length = int(tokens[1])
    except ValueError as exc:
        raise RdataError(f'bad generic RDATA length: {exc}')
    hx = ''.join(tokens[2:])
    if len(hx) % 2 or not re.fullmatch(r'[0-9A-Fa-f]*', hx):
        raise RdataError('generic RDATA hex is malformed')
    data = bytes.fromhex(hx)
    if len(data) != length:
        raise RdataError(f'generic RDATA length {len(data)} != declared {length}')
    return data


def type_bitmap(type_names):
    types = []
    for name in type_names:
        key = name.upper()
        if key not in TYPE_CODES:
            raise RdataError(f'unknown type in type bitmap: {name}')
        types.append(TYPE_CODES[key])
    types = sorted(types)
    windows = {}
    for c in types:
        windows.setdefault(c >> 8, set()).add(c & 0xff)
    bitmap = b''
    for win in sorted(windows):
        bits = bytearray(32)
        for low in sorted(windows[win]):
            bits[low >> 3] |= 0x80 >> (low & 7)
        while bits and bits[-1] == 0:
            bits.pop()
        bitmap += bytes([win, len(bits)]) + bytes(bits)
    return bitmap


def b32hex_encode(data):
    return base64.b32hexencode(data).decode('ascii').rstrip('=').lower()


def b32hex_decode(text):
    t = text.upper()
    if len(t) % 8:
        t += '=' * (8 - len(t) % 8)
    try:
        return base64.b32hexdecode(t)
    except Exception as exc:
        raise RdataError(f'bad base32hex data: {exc}')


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


def single_char_string(token):
    b = token.encode('utf-8')
    if len(b) > 255:
        raise RdataError(f'character-string exceeds 255 octets ({len(b)})')
    return bytes([len(b)]) + b


def quote_dns(text):
    return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'


def _svc_key(name):
    low = name.lower()
    if low in SVC_PARAM_KEYS:
        return SVC_PARAM_KEYS[low]
    if low.startswith('key') and low[3:].isdigit():
        val = int(low[3:])
        if 0 <= val <= 65535:
            return val
    raise RdataError(f'unknown SvcParamKey {name!r}')


def _svc_key_name(num):
    return SVC_KEY_NAMES.get(num, f'key{num}')


def _svcparam_wire(key, value):
    if key == 0:  # mandatory
        if not value:
            raise RdataError('mandatory SvcParam requires a key list')
        vals = []
        for item in value.split(','):
            item = item.strip()
            if not item:
                raise RdataError('empty key in mandatory SvcParam')
            vals.append(_svc_key(item))
        if len(set(vals)) != len(vals):
            raise RdataError('duplicate key in mandatory SvcParam')
        return b''.join(struct.pack('>H', k) for k in sorted(vals))
    if key == 1:  # alpn
        if not value:
            raise RdataError('alpn SvcParam requires a value')
        out = b''
        for item in value.split(','):
            b = item.encode('utf-8')
            if not 1 <= len(b) <= 255:
                raise RdataError(f'bad alpn value {item!r}')
            out += bytes([len(b)]) + b
        return out
    if key == 2:  # no-default-alpn
        if value != '':
            raise RdataError('no-default-alpn takes no value')
        return b''
    if key == 3:  # port
        port = int(value)
        if not 0 <= port <= 65535:
            raise RdataError(f'port out of range: {value}')
        return struct.pack('>H', port)
    if key == 4:  # ipv4hint
        addrs = [x for x in value.split(',') if x != '']
        if not addrs:
            raise RdataError('ipv4hint requires at least one address')
        return b''.join(ipaddress.IPv4Address(a).packed for a in addrs)
    if key == 5:  # ech
        try:
            data = base64.b64decode(value, validate=True)
        except Exception as exc:
            raise RdataError(f'bad ech base64: {exc}')
        if not data:
            raise RdataError('empty ech value')
        return data
    if key == 6:  # ipv6hint
        addrs = [x for x in value.split(',') if x != '']
        if not addrs:
            raise RdataError('ipv6hint requires at least one address')
        return b''.join(ipaddress.IPv6Address(a).packed for a in addrs)
    if key == 7:  # dohpath
        if value == '':
            raise RdataError('dohpath requires a value')
        return value.encode('utf-8')
    if key == 8:  # ohttp
        if value != '':
            raise RdataError('ohttp takes no value')
        return b''
    if value == '':
        raise RdataError(f'SvcParam {_svc_key_name(key)} requires a value')
    return value.encode('utf-8')


def svcb_wire(r, origin=None):
    if len(r) < 2:
        raise RdataError('SVCB/HTTPS requires priority and target')
    priority = int(r[0])
    if not 0 <= priority <= 65535:
        raise RdataError(f'SVCB priority out of range: {r[0]}')
    target = abs_name(r[1], origin) if origin else r[1].lower()
    if not target.endswith('.'):
        raise RdataError(f'SVCB target {target!r} is not absolute')
    params = {}
    for token in r[2:]:
        if '=' in token:
            kname, value = token.split('=', 1)
            has_value = True
        else:
            kname, value, has_value = token, '', False
        key = _svc_key(kname)
        if key in params:
            raise RdataError(f'duplicate SvcParamKey {kname}')
        if key in (2, 8):
            if has_value and value != '':
                raise RdataError(f'{kname} takes no value')
            value = ''
        elif not has_value:
            raise RdataError(f'SvcParam {kname} requires a value')
        params[key] = _svcparam_wire(key, value)
    out = struct.pack('>H', priority) + wire_name(target)
    for key in sorted(params):
        val = params[key]
        out += struct.pack('>HH', key, len(val)) + val
    return out


def _parse_int(value, lo, hi, label):
    if not re.fullmatch(r'[0-9]+', str(value)):
        raise RdataError(f'{label} is not an unsigned integer: {value!r}')
    n = int(value)
    if not lo <= n <= hi:
        raise RdataError(f'{label} out of range: {n}')
    return n


def _split_commas(value):
    if value == '':
        raise RdataError('empty comma-separated value')
    parts = []
    cur = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == '\\' and i + 1 < len(value):
            cur.append(c)
            cur.append(value[i + 1])
            i += 2
        elif c == ',':
            if not cur:
                raise RdataError(f'empty item in comma list {value!r}')
            parts.append(''.join(cur))
            cur = []
            i += 1
        else:
            cur.append(c)
            i += 1
    if not cur:
        raise RdataError(f'empty item in comma list {value!r}')
    parts.append(''.join(cur))
    return parts


def _decode_octets(value):
    out = bytearray()
    i = 0
    while i < len(value):
        if value[i] == '\\':
            if i + 3 < len(value) and value[i + 1:i + 4].isdigit():
                n = int(value[i + 1:i + 4])
                if n > 255:
                    raise RdataError('octet escape out of range')
                out.append(n)
                i += 4
            elif i + 1 < len(value):
                out.extend(value[i + 1].encode('ascii'))
                i += 2
            else:
                raise RdataError('trailing backslash in value')
        else:
            try:
                out.extend(value[i].encode('ascii'))
            except UnicodeEncodeError as exc:
                raise RdataError(f'non-ASCII value: {exc}')
            i += 1
    return bytes(out)


def loc_prec_wire(token):
    m = re.fullmatch(r'([0-9]+)(?:\.([0-9]{1,2}))?[mM]?', token)
    if not m:
        raise RdataError(f'bad LOC size/precision {token!r}')
    frac = (m.group(2) or '') + '00'
    cm = int(m.group(1)) * 100 + int(frac[:2])
    if cm > 9000000000:
        raise RdataError(f'LOC size/precision out of range: {token!r}')
    powers = [1, 10, 100, 1000, 10000, 100000, 1000000,
              10000000, 100000000, 1000000000]
    exp = 9
    for e in range(9):
        if cm < powers[e + 1]:
            exp = e
            break
    mant = cm // powers[exp]
    if mant > 9:
        raise RdataError(f'LOC size/precision out of range: {token!r}')
    return (mant << 4) | exp


def _loc_coord(tokens, i):
    nums = []
    while i < len(tokens) and tokens[i].upper() not in ('N', 'S', 'E', 'W'):
        nums.append(tokens[i])
        i += 1
    if i >= len(tokens):
        raise RdataError('LOC coordinate missing hemisphere')
    if not 1 <= len(nums) <= 3:
        raise RdataError('LOC coordinate requires degrees and optional minutes/seconds')
    hemi = tokens[i].upper()
    i += 1
    if not re.fullmatch(r'[0-9]+', nums[0]):
        raise RdataError(f'bad LOC degrees {nums[0]!r}')
    deg = int(nums[0])
    minute = 0
    if len(nums) >= 2:
        if not re.fullmatch(r'[0-9]+', nums[1]):
            raise RdataError(f'bad LOC minutes {nums[1]!r}')
        minute = int(nums[1])
    sec_ms = 0
    if len(nums) == 3:
        m = re.fullmatch(r'([0-9]+)(?:\.([0-9]{1,3}))?', nums[2])
        if not m:
            raise RdataError(f'bad LOC seconds {nums[2]!r}')
        secs = int(m.group(1))
        frac = (m.group(2) or '') + '000'
        sec_ms = secs * 1000 + int(frac[:3])
    if minute > 59 or sec_ms >= 60000:
        raise RdataError('LOC minutes/seconds out of range')
    max_deg = 90 if hemi in ('N', 'S') else 180
    if deg > max_deg or (deg == max_deg and (minute or sec_ms)):
        raise RdataError('LOC degrees out of range')
    base = ((deg * 60 + minute) * 60) * 1000 + sec_ms
    if hemi in ('N', 'E'):
        val = (1 << 31) + base
    else:
        val = (1 << 31) - base
    axis = 'lat' if hemi in ('N', 'S') else 'lon'
    return val, axis, i


def loc_wire(r):
    if len(r) < 5:
        raise RdataError('LOC requires coordinates and altitude')
    lat = lon = None
    i = 0
    for _ in range(2):
        val, axis, i = _loc_coord(r, i)
        if axis == 'lat':
            if lat is not None:
                raise RdataError('LOC duplicate latitude')
            lat = val
        else:
            if lon is not None:
                raise RdataError('LOC duplicate longitude')
            lon = val
    if lat is None or lon is None:
        raise RdataError('LOC requires latitude and longitude')
    if i >= len(r):
        raise RdataError('LOC missing altitude')
    m = re.fullmatch(r'([+-]?)([0-9]+)(?:\.([0-9]{1,2}))?[mM]?', r[i])
    if not m:
        raise RdataError(f'bad LOC altitude {r[i]!r}')
    frac = (m.group(3) or '') + '00'
    signed_cm = int(m.group(2)) * 100 + int(frac[:2])
    if m.group(1) == '-':
        signed_cm = -signed_cm
    alt = 10000000 + signed_cm
    if not 0 <= alt <= 0xffffffff:
        raise RdataError('LOC altitude out of range')
    i += 1
    siz, hp, vp = 0x12, 0x16, 0x13
    if i < len(r):
        siz = loc_prec_wire(r[i]); i += 1
    if i < len(r):
        hp = loc_prec_wire(r[i]); i += 1
    if i < len(r):
        vp = loc_prec_wire(r[i]); i += 1
    if i != len(r):
        raise RdataError('LOC has trailing fields')
    return struct.pack('>BBBBIII', 0, siz, hp, vp, lat, lon, alt)


def apl_wire(tokens):
    out = b''
    for token in tokens:
        neg = token.startswith('!')
        if neg:
            token = token[1:]
        if ':' not in token or '/' not in token:
            raise RdataError(f'bad APL item {token!r}')
        afi_s, rest = token.split(':', 1)
        addr_s, prefix_s = rest.rsplit('/', 1)
        afi = _parse_int(afi_s, 0, 65535, 'APL AFI')
        if afi not in (1, 2):
            raise RdataError(f'unsupported APL AFI {afi}')
        max_prefix = 32 if afi == 1 else 128
        prefix = _parse_int(prefix_s, 0, max_prefix, 'APL prefix')
        addr = (ipaddress.IPv4Address(addr_s).packed if afi == 1
                else ipaddress.IPv6Address(addr_s).packed)
        # RFC 3123: trailing zero octets are omitted from AFDPART.
        part = addr.rstrip(b'\x00')
        if len(part) > 127:
            raise RdataError('APL AFDPART too long')
        out += struct.pack('>HBB', afi, prefix, (0x80 if neg else 0) | len(part)) + part
    return out


def _validate_rsa3110(pub, label):
    if not pub:
        raise RdataError(f'{label} RSA key is empty')
    if pub[0] == 0:
        if len(pub) < 3:
            raise RdataError(f'{label} truncated RSA exponent length')
        elen = int.from_bytes(pub[1:3], 'big')
        off = 3
    else:
        elen = pub[0]
        off = 1
    if elen == 0 or off + elen >= len(pub):
        raise RdataError(f'{label} truncated RSA key')
    if pub[off] == 0 or pub[off + elen] == 0:
        raise RdataError(f'{label} RSA key has leading zero')


def _validate_pubkey(alg, pub, label):
    if not pub:
        raise RdataError(f'{label} public key is empty')
    if alg == 1:  # DSA, RFC 2536
        t = pub[0]
        expect = 1 + 20 + 3 * (64 + 8 * t)
        if len(pub) != expect:
            raise RdataError(f'{label} DSA key length {len(pub)} != {expect}')
    elif alg == 2:  # RSA, RFC 3110
        _validate_rsa3110(pub, label)
    elif alg == 3:  # ECDSA raw key, RFC 6605
        if len(pub) not in (64, 96):
            raise RdataError(f'{label} ECDSA key length {len(pub)} is not 64 or 96')
    else:
        raise RdataError(f'{label} unsupported key algorithm {alg}')


def ipseckey_wire(r, origin=None):
    if len(r) < 4:
        raise RdataError('IPSECKEY requires precedence, gateway type, algorithm and gateway')
    prec = _parse_int(r[0], 0, 255, 'IPSECKEY precedence')
    gwtype = _parse_int(r[1], 0, 3, 'IPSECKEY gateway type')
    alg = _parse_int(r[2], 0, 2, 'IPSECKEY algorithm')
    gw_token = r[3]
    if gwtype == 0:
        if gw_token != '.':
            raise RdataError('IPSECKEY gateway type 0 requires "."')
        gateway = b''
    elif gwtype == 1:
        gateway = ipaddress.IPv4Address(gw_token).packed
    elif gwtype == 2:
        gateway = ipaddress.IPv6Address(gw_token).packed
    else:
        name = abs_name(gw_token, origin)
        if not is_absolute_name(name):
            raise RdataError('IPSECKEY gateway name is not absolute')
        gateway = wire_name(name)
    key_tokens = r[4:]
    if key_tokens:
        try:
            key = base64.b64decode(''.join(key_tokens), validate=True)
        except Exception as exc:
            raise RdataError(f'IPSECKEY public key base64 error: {exc}')
    else:
        key = b''
    if alg == 0:
        if key:
            raise RdataError('IPSECKEY algorithm 0 requires no public key')
    else:
        _validate_pubkey(alg, key, 'IPSECKEY')
    return bytes([prec, gwtype, alg]) + gateway + key


def hip_wire(r, origin=None):
    if len(r) < 3:
        raise RdataError('HIP requires algorithm, HIT and public key')
    alg = _parse_int(r[0], 1, 3, 'HIP PK algorithm')
    if not re.fullmatch(r'[0-9A-Fa-f]+', r[1]) or len(r[1]) % 2:
        raise RdataError('HIP HIT is not even-length hex')
    hit = bytes.fromhex(r[1])
    if len(hit) != 16:
        raise RdataError(f'HIP HIT length {len(hit)} is not 16')
    try:
        pk = base64.b64decode(r[2], validate=True)
    except Exception as exc:
        raise RdataError(f'HIP public key base64 error: {exc}')
    _validate_pubkey(alg, pk, 'HIP')
    out = struct.pack('>BBH', len(hit), alg, len(pk)) + hit + pk
    for rvs in r[3:]:
        name = abs_name(rvs, origin)
        if not is_absolute_name(name):
            raise RdataError('HIP rendezvous server is not absolute')
        out += wire_name(name)
    return out


def dhcid_wire(r):
    if not r:
        raise RdataError('DHCID requires base64 RDATA')
    try:
        data = base64.b64decode(''.join(r), validate=True)
    except Exception as exc:
        raise RdataError(f'DHCID base64 error: {exc}')
    if len(data) < 3:
        raise RdataError('DHCID RDATA too short')
    ident_type = int.from_bytes(data[:2], 'big')
    digest_type = data[2]
    digest = data[3:]
    if ident_type not in (0, 1, 2):
        raise RdataError(f'unsupported DHCID identifier type {ident_type}')
    if digest_type != 1:
        raise RdataError(f'unsupported DHCID digest type {digest_type}')
    if len(digest) != 32:
        raise RdataError(f'DHCID SHA-256 digest length {len(digest)} != 32')
    return data


def csync_wire(r):
    if len(r) < 3:
        raise RdataError('CSYNC requires serial, flags and at least one type')
    serial = _parse_int(r[0], 0, 0xffffffff, 'CSYNC SOA serial')
    flags = _parse_int(r[1], 0, 3, 'CSYNC flags')
    types = [x.upper() for x in r[2:]]
    for t in types:
        if t not in TYPE_CODES:
            raise RdataError(f'unknown CSYNC type {t}')
        if t in META_TYPES or t == 'RRSIG':
            raise RdataError(f'CSYNC cannot include type {t}')
    return struct.pack('>IH', serial, flags) + type_bitmap(types)


def dsync_wire(r, origin=None):
    if len(r) != 4:
        raise RdataError('DSYNC requires RRtype, scheme, port and target')
    rrtype = r[0].upper()
    if rrtype not in ('CDS', 'CSYNC'):
        raise RdataError(f'unsupported DSYNC RRtype {r[0]!r}')
    scheme_s = r[1]
    if scheme_s.upper() == 'NOTIFY':
        scheme = 1
    else:
        scheme = _parse_int(scheme_s, 0, 255, 'DSYNC scheme')
    port = _parse_int(r[2], 0, 65535, 'DSYNC port')
    target = abs_name(r[3], origin)
    if not is_absolute_name(target):
        raise RdataError('DSYNC target is not absolute')
    return struct.pack('>HBH', TYPE_CODES[rrtype], scheme, port) + wire_name(target)


DELEG_KEYS = {
    'mandatory': 0, 'server-ipv4': 1, 'server-ipv6': 2,
    'server-name': 3, 'include-delegparam': 4,
}
DELEG_KEY_NAMES = {v: k for k, v in DELEG_KEYS.items()}


def _deleg_key(name):
    low = name.lower()
    if low in DELEG_KEYS:
        return DELEG_KEYS[low]
    m = re.fullmatch(r'key([0-9]+)', low)
    if m:
        n = int(m.group(1))
        if 0 <= n <= 65535:
            return n
    raise RdataError(f'unknown DelegInfoKey {name!r}')


def _deleg_key_name(num):
    return DELEG_KEY_NAMES.get(num, f'key{num}')


def deleg_wire(r, origin=None):
    params = {}
    mandatory_refs = None
    for token in r:
        if '=' in token:
            kname, value = token.split('=', 1)
            has_value = True
        else:
            kname, value, has_value = token, '', False
        key = _deleg_key(kname)
        if key in params:
            raise RdataError(f'duplicate DelegInfoKey {kname}')
        if key == 0:  # mandatory
            if not has_value or not value:
                raise RdataError('mandatory DelegInfoKey requires a key list')
            refs = []
            for item in _split_commas(value):
                refs.append(_deleg_key(item.strip()))
            if len(set(refs)) != len(refs):
                raise RdataError('duplicate key in mandatory DelegInfoKey')
            mandatory_refs = refs
            val = b''.join(struct.pack('>H', k) for k in sorted(refs))
        elif key == 1:  # server-ipv4
            if not has_value or not value:
                raise RdataError('server-ipv4 requires addresses')
            val = b''
            for item in _split_commas(value):
                val += ipaddress.IPv4Address(item).packed
        elif key == 2:  # server-ipv6
            if not has_value or not value:
                raise RdataError('server-ipv6 requires addresses')
            val = b''
            for item in _split_commas(value):
                val += ipaddress.IPv6Address(item).packed
        elif key in (3, 4):  # name lists
            if not has_value or not value:
                raise RdataError(f'{_deleg_key_name(key)} requires names')
            val = b''
            for item in _split_commas(value):
                name = abs_name(item, origin)
                if not is_absolute_name(name):
                    raise RdataError(f'{_deleg_key_name(key)} name is not absolute')
                val += wire_name(name)
        else:
            val = _decode_octets(value) if has_value else b''
        params[key] = val
    if mandatory_refs is not None:
        for ref in mandatory_refs:
            if ref not in params:
                raise RdataError(f'mandatory references absent DelegInfoKey {_deleg_key_name(ref)}')
    if params:
        server_keys = set(params) & {1, 2, 3, 4}
        allowed = ({1}, {2}, {1, 2}, {3}, {4})
        if server_keys not in allowed:
            raise RdataError('DELEG/DELEGPARAM record must have one valid server information key set')
    return b''.join(struct.pack('>HH', k, len(params[k])) + params[k]
                    for k in sorted(params))


def resinfo_wire(r):
    if not r:
        raise RdataError('RESINFO requires at least one key/value string')
    out = b''
    for token in r:
        if token == '':
            raise RdataError('empty RESINFO string')
        key = token.split('=', 1)[0]
        if not re.fullmatch(r'[A-Za-z0-9-]+', key):
            raise RdataError(f'bad RESINFO key {key!r}')
        if len(token.encode('utf-8')) > 255:
            raise RdataError('RESINFO character-string exceeds 255 octets')
        out += single_char_string(token)
    return out


def amtrelay_wire(r, origin=None):
    if len(r) != 4:
        raise RdataError('AMTRELAY requires precedence, D-bit, type and relay')
    prec = _parse_int(r[0], 0, 255, 'AMTRELAY precedence')
    if r[1] not in ('0', '1'):
        raise RdataError(f'AMTRELAY D-bit must be 0 or 1: {r[1]!r}')
    dbit = int(r[1])
    relay_type = _parse_int(r[2], 0, 3, 'AMTRELAY type')
    relay_token = r[3]
    if relay_type == 0:
        if relay_token != '.':
            raise RdataError('AMTRELAY type 0 requires "."')
        relay = b''
    elif relay_type == 1:
        relay = ipaddress.IPv4Address(relay_token).packed
    elif relay_type == 2:
        relay = ipaddress.IPv6Address(relay_token).packed
    else:
        name = abs_name(relay_token, origin)
        if not is_absolute_name(name):
            raise RdataError('AMTRELAY relay name is not absolute')
        relay = wire_name(name)
    return bytes([prec, (dbit << 7) | relay_type]) + relay


def eui_wire(r, length):
    if len(r) != 1:
        raise RdataError('EUI record requires one address')
    parts = r[0].split('-')
    if len(parts) != length or any(not re.fullmatch(r'[0-9A-Fa-f]{2}', x) for x in parts):
        raise RdataError(f'EUI{length * 8} address must be {length} hyphen-separated octets')
    return bytes(int(x, 16) for x in parts)


def rdata_wire(t, r, origin=None):
    """Encode presentation tokens for RR type t into canonical RDATA."""
    if t == 'A':
        return ipaddress.IPv4Address(r[0]).packed
    if t == 'AAAA':
        return ipaddress.IPv6Address(r[0]).packed
    if t in ('NS', 'CNAME', 'PTR', 'DNAME'):
        return wire_name(abs_name(r[0], origin) if origin else r[0])
    if t == 'SOA':
        n1 = abs_name(r[0], origin) if origin else r[0]
        n2 = abs_name(r[1], origin) if origin else r[1]
        return wire_name(n1) + wire_name(n2) + struct.pack('>IIIII', *[int(x) for x in r[2:7]])
    if t in ('DS', 'CDS'):
        return struct.pack('>HBB', int(r[0]), int(r[1]), int(r[2])) + bytes.fromhex(r[3])
    if t == 'MX':
        n = abs_name(r[1], origin) if origin else r[1]
        return struct.pack('>H', int(r[0])) + wire_name(n)
    if t == 'TXT':
        return txt_wire(r)
    if t == 'SRV':
        n = abs_name(r[3], origin) if origin else r[3]
        return struct.pack('>HHH', int(r[0]), int(r[1]), int(r[2])) + wire_name(n)
    if t == 'CAA':
        tag = r[1].encode('ascii')
        if len(tag) > 255:
            raise RdataError('CAA tag too long')
        return struct.pack('>B', int(r[0])) + bytes([len(tag)]) + tag + r[2].encode('utf-8')
    if t in ('DNSKEY', 'CDNSKEY'):
        return (struct.pack('>HBB', int(r[0]), int(r[1]), int(r[2])) +
                base64.b64decode(''.join(r[3:]), validate=True))
    if t == 'NSEC':
        n = abs_name(r[0], origin) if origin else r[0]
        return wire_name(n) + type_bitmap(r[1:])
    if t == 'NSEC3PARAM':
        salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
        return struct.pack('>BBH', int(r[0]), int(r[1]), int(r[2])) + bytes([len(salt)]) + salt
    if t == 'NSEC3':
        salt = b'' if r[3] == '-' else bytes.fromhex(r[3])
        next_hash = b32hex_decode(r[4])
        return (struct.pack('>BBH', int(r[0]), int(r[1]), int(r[2])) +
                bytes([len(salt)]) + salt + bytes([len(next_hash)]) + next_hash +
                type_bitmap(r[5:]))
    if t in ('TLSA', 'SMIMEA'):
        return (bytes([int(r[0]), int(r[1]), int(r[2])]) +
                bytes.fromhex(''.join(r[3:])))
    if t == 'SSHFP':
        return struct.pack('>BB', int(r[0]), int(r[1])) + bytes.fromhex(''.join(r[2:]))
    if t == 'OPENPGPKEY':
        return base64.b64decode(''.join(r), validate=True)
    if t == 'CERT':
        cert_types = {
            'PKIX': 1, 'SPKI': 2, 'PGP': 3, 'IPKIX': 4, 'ISPKI': 5,
            'IPGP': 6, 'ACPKIX': 7, 'IACPKIX': 8, 'URI': 253, 'OID': 254,
        }
        ctok = str(r[0]).upper()
        ctype = cert_types[ctok] if ctok in cert_types else int(r[0])
        return (struct.pack('>HHB', ctype, int(r[1]), int(r[2])) +
                base64.b64decode(''.join(r[3:]), validate=True))
    if t == 'NAPTR':
        return (struct.pack('>HH', int(r[0]), int(r[1])) +
                single_char_string(r[2]) + single_char_string(r[3]) +
                single_char_string(r[4]) +
                wire_name(abs_name(r[5], origin) if origin else r[5]))
    if t == 'URI':
        return struct.pack('>HH', int(r[0]), int(r[1])) + r[2].encode('utf-8')
    if t == 'HINFO':
        return single_char_string(r[0]) + single_char_string(r[1])
    if t == 'RP':
        n1 = abs_name(r[0], origin) if origin else r[0]
        n2 = abs_name(r[1], origin) if origin else r[1]
        return wire_name(n1) + wire_name(n2)
    if t in ('HTTPS', 'SVCB'):
        return svcb_wire(r, origin)
    if t == 'ZONEMD':
        return (struct.pack('>IBB', int(r[0]), int(r[1]), int(r[2])) +
                bytes.fromhex(''.join(r[3:])))
    if t == 'LOC':
        return loc_wire(r)
    if t == 'APL':
        return apl_wire(r)
    if t == 'IPSECKEY':
        return ipseckey_wire(r, origin)
    if t == 'HIP':
        return hip_wire(r, origin)
    if t == 'DHCID':
        return dhcid_wire(r)
    if t == 'CSYNC':
        return csync_wire(r)
    if t == 'DSYNC':
        return dsync_wire(r, origin)
    if t in ('DELEG', 'DELEGPARAM'):
        return deleg_wire(r, origin)
    if t == 'RESINFO':
        return resinfo_wire(r)
    if t == 'AMTRELAY':
        return amtrelay_wire(r, origin)
    if t == 'EUI48':
        return eui_wire(r, 6)
    if t == 'EUI64':
        return eui_wire(r, 8)
    if t == 'RRSIG':
        import datetime
        exp = int(datetime.datetime.strptime(r[4], '%Y%m%d%H%M%S')
                  .replace(tzinfo=datetime.timezone.utc).timestamp())
        inc = int(datetime.datetime.strptime(r[5], '%Y%m%d%H%M%S')
                  .replace(tzinfo=datetime.timezone.utc).timestamp())
        signer = abs_name(r[7], origin) if origin else r[7]
        sig = base64.b64decode(r[8], validate=True)
        return (struct.pack('>HBBIIIH', TYPE_CODES[r[0].upper()], int(r[1]),
                            int(r[2]), int(r[3]), exp, inc, int(r[6])) +
                wire_name(signer) + sig)
    raise RdataError(f'unsupported RDATA type {t}')


def rdata_to_text(t, r):
    """Format RDATA tokens for canonical master-file output."""
    if t == 'TXT':
        return ' '.join(quote_dns(x) for x in r)
    if t == 'CAA':
        return f'{r[0]} {r[1]} {quote_dns(r[2])}'
    if t == 'NAPTR':
        return f'{r[0]} {r[1]} {quote_dns(r[2])} {quote_dns(r[3])} {quote_dns(r[4])} {r[5]}'
    if t == 'URI':
        return f'{r[0]} {r[1]} {quote_dns(r[2])}'
    if t == 'HINFO':
        return f'{quote_dns(r[0])} {quote_dns(r[1])}'
    if t == 'RESINFO':
        return ' '.join(quote_dns(tok) if any(ch.isspace() or ch in ';"\\' for ch in tok)
                        else tok for tok in r)
    if t in ('HTTPS', 'SVCB'):
        parts = [r[0], r[1]]
        for token in r[2:]:
            if any(ch.isspace() or ch in ';"\\' for ch in token):
                if '=' in token:
                    k, v = token.split('=', 1)
                    parts.append(f'{k}={quote_dns(v)}')
                else:
                    parts.append(quote_dns(token))
            else:
                parts.append(token)
        return ' '.join(parts)
    if t in ('DELEG', 'DELEGPARAM'):
        parts = []
        for token in r:
            if any(ch.isspace() or ch in ';"\\' for ch in token):
                if '=' in token:
                    k, v = token.split('=', 1)
                    parts.append(f'{k}={quote_dns(v)}')
                else:
                    parts.append(quote_dns(token))
            else:
                parts.append(token)
        return ' '.join(parts)
    return ' '.join(r)
