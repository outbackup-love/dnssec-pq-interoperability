#!/usr/bin/env python3
"""Shared DNSSEC canonical RDATA wire codec for Mint and Assay.

Presentation-format RDATA tokens come from shlex-style master-file parsing.
All name fields are lowercased and made absolute by the caller's parser or by
the optional origin argument. The codec covers the record types used by the
lab test zones and DNS service-authentication records (TLSA, SMIMEA, SSHFP,
OPENPGPKEY, HTTPS/SVCB, CERT, NAPTR, DNAME, URI, HINFO, RP).
"""
import base64
import ipaddress
import struct

TYPE_CODES = {
    'A': 1, 'NS': 2, 'CNAME': 5, 'SOA': 6, 'HINFO': 13, 'PTR': 12,
    'MX': 15, 'TXT': 16, 'RP': 17, 'AAAA': 28, 'SRV': 33, 'NAPTR': 35,
    'CERT': 37, 'DNAME': 39,
    'DS': 43, 'SSHFP': 44, 'RRSIG': 46, 'NSEC': 47, 'DNSKEY': 48,
    'NSEC3': 50, 'NSEC3PARAM': 51, 'TLSA': 52, 'SMIMEA': 53, 'CDS': 59,
    'CDNSKEY': 60, 'OPENPGPKEY': 61, 'ZONEMD': 63, 'SVCB': 64, 'HTTPS': 65,
    'URI': 256, 'CAA': 257,
}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
RDATA_TYPES = set(TYPE_CODES) - {'RRSIG'}

SVC_PARAM_KEYS = {
    'mandatory': 0, 'alpn': 1, 'no-default-alpn': 2, 'port': 3,
    'ipv4hint': 4, 'ech': 5, 'ipv6hint': 6, 'dohpath': 7, 'ohttp': 8,
}
SVC_KEY_NAMES = {v: k for k, v in SVC_PARAM_KEYS.items()}


class RdataError(ValueError):
    pass


def wire_name(name):
    name = name.rstrip('.').lower()
    if not name:
        return b'\x00'
    out = b''
    for label in name.split('.'):
        b = label.encode('ascii')
        if not 1 <= len(b) <= 63:
            raise RdataError(f'invalid label {label!r}')
        out += bytes([len(b)]) + b
    if len(out) + 1 > 255:
        raise RdataError(f'name too long: {name}')
    return out + b'\x00'


def abs_name(name, origin):
    name = name.strip()
    if name == '@':
        if not origin:
            raise RdataError('@ used without origin')
        return origin.lower()
    if name.endswith('.'):
        return name.lower()
    if not origin:
        raise RdataError(f'relative name {name!r} without origin')
    return (name + '.' + origin).lower()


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
        return (struct.pack('>HHB', int(r[0]), int(r[1]), int(r[2])) +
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
    return ' '.join(r)
