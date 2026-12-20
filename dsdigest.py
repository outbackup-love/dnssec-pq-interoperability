"""Shared DS digest and exact DNSKEY matching helpers.

Used by Assay, Chain-ganger and Operator-Report so DS authentication uses one
digest implementation and one exact-key identity rule.  Callers keep their
own policy decisions (strict audit vs resolver-equivalent authentication).
"""
import hashlib
import importlib.machinery
import importlib.util
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, filename):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, os.path.join(HERE, filename)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_gost = _load('dsdigest_gost12', 'gost12.py')
_sm2 = _load('dsdigest_sm2', 'sm2.py')

DS_DIGEST_NAMES = {
    1: 'SHA-1',
    2: 'SHA-256',
    4: 'SHA-384',
    5: 'GOST-R-34.11-2012',
    6: 'SM3',
}
SUPPORTED_DS_DIGEST_TYPES = tuple(sorted(DS_DIGEST_NAMES))


def wire_name(name):
    name = str(name).rstrip('.').lower()
    if not name:
        return b'\x00'
    out = b''
    for label in name.split('.'):
        b = label.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b'\x00'


def ds_digest(apex, dnskey_rdata, digest_type):
    """Return the uppercased DS digest hex, or None for unsupported types."""
    data = wire_name(apex) + dnskey_rdata
    try:
        digest_type = int(digest_type)
    except (TypeError, ValueError):
        return None
    if digest_type == 1:
        return hashlib.sha1(data).hexdigest().upper()
    if digest_type == 2:
        return hashlib.sha256(data).hexdigest().upper()
    if digest_type == 4:
        return hashlib.sha384(data).hexdigest().upper()
    if digest_type == 5:
        return _gost.streebog(data, 32).hex().upper()
    if digest_type == 6:
        return _sm2.sm3(data).hex().upper()
    return None


def parse_ds_tokens(tokens):
    """Parse DS/CDS RDATA tokens into key tag, algorithm, type and digest."""
    if len(tokens) < 4:
        raise ValueError('DS requires key tag, algorithm, digest type and digest')
    try:
        tag = int(tokens[0])
        alg = int(tokens[1])
        dtype = int(tokens[2])
    except ValueError as exc:
        raise ValueError(f'DS numeric field is invalid: {exc}')
    if not (0 <= tag <= 65535 and 0 <= alg <= 255 and 0 <= dtype <= 255):
        raise ValueError('DS numeric field out of range')
    digest = ''.join(tokens[3:]).upper()
    if not digest or len(digest) % 2 or not re.fullmatch(r'[0-9A-Fa-f]+', digest):
        raise ValueError('DS digest must be non-empty even-length hex')
    return {
        'key_tag': tag,
        'algorithm': alg,
        'digest_type': dtype,
        'digest_type_name': DS_DIGEST_NAMES.get(dtype, 'type%d' % dtype),
        'digest': digest,
    }


def parse_ds_line(line):
    """Parse one DS presentation line (full RR line or bare RDATA)."""
    text = line.split(';', 1)[0].strip()
    if not text or text.startswith('$'):
        return None
    tokens = text.split()
    upper = [t.upper() for t in tokens]
    if 'DS' in upper:
        idx = upper.index('DS')
        owner = tokens[0].lower() if idx >= 1 else None
        if owner is not None and not owner.endswith('.'):
            owner += '.'
        rdata = tokens[idx + 1:]
    elif len(tokens) >= 4 and tokens[0].isdigit():
        owner = None
        rdata = tokens
    else:
        raise ValueError(f'unrecognised DS line: {text[:80]}')
    record = parse_ds_tokens(rdata)
    record['owner'] = owner
    return record


def load_ds_file(path):
    records = []
    with open(path) as f:
        for lineno, line in enumerate(f, 1):
            try:
                record = parse_ds_line(line)
            except ValueError as exc:
                raise ValueError(f'{path}:{lineno}: {exc}')
            if record is not None:
                records.append(record)
    if not records:
        raise ValueError(f'{path}: no DS records')
    return records


def key_tag_of(key):
    return key.get('key_tag', key.get('tag'))


def key_alg_of(key):
    return key.get('algorithm', key.get('alg'))


def key_rdata_of(key):
    return key.get('rdata_bytes', key.get('rdata'))


def key_id_of(key):
    value = key.get('key_id', key.get('keyid'))
    if value:
        return value
    rdata = key_rdata_of(key)
    return hashlib.sha256(rdata).hexdigest() if rdata is not None else None


def match_ds(apex, ds, keys, usable=None):
    """Match one DS record to keys by tag, algorithm and exact digest.

    Returns a dict with supported flag, matched key references, and deduplicated
    exact key IDs/tags.  A caller-supplied usable(key) predicate filters keys.
    """
    dtype = int(ds['digest_type'])
    result = {
        'supported': dtype in DS_DIGEST_NAMES,
        'matches': [],
        'matched_key_ids': [],
        'matched_key_tags': [],
    }
    if not result['supported']:
        return result
    seen_ids = set()
    for key in keys:
        if usable is not None and not usable(key):
            continue
        if key_tag_of(key) != int(ds['key_tag']) or key_alg_of(key) != int(ds['algorithm']):
            continue
        rdata = key_rdata_of(key)
        if rdata is None:
            continue
        got = ds_digest(apex, rdata, dtype)
        if got is None or got != str(ds['digest']).upper():
            continue
        key_id = key_id_of(key)
        if key_id in seen_ids:
            continue
        seen_ids.add(key_id)
        result['matches'].append(key)
        result['matched_key_ids'].append(key_id)
        tag = key_tag_of(key)
        if tag not in result['matched_key_tags']:
            result['matched_key_tags'].append(tag)
    return result
