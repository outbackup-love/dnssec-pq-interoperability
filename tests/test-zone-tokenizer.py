#!/usr/bin/env python3
"""Regression test for Zone-Codecs tokenize_zone_line decimal-escape fast path.

Compares exact token lists and exact exception class/message against the
original character-scanner implementation over targeted and deterministic
generated cases. Tokenisation is separate from downstream name validation.
"""
import hashlib
import importlib.machinery
import importlib.util
import os
import random
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
os.environ.setdefault('PYTHONDONTWRITEBYTECODE', '1')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
_spec = importlib.util.spec_from_loader(
    'zone_codecs_test', importlib.machinery.SourceFileLoader('zone_codecs_test', str(ROOT / 'Zone-Codecs')))
zc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zc)

_REF_FAST_TOKEN_RE = re.compile(r'[^ \t\r\n]+')


class RdataError(ValueError):
    pass


def ref_tokenize_zone_line(line):
    """Frozen copy of the original Zone-Codecs scanner."""
    if '"' not in line and '\\' not in line and ';' not in line:
        return _REF_FAST_TOKEN_RE.findall(line)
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


def call(fn, line):
    try:
        return ('ok', fn(line))
    except Exception as exc:
        return ('err', type(exc).__name__, str(exc))


def cases():
    out = [
        '', ' ', '\t', '  a  b  ', 'a\tb\tc', 'a\rb', 'a\vb', 'a\fb',
        ';only', '  ; comment', 'a;comment', 'a ; comment', '"a;b" c',
        'a "b;c" d', '""', '"" ""', 'a "" b', 'a""b', 'a"b"c', '"unterminated',
        'a\\', 'a"\\', 'a\\ b', 'a\\\tb', 'a\\\\b', 'a\\.b', 'a\\046b',
        'x\\999y', r'* 300 IN A 192.0.2.1', r'*.wild. 300 IN TXT ""',
        r'generic 300 IN TYPE65280 \# 4 0A000001', r'generic0 300 IN TYPE65280 \# 0',
        r'host\04500001.s3bench.mtl.test. 300 IN A 192.0.2.1',
        r'café\046x 300 IN TXT "v"', r'café\046x ; comment',
        '\\٠١٢y', '\\１２３y', '\\123٠', '\\1٢3', '\\٠12',
        '\\ ', '\\\t', '\\\r', '\\\n', 'x\\123\\ y', '\\1', '\\12', '\\123',
        '\\1234', '\\9999', '\\0000', '\\256', '\\x', '\\é',
    ]
    # Long RRSIG lines: decimal owner is eligible for new fast path; literal-escaped owner falls back
    base = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    for length in (3500, 8000):
        sig = 'AQAAN4Eu' + ''.join(base[(k * 17 + length) % len(base)] for k in range(length))
        fields = f'RRSIG A 19 3 300 20270114000000 20261215000000 53129 s3bench.mtl.test. {sig}'
        for owner in ('host-00001.s3bench.mtl.test.', 'host\\04500001.s3bench.mtl.test.',
                      'host\\.00001.s3bench.mtl.test.', 'café\\046x.s3bench.mtl.test.'):
            out.append(owner + '\t300\tIN\t' + fields)
    # Deterministic generated coverage of every requested feature family
    rng = random.Random(20261224)
    alphabet = ['a', 'B', '0', '9', '-', '_', '*', '.', '@', '$', '#', ' ', '\t',
                '\r', '\n', '\v', '\f', '\u00a0', '\\', '"', ';', '(', ')',
                '\\046', '\\045', '\\000', '\\123', '\\999', '\\1', '\\12',
                '\\ ', '\\\t', '\\٠١٢', '\\１２３', 'é', '中', '🧪']
    for _ in range(4000):
        out.append(''.join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80))))
    return out


def main():
    cases_list = cases()
    checked = 0
    for line in cases_list:
        a = call(ref_tokenize_zone_line, line)
        b = call(zc.tokenize_zone_line, line)
        if a != b:
            raise AssertionError(f'tokenizer mismatch line={line!r}\nreference={a!r}\ncurrent={b!r}')
        if a[0] == 'err':
            if a[1] != 'RdataError' or type(a[1]).__name__ != 'RdataError':
                pass
        checked += 1
    # Tokenisation succeeds on mixed non-ASCII/decimal shapes while downstream
    # split_labels performs its own validation separately. The regex uses
    # ASCII [0-9]; downstream uses str.isdigit()/int(), so Unicode decimal
    # digits have distinct behaviour in each operation. Preserve exact results.
    tok_line = 'café\\046x 300 IN A 192.0.2.1'
    assert zc.tokenize_zone_line(tok_line) == ref_tokenize_zone_line(tok_line)
    downstream_cases = [
        ('a\\046b', ('ok', [b'a.b'])),
        ('café\\046x', ('err', 'RdataError', "non-ASCII name 'café\\\\046x'")),
        ('café', ('err', 'RdataError', "non-ASCII name 'café'")),
        ('a\\é', ('err', 'RdataError', "non-ASCII escape in name 'a\\\\é'")),
        ('a\\１２３', ('ok', [b'a{'])),
        ('a\\٠١٢', ('ok', [b'a\x0c'])),
        ('a\\२५५', ('ok', [b'a\xff'])),
        ('a\\１２３４', ('err', 'RdataError', "non-ASCII name 'a\\\\１２３４'")),
        ('a\\１２', ('err', 'RdataError', "non-ASCII escape in name 'a\\\\１２'")),
        ('a\\999', ('err', 'RdataError', "bad decimal escape in name 'a\\\\999'")),
        ('a\\12', ('ok', [b'a12'])),
        ('a\\1', ('ok', [b'a1'])),
        ('a\\123', ('ok', [b'a{'])),
    ]
    for name, expected in downstream_cases:
        try:
            got = ('ok', zc.split_labels(name))
        except Exception as exc:
            got = ('err', type(exc).__name__, str(exc))
        if got != expected:
            raise AssertionError(f'downstream split_labels mismatch {name!r}: {got!r} != {expected!r}')
    print(f'PASS {checked} tokenizer cases plus downstream validation checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
