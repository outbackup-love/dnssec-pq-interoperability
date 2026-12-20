#!/usr/bin/env python3
"""Differential test: baseline vs fast tokenize_zone_line."""
import glob
import importlib.machinery
import importlib.util
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(path, name):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def call(fn, line):
    try:
        return ('ok', fn(line))
    except Exception as exc:
        return ('err', type(exc).__name__, str(exc))


def main():
    base = load(os.path.join(ROOT, 'baseline', 'Zone-Codecs'), 'zc_base')
    fast = load(os.path.join(ROOT, 'proto4-parser', 'Zone-Codecs'), 'zc_fast')
    cases = []
    # real zone lines
    for pat in [
        '<repo>/fixtures/**/*.signed',
        '<repo>/fixtures/**/*.zone',
        '<workdir>/zones/*.signed',
        '<workdir>/bind/zones-extra/*.signed',
    ]:
        for path in glob.glob(pat, recursive=True):
            try:
                with open(path, errors='surrogateescape') as f:
                    cases.extend(f.read().splitlines())
            except OSError:
                pass
    # quotes, escapes, comments, weird whitespace
    specials = [
        '', ' ', '\t', '  a  b  ', 'a\tb\tc', '"a b" c', '"unterminated',
        'a\\ b', 'a\\\\b', 'a\\032b', 'a;comment', 'a ; comment', '"a;b" c',
        'a\rb', 'a\vb', 'a\fb', ';only', '  ; c', 'x.example. 300 IN TXT "a b"',
        'x.example. 300 IN TXT "a\\"b"', 'a(b)c', 'a ( b ) c',
    ]
    cases.extend(specials)
    rng = random.Random(12345)
    alphabet = 'abAB09.-_*@\\" ;\t\r\n\v\f()$;:+/='
    for _ in range(4000):
        n = rng.randint(0, 120)
        cases.append(''.join(rng.choice(alphabet) for _ in range(n)))
    mismatch = 0
    for line in cases:
        a = call(base.tokenize_zone_line, line)
        b = call(fast.tokenize_zone_line, line)
        if a != b:
            mismatch += 1
            if mismatch <= 10:
                print('MISMATCH', repr(line), a, b)
    print(f'cases={len(cases)} mismatches={mismatch}')
    return 1 if mismatch else 0


if __name__ == '__main__':
    sys.exit(main())
