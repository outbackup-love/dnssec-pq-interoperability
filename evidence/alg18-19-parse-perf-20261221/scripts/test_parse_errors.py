#!/usr/bin/env python3
"""Compare Assay parse error output between baseline and proto4 on malformed lines."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_ZONE = '<repo>/fixtures/vectors/vector.test.alg19.signed'
WORK = os.path.join(ROOT, 'work', 'parse-errors')
os.makedirs(WORK, exist_ok=True)

CASES = {
    'bad-month': 'x.example. 300 IN RRSIG A 19 2 300 20261399000000 20261215000000 53129 example. AAA=',
    'bad-day': 'x.example. 300 IN RRSIG A 19 2 300 20260230000000 20261215000000 53129 example. AAA=',
    'bad-hour': 'x.example. 300 IN RRSIG A 19 2 300 20261215250000 20261215000000 53129 example. AAA=',
    'short-ts': 'x.example. 300 IN RRSIG A 19 2 300 202612150000 20261215000000 53129 example. AAA=',
    'nondigit-ts': 'x.example. 300 IN RRSIG A 19 2 300 2026121500000x 20261215000000 53129 example. AAA=',
    'escaped-owner': '\\065xample. 300 IN A 192.0.2.1',
    'upper-owner': 'X.EXAMPLE. 300 IN A 192.0.2.1',
    'nonascii-owner': '\u00e9.example. 300 IN A 192.0.2.1',
    'empty-label': 'a..example. 300 IN A 192.0.2.1',
    'long-label': ('a' * 64) + '.example. 300 IN A 192.0.2.1',
    'quoted-txt': 'x.example. 300 IN TXT "hello world"',
    'semicolon-comment': 'x.example. 300 IN A 192.0.2.1 ;comment',
    'backslash-name': 'a\\.b.example. 300 IN A 192.0.2.1',
    'unterminated-quote': 'x.example. 300 IN TXT "hello',
    'parenthesized': 'x.example. 300 IN TXT ( "a" )',
    'leading-space': '   300 IN A 192.0.2.1',
    'directive': '$ORIGIN example.',
}


def run(toolkit, path):
    env = dict(os.environ)
    env['ASSAY_WORK'] = os.path.join(WORK, 'assay')
    p = subprocess.run([sys.executable, os.path.join(ROOT, toolkit, 'Assay'), path,
                        '--at-time', '20261220000000'],
                       capture_output=True, text=True, env=env)
    return p.returncode, p.stdout


def main():
    base = open(BASE_ZONE).read()
    mismatches = 0
    for name, line in CASES.items():
        path = os.path.join(WORK, name + '.zone')
        with open(path, 'w') as f:
            f.write(base + line + '\n')
        rb, ob = run('baseline', path)
        rp, op = run('proto4-parser', path)
        same = (rb == rp and ob == op)
        if not same:
            mismatches += 1
            print('MISMATCH', name, rb, rp)
            print('BASE:', ob[:400])
            print('PROTO:', op[:400])
        else:
            first = ob.splitlines()[0] if ob else ''
            print('match', name, 'rc=' + str(rb), first[:120])
    print(f'cases={len(CASES)} mismatches={mismatches}')
    return 1 if mismatches else 0


if __name__ == '__main__':
    sys.exit(main())
