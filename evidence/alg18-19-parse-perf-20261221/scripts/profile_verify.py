#!/usr/bin/env python3
"""Run Assay under cProfile for one zone, c_prefix mode, save stats + stdout."""
import argparse
import contextlib
import cProfile
import io
import json
import os
import pstats
import runpy
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZONES = {
    '256-dedup': '<workdir>/zones/alg19-dedup-256.signed',
    '256-full': '<workdir>/zones/alg19-full-256.signed',
    '512-dedup': '<workdir>/bind/zones-extra/alg19-dedup-512.signed',
    '512-full': '<workdir>/bind/zones-extra/alg19-full-512.signed',
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--toolkit', required=True)
    ap.add_argument('--zone', required=True, choices=sorted(ZONES))
    ap.add_argument('--label', required=True)
    ap.add_argument('--mode', default='c_prefix')
    args = ap.parse_args()

    outdir = os.path.join(ROOT, 'raw', args.label)
    os.makedirs(outdir, exist_ok=True)
    work = os.path.join(ROOT, 'work', args.label, args.zone)
    os.makedirs(work, exist_ok=True)
    os.environ['ASSAY_WORK'] = work
    if args.mode == 'python':
        os.environ.pop('MTL_CSHAKE_C', None)
    elif args.mode == 'c_prefix':
        os.environ['MTL_CSHAKE_C'] = 'prefix'
    elif args.mode == 'c_generic':
        os.environ['MTL_CSHAKE_C'] = 'generic'
    os.environ.pop('MTL_COUNTERS_OUT', None)

    assay = os.path.join(os.path.abspath(args.toolkit), 'Assay')
    sys.argv = [assay, ZONES[args.zone], '--profile', 'complete',
                '--require-algorithms', '19', '--at-time', '20261220000000',
                '--json', '--mtl-draft', '07']
    prof = cProfile.Profile()
    buf = io.StringIO()
    code = 0
    with contextlib.redirect_stdout(buf):
        prof.enable()
        try:
            runpy.run_path(assay, run_name='__main__')
        except SystemExit as e:
            code = e.code or 0
        finally:
            prof.disable()
    with open(os.path.join(outdir, args.zone + '.out'), 'w') as f:
        f.write(buf.getvalue())
    prof.dump_stats(os.path.join(outdir, args.zone + '.prof'))
    for sort in ('cumulative', 'tottime'):
        with open(os.path.join(outdir, f'{args.zone}.{sort}.txt'), 'w') as f:
            st = pstats.Stats(prof, stream=f)
            st.strip_dirs().sort_stats(sort).print_stats(80)
    print('exit', code, 'outdir', outdir)


if __name__ == '__main__':
    main()
