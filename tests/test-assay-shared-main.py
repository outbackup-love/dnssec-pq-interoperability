#!/usr/bin/env python3
"""Check shared Assay.main() and the thin callable wrapper against the CLI."""
import argparse
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def normalize(text):
    return re.sub(r'"elapsed_seconds": [0-9.eE+-]+', '"elapsed_seconds": <TIME>', text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[1]
    work = Path(args.work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    wrapper = work / 'assay_callable_wrapper.py'
    if wrapper.exists():
        wrapper.unlink()
    cli_work = work / 'cli-work'
    wrapper_work = work / 'wrapper-work'
    cli_work.mkdir(exist_ok=True)
    wrapper_work.mkdir(exist_ok=True)

    gen = subprocess.run(
        [sys.executable, '-B', str(repo / 'tools/make_assay_integration_wrapper.py'),
         str(repo / 'Assay'), str(wrapper)],
        cwd=repo, capture_output=True, text=True)
    assert gen.returncode == 0, gen.stderr + gen.stdout
    assert wrapper.is_file()
    assert "return sys.exit(_assay.main())" in wrapper.read_text()

    signed = str(repo / 'fixtures/vectors/vector.test.alg19-draft07.signed')
    ds = str(repo / 'fixtures/vectors/vector.test.alg19-draft07.ds')
    argv = [signed, '--ds-file', ds, '--at-time', '20261220000000',
            '--require-algorithms', '19', '--mtl-draft', '07', '--json',
            '--operation-stats']
    env = dict(os.environ)
    env.update(PYTHONDONTWRITEBYTECODE='1', PYTHONHASHSEED='0',
               ASSAY_WORK=str(cli_work))
    for key in list(env):
        if key.startswith(('MTL_', 'ASSAY_WORK')):
            env.pop(key, None)
    env['ASSAY_WORK'] = str(cli_work)
    cli = subprocess.run(
        [sys.executable, '-B', str(repo / 'Assay'), *argv],
        cwd=repo, env=env, capture_output=True, text=True)
    assert cli.returncode == 0, cli.stderr + cli.stdout

    # Importing the generated wrapper must not execute verification.
    old_argv = sys.argv
    old_work = os.environ.get('ASSAY_WORK')
    old_stdout = io.StringIO()
    old_stderr = io.StringIO()
    os.environ['ASSAY_WORK'] = str(wrapper_work)
    spec = importlib.util.spec_from_loader(
        'assay_callable_test',
        importlib.machinery.SourceFileLoader('assay_callable_test', str(wrapper)))
    mod = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(old_stdout), contextlib.redirect_stderr(old_stderr):
        spec.loader.exec_module(mod)
    assert old_stdout.getvalue() == '' and old_stderr.getvalue() == '', (old_stdout.getvalue(), old_stderr.getvalue())
    out = io.StringIO()
    err = io.StringIO()
    rc = None
    sys.argv = [str(repo / 'Assay'), *argv]
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            mod.run()
    except SystemExit as exc:
        rc = 0 if exc.code is None else (exc.code if isinstance(exc.code, int) else 1)
    finally:
        sys.argv = old_argv
        if old_work is None:
            os.environ.pop('ASSAY_WORK', None)
        else:
            os.environ['ASSAY_WORK'] = old_work
    assert rc == 0, (rc, err.getvalue())
    assert err.getvalue() == '', err.getvalue()
    assert normalize(out.getvalue()) == normalize(cli.stdout), (out.getvalue(), cli.stdout)

    verdict = None
    opstats = None
    for line in out.getvalue().splitlines():
        if line.startswith('operation_stats: '):
            opstats = json.loads(line[len('operation_stats: '):])
        if line.startswith('{'):
            try:
                verdict = json.loads(line)
            except Exception:
                pass
    assert verdict and verdict.get('ok') is True and verdict.get('profile') == 'authenticated', verdict
    assert opstats and opstats.get('closed') is True and opstats.get('cache_bytes') == 0, opstats
    print('PASS shared-main Assay CLI and callable wrapper parity; authenticated verdict; closed operation stats zero cache')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
