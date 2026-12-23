#!/usr/bin/env python3
"""Phase 13 trustworthy reference controls.

Stages clean source copies, checks explicit file inventories, builds symmetric
cold/precompiled bytecode conditions and stale-pyc controls, runs paired Assay
verification matrices with balanced execution orders, and records separate
startup/import/parse/verify timings. No network or live service access.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import random
import resource
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
SIGN_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
INCEPTION = '20261215000000'
EXPIRATION = '20270114000000'
AT_TIME = '20261222000000'
APEX = 's3bench.mtl.lab.'
MATRIX_CELLS = [
    ('ordinary', 128, 0, 'dedup', 'plain'),
    ('ordinary', 4096, 127, 'dedup', 'plain'),
    ('strict', 128, 0, 'dedup', 'plain'),
]
BREAKDOWN_CELLS = [
    ('ordinary', 4096, 127, 'dedup', 'plain'),
    ('strict', 128, 0, 'dedup', 'plain'),
]


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True) + '\n')


def utc():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def cell_label(cell):
    return '-'.join(map(str, cell))


def fixture_key(cell):
    _, n, batch, mode, style = cell
    return f'{n}-{mode}-{batch}-{style}'


def source_tree_copy(src, dst):
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))


def update_candidate_manifest(tree, old_codec_sha, new_codec_sha):
    manifest = tree / 'SHA256SUMS'
    old_line = f'{old_codec_sha}  ./Zone-Codecs'
    text = manifest.read_text()
    need(text.count(old_line) == 1, 'codec manifest entry')
    manifest.write_text(text.replace(old_line, f'{new_codec_sha}  ./Zone-Codecs'))
    subprocess.run(['sha256sum', '--quiet', '-c', 'SHA256SUMS'], cwd=tree, check=True)


def inventory(root, include_bytecode=True, include_mtime=False):
    root = Path(root)
    result = {}
    for p in sorted(root.rglob('*')):
        if p.is_dir():
            continue
        need(not p.is_symlink(), f'symlink in staged tree: {p}')
        rel = p.relative_to(root).as_posix()
        if not include_bytecode and ('__pycache__' in rel or rel.endswith('.pyc')):
            continue
        entry = {'bytes': p.stat().st_size, 'sha256': sha_file(p)}
        if include_mtime:
            entry['mtime_ns'] = p.stat().st_mtime_ns
        result[rel] = entry
    return result


def state_signature(root):
    return inventory(root, include_bytecode=True)


def inventory_digest(inv):
    h = hashlib.sha256()
    for rel in sorted(inv):
        e = inv[rel]
        h.update(f'{rel}\0{e["bytes"]}\0{e["sha256"]}\n'.encode())
    return h.hexdigest()


def compare_inventories(a, b):
    keys_a, keys_b = set(a), set(b)
    changed = sorted(k for k in keys_a & keys_b if a[k]['sha256'] != b[k]['sha256'])
    return {
        'same_paths': keys_a == keys_b,
        'only_a': sorted(keys_a - keys_b),
        'only_b': sorted(keys_b - keys_a),
        'changed': changed,
        'identical': keys_a == keys_b and not changed,
    }


def pyc_info(source, pyc):
    source, pyc = Path(source), Path(pyc)
    info = {'source': str(source), 'pyc': str(pyc), 'exists': pyc.is_file()}
    if not pyc.is_file():
        return info
    data = pyc.read_bytes()[:16]
    magic = data[:4]
    flags = int.from_bytes(data[4:8], 'little')
    mtime = int.from_bytes(data[8:12], 'little')
    size = int.from_bytes(data[12:16], 'little')
    st = source.stat()
    info.update({
        'magic_matches': magic == importlib.util.MAGIC_NUMBER,
        'flags': flags,
        'header_mtime': mtime,
        'header_size': size,
        'source_mtime': int(st.st_mtime),
        'source_size': st.st_size,
        'valid': (magic == importlib.util.MAGIC_NUMBER and flags == 0
                  and mtime == int(st.st_mtime) and size == st.st_size),
    })
    return info


def compile_codec_pyc(tree):
    tree = Path(tree)
    source = tree / 'Zone-Codecs'
    cfile = Path(importlib.util.cache_from_source(str(source)))
    cfile.parent.mkdir(parents=True, exist_ok=True)
    import py_compile
    py_compile.compile(str(source), cfile=str(cfile), doraise=True)
    return pyc_info(source, cfile)


def precompile_tree(tree, work):
    tree = Path(tree)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('ASSAY_', 'MTL_', 'PYTHON', 'LADDER_'))}
    env.update(TMPDIR=str(work / 'tmp'), PYTHONHASHSEED='0')
    subprocess.run([sys.executable, '-m', 'compileall', '-q', '-f', str(tree)],
                   check=True, env=env, cwd=work)
    return compile_codec_pyc(tree)


def clean_env(work, lib):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('ASSAY_', 'MTL_', 'PYTHON', 'LADDER_'))}
    env.update(TMPDIR=str(work / 'tmp'), MTL_CSHAKE_LIB=str(lib),
               PYTHONDONTWRITEBYTECODE='1', PYTHONHASHSEED='0')
    return env


def used_cpu_ns():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((r.ru_utime + r.ru_stime) * 1e9)


def timed_command(cmd, cwd, env, scratch, timeout=600):
    with tempfile.TemporaryFile(dir=scratch) as log:
        cpu0 = used_cpu_ns()
        t0 = time.perf_counter_ns()
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)

        def alarm(*_):
            raise TimeoutError('child timeout')
        old = signal.signal(signal.SIGALRM, alarm)
        try:
            signal.alarm(timeout)
            rc = proc.wait()
        except BaseException:
            proc.kill(); proc.wait(); raise
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        wall = time.perf_counter_ns() - t0
        cpu = used_cpu_ns() - cpu0
        log.seek(0)
        raw = log.read()
    need(rc == 0, (rc, raw[-800:]))
    need(wall > 0 and cpu > 0, 'nonpositive timer')
    return {'wall_ns': wall, 'cpu_ns': cpu}, raw


def zone_text(n, style):
    m, extra = (n - 8) // 2, False
    if n % 2:
        m, extra = (n - 9) // 2, True
    lines = [f'$ORIGIN {APEX}', '$TTL 300',
             f'@ IN SOA ns1.{APEX} hostmaster.{APEX} 2026122201 300 60 86400 300',
             f'@ IN NS ns1.{APEX}', '@ IN A 192.0.2.10']
    if extra:
        lines.append('@ IN AAAA 2001:db8::a6')
    lines += ['ns1 IN A 192.0.2.53', 'www IN A 192.0.2.80']
    for i in range(m):
        lines.append(f'r{i:05d} IN A 192.0.2.{1 + (i % 254)}')
    text = '\n'.join(lines) + '\n'
    if style == 'mixed':
        out = []
        for line in text.splitlines():
            if line.startswith('r'):
                i = int(line[1:6])
                tag = ['MiX', '_Service', 'x\\046y', 'h-Name'][i % 4] + str(i)
                line = tag + [' IN AAAA 2001:db8::42', ' IN TXT "example"',
                              ' IN A 192.0.2.4', ' IN MX 10 ns1.s3bench.mtl.lab.'][i % 4]
            out.append(line)
        text = '\n'.join(out) + '\n'
    return text


def ensure_keys(work):
    keys = work / 'keys'
    keys.mkdir(parents=True, exist_ok=True)
    ksk, zsk = keys / 'ksk.pem', keys / 'zsk.pem'
    for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
        if not path.exists():
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                            '-pkeyopt', f'hexseed:{seed}', '-out', str(path)],
                           check=True, capture_output=True)
    return ksk, zsk


def build_helper(work, source):
    hdir = work / 'helper'
    hdir.mkdir(parents=True, exist_ok=True)
    lib = hdir / 'libmtlcshake.so'
    flags = ['-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror']
    cc = os.getenv('CC', 'gcc')
    subprocess.run([cc, *flags, '-o', str(lib), str(source)], check=True)
    return lib, {
        'cc': subprocess.check_output([cc, '--version'], text=True).splitlines()[0],
        'flags': flags, 'source': str(source),
        'source_sha256': sha_file(source), 'lib_sha256': sha_file(lib),
    }


def mint_fixture(work, tree, lib, cell):
    _, n, batch, mode, style = cell
    fkey = fixture_key(cell)
    fdir = work / 'fixtures' / fkey
    fdir.mkdir(parents=True, exist_ok=True)
    zpath = fdir / 'fixture.zone'
    zpath.write_text(zone_text(n, style))
    ksk, zsk = ensure_keys(work)
    env = clean_env(work, lib)
    cmd = [sys.executable, str(tree / 'Mint'), str(zpath), '--algorithm', '19',
           '--mtl-draft', '07', '--mtl-tree', 'packed', '--hash-backend', 'native',
           '--mldsa-backend', 'inproc', '--ksk', str(ksk), '--zsk', str(zsk),
           '--inception', INCEPTION, '--expiration', EXPIRATION, '--deterministic',
           '--seed-hex', SIGN_SEED, '--out', 'trial.signed', '--ds-out', 'trial.ds',
           '--quiet', '--work-dir', 'work']
    if mode == 'dedup':
        cmd.append('--mtl-dedup')
    if batch:
        cmd += ['--mtl-batch-sign', '--mtl-plan-batch-size', str(batch)]
    subprocess.run(cmd, cwd=fdir, env=env, check=True)
    signed, ds = fdir / 'trial.signed', fdir / 'trial.ds'
    identity = sha_file(signed) + '+' + sha_file(ds)
    return {
        'key': fkey, 'zone': str(zpath), 'zone_sha256': sha_file(zpath),
        'signed': str(signed), 'signed_sha256': sha_file(signed),
        'ds': str(ds), 'ds_sha256': sha_file(ds), 'identity': identity,
        'zone_bytes': signed.stat().st_size,
    }


def assay_cmd(tree, fixture, engine):
    return [sys.executable, str(tree / 'Assay'), fixture['signed'],
            '--require-algorithms', '19', '--ds-file', fixture['ds'],
            '--at-time', AT_TIME, '--mtl-draft', '07', '--hash-backend', 'native',
            '--mldsa-backend', 'inproc', '--mtl-engine', engine, '--json']


def run_assay(work, lib, tree, fixture, engine, scratch):
    env = clean_env(work, lib)
    with tempfile.TemporaryDirectory(dir=scratch) as td:
        env['ASSAY_WORK'] = td
        t, raw = timed_command(assay_cmd(tree, fixture, engine), scratch, env, scratch)
    obj = json.loads(raw.decode().splitlines()[-1])
    need(obj.get('profile') == 'authenticated' and obj.get('ok') is True
         and all(obj.get(k) is True for k in ('ds_ok', 'crypto_ok', 'auth_ok', 'coverage_ok')),
         ('Assay verdict failure', obj))
    return {
        'wall_ns': t['wall_ns'], 'cpu_ns': t['cpu_ns'],
        'identity': hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest(),
        'verdict': obj,
    }


def prepare(work, pack):
    work = Path(work).resolve()
    pack = Path(pack).resolve()
    need(not work.exists(), f'work directory must not exist: {work}')
    (work / 'tmp').mkdir(parents=True)
    (work / 'scratch').mkdir(parents=True)
    tree = pack / 'tree'
    candidate = pack / 'candidate' / 'Zone-Codecs'
    old_sha, new_sha = sha_file(tree / 'Zone-Codecs'), sha_file(candidate)
    need(old_sha != new_sha, 'candidate differs from original')
    inv_dir = work / 'inventories'
    inv_dir.mkdir()
    stages = work / 'stages'

    # clean cold stages
    cold = stages / 'clean_cold'
    source_tree_copy(tree, cold / 'old')
    source_tree_copy(tree, cold / 'old_b')
    source_tree_copy(tree, cold / 'new')
    shutil.copy2(candidate, cold / 'new' / 'Zone-Codecs')
    update_candidate_manifest(cold / 'new', old_sha, new_sha)

    # precompiled stages
    pre = stages / 'clean_precompiled'
    source_tree_copy(tree, pre / 'old')
    source_tree_copy(tree, pre / 'old_b')
    source_tree_copy(tree, pre / 'new')
    shutil.copy2(candidate, pre / 'new' / 'Zone-Codecs')
    update_candidate_manifest(pre / 'new', old_sha, new_sha)
    precompile_info = {}
    for name, path in (('old', pre / 'old'), ('old_b', pre / 'old_b'), ('new', pre / 'new')):
        precompile_info[name] = precompile_tree(path, work)

    # stale asymmetric stages: valid old pyc in old, stale old pyc with candidate source in new
    stale = stages / 'stale_asymmetric'
    source_tree_copy(tree, stale / 'old_valid')
    stale_old_pyc = compile_codec_pyc(stale / 'old_valid')
    shutil.copytree(stale / 'old_valid', stale / 'new_stale')
    # emulate phase12 stage(dest, fast): replace source with copyfile (new mtime)
    shutil.copyfile(candidate, stale / 'new_stale' / 'Zone-Codecs')
    update_candidate_manifest(stale / 'new_stale', old_sha, new_sha)

    # stale identical stages: identical old source, one valid pyc, one stale pyc
    sti = stages / 'stale_identical'
    source_tree_copy(tree, sti / 'old_valid')
    compile_codec_pyc(sti / 'old_valid')
    shutil.copytree(sti / 'old_valid', sti / 'old_touched_stale')
    shutil.copyfile(sti / 'old_valid' / 'Zone-Codecs', sti / 'old_touched_stale' / 'Zone-Codecs')

    # inventories
    src_inv = {}
    for label, path in (
        ('clean_cold_old', cold / 'old'), ('clean_cold_old_b', cold / 'old_b'),
        ('clean_cold_new', cold / 'new'),
        ('clean_precompiled_old', pre / 'old'), ('clean_precompiled_old_b', pre / 'old_b'),
        ('clean_precompiled_new', pre / 'new'),
        ('stale_asymmetric_old_valid', stale / 'old_valid'),
        ('stale_asymmetric_new_stale', stale / 'new_stale'),
        ('stale_identical_old_valid', sti / 'old_valid'),
        ('stale_identical_old_touched_stale', sti / 'old_touched_stale'),
    ):
        inv = inventory(path, include_bytecode=False)
        src_inv[label] = inv
        write_json(inv_dir / f'{label}.json', inv)
    checks = {
        'clean_old_old_b_identical': compare_inventories(
            src_inv['clean_cold_old'], src_inv['clean_cold_old_b'])['identical'],
        'precompiled_old_old_b_identical': compare_inventories(
            src_inv['clean_precompiled_old'], src_inv['clean_precompiled_old_b'])['identical'],
        'clean_old_new_changes': compare_inventories(
            src_inv['clean_cold_old'], src_inv['clean_cold_new']),
        'precompiled_old_new_changes': compare_inventories(
            src_inv['clean_precompiled_old'], src_inv['clean_precompiled_new']),
        'stale_identical_source_identical': compare_inventories(
            src_inv['stale_identical_old_valid'],
            src_inv['stale_identical_old_touched_stale'])['identical'],
    }
    need(checks['clean_old_old_b_identical'], 'clean old copies differ')
    need(checks['precompiled_old_old_b_identical'], 'precompiled old copies differ')
    need(checks['stale_identical_source_identical'], 'stale identical sources differ')
    for label in ('clean_old_new_changes', 'precompiled_old_new_changes'):
        c = checks[label]
        need(c['same_paths'] and not c['only_a'] and not c['only_b']
             and set(c['changed']) == {'SHA256SUMS', 'Zone-Codecs'},
             (label, c))
    # full inventories include generated pyc for precompiled controls
    full_inv = {}
    for label, path in (
        ('clean_cold_old', cold / 'old'), ('clean_cold_new', cold / 'new'),
        ('clean_precompiled_old', pre / 'old'), ('clean_precompiled_new', pre / 'new'),
        ('stale_asymmetric_old_valid', stale / 'old_valid'),
        ('stale_asymmetric_new_stale', stale / 'new_stale'),
        ('stale_identical_old_valid', sti / 'old_valid'),
        ('stale_identical_old_touched_stale', sti / 'old_touched_stale'),
    ):
        full_inv[label] = inventory(path, include_bytecode=True, include_mtime=False)
    prep_full_digests = {k: inventory_digest(v) for k, v in full_inv.items()}
    pyc_checks = {
        'clean_cold_old': pyc_info(cold / 'old' / 'Zone-Codecs',
                                   cold / 'old' / '__pycache__' / f'Zone-Codecscpython-{sys.version_info.major}{sys.version_info.minor}.pyc'),
        'stale_asymmetric_old_valid': stale_old_pyc,
        'stale_asymmetric_new_stale': pyc_info(
            stale / 'new_stale' / 'Zone-Codecs',
            stale / 'new_stale' / '__pycache__' / Path(stale_old_pyc['pyc']).name),
        'stale_identical_old_valid': pyc_info(
            sti / 'old_valid' / 'Zone-Codecs',
            sti / 'old_valid' / '__pycache__' / Path(stale_old_pyc['pyc']).name),
        'stale_identical_old_touched_stale': pyc_info(
            sti / 'old_touched_stale' / 'Zone-Codecs',
            sti / 'old_touched_stale' / '__pycache__' / Path(stale_old_pyc['pyc']).name),
        'precompiled_old': precompile_info['old'],
        'precompiled_new': precompile_info['new'],
    }
    need(not pyc_checks['clean_cold_old']['exists'], 'clean cold stage has pycache')
    need(pyc_checks['stale_asymmetric_old_valid']['valid'], 'stale old pyc invalid')
    need(not pyc_checks['stale_asymmetric_new_stale']['valid'], 'stale new pyc unexpectedly valid')
    need(pyc_checks['stale_identical_old_valid']['valid'], 'stale identical old pyc invalid')
    need(not pyc_checks['stale_identical_old_touched_stale']['valid'],
         'stale identical touched pyc unexpectedly valid')
    need(pyc_checks['precompiled_old']['valid'] and pyc_checks['precompiled_new']['valid'],
         'precompiled codec pyc invalid')

    source_for_helper = tree / 'csrc' / 'mtlcshake.c'
    lib, helper_info = build_helper(work, source_for_helper)
    # fixtures for matrix and breakdown cells, generated with original packed tree
    fixtures = {}
    unique = {}
    for cell in MATRIX_CELLS + BREAKDOWN_CELLS:
        unique.setdefault(fixture_key(cell), cell)
    identities = json.loads((pack / 'review' / 'identities.json').read_text())
    for key, cell in sorted(unique.items()):
        f = mint_fixture(work, cold / 'old', lib, cell)
        _, n, batch, mode, style = cell
        expected = identities.get(f'cli-{n}-{mode}-{batch}') if style == 'plain' else None
        f['expected_phase12_identity'] = expected
        f['matches_phase12_identity'] = (expected is None or expected == f['identity'])
        need(f['matches_phase12_identity'], ('fixture identity mismatch', key, f['identity'], expected))
        fixtures[key] = f
    # verify fixtures with both engines using original tree
    fixture_checks = {}
    for key, f in sorted(fixtures.items()):
        engine = 'strict' if key.startswith('strict-') else 'ordinary'
        # determine both engines independent of cell label
        for eng in ('ordinary', 'strict'):
            v = run_assay(work, lib, cold / 'old', f, eng, work / 'scratch')
            fixture_checks[f'{key}:{eng}'] = {'identity': v['identity'], 'ok': True}
    # check staged trees are byte-for-byte unchanged after fixture generation/verification
    after_states = {}
    for label, path in (
        ('clean_cold_old', cold / 'old'), ('clean_cold_new', cold / 'new'),
        ('clean_precompiled_old', pre / 'old'), ('clean_precompiled_new', pre / 'new'),
        ('stale_asymmetric_old_valid', stale / 'old_valid'),
        ('stale_asymmetric_new_stale', stale / 'new_stale'),
        ('stale_identical_old_valid', sti / 'old_valid'),
        ('stale_identical_old_touched_stale', sti / 'old_touched_stale'),
    ):
        after_states[label] = inventory_digest(state_signature(path))
    need(after_states == prep_full_digests, ('staged tree changed during prepare', after_states, prep_full_digests))
    prep = {
        'schema': 'a13-prepare-v1', 'generated_utc': utc(),
        'pack': str(pack), 'pack_manifest_sha256': sha_file(pack / 'SHA256SUMS'),
        'work': str(work),
        'source_zone_codecs_sha256': {'old': old_sha, 'new': new_sha},
        'source_inventory': {'counts': {k: len(v) for k, v in src_inv.items()},
                             'digests': {k: inventory_digest(v) for k, v in src_inv.items()}},
        'inventory_checks': checks,
        'full_inventory_digests': prep_full_digests,
        'full_inventory_after_prepare_digests': after_states,
        'pyc_checks': pyc_checks,
        'helper': helper_info,
        'fixtures': fixtures,
        'fixture_assay_checks': fixture_checks,
        'environment': {
            'hostname': os.uname().nodename, 'kernel': os.uname().release,
            'machine': platform.machine(), 'python': sys.version,
            'openssl': subprocess.check_output(['openssl', 'version'], text=True).strip(),
            'gcc': helper_info['cc'], 'loadavg': os.getloadavg(),
        },
    }
    write_json(work / 'preparation.json', prep)
    print('PREPARED', len(src_inv['clean_cold_old']), 'source files;',
          'fixtures', len(fixtures), '; pyc checks', len(pyc_checks))


def run_assay_matrix(work, condition, compare, cpu, waves, pairs, seed):
    work = Path(work).resolve()
    need((work / 'preparation.json').is_file(), 'run prepare first')
    prep = json.loads((work / 'preparation.json').read_text())
    if condition == 'clean_cold':
        base_dir = work / 'stages/clean_cold/old'
        test_dir = work / 'stages/clean_cold/new' if compare == 'candidate' else work / 'stages/clean_cold/old_b'
    elif condition == 'clean_precompiled':
        base_dir = work / 'stages/clean_precompiled/old'
        test_dir = work / 'stages/clean_precompiled/new' if compare == 'candidate' else work / 'stages/clean_precompiled/old_b'
    elif condition == 'stale_asymmetric':
        need(compare == 'candidate', 'stale_asymmetric requires candidate compare')
        base_dir = work / 'stages/stale_asymmetric/old_valid'
        test_dir = work / 'stages/stale_asymmetric/new_stale'
    elif condition == 'stale_identical':
        need(compare == 'identical', 'stale_identical requires identical compare')
        base_dir = work / 'stages/stale_identical/old_valid'
        test_dir = work / 'stages/stale_identical/old_touched_stale'
    else:
        raise ValueError(condition)
    # fix affinity for this harness process (children inherit)
    allowed_before = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    need(os.sched_getaffinity(0) == {cpu}, 'affinity')
    lib = work / 'helper/libmtlcshake.so'
    fixtures = prep['fixtures']
    name = f'{condition}-{compare}-cpu{cpu}'
    out = work / 'matrices' / name
    need(not out.exists(), f'matrix output exists: {out}')
    out.mkdir(parents=True)
    scratch = work / 'scratch'
    before = {'base': state_signature(base_dir), 'test': state_signature(test_dir)}
    cells = []
    for cell in MATRIX_CELLS:
        fkey = fixture_key(cell)
        engine = cell[0]
        cells.append({'cell': cell_label(cell), 'engine': engine,
                      'fixture_key': fkey,
                      'fixture_identity': fixtures[fkey]['identity']})
    rng = random.Random(seed)
    rows = []
    identities = {}
    loads = []
    started = utc()
    with (out / 'pairs.jsonl').open('x') as outfp:
        for c in cells:
            fixture = fixtures[c['fixture_key']]
            # warmup pair (excluded): base then test
            wb = run_assay(work, lib, base_dir, fixture, c['engine'], scratch)
            wt = run_assay(work, lib, test_dir, fixture, c['engine'], scratch)
            need(wb['identity'] == wt['identity'], ('verdict mismatch warmup', c['cell']))
            identities.setdefault(c['cell'], wb['identity'])
            warm = {'cell': c['cell'], 'wave': 0, 'pair': 0, 'first': 0,
                    'base': wb, 'test': wt, 'load': os.getloadavg()}
            rows.append(warm)
            print(json.dumps(warm), file=outfp, flush=True)
            for wave in range(1, waves + 1):
                order = [0] * (pairs // 2) + [1] * (pairs // 2)
                rng.shuffle(order)
                for i, first in enumerate(order):
                    row = {'cell': c['cell'], 'wave': wave, 'pair': i,
                           'first': first, 'load': os.getloadavg()}
                    for j in (first, 1 - first):
                        tree = base_dir if j == 0 else test_dir
                        r = run_assay(work, lib, tree, fixture, c['engine'], scratch)
                        need(identities[c['cell']] == r['identity'],
                             ('verdict mismatch', c['cell'], wave, i, j))
                        row['base' if j == 0 else 'test'] = r
                    rows.append(row)
                    loads.append(row['load'])
                    print(json.dumps(row), file=outfp, flush=True)
            print('cell done', c['cell'], utc(), flush=True)
    ended = utc()
    after = {'base': state_signature(base_dir), 'test': state_signature(test_dir)}
    need(before == after, ('staged tree changed during matrix', name))
    write_json(out / 'host.json', {
        'schema': 'a13-matrix-host-v1', 'name': name,
        'condition': condition, 'compare': compare, 'cpu': cpu,
        'allowed_before_pin': allowed_before, 'allowed_after_pin': sorted(os.sched_getaffinity(0)),
        'kernel': platform.release(), 'platform': platform.machine(),
        'python': sys.version, 'openssl': subprocess.check_output(['openssl', 'version'], text=True).strip(),
        'model': next((l.split(':', 1)[-1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines()
                       if l.startswith('model name')), platform.machine()),
        'waves': waves, 'pairs': pairs, 'seed': seed,
        'started': started, 'ended': ended, 'cells': cells,
        'fixture_identities': {k: v['identity'] for k, v in fixtures.items()},
        'stage_source_digests': {
            'base': inventory_digest(inventory(base_dir, include_bytecode=False)),
            'test': inventory_digest(inventory(test_dir, include_bytecode=False)),
        },
        'staged_tree_unchanged': True,
        'prepare_manifest_sha256': prep['pack_manifest_sha256'],
    })
    # summary
    summary = {}
    for c in cells:
        rows_c = [r for r in rows if r['cell'] == c['cell'] and r['wave'] > 0]
        s = {}
        for metric in ('wall_ns', 'cpu_ns'):
            ratios = [r['test'][metric] / r['base'][metric] for r in rows_c]
            base_med = statistics.median(r['base'][metric] for r in rows_c)
            test_med = statistics.median(r['test'][metric] for r in rows_c)
            waves_pct = []
            for w in range(1, waves + 1):
                wr = [r['test'][metric] / r['base'][metric] for r in rows_c if r['wave'] == w]
                waves_pct.append(round((statistics.median(wr) - 1) * 100, 3))
            order_pct = {}
            for first in (0, 1):
                orr = [r['test'][metric] / r['base'][metric] for r in rows_c if r['first'] == first]
                order_pct[str(first)] = round((statistics.median(orr) - 1) * 100, 3) if orr else None
            s[metric] = {
                'pairs': len(rows_c), 'base_ms': round(base_med / 1e6, 4),
                'test_ms': round(test_med / 1e6, 4),
                'paired_change_pct': round((statistics.median(ratios) - 1) * 100, 3),
                'wins': sum(1 for x in ratios if x < 1),
                'waves_pct': waves_pct,
                'base_first_pct': order_pct['0'], 'test_first_pct': order_pct['1'],
                'lower_all_splits': all(x < 0 for x in waves_pct + list(order_pct.values())),
            }
        summary[c['cell']] = s
    write_json(out / 'summary.json', summary)
    write_json(out / 'complete.json', {
        'rows_sha256': sha_file(out / 'pairs.jsonl'),
        'host_sha256': sha_file(out / 'host.json'),
        'completed_utc': utc(),
    })
    load_min = [min(x[i] for x in loads) for i in range(3)] if loads else None
    load_max = [max(x[i] for x in loads) for i in range(3)] if loads else None
    print('MATRIX', name, 'load', load_min, load_max)
    for cell, s in summary.items():
        print(cell, 'wall%', s['wall_ns']['paired_change_pct'], 'cpu%', s['cpu_ns']['paired_change_pct'],
              'wins', s['wall_ns']['wins'], 'waves', s['wall_ns']['waves_pct'],
              'orders', s['wall_ns']['base_first_pct'], s['wall_ns']['test_first_pct'])


IMPORT_PROBE = r'''import sys, time, os, json
tree = sys.argv[1]
out = sys.argv[2]
t0 = time.perf_counter_ns()
c0 = time.process_time_ns()
sys.path.insert(0, tree)
import argparse, base64, datetime, hashlib, importlib.machinery, importlib.util, ipaddress, re, shlex, struct, subprocess
import mtl_counters
def load(name, filename):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, os.path.join(tree, filename)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
load('zone_codecs', 'Zone-Codecs')
load('gost12', 'gost12.py')
load('sm2', 'sm2.py')
pq = load('mldsa44', 'mldsa44.py')
sys.modules['mldsa44'] = pq
load('dsdigest', 'dsdigest.py')
load('prepared_rrset', 'prepared_rrset.py')
load('mtl_operation', 'mtl_operation.py')
wall = time.perf_counter_ns() - t0
cpu = time.process_time_ns() - c0
open(out, 'w').write(json.dumps({'wall_ns': wall, 'cpu_ns': cpu}) + '\n')
'''


def breakdown(work, cpu, repeats, cells_arg=None):
    work = Path(work).resolve()
    prep = json.loads((work / 'preparation.json').read_text())
    os.sched_setaffinity(0, {cpu})
    need(os.sched_getaffinity(0) == {cpu}, 'affinity')
    lib = work / 'helper/libmtlcshake.so'
    scratch = work / 'scratch'
    out = work / 'breakdown'
    need(not out.exists(), f'breakdown output exists: {out}')
    out.mkdir(parents=True)
    env_base = clean_env(work, lib)
    results = {
        'schema': 'a13-breakdown-v1', 'generated_utc': utc(), 'cpu': cpu,
        'repeats': repeats, 'environment': prep['environment'],
    }
    # startup: fresh minimal interpreter launch
    startup = []
    for _ in range(repeats * 2):
        t, raw = timed_command([sys.executable, '-c', 'pass'], scratch, env_base, scratch)
        startup.append(t)
    results['startup'] = {
        'wall_ms_median': round(statistics.median(x['wall_ns'] for x in startup) / 1e6, 4),
        'cpu_ms_median': round(statistics.median(x['cpu_ns'] for x in startup) / 1e6, 4),
        'samples': len(startup),
    }
    # imports probe per condition/tree
    probe_path = out / 'import_probe.py'
    probe_path.write_text(IMPORT_PROBE)
    probes = {}
    conditions = {
        'clean_cold': (work / 'stages/clean_cold/old', work / 'stages/clean_cold/new'),
        'clean_precompiled': (work / 'stages/clean_precompiled/old', work / 'stages/clean_precompiled/new'),
        'stale_asymmetric': (work / 'stages/stale_asymmetric/old_valid', work / 'stages/stale_asymmetric/new_stale'),
        'stale_identical': (work / 'stages/stale_identical/old_valid', work / 'stages/stale_identical/old_touched_stale'),
    }
    for cond, (old_tree, new_tree) in conditions.items():
        probes[cond] = {}
        for label, tree in (('old', old_tree), ('new', new_tree)):
            rows = []
            for i in range(repeats):
                jf = out / f'import-{cond}-{label}-{i}.json'
                t, raw = timed_command([sys.executable, str(probe_path), str(tree), str(jf)],
                                       scratch, env_base, scratch)
                inner = json.loads(jf.read_text())
                rows.append({'external_wall_ns': t['wall_ns'], 'external_cpu_ns': t['cpu_ns'],
                             'import_wall_ns': inner['wall_ns'], 'import_cpu_ns': inner['cpu_ns']})
            probes[cond][label] = {
                'external_wall_ms_median': round(statistics.median(r['external_wall_ns'] for r in rows) / 1e6, 4),
                'external_cpu_ms_median': round(statistics.median(r['external_cpu_ns'] for r in rows) / 1e6, 4),
                'import_wall_ms_median': round(statistics.median(r['import_wall_ns'] for r in rows) / 1e6, 4),
                'import_cpu_ms_median': round(statistics.median(r['import_cpu_ns'] for r in rows) / 1e6, 4),
            }
    results['imports'] = probes
    # Assay parse/verify component timers using MTL_COUNTERS_OUT
    assay_rows = []
    timer_keys = set()
    for cond, (old_tree, new_tree) in conditions.items():
        for label, tree in (('old', old_tree), ('new', new_tree)):
            for cell in BREAKDOWN_CELLS:
                fkey = fixture_key(cell)
                fixture = prep['fixtures'][fkey]
                engine = cell[0]
                vals = []
                for i in range(repeats):
                    counters = out / f'counters-{cond}-{label}-{fkey}-{i}.json'
                    env = dict(env_base)
                    env['MTL_COUNTERS_OUT'] = str(counters)
                    with tempfile.TemporaryDirectory(dir=scratch) as td:
                        env['ASSAY_WORK'] = td
                        t, raw = timed_command(assay_cmd(tree, fixture, engine), scratch, env, scratch)
                    obj = json.loads(raw.decode().splitlines()[-1])
                    need(obj.get('ok') is True, ('breakdown assay fail', cond, label, fkey, obj))
                    cdoc = json.loads(counters.read_text())
                    timers = cdoc.get('timers_seconds', {})
                    timer_keys.update(timers)
                    vals.append({'wall_ns': t['wall_ns'], 'cpu_ns': t['cpu_ns'],
                                 'timers_seconds': timers,
                                 'counters': {k: v for k, v in cdoc.get('counters', {}).items()
                                              if k in ('assay_parse_zone_calls',
                                                       'ml_dsa_verify_calls_total',
                                                       'ml_dsa_sign_calls_total')}})
                med = {
                    'wall_ms_median': round(statistics.median(v['wall_ns'] for v in vals) / 1e6, 4),
                    'cpu_ms_median': round(statistics.median(v['cpu_ns'] for v in vals) / 1e6, 4),
                    'timers_ms_median': {
                        k: round(statistics.median(v['timers_seconds'].get(k, 0.0) for v in vals) * 1000, 4)
                        for k in sorted(timer_keys)
                        if any(k in v['timers_seconds'] for v in vals)
                    },
                    'counters_median': {
                        k: statistics.median(v['counters'].get(k, 0) for v in vals)
                        for k in ('assay_parse_zone_calls', 'ml_dsa_verify_calls_total')
                    },
                }
                assay_rows.append({'condition': cond, 'tree': label, 'cell': cell_label(cell),
                                   'fixture_key': fkey, 'runs': vals, 'median': med})
    results['assay_timers'] = assay_rows
    write_json(out / 'breakdown.json', results)
    with (out / 'breakdown-raw.jsonl').open('w') as f:
        for r in assay_rows:
            for i, v in enumerate(r['runs']):
                f.write(json.dumps({'condition': r['condition'], 'tree': r['tree'],
                                    'cell': r['cell'], 'run': i, **v}) + '\n')
    results['post_run_state_digests'] = {
        cond: {'old': inventory_digest(state_signature(old_tree)),
               'new': inventory_digest(state_signature(new_tree))}
        for cond, (old_tree, new_tree) in conditions.items()
    }
    write_json(out / 'breakdown.json', results)
    print('BREAKDOWN startup wall ms', results['startup']['wall_ms_median'],
          'imports clean_cold old/new ms',
          results['imports']['clean_cold']['old']['import_wall_ms_median'],
          results['imports']['clean_cold']['new']['import_wall_ms_median'])


def summarize(work, outdir):
    work = Path(work).resolve()
    outdir = Path(outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    import csv
    fields = ['matrix', 'condition', 'compare', 'cpu', 'cell', 'metric', 'pairs',
              'base_ms', 'test_ms', 'paired_change_pct', 'wins', 'waves_pct',
              'base_first_pct', 'test_first_pct', 'lower_all_splits']
    rows = []
    for d in sorted((work / 'matrices').iterdir()):
        if not (d / 'summary.json').is_file():
            continue
        host = json.loads((d / 'host.json').read_text())
        summary = json.loads((d / 'summary.json').read_text())
        for cell, vals in summary.items():
            for metric in ('wall_ns', 'cpu_ns'):
                v = vals[metric]
                rows.append({
                    'matrix': host['name'], 'condition': host['condition'],
                    'compare': host['compare'], 'cpu': host['cpu'], 'cell': cell,
                    'metric': metric, 'pairs': v['pairs'], 'base_ms': v['base_ms'],
                    'test_ms': v['test_ms'], 'paired_change_pct': v['paired_change_pct'],
                    'wins': v['wins'], 'waves_pct': json.dumps(v['waves_pct']),
                    'base_first_pct': v['base_first_pct'],
                    'test_first_pct': v['test_first_pct'],
                    'lower_all_splits': v['lower_all_splits'],
                })
    with (outdir / 'matrices.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    write_json(outdir / 'matrices.json', rows)
    print('SUMMARIZED', len(rows), 'rows')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('prepare'); p.add_argument('--pack', required=True); p.add_argument('--work', required=True)
    p = sub.add_parser('matrix')
    p.add_argument('--work', required=True); p.add_argument('--condition', required=True,
        choices=('clean_cold', 'clean_precompiled', 'stale_asymmetric', 'stale_identical'))
    p.add_argument('--compare', required=True, choices=('identical', 'candidate'))
    p.add_argument('--cpu', required=True, type=int); p.add_argument('--waves', type=int, default=2)
    p.add_argument('--pairs', type=int, default=4); p.add_argument('--seed', type=int, default=20261223)
    p = sub.add_parser('breakdown')
    p.add_argument('--work', required=True); p.add_argument('--cpu', required=True, type=int)
    p.add_argument('--repeats', type=int, default=5)
    p = sub.add_parser('summarize'); p.add_argument('--work', required=True); p.add_argument('--out', required=True)
    args = ap.parse_args()
    if args.cmd == 'prepare':
        prepare(args.work, args.pack)
    elif args.cmd == 'matrix':
        run_assay_matrix(args.work, args.condition, args.compare, args.cpu,
                         args.waves, args.pairs, args.seed)
    elif args.cmd == 'breakdown':
        breakdown(args.work, args.cpu, args.repeats)
    elif args.cmd == 'summarize':
        summarize(args.work, args.out)


if __name__ == '__main__':
    main()
