#!/usr/bin/env python3
"""Summarize raw patched-BIND dnssec-verify/named-checkzone timings."""
import csv
import json
import os
import statistics

BASE = '<workdir>'
OUT = os.path.join(BASE, 'bind')
RAW = os.path.join(OUT, 'raw')
COUNTS = [1, 16, 64, 256, 512]
VARIANTS = ['alg13', 'alg18', 'alg19-full', 'alg19-dedup']

raw = json.load(open(os.path.join(RAW, 'bind-bench-raw.json')))
zone_stats = json.load(open(os.path.join(RAW, 'zone-stats.json')))
zone_by_key = {(z['variant'], z['count']): z for z in zone_stats}

# Accurate peak RSS from GNU time (small C wrapper, no Python parent RSS floor).
gnu_rss = {}
for line in open(os.path.join(RAW, 'gnu-time-rss.txt')):
    parts = line.split()
    if len(parts) != 5:
        continue
    variant, count, rep, elapsed, rss = parts
    gnu_rss.setdefault((int(count), variant), []).append((float(elapsed), int(rss)))


def stats(values):
    values = sorted(values)
    return {
        'n': len(values),
        'median': round(statistics.median(values), 6),
        'min': round(min(values), 6),
        'max': round(max(values), 6),
        'mean': round(statistics.mean(values), 6),
        'stdev': round(statistics.stdev(values), 6) if len(values) > 1 else 0.0,
    }


def group(rows):
    out = {}
    for r in rows:
        out.setdefault((r['count'], r['variant']), []).append(r)
    return out


groups = {
    'dnssec_verify': group(raw['dnssec_verify']),
    'named_checkzone': group(raw['named_checkzone']),
}
results = {}
for phase, g in groups.items():
    phase_out = {}
    for count in COUNTS:
        count_out = {}
        for variant in VARIANTS:
            rows = g.get((count, variant))
            if not rows:
                continue
            wall = stats([r['wall_seconds'] for r in rows])
            entry = {
                'n': wall['n'],
                'wall_seconds': wall,
                'returncodes': sorted(set(r['returncode'] for r in rows)),
                'fully_signed_all': all(r['zone_fully_signed'] for r in rows)
                if phase == 'dnssec_verify' else None,
                'user_seconds_median': round(statistics.median(r['user_seconds'] for r in rows), 6),
                'sys_seconds_median': round(statistics.median(r['sys_seconds'] for r in rows), 6),
            }
            if phase == 'dnssec_verify' and (count, variant) in gnu_rss:
                rss = [x[1] for x in gnu_rss[(count, variant)]]
                entry['peak_rss_kib_gnu_time'] = {
                    'n': len(rss), 'median': statistics.median(rss),
                    'min': min(rss), 'max': max(rss),
                }
            if (variant, count) in zone_by_key:
                z = zone_by_key[(variant, count)]
                entry['zone'] = {k: z[k] for k in (
                    'signed_zone_bytes', 'rrsig_count', 'full_rrsig_count',
                    'condensed_rrsig_count', 'min_rrsig_bytes', 'max_rrsig_bytes',
                    'total_rrsig_payload_bytes')}
            count_out[variant] = entry
        if count_out:
            phase_out[str(count)] = count_out
    results[phase] = phase_out

# Derived ratios and verification-minus-parse deltas from medians.
derived = {}
for count in COUNTS:
    v = results['dnssec_verify'].get(str(count), {})
    c = results['named_checkzone'].get(str(count), {})
    if not v:
        continue
    m = {var: v[var]['wall_seconds']['median'] for var in v}
    d = {
        'medians_seconds': m,
        'ratios': {
            'alg19_full_over_alg18': round(m['alg19-full'] / m['alg18'], 4)
            if 'alg19-full' in m and 'alg18' in m else None,
            'alg19_dedup_over_alg18': round(m['alg19-dedup'] / m['alg18'], 4)
            if 'alg19-dedup' in m and 'alg18' in m else None,
            'alg19_dedup_over_full': round(m['alg19-dedup'] / m['alg19-full'], 4)
            if 'alg19-dedup' in m and 'alg19-full' in m else None,
        },
        'verify_minus_checkzone_median_seconds': {},
    }
    for var in v:
        if var in c:
            delta = v[var]['wall_seconds']['median'] - c[var]['wall_seconds']['median']
            d['verify_minus_checkzone_median_seconds'][var] = round(delta, 6)
    derived[str(count)] = d

# Toolkit comparison values copied from recorded evidence results.json (read-only).
toolkit_path = '<repo>/evidence/alg18-19-mtl-measurements-20261220/results.json'
toolkit = {}
if os.path.exists(toolkit_path):
    tj = json.load(open(toolkit_path))
    for m in tj['measurements']:
        toolkit.setdefault(str(m['input_rrsets']), {})[m['variant']] = {
            'verify_wall_seconds': m['verify_wall_seconds'],
            'verify_peak_rss_kib': m['verify_peak_rss_kib'],
            'verify_ok': m['verify_ok'],
        }

# Stock local BIND result (recorded text).
stock_path = os.path.join(RAW, 'stock-local-bind.txt')
stock_text = open(stock_path).read() if os.path.exists(stock_path) else ''

# Raw CSV for all timed runs.
with open(os.path.join(RAW, 'bind-bench-runs.csv'), 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['phase', 'count', 'variant', 'repeat', 'position_in_repeat',
                'wall_seconds', 'returncode', 'maxrss_wait4_kib_inflated',
                'user_seconds', 'sys_seconds', 'zone_fully_signed', 'ok'])
    for phase in ('dnssec_verify', 'named_checkzone'):
        for r in raw[phase]:
            w.writerow([phase, r['count'], r['variant'], r['repeat'],
                        r['position_in_repeat'], r['wall_seconds'], r['returncode'],
                        r['maxrss_kib'], r['user_seconds'], r['sys_seconds'],
                        r.get('zone_fully_signed'), r['ok']])

system = raw['system_before']
summary = {
    'title': 'Patched BIND dnssec-verify wall time: algorithm 18, algorithm 19 draft 07 full, and algorithm 19 draft 07 dedup',
    'generated_utc': raw['finished_utc'],
    'question': ('Does the verification cost pattern recorded by the Python toolkit '
                 '(alg18 6.1951 s, alg19 full 11.1507 s, alg19 dedup 10.5684 s at 256 RRsets) '
                 'appear in native BIND dnssec-verify?'),
    'environment': {
        'host': system['hostname'],
        'uname': system['uname'],
        'nproc': system['nproc'],
        'cpu_model': 'Common KVM Processor v5',
        'loadavg_before': system['loadavg'],
        'loadavg_after': raw['system_after']['loadavg'],
        'openssl_version': system['openssl_version'],
        'patched_bind': {
            'prefix': '/opt/bind-9.21',
            'dnssec_verify_path': system['dnssec_verify_path'],
            'dnssec_verify_sha256': system['dnssec_verify_sha256'],
            'dnssec_verify_version': system['dnssec_verify_V'],
            'named_checkzone_path': system['named_checkzone_path'],
            'named_checkzone_sha256': system['named_checkzone_sha256'],
            'named_checkzone_version': system['named_checkzone_V'],
            'libdns_sha256': '4ca6b966142942d3cde1fe73de2fcfb4b0be5e186edb416c4f27f45c82bb4b67',
            'libisc_sha256': '95c22fc55a41af46b3508e4b7ab626bfcd8c5cd5b7c818212f3c1acdc1c1b880',
            'source': {
                'branch': 'alg19-conformance',
                'base_commit': '9e83bfb09a11aea51eb66212809548f5c0a7fb0d',
                'tested_tree': '2e83ffde',
                'submitted_signed_commit': '50ded4e4',
                'merge_request': 'https://gitlab.com/isc-projects/bind9/-/merge_requests/1',
                'patch_sha256': 'c64bfa26e125fe4a394340ec973410abdc222cc2abac2750e0208210e17da086',
                'public_package_sha256': '98e187b2b3883da6510b51cbc51d9271f63acc5260c31510a2cf9dfc84aa7eb1',
                'evidence_source': 'docs/BIND-ALG19.md in read-only alg19-public-clone',
                'note': ('Commit identifiers are from the repository record; the '
                         'binary reports 9.21.30-dev and its SHA-256 is recorded above. '
                         'The binary-to-commit link is inferred from that record.'),
            },
        },
        'stock_local_bind': {
            'path': '/usr/bin/dnssec-verify',
            'version': 'dnssec-verify 9.20.30 (local R710)',
            'sha256': 'c52987f8b513fdd56fe2c80781ed492c0b41d3a38ea654b3e9dba57395b49401',
            'alg18_1_result': 'rc=1: No self-signed KSK DNSKEY found (unsupported algorithm 18)',
            'alg19_full_1_result': 'rc=1: No self-signed KSK DNSKEY found',
            'alg19_dedup_1_result': 'rc=1: No self-signed KSK DNSKEY found',
            'alg13_1_result': 'rc=0: Zone fully signed (ECDSAP256SHA256 control)',
            'raw_log': 'raw/stock-local-bind.txt',
        },
    },
    'method': {
        'dnssec_verify_command': '/opt/bind-9.21/bin/dnssec-verify -o bench.mtl.test. <zonefile>',
        'origin_flag_required': True,
        'without_origin_flag': ('rc=1: dns_master_load: ... ns1.bench.mtl.test: '
                                'out-of-zone data; fatal: failed loading zone '
                                "'alg18-1.signed' ... use -o to specify a different zone origin"),
        'named_checkzone_command': '/opt/bind-9.21/bin/named-checkzone bench.mtl.test. <zonefile>',
        'timing': ('On Love: time.perf_counter_ns() around Popen + os.wait4() per child; '
                   'ssh transport excluded; warmed page cache (one untimed run per file).'),
        'repeats': {'counts_1_16_64_256': 6, 'count_512': 3, 'named_checkzone_all_counts': 3},
        'order': 'variants rotated cyclically per repeat (alg18, alg19-full, alg19-dedup, alg13)',
        'peak_rss': ('GNU time /usr/bin/time -f %M, 3 runs per variant/count. '
                     'os.wait4 ru_maxrss was ~22.5 MiB for every run due to the Python '
                     'parent fork RSS floor and is not used as true zone peak RSS.'),
        'zone_files': ('bench.mtl.test template; alg18/alg19 signed zones pre-existing '
                       'for 1/16/64/256; 512 variants and alg13 controls generated with '
                       'Mint (same keys/params/dual ZONEMD) under bind/zones-extra/.'),
    },
    'results': results,
    'derived': derived,
    'toolkit_reference_at_256': toolkit.get('256'),
    'unsigned_baseline': [
        {
            'phase': r['phase'], 'wall_seconds': r['wall_seconds'],
            'returncode': r['returncode'],
            'stdout': r['stdout'], 'stderr': r['stderr'],
        } for r in raw['unsigned_baseline']
    ],
    'raw_files': [
        'raw/bind-bench-raw.json', 'raw/bind-bench-runs.csv',
        'raw/gnu-time-rss.txt', 'raw/gnu-time-samples.txt',
        'raw/system-info.txt', 'raw/stock-local-bind.txt',
        'raw/zone-stats.json', 'raw/local-zone-sha256.txt', 'raw/remote-zone-sha256.txt',
    ],
    'limits': [
        'dnssec-verify is offline whole-zone presentation-file verification, not live query-path validation, recursive validation, transfer, or response serving.',
        'The absolute times include process startup, zone-file parsing/loading and signature verification; they are not pure ML-DSA verification timings.',
        'named-checkzone checks zone load/syntax; its time is used as an approximate parse/load baseline and does not verify DNSSEC signatures.',
        'Small-zone runs (1-16 RRsets) consist largely of startup/parse noise; single-run spread of tens of milliseconds was observed under shared-host load.',
        'Love is a 2-vCPU KVM guest with other system activity; load average during benchmark was non-zero (recorded before/after).',
        'Peak RSS from GNU time is whole-process virtual-memory high-water mark in KiB; differences reflect zone size and OpenSSL allocations.',
        'The toolkit comparison is a reference to recorded Python/Assay measurements on another host; it is not a controlled head-to-head implementation benchmark.',
        'Commit identifiers come from the repository record, not from build metadata embedded in the installed binary.',
    ],
    'findings': [
        'Patched BIND dnssec-verify accepts alg18, alg19 draft 07 full, and alg19 draft 07 dedup zones: all 108 timed runs returned rc=0 and printed Zone fully signed (MLDSA44, MTLMLDSA44, ECDSAP256SHA256).',
        'The dedup zone is accepted with its condensed RRSIGs; -o bench.mtl.test. is required because the signed files contain absolute names for bench.mtl.test.',
        'Native BIND verification time is sub-second at 256-512 RRsets; the recorded Python toolkit times at 256 RRsets are 6.1951 s (alg18), 11.1507 s (alg19 full) and 10.5684 s (alg19 dedup). At 256 RRsets BIND medians: alg18 0.2016 s, alg19-full 0.2484 s, alg19-dedup 0.1564 s, alg13 control 0.0934 s.',
        'Native BIND ratios: alg19-full/alg18 1.23 at 256 RRsets and 1.31 at 512 RRsets; dedup/alg18 0.78 at 256 and 0.77 at 512; dedup/full 0.63 at 256 and 0.59 at 512.',
        'named-checkzone load times track zone file size: at 256 RRsets alg18 0.1423 s, full 0.1510 s, dedup 0.0554 s. Verify-minus-load deltas at 256: dedup 0.1010 s, full 0.0974 s; at 512: dedup 0.2028 s, full 0.2368 s. These delta values are consistent with per-condensed-RRSIG expansion/proof handling; the dedup zone size is 248966 bytes at 256 RRsets and 502294 bytes at 512, and its total wall time is 0.1564 s at 256 and 0.2846 s at 512 (inference from medians and documented BIND behavior).',
        'Stock local BIND 9.20.30 rejects alg18 and alg19 (No self-signed KSK DNSKEY found, rc=1) and verifies the alg13 control (rc=0).',
    ],
}
with open(os.path.join(OUT, 'summary.json'), 'w') as f:
    json.dump(summary, f, indent=1)
    f.write('\n')

# Markdown report from the same numbers.
lines = []
lines.append('# Native BIND dnssec-verify timing: algorithm 18, algorithm 19 draft 07 full, and algorithm 19 draft 07 dedup')
lines.append('')
lines.append(f"Generated: {summary['generated_utc']} (raw benchmark {raw['started_utc']} to {raw['finished_utc']})")
lines.append('')
lines.append('## Answer')
lines.append('')
lines.append('The toolkit cost pattern does not appear in native BIND `dnssec-verify` wall time on this host. ')
lines.append('At 256 A RRsets, native BIND medians are 0.2016 s (alg18), 0.2484 s (alg19 full) and 0.1564 s (alg19 dedup); '
             'ratios are full/alg18 1.23 and dedup/alg18 0.78, dedup/full 0.63. The Python toolkit recorded '
             '6.1951 s, 11.1507 s and 10.5684 s on the same zone template (full/alg18 1.80, dedup/full 0.95). '
             'Native BIND median times remain below 0.5 s at 512 RRsets; dedup median is 0.1564 s at 256 RRsets '
             'and 0.2846 s at 512 RRsets.')
lines.append('')
lines.append('All 108 timed `dnssec-verify` runs returned rc=0 and `Zone fully signed`; the dedup zone is accepted. '
             '`-o bench.mtl.test.` is required; without it BIND fails with out-of-zone data for `ns1.bench.mtl.test` and '
             'tells the user to specify `-o`.')
lines.append('')
lines.append('## Environment and build')
lines.append('')
lines.append(f"- Host: Love (`{system['hostname']}`), `{system['uname']['system']} {system['uname']['release']} {system['uname']['machine']}`, {system['nproc']} vCPUs, {summary['environment']['cpu_model']}")
lines.append(f"- Load average before/after: {system['loadavg']} / {raw['system_after']['loadavg']}")
lines.append(f"- Patched BIND: `{system['dnssec_verify_path']}` version `{system['dnssec_verify_V']}`, SHA-256 `{system['dnssec_verify_sha256']}`")
lines.append(f"- Patched named-checkzone: `{system['named_checkzone_path']}` version `{system['named_checkzone_V']}`, SHA-256 `{system['named_checkzone_sha256']}`")
lines.append(f"- OpenSSL: {system['openssl_version']}")
lines.append('- Source record (from `docs/BIND-ALG19.md`, read-only): base `9e83bfb09a11aea51eb66212809548f5c0a7fb0d`, tested tree `2e83ffde`, submitted commit `50ded4e4`, branch `alg19-conformance`, MR `https://gitlab.com/isc-projects/bind9/-/merge_requests/1`; patch SHA-256 `c64bfa26...`; public package SHA-256 `98e187b2...`. The binary itself reports `9.21.30-dev`; the binary-to-commit link is inferred from that record.')
lines.append('- Stock local BIND `/usr/bin/dnssec-verify` 9.20.30 (R710): rejects alg18 and alg19 with `No self-signed KSK DNSKEY found` (rc=1); alg13 control verifies (rc=0). Raw: `raw/stock-local-bind.txt`.')
lines.append('')
lines.append('## Method')
lines.append('')
lines.append('- Command: `/opt/bind-9.21/bin/dnssec-verify -o bench.mtl.test. <zonefile>` on Love.')
lines.append('- Timing: `time.perf_counter_ns()` around `Popen` + `os.wait4()` on Love; ssh latency excluded; warm page cache with one untimed run per file.')
lines.append('- Repeats: 6 for 1/16/64/256 RRsets, 3 for 512; variant order rotated cyclically each repeat (alg18, alg19-full, alg19-dedup, alg13).')
lines.append('- Peak RSS: GNU time `/usr/bin/time -f %M`, 3 runs per variant/count. `os.wait4` maxrss was a constant ~22.5 MiB from the Python parent fork floor and is not used as true peak RSS.')
lines.append('- Zones: signed `bench.mtl.test.` zones with dual SHA-384/SHA-512 ZONEMD. alg18/alg19 1-256 were the pre-existing files; 512 variants and alg13 controls were generated with Mint under `bind/zones-extra/` with the same template/parameters/keys. All 21 copied files matched local SHA-256 hashes.')
lines.append('')
lines.append('## dnssec-verify wall time (seconds)')
lines.append('')
lines.append('| RRsets | Variant | n | median | min | max | mean | stdev | peak RSS median KiB (GNU time) | zone bytes |')
lines.append('|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|')
for count in COUNTS:
    for variant in VARIANTS:
        e = results['dnssec_verify'].get(str(count), {}).get(variant)
        if not e:
            continue
        w = e['wall_seconds']
        rss = e['peak_rss_kib_gnu_time']['median']
        lines.append(f"| {count} | {variant} | {w['n']} | {w['median']:.4f} | {w['min']:.4f} | {w['max']:.4f} | {w['mean']:.4f} | {w['stdev']:.4f} | {rss:.0f} | {e['zone']['signed_zone_bytes']} |")
lines.append('')
lines.append('## named-checkzone wall time (seconds)')
lines.append('')
lines.append('| RRsets | Variant | n | median | min | max |')
lines.append('|---:|---|---:|---:|---:|---:|')
for count in COUNTS:
    for variant in VARIANTS:
        e = results['named_checkzone'].get(str(count), {}).get(variant)
        if not e:
            continue
        w = e['wall_seconds']
        lines.append(f"| {count} | {variant} | {w['n']} | {w['median']:.4f} | {w['min']:.4f} | {w['max']:.4f} |")
lines.append('')
lines.append('## Ratios and verify-minus-load deltas (medians)')
lines.append('')
lines.append('| RRsets | full/alg18 | dedup/alg18 | dedup/full | verify-checkzone alg18 | verify-checkzone full | verify-checkzone dedup | verify-checkzone alg13 |')
lines.append('|---:|---:|---:|---:|---:|---:|---:|---:|')
for count in COUNTS:
    d = derived[str(count)]
    r = d['ratios']
    delta = d['verify_minus_checkzone_median_seconds']
    def fmt(x):
        return f'{x:.4f}' if x is not None else '-'
    lines.append(f"| {count} | {fmt(r['alg19_full_over_alg18'])} | {fmt(r['alg19_dedup_over_alg18'])} | {fmt(r['alg19_dedup_over_full'])} | {fmt(delta.get('alg18'))} | {fmt(delta.get('alg19-full'))} | {fmt(delta.get('alg19-dedup'))} | {fmt(delta.get('alg13'))} |")
lines.append('')
lines.append('Verify-minus-checkzone is an approximate decomposition: `named-checkzone` checks zone load/syntax without verifying signatures, so the delta reflects signature verification plus signed-zone handling in dnssec-verify. It is inferred from separate runs, not nested timing.')
lines.append('')
lines.append('## Toolkit reference (same 256-RRset template, recorded Python/Assay results)')
lines.append('')
lines.append('| Variant | Toolkit verify s | BIND dnssec-verify median s | Toolkit/BIND ratio |')
lines.append('|---|---:|---:|---:|')
for variant in ('alg18', 'alg19-full', 'alg19-dedup'):
    if variant in toolkit.get('256', {}):
        tv = toolkit['256'][variant]['verify_wall_seconds']
        bv = results['dnssec_verify']['256'][variant]['wall_seconds']['median']
        lines.append(f"| {variant} | {tv:.4f} | {bv:.4f} | {tv/bv:.1f}x |")
lines.append('')
lines.append('Toolkit numbers: `evidence/alg18-19-mtl-measurements-20261220/results.json` (Python/OpenSSL toolkit, Assay complete profile, includes Python/OpenSSL process startup). Not a controlled same-host comparison.')
lines.append('')
lines.append('## Baselines and controls')
lines.append('')
lines.append('- Algorithm 13 control: same template, counts 1-512, medians 0.0556 s (1), 0.0531 s (16), 0.0623 s (64), 0.0934 s (256), 0.1464 s (512); all rc=0, `ECDSAP256SHA256` fully signed.')
lines.append('- Unsigned `bench-1.zone`: `dnssec-verify -o bench.mtl.test.` rc=1, stderr `Zone contains no DNSSEC keys`; `named-checkzone` rc=0.')
lines.append('- named-checkzone accepted all signed zones including dedup (rc=0, `loaded serial 2026122001 (DNSSEC signed)`), with no algorithm/crypto work.')
lines.append('')
lines.append('## Output summary and limits')
lines.append('')
lines.append('- Every patched dnssec-verify run (108 timed + 20 warm-ups) printed `Zone fully signed` with algorithm `MLDSA44` (alg18), `MTLMLDSA44` (alg19 full and dedup), or `ECDSAP256SHA256` (alg13); no warnings or errors.')
lines.append('- dnssec-verify is offline presentation-zone verification, not live query-path validation, transfer processing, or recursive validation.')
lines.append('- Absolute times include process startup and zone parsing; small counts consist largely of startup/parse noise and shared-host load.')
lines.append('- Peak RSS values are whole-process high-water marks from GNU time, range 13012-16644 KiB across the tested runs.')
lines.append('- Raw artifacts: `raw/bind-bench-raw.json`, `raw/bind-bench-runs.csv`, `raw/gnu-time-rss.txt`, `raw/gnu-time-samples.txt`, `raw/system-info.txt`, `raw/stock-local-bind.txt`, `raw/zone-stats.json`, plus SHA-256 lists and generation logs.')
lines.append('')
lines.append('## Reproduce')
lines.append('')
lines.append('1. `bash scripts/generate-extra-zones.sh` (creates 512 variants and alg13 controls under `zones-extra/`).')
lines.append('2. Copy signed zones to the remote scratch directory on Love (`~/agents/scratch/bind-verify-dedup-20261220/zones/`) and `run_bind_bench.py`.')
lines.append('3. On Love: `python3 run_bind_bench.py --zones zones --scratch bench-tmp --counts 1,16,64,256,512 --repeats-default 6 --repeats-512 3 --checkzone-repeats 3 --out bind-bench.json`.')
lines.append('4. `python3 scripts/analyze_bind_bench.py` (reads `raw/` and writes `summary.json`/`summary.md`).')
lines.append('')
open(os.path.join(OUT, 'summary.md'), 'w').write('\n'.join(lines) + '\n')
print('wrote summary.json, summary.md, raw/bind-bench-runs.csv')
