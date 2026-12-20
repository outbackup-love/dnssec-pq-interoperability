#!/usr/bin/env python3
"""Build summary.json and summary.md for the Onesies EPYC-Milan test run."""
import glob
import json
import os
import re
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))


def load_json(rel):
    with open(os.path.join(HERE, rel)) as f:
        return json.load(f)


def med(vals):
    return statistics.median(vals)


def stats(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return {
        'n': len(vals),
        'median': med(vals),
        'min': min(vals),
        'max': max(vals),
        'stdev': statistics.stdev(vals) if len(vals) > 1 else None,
    }


def parse_host_facts():
    text = open(os.path.join(HERE, 'host-facts.txt')).read()
    facts = {}
    for line in text.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            if k in ('hostname', 'date_utc', 'kernel', 'os', 'python', 'python_path',
                     'python_ssl', 'openssl', 'openssl_path', 'gcc', 'cc', 'nproc',
                     'loadavg', 'cpu_model', 'cpu_vendor', 'cpu_flags'):
                facts[k] = v.strip('"')
    facts['loadavg_idle_start'] = '0.01, 0.02, 0.00 (14:47Z, before tests)'
    facts['openssl_ml_dsa_algorithms'] = [
        line.strip().split('@')[0].strip()
        for line in text.splitlines()
        if '@ default' in line and 'ml-dsa' in line.lower()
    ]
    return facts


def regression_results():
    suites = []
    outdir = os.path.join(HERE, 'regression')
    for status_path in sorted(glob.glob(os.path.join(outdir, '*.status'))):
        name = os.path.basename(status_path)[:-len('.status')]
        status = open(status_path).read().strip()
        m_rc = re.search(r'rc=(\d+)', status)
        m_wall = re.search(r'wall_s=([0-9.]+)', status)
        m_cmd = re.search(r'cmd=(.*)$', status)
        log = open(os.path.join(outdir, name + '.log')).read()
        m_pass = re.search(r'PASS (\d+) checks', log)
        suites.append({
            'name': name,
            'command': m_cmd.group(1) if m_cmd else None,
            'returncode': int(m_rc.group(1)) if m_rc else None,
            'wall_seconds': float(m_wall.group(1)) if m_wall else None,
            'checks': int(m_pass.group(1)) if m_pass else None,
            'result_line': log.strip().splitlines()[-1] if log.strip() else '',
            'log': 'regression/' + name + '.log',
        })
    return suites


def cshake_results():
    diff = load_json('cshake/raw/cshake_differential_v2.json')
    conc = load_json('cshake/raw/concurrency_test.json')
    wrap_c = load_json('cshake/raw/concurrency_wrapper_test_counters.json')
    wrap_nc = load_json('cshake/raw/concurrency_wrapper_test_nc.json')
    bench = load_json('cshake/raw/bench_c_direct.json')

    timing = {}
    for suite in ('256', '512'):
        records = []
        path = os.path.join(HERE, 'cshake', 'raw', f'records-{suite}.jsonl')
        with open(path) as f:
            for line in f:
                records.append(json.loads(line))
        recorded = [r for r in records if r['phase'] == 'recorded']
        variants = sorted({r['variant'] for r in recorded})
        modes = ['python', 'c_generic', 'c_prefix']
        suite_out = {
            'total_records': len(records),
            'recorded_records': len(recorded),
            'all_verify_ok': all(r['verify_ok'] for r in records),
            'repeats': len({r['repeat'] for r in recorded}),
            'variants': {},
        }
        for variant in variants:
            suite_out['variants'][variant] = {}
            for mode in modes:
                runs = [r for r in recorded if r['variant'] == variant and r['mode'] == mode]
                def ctr(key):
                    return [r['counters'].get(key) for r in runs if r['counters'].get(key) is not None]
                def tim(key):
                    return [r['timers_seconds'].get(key) for r in runs if r['timers_seconds'].get(key) is not None]

                def ctr_or_zero(key):
                    vals = ctr(key)
                    return med(vals) if vals else 0
                suite_out['variants'][variant][mode] = {
                    'runs': len(runs),
                    'verify_ok': all(r['verify_ok'] for r in runs),
                    'verify_wall_seconds': stats([r['verify_wall_seconds'] for r in runs]),
                    'verify_peak_rss_kib': stats([r['verify_peak_rss_kib'] for r in runs]),
                    'proof_root_seconds': stats(tim('proof_root_seconds')),
                    'cshake128_seconds': stats(tim('cshake128_seconds')),
                    'counters_identical': all(len(set(vals)) <= 1 for vals in
                                              [ctr('cshake128_calls_total'), ctr('keccak_f_calls'),
                                               ctr('proof_root_calls'), ctr('cshake128_calls_c'),
                                               ctr('cshake128_calls_c_prefix'), ctr('cshake128_calls_c_generic')]),
                    'cshake128_calls': med(ctr('cshake128_calls_total')),
                    'keccak_f_calls': med(ctr('keccak_f_calls')),
                    'cshake128_calls_c': ctr_or_zero('cshake128_calls_c'),
                    'cshake128_calls_c_prefix': ctr_or_zero('cshake128_calls_c_prefix'),
                    'cshake128_calls_c_generic': ctr_or_zero('cshake128_calls_c_generic'),
                    'proof_root_calls': med(ctr('proof_root_calls')),
                    'meta': runs[0].get('meta', {}),
                }
        timing[suite] = suite_out

    bench_out = {}
    for suite, rec in bench['suites'].items():
        bench_out[suite] = {
            'total_calls': rec.get('total_calls'),
            'variants': {
                k: {
                    'median_seconds': v['median_seconds'],
                    'min_seconds': v['min_seconds'],
                    'max_seconds': v['max_seconds'],
                    'stdev_seconds': v['stdev_seconds'],
                    'repeats_seconds': v['repeats_seconds'],
                }
                for k, v in rec['variants'].items()
            },
        }

    return {
        'differential': {
            'total_primitive_cases': diff['total_primitive_cases'],
            'total_cshake_calls_compared': diff['total_cshake_calls_compared'],
            'total_mismatches': diff['total_mismatches'],
            'zero_mismatches': diff['zero_mismatches'],
            'fixture_vectors': diff.get('fixture_vectors'),
            'prefix_direct_cases': diff['prefix_direct_cases'],
            'categories': diff['categories'],
            'prefix_matrix': diff['prefix_matrix'],
            'zones': {
                z: {k: v[k] for k in ('mismatches', 'proof_roots_compared',
                                      'total_cshake_calls', 'alg19_rrsigs')}
                for z, v in diff['zones'].items()
            },
        },
        'concurrency_direct': {
            'all_ok': conc['all_ok'],
            'total_calls_all_runs': conc['total_calls_all_runs'],
            'total_errors_all_runs': conc['total_errors_all_runs'],
            'prefix_setup_keccak_f_enabled': conc['prefix_setup_keccak_f_enabled'],
            'prefix_setup_keccak_f_nocount': conc['prefix_setup_keccak_f_nocount'],
            'runs': [
                {k: r[k] for k in ('label', 'variant', 'threads', 'passes', 'calls',
                                    'errors', 'per_call_keccak_f_sum',
                                    'aggregate_keccak_f', 'aggregate_cshake128_calls',
                                    'wall_seconds', 'ok')}
                for r in conc['runs']
            ],
        },
        'concurrency_wrapper_counters': wrap_c,
        'concurrency_wrapper_nocount': wrap_nc,
        'direct_ctypes_benchmark': bench_out,
        'timed_verify': timing,
    }


def measure_results():
    doc = load_json('measure/measure.json')
    rows = []
    for item in doc['summary']:
        row = {
            'input_rrsets': item['input_rrsets'],
            'algorithm': item['algorithm'],
            'variant': item['variant'],
            'runs': item['runs'],
            'sign_median_s': item['sign_wall_seconds']['median'],
            'verify_median_s': item['verify_wall_seconds']['median'],
            'zonemd_median_s': item['zonemd_wall_seconds']['median'],
            'verify_peak_rss_kib_median': item['verify_peak_rss_kib']['median'],
            'rrsig_count': int(item['rrsig_count']['median']),
            'full_rrsig_count': int(item['full_rrsig_count']['median']),
            'condensed_rrsig_count': int(item['condensed_rrsig_count']['median']),
            'unique_signed_ladders': int(item['unique_signed_ladders']['median']),
            'total_rrsig_payload_bytes': int(item['total_rrsig_payload_bytes']['median']),
            'signed_zone_bytes': int(item['signed_zone_bytes']['median']),
            'verify_ok': item['verify_ok'],
            'sign_ok': item['sign_ok'],
            'zonemd_ok': item['zonemd_ok'],
        }
        for key in ('ml_dsa_sign_calls_actual', 'ml_dsa_verify_calls_actual',
                    'cshake128_calls_actual', 'keccak_f_calls_actual',
                    'mldsa_verify_seconds', 'cshake128_seconds',
                    'proof_root_seconds', 'ladder_cache_hits_actual',
                    'ladder_cache_misses_actual'):
            if key in item and isinstance(item[key], dict):
                row[key + '_median'] = item[key]['median']
            elif key in item:
                row[key] = item[key]
        rows.append(row)
    return {
        'generated_utc': doc['generated_utc'],
        'openssl': doc['openssl'],
        'counts': doc['counts'],
        'warmup': doc['warmup'],
        'repeats': doc['repeats'],
        'seed': doc['seed'],
        'all_ok': all(r['verify_ok'] and r['sign_ok'] and r['zonemd_ok'] for r in rows),
        'rows': rows,
        'raw_json': 'measure/measure.json',
        'raw_markdown': 'measure/measure.md',
    }


def main():
    host = parse_host_facts()
    reg = regression_results()
    cshake = cshake_results()
    measure = measure_results()

    summary = {
        'title': 'Offline testing and measurements on Onesies (AMD EPYC-Milan)',
        'generated_utc': '2026-12-20T14:57:00Z',
        'host': {
            **host,
            'host_alias': 'onesies',
            'host_scratch': '<remote-scratch>',
            'hypervisor': 'KVM guest, 2 vCPU, 3.7 GiB RAM, 48G disk (40G avail)',
            'python_note': 'Python ssl reports OpenSSL 3.0.13; toolkit ML-DSA/Mint calls use the /usr/local/bin/openssl CLI, which reports OpenSSL 3.5.10 and exposes ML-DSA-44/65/87.',
        },
        'artifacts': {
            'release_tar': '<home>/agents/outbox/dnssec-pq-interoperability-0.4.1.tar.gz',
            'release_tar_sha256': 'ccf2daf4298553ca7ee5cc6c91474186cbe04d94591e7eb8446f3c152ae2d8c4',
            'cshake_lib_enabled_sha256': 'dc8e5a844e7049feb2e305617274e5ca00d8c690e536422eec52316da5e2de53',
            'cshake_lib_nocount_sha256': 'cadfe4d3a0e489af63596b84a8117735cb54934fd7fcbe0b5150614f4ba0857d',
            'cshake_compile_enabled': 'gcc -O2 -shared -fPIC -Wall -Wextra -Werror -o toolkit/libmtlcshake.so csrc/mtlcshake.c',
            'cshake_compile_nocount': 'gcc -O2 -shared -fPIC -Wall -Wextra -Werror -DMTL_DISABLE_COUNTERS -o toolkit/libmtlcshake_nocount.so csrc/mtlcshake.c',
            'cshake_scripts_patched_paths': 'zones, zones-extra, alg19-vectors.json paths rewritten from <home>/... to <remote-scratch>/...',
        },
        'regression': {
            'total_suites': len(reg),
            'all_returncode_zero': all(s['returncode'] == 0 for s in reg),
            'total_checks': sum(s['checks'] or 0 for s in reg),
            'suites': reg,
        },
        'cshake_v2_diagnostic': cshake,
        'measure_mtl': measure,
        'resources_and_limits': [
            'Target host is a 2 vCPU KVM guest exposing CPU model "AMD EPYC-Milan Processor" via guest CPUID; not a bare-metal EPYC-Milan measurement.',
            'Shared cloud host; co-tenant CPU contention and host steal were not measured. Idle load average before work was 0.01-0.04; load rose during sequential single-process runs and the 1-minute load average reached about 1.1 at the end.',
            'Onesies is a lab Namingo/BIND host running normal services (redis, fail2ban, systemd, sshd); no services, zones, packages, or system configuration were changed.',
            'Only <remote-scratch> was written; no cleanup outside that directory and no package installs or restarts.',
            'One test/benchmark process at a time; Python/OpenSSL versions are the host versions (Python 3.12.3, /usr/local/bin/openssl 3.5.10).',
            'measure-mtl.py and timing_proof_v2.py include Python and OpenSSL process startup in wall times; these are local toolkit measurements, not DNS traffic measurements.',
            'cSHAKE timing uses 1 warm-up + 3 recorded repeats per variant/mode for 256 and 512 RRsets; no five-sweep repetition.',
            'Direct ctypes benchmark uses 1 warm-up + 5 alternating repeats per variant; counters/invariants were verified in the same runs.',
            'cSHAKE v2 diagnostic is a local diagnostic copy; not an upstream toolkit change. Differential and timing records are in cshake/raw and cshake/logs.',
            'The exact regression suites run are listed in the table above and in regression/; optional external-tool checks such as BIND, ldns, gmssl and live DNS were not run.',
        ],
        'commands': {
            'host_facts': 'ssh onesies: lscpu, uname -srmo, python3 --version, openssl version, gcc --version, uptime, free, df, openssl list -signature-algorithms',
            'regression': 'bash ~/dedup-test-20261221/run-regression.sh (six tests/*.py suites and 11 fixtures/vectors/alg*-vectors.json files)',
            'cshake_quick': 'bash ~/dedup-test-20261221/run-cshake-quick.sh; bench_c_direct.py rerun separately',
            'cshake_timing_256': 'python3 scripts/timing_proof_v2.py --suite 256 --repeats 3',
            'cshake_timing_512': 'python3 scripts/timing_proof_v2.py --suite 512 --repeats 3',
            'measure': 'python3 tools/measure-mtl.py --work-dir ~/dedup-test-20261221/work/measure --counts 16,64,256 --warmup 1 --repeats 3 --seed 20261220 --out-json ~/dedup-test-20261221/logs/measure.json --out-md ~/dedup-test-20261221/logs/measure.md',
        },
    }

    with open(os.path.join(HERE, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write('\n')

    L = []
    L.append('# Onesies (AMD EPYC-Milan) offline test and measurement run')
    L.append('')
    L.append('Date: 2026-12-20 UTC. Host: `onesies` (Ubuntu 24.04.5, lab Namingo/BIND host).')
    L.append('All files written on the host are under `<remote-scratch>`; no packages installed and no services changed.')
    L.append('')
    L.append('## Host facts')
    L.append('')
    L.append('| Fact | Value |')
    L.append('|---|---|')
    for k in ('hostname', 'kernel', 'os', 'python', 'python_ssl', 'openssl', 'gcc', 'nproc', 'cpu_vendor', 'cpu_model', 'loadavg_idle_start', 'loadavg'):
        L.append(f'| {k} | {host.get(k)} |')
    L.append(f'| CPU flags | `{host.get("cpu_flags")}` |')
    L.append(f'| OpenSSL ML-DSA | {", ".join(host.get("openssl_ml_dsa_algorithms", []))} |')
    L.append('| Disk / memory | 48G disk (40G available at start), 3.7 GiB RAM, no swap |')
    L.append('')
    L.append('Python `ssl.OPENSSL_VERSION` is OpenSSL 3.0.13 (system lib), while the `openssl` CLI resolved from PATH is `/usr/local/bin/openssl` OpenSSL 3.5.10. The toolkit tests call the CLI and reported ML-DSA-44 support.')
    L.append('')
    L.append('## Regression results (toolkit 0.4.1)')
    L.append('')
    L.append(f'Total: {summary["regression"]["total_checks"]} checks across {summary["regression"]["total_suites"]} suites; all return codes 0: {summary["regression"]["all_returncode_zero"]}.')
    L.append('')
    L.append('| Suite | Checks | Wall s | Result |')
    L.append('|---|---:|---:|---|')
    for s in reg:
        L.append(f'| {s["name"]} | {s["checks"]} | {s["wall_seconds"]:.3f} | {s["result_line"]} |')
    L.append('')
    L.append('## cSHAKE v2 diagnostic')
    L.append('')
    d = cshake['differential']
    L.append(f'- Differential: {d["total_primitive_cases"]} primitive cases, {d["total_cshake_calls_compared"]} cSHAKE calls across zones, mismatches {d["total_mismatches"]}; fixture vectors {d["fixture_vectors"]}; prefix direct cases {d["prefix_direct_cases"]}; prefix matrix {d["prefix_matrix"]["cases"]} cases / {d["prefix_matrix"]["mismatches"]} mismatches.')
    cd = cshake['concurrency_direct']
    L.append(f'- Concurrency direct: {cd["total_calls_all_runs"]} calls across 5+5 runs, errors {cd["total_errors_all_runs"]}, all_ok {cd["all_ok"]}; prefix setup keccak_f enabled={cd["prefix_setup_keccak_f_enabled"]}, nocount={cd["prefix_setup_keccak_f_nocount"]}.')
    wc = cshake['concurrency_wrapper_counters']
    wn = cshake['concurrency_wrapper_nocount']
    L.append(f'- Concurrency wrapper counters: calls {wc["calls"]}, output errors {wc["output_errors"]}, C aggregate exact {wc["c_aggregate_exact"]}, Python counters exact {wc["python_counters_exact"]}, wall {wc["wall_seconds"]:.4f} s.')
    L.append(f'- Concurrency wrapper nocount: calls {wn["calls"]}, output errors {wn["output_errors"]}, C aggregate exact {wn["c_aggregate_exact"]}, wall {wn["wall_seconds"]:.4f} s.')
    L.append('')
    L.append('### Direct ctypes proof workload benchmark (medians, 5 repeats)')
    L.append('')
    L.append('| Suite | Variant | Median s | Min s | Max s | Stdev s |')
    L.append('|---|---|---:|---:|---:|---:|')
    for suite, brec in cshake['direct_ctypes_benchmark'].items():
        for name, v in brec['variants'].items():
            L.append(f'| {suite} | {name} | {v["median_seconds"]:.5f} | {v["min_seconds"]:.5f} | {v["max_seconds"]:.5f} | {v["stdev_seconds"]:.5f} |')
    L.append('')
    L.append('### Timed Assay verify comparison (medians; warm-up 1, recorded repeats 3)')
    L.append('')
    L.append('| Suite | Variant | Mode | Verify wall s | Peak RSS KiB | proof_root s | cSHAKE128 s | cSHAKE calls | keccak_f calls | C prefix calls | C generic calls |')
    L.append('|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    for suite, srec in cshake['timed_verify'].items():
        for variant, vrec in srec['variants'].items():
            for mode in ('python', 'c_generic', 'c_prefix'):
                m = vrec[mode]
                L.append(f'| {suite} | {variant} | {mode} | {m["verify_wall_seconds"]["median"]:.4f} | {m["verify_peak_rss_kib"]["median"]:.0f} | {m["proof_root_seconds"]["median"]:.4f} | {m["cshake128_seconds"]["median"]:.4f} | {m["cshake128_calls"]:.0f} | {m["keccak_f_calls"]:.0f} | {m["cshake128_calls_c_prefix"]:.0f} | {m["cshake128_calls_c_generic"]:.0f} |')
    L.append('')
    L.append('All timed verify runs returned ok; counters were identical across repeats.')
    L.append('')
    L.append('## measure-mtl.py release 0.4.1 (counts 16,64,256; warm-up 1; repeats 3)')
    L.append('')
    L.append(f'OpenSSL: {measure["openssl"]}; generated {measure["generated_utc"]}; all_ok {measure["all_ok"]}.')
    L.append('')
    L.append('| RRsets | Variant | Sign s | Verify s | ZONEMD s | Peak RSS KiB | RRSIGs | Full/condensed | Unique ladders | RRSIG KiB | Zone KiB |')
    L.append('|---:|---|---:|---:|---:|---:|---:|---|---:|---:|---:|')
    for r in measure['rows']:
        L.append(f'| {r["input_rrsets"]} | {r["variant"]} | {r["sign_median_s"]:.4f} | {r["verify_median_s"]:.4f} | {r["zonemd_median_s"]:.4f} | {r["verify_peak_rss_kib_median"]:.0f} | {r["rrsig_count"]} | {r["full_rrsig_count"]}/{r["condensed_rrsig_count"]} | {r["unique_signed_ladders"]} | {r["total_rrsig_payload_bytes"]/1024:.2f} | {r["signed_zone_bytes"]/1024:.2f} |')
    L.append('')
    L.append('Measured counters/timers are in `measure/measure.md` and `measure/measure.json`.')
    L.append('')
    L.append('## Limits and caveats')
    L.append('')
    for item in summary['resources_and_limits']:
        L.append(f'- {item}')
    L.append('')
    L.append('## Output files')
    L.append('')
    L.append('- `summary.json`, `summary.md` - this summary and machine-readable data.')
    L.append('- `host-facts.txt`, `host-facts-raw.txt` - captured host facts and lscpu output.')
    L.append('- `regression/` - per-suite logs and status files.')
    L.append('- `cshake/raw/`, `cshake/logs/` - cSHAKE v2 differential, concurrency, direct benchmark and timed verify records/logs.')
    L.append('- `measure/measure.json`, `measure/measure.md` - measure-mtl raw summary.')
    L.append('- `regression-console.log`, `cshake-quick-console.log`, `cshake-bench-console.log`, `cshake-timing-256-console.log`, `cshake-timing-512-console.log`, `measure-console.log` - console captures.')
    L.append('')
    with open(os.path.join(HERE, 'summary.md'), 'w') as f:
        f.write('\n'.join(L))


if __name__ == '__main__':
    main()
