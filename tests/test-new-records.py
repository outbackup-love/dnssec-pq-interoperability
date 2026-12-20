#!/usr/bin/env python3
"""New-standard and operational record checks.

Covers LOC, APL, IPSECKEY, HIP, DHCID, CSYNC, DSYNC, DELEG/DELEGPARAM,
RESINFO, AMTRELAY, EUI48/EUI64 and RFC 9824 compact denial with NXNAME.
Signs a zone with Mint, verifies it with Assay, compares wire bytes with
hand-built expectations and rejects malformed presentations.
"""
import argparse
import base64
import importlib.machinery
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if os.path.join(REPO, 'tools') not in sys.path:
    sys.path.insert(0, os.path.join(REPO, 'tools'))
import test_ec_keys
_spec = importlib.util.spec_from_loader('zone_codecs', importlib.machinery.SourceFileLoader('zone_codecs', os.path.join(REPO, 'Zone-Codecs')))
zone_codecs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zone_codecs)

SIGNER = os.path.join(REPO, 'Mint')
VERIFY = os.path.join(REPO, 'Assay')


def dn(name):
    return zone_codecs.wire_name(name)


def char(s):
    b = s.encode('utf-8')
    return bytes([len(b)]) + b


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def expected_wires():
    dhcid = bytes.fromhex('000101') + bytes(range(32))
    hip_key = bytes(range(1, 65))
    hip_hit = bytes.fromhex('200100107b1a74df365639cc39f1d578')
    return {
        'LOC': bytes.fromhex('0033161389172dd070be15f000988d20'),
        'APL': (struct.pack('>HBB', 1, 21, 3) + bytes.fromhex('c0a820') +
                struct.pack('>HBB', 1, 28, 0x83) + bytes.fromhex('c0a826') +
                struct.pack('>HBB', 2, 32, 4) + bytes.fromhex('20010db8')),
        'IPSECKEY': (bytes([10, 3, 2]) + dn('gateway.example.') +
                     base64.b64decode('AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==')),
        'IPSECKEY0': bytes([20, 0, 0]),
        'HIP': (struct.pack('>BBH', 16, 3, len(hip_key)) + hip_hit + hip_key +
                dn('rvs1.example.') + dn('rvs2.example.')),
        'DHCID': dhcid,
        'CSYNC': bytes.fromhex('000000420003000460000008'),
        'DSYNC1': struct.pack('>HBH', 59, 1, 5359) + dn('cds-scanner.example.net.'),
        'DSYNC2': struct.pack('>HBH', 62, 1, 5360) + dn('csync-scanner.example.net.'),
        'DELEG1': bytes.fromhex('00000002000100010008c0000201c0000202'),
        'DELEG2': (struct.pack('>HH', 2, 32) +
                   bytes.fromhex('20010db800000000000000000000000120010db8000000000000000000530001')),
        'DELEG3': (struct.pack('>HH', 3, 34) +
                   bytes.fromhex('036e7332076578616d706c65036e657400036e7333076578616d706c65036f726700')),
        'DELEGPARAM1': (struct.pack('>HH', 4, 19) +
                        bytes.fromhex('05706172616d076578616d706c65036e657400')),
        'DELEGPARAM2': (struct.pack('>HH', 1, 4) + bytes.fromhex('cb007101') +
                        struct.pack('>HH', 2, 16) + bytes.fromhex('3fff0000000000000000000000000002')),
        'RESINFO': (char('qnamemin') + char('exterr=15-17') +
                    char('infourl=https://resolver.example.com/guide')),
        'AMTRELAY1': bytes.fromhex('0a01cb00710f'),
        'AMTRELAY2': bytes.fromhex('0a0220010db8000000000000000000000015'),
        'AMTRELAY3': (bytes.fromhex('8083') +
                      dn('amtrelays.example.com.')),
        'EUI48': bytes.fromhex('00005e00532a'),
        'EUI64': bytes.fromhex('00005eef1000002a'),
        'OPAQUE0': b'',
        'OPAQUE1': bytes.fromhex('deadbeef'),
        'OPAQUEKNOWN': bytes.fromhex('03616263'),
        'OPAQUEA': bytes.fromhex('c0000201'),
    }, dhcid, hip_key


def build_zone(dhcid, hip_key):
    dhcid_b64 = base64.b64encode(dhcid).decode()
    hip_b64 = base64.b64encode(hip_key).decode()
    return f'''$ORIGIN new.test.
$TTL 300
@ IN SOA ns1.new.test. hostmaster.new.test. 2026121601 300 60 86400 300
@ IN NS ns1.new.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
loc IN LOC 42 21 54 N 71 06 18 W -24m 30m
apl IN APL 1:192.168.32.0/21 !1:192.168.38.0/28 2:2001:db8::/32
ipsec IN IPSECKEY 10 3 2 gateway.example. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
ipsec0 IN IPSECKEY 20 0 0 .
hip IN HIP 3 200100107B1A74DF365639CC39F1D578 {hip_b64} rvs1.example. rvs2.example.
dhcid IN DHCID {dhcid_b64}
csync IN CSYNC 66 3 A NS AAAA
dsync1 IN DSYNC CDS NOTIFY 5359 cds-scanner.example.net.
dsync2 IN DSYNC CSYNC 1 5360 csync-scanner.example.net.
deleg1 IN DELEG mandatory=server-ipv4 server-ipv4=192.0.2.1,192.0.2.2
deleg2 IN DELEG server-ipv6=2001:db8::1,2001:db8::53:1
deleg3 IN DELEG server-name=ns2.example.net.,ns3.example.org.
delegparam1 IN DELEGPARAM include-delegparam=param.example.net.
delegparam2 IN DELEGPARAM server-ipv4=203.0.113.1 server-ipv6=3fff::2
resolver IN RESINFO qnamemin exterr=15-17 infourl=https://resolver.example.com/guide
relay1 IN AMTRELAY 10 0 1 203.0.113.15
relay2 IN AMTRELAY 10 0 2 2001:db8::15
relay3 IN AMTRELAY 128 1 3 amtrelays.example.com.
eui48 IN EUI48 00-00-5e-00-53-2a
eui64 IN EUI64 00-00-5e-ef-10-00-00-2a
opaque0 IN TYPE65280 \\# 0
opaque1 IN TYPE65281 \\# 4 DE AD BE EF
opaqueknown IN TYPE16 \\# 4 03616263
opaqueknown-a IN TYPE1 \\# 4 C0000201
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='new-records-', dir=args.work_dir) as td:
        # Three separate type predicates: syntactic type, ordinary zone RR,
        # and type-bitmap member.  Query/pseudo/reserved codes are syntactic
        # type names but are neither zone RRs nor bitmap members.
        predicate_cases = [
            ('TYPE1', True, True, True),
            ('TYPE41', True, False, False),
            ('TYPE249', True, False, False),
            ('TYPE250', True, False, False),
            ('TYPE251', True, False, False),
            ('TYPE252', True, False, False),
            ('TYPE255', True, False, False),
            ('TYPE65535', True, False, False),
            ('TYPE65280', True, True, True),
            ('TYPE128', True, False, True),
            ('TYPE0', False, False, False),
        ]
        for token, is_type, is_zone, is_bitmap in predicate_cases:
            got = (zone_codecs.is_type_name(token), zone_codecs.is_zone_rr_type(token),
                   zone_codecs.is_bitmap_type(token))
            if got != (is_type, is_zone, is_bitmap):
                raise AssertionError(f'predicate result for {token}: {got}')
            checks += 1
        try:
            zone_codecs.rdata_wire('A', ['\\#', '1', 'FF'])
            raise AssertionError('malformed generic A wire accepted')
        except zone_codecs.RdataError:
            checks += 1
        if zone_codecs.rdata_wire('A', ['\\#', '1', 'FF'], validate=False) != b'\xff':
            raise AssertionError('explicit mutation-testing mode failed')
        checks += 1
        if zone_codecs.rdata_wire('A', ['\\#', '4', 'C0000201']) != bytes([192, 0, 2, 1]):
            raise AssertionError('valid generic A wire rejected')
        checks += 1
        exp, dhcid, hip_key = expected_wires()
        zone = build_zone(dhcid, hip_key)
        zone_path = os.path.join(td, 'new.test.zone')
        open(zone_path, 'w').write(zone)
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        open(ksk, 'w').write(test_ec_keys.ED25519_KSK_PEM)
        open(zsk, 'w').write(test_ec_keys.ED25519_ZSK_PEM)
        signed = os.path.join(td, 'new.test.signed')
        ds = os.path.join(td, 'new.test.ds')
        p = run([sys.executable, SIGNER, zone_path, '--algorithm', '15',
                 '--ksk', ksk, '--zsk', zsk, '--zonemd', 'sha384',
                 '--inception', '20261215000000',
                 '--expiration', '20270114000000', '--out', signed, '--ds-out', ds,
                 '--work-dir', os.path.join(td, 'sign'), '--quiet'])
        if p.returncode != 0:
            raise AssertionError(f'Mint failed on new-record zone\n{p.stdout}\n{p.stderr}')
        checks += 1

        env = {**os.environ, 'ASSAY_WORK': os.path.join(td, 'assay')}
        p = run([sys.executable, VERIFY, signed, '--at-time', '20261220000000',
                 '--require-algorithms', '15', '--json'], env=env)
        if p.returncode != 0:
            raise AssertionError(f'Assay failed on new-record zone\n{p.stdout}\n{p.stderr}')
        checks += 1
        p = run([sys.executable, os.path.join(REPO, 'ZonedUp'), '--require-all', signed])
        if p.returncode != 0 or 'valid=1' not in p.stdout:
            raise AssertionError(f'ZonedUp failed with opaque records\n{p.stdout}\n{p.stderr}')
        checks += 1

        # Compare selected signed-zone lines against exact wire bytes.
        owner_type_to_expected = {
            ('loc.new.test.', 'LOC'): exp['LOC'],
            ('apl.new.test.', 'APL'): exp['APL'],
            ('ipsec.new.test.', 'IPSECKEY'): exp['IPSECKEY'],
            ('ipsec0.new.test.', 'IPSECKEY'): exp['IPSECKEY0'],
            ('hip.new.test.', 'HIP'): exp['HIP'],
            ('dhcid.new.test.', 'DHCID'): exp['DHCID'],
            ('csync.new.test.', 'CSYNC'): exp['CSYNC'],
            ('dsync1.new.test.', 'DSYNC'): exp['DSYNC1'],
            ('dsync2.new.test.', 'DSYNC'): exp['DSYNC2'],
            ('deleg1.new.test.', 'DELEG'): exp['DELEG1'],
            ('deleg2.new.test.', 'DELEG'): exp['DELEG2'],
            ('deleg3.new.test.', 'DELEG'): exp['DELEG3'],
            ('delegparam1.new.test.', 'DELEGPARAM'): exp['DELEGPARAM1'],
            ('delegparam2.new.test.', 'DELEGPARAM'): exp['DELEGPARAM2'],
            ('resolver.new.test.', 'RESINFO'): exp['RESINFO'],
            ('relay1.new.test.', 'AMTRELAY'): exp['AMTRELAY1'],
            ('relay2.new.test.', 'AMTRELAY'): exp['AMTRELAY2'],
            ('relay3.new.test.', 'AMTRELAY'): exp['AMTRELAY3'],
            ('eui48.new.test.', 'EUI48'): exp['EUI48'],
            ('eui64.new.test.', 'EUI64'): exp['EUI64'],
            ('opaque0.new.test.', 'TYPE65280'): exp['OPAQUE0'],
            ('opaque1.new.test.', 'TYPE65281'): exp['OPAQUE1'],
            ('opaqueknown.new.test.', 'TXT'): exp['OPAQUEKNOWN'],
            ('opaqueknown-a.new.test.', 'A'): exp['OPAQUEA'],
        }
        seen = set()
        for line in open(signed):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5:
                key = (parts[0], parts[3])
                if key in owner_type_to_expected:
                    tokens = parts[4].split()
                    got = zone_codecs.rdata_wire(parts[3], tokens)
                    if got != owner_type_to_expected[key]:
                        raise AssertionError(f'{key} wire mismatch: {got.hex()} != {owner_type_to_expected[key].hex()}')
                    seen.add(key)
        if seen != set(owner_type_to_expected):
            raise AssertionError(f'missing expected signed records: {sorted(set(owner_type_to_expected) - seen)}')
        checks += len(seen)
        # Every generated wire representation must also pass the known-type
        # generic wire validator used for RFC 3597 input.
        for (owner, rtype), wire in owner_type_to_expected.items():
            try:
                zone_codecs.validate_rdata_wire(rtype, wire)
            except Exception as exc:
                raise AssertionError(f'{rtype} generated wire rejected by validator: {exc}')
        checks += 1

        # Malformed presentations must be rejected at Mint parse/validation time.
        bad_records = [
            'bad IN LOC 91 N 0 E 0m',
            'bad IN APL 1:192.0.2.0/33',
            'bad IN APL 3:192.0.2.0/24',
            'bad IN IPSECKEY 10 0 0 gateway.example.',
            'bad IN IPSECKEY 10 1 2 not-an-ip',
            'bad IN DHCID AAAA',
            'bad IN CSYNC 1 4 A',
            'bad IN DSYNC DNSKEY NOTIFY 5359 host.example.',
            'bad IN DSYNC CDS NOTIFY 70000 host.example.',
            'bad IN DELEG server-ipv4=192.0.2.1,server-name=ns.example.',
            'bad IN DELEG mandatory=server-ipv4 server-ipv6=2001:db8::1',
            'bad IN DELEG server-ipv4=192.0.2.1 server-ipv4=192.0.2.2',
            'bad IN DELEGPARAM server-name=bad..example.',
            'bad IN RESINFO =bad',
            'bad IN AMTRELAY 10 2 1 203.0.113.1',
            'bad IN AMTRELAY 10 0 4 203.0.113.1',
            'bad IN EUI48 00-00-5e-00-53',
            'bad IN EUI64 00:00:5e:ef:10:00:00:2a',
            'bad IN HIP 3 2001 rvs.example.',
            'bad IN NXNAME 1',
            'bad IN TYPE65280 \\# 2 00',
            'bad IN TYPE65280 \\# 1 0',
            'bad IN TYPE65280 00',
            'bad IN TYPE0 \\# 0',
            'bad IN TYPE41 \\# 0',
            'bad IN TYPE249 \\# 0',
            'bad IN TYPE250 \\# 0',
            'bad IN TYPE251 \\# 0',
            'bad IN TYPE252 \\# 0',
            'bad IN TYPE255 \\# 0',
            'bad IN TYPE65535 \\# 0',
            'bad IN OPT \\# 0',
            'bad IN TYPE1 \\# 1 FF',
            'bad IN TYPE16 \\# 2 0361',
            'bad IN TYPE6 \\# 2 0000',
            'bad IN TYPE43 \\# 2 0000',
            'bad IN TYPE50 \\# 2 0000',
        ]
        for idx, rec in enumerate(bad_records):
            bad_zone = os.path.join(td, f'bad{idx}.zone')
            open(bad_zone, 'w').write(
                '$ORIGIN bad.test.\n$TTL 300\n'
                '@ IN SOA ns1.bad.test. hostmaster.bad.test. 1 300 60 86400 300\n'
                '@ IN NS ns1.bad.test.\n' + rec + '\n')
            p = run([sys.executable, SIGNER, bad_zone, '--algorithm', '15',
                     '--ksk', ksk, '--zsk', zsk, '--out', os.path.join(td, f'bad{idx}.signed'),
                     '--work-dir', os.path.join(td, 'bad-sign'), '--quiet'])
            if p.returncode == 0:
                raise AssertionError(f'malformed record accepted: {rec}')
            checks += 1

        # RFC 9824 compact-denial fixtures: NSEC and NSEC3 pass and tamper fails.
        compact_base = os.path.join(td, 'compact.zone')
        open(compact_base, 'w').write('''$ORIGIN compact.test.
$TTL 300
@ IN SOA ns1.compact.test. hostmaster.compact.test. 2026121601 300 60 86400 300
@ IN NS ns1.compact.test.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
''')
        for mode, extra in (('nsec', []), ('nsec3', ['--nsec3'])):
            cpath = os.path.join(td, f'compact-{mode}.signed')
            p = run([sys.executable, SIGNER, compact_base, '--algorithm', '15',
                     '--ksk', ksk, '--zsk', zsk, '--inception', '20261215000000',
                     '--expiration', '20270114000000', '--compact-denial',
                     'nothere.compact.test.', *extra, '--out', cpath,
                     '--work-dir', os.path.join(td, 'sign-' + mode), '--quiet'])
            if p.returncode != 0:
                raise AssertionError(f'compact {mode} signing failed\n{p.stdout}\n{p.stderr}')
            env_c = {**os.environ, 'ASSAY_WORK': os.path.join(td, 'assay-' + mode)}
            p = run([sys.executable, VERIFY, cpath, '--at-time', '20261220000000',
                     '--require-algorithms', '15', '--compact-denial',
                     'nothere.compact.test.', '--json'], env=env_c)
            if p.returncode != 0 or 'DENIAL PASS' not in p.stdout:
                raise AssertionError(f'compact {mode} verification failed\n{p.stdout}\n{p.stderr}')
            checks += 1
            # Replacing NXNAME in the bitmap breaks the compact-denial rule.
            bad_path = os.path.join(td, f'compact-{mode}-bad.signed')
            lines = []
            for line in open(cpath):
                if 'NSEC' in line and 'NXNAME' in line:
                    line = line.replace('NXNAME', 'A')
                lines.append(line)
            open(bad_path, 'w').writelines(lines)
            p = run([sys.executable, VERIFY, bad_path, '--at-time', '20261220000000',
                     '--require-algorithms', '15', '--compact-denial',
                     'nothere.compact.test.'], env={**os.environ, 'ASSAY_WORK': os.path.join(td, 'assay-' + mode + '-bad')})
            if p.returncode == 0 or 'DENIAL FAIL' not in p.stdout:
                raise AssertionError(f'compact {mode} tamper was accepted\n{p.stdout}')
            checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
