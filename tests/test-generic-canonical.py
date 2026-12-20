#!/usr/bin/env python3
"""Generic RFC 3597 semantic handling, canonical folding and strict lengths.

Covers review findings: generic DNSKEY/NSEC/NSEC3/NSEC3PARAM/RRSIG in Assay,
canonical name folding for RFC 4034/6840 name-bearing RDATA types without
folding NSEC or newer types, SSHFP fingerprint lengths, TLSA/SMIMEA matching
lengths, and native/generic equivalence through Mint, Assay and ZonedUp.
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

_spec = importlib.util.spec_from_loader(
    'zone_codecs', importlib.machinery.SourceFileLoader('zone_codecs', os.path.join(REPO, 'Zone-Codecs')))
zone_codecs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zone_codecs)
ZC = zone_codecs


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def upper_name(name):
    return b''.join(bytes([len(x)]) + bytes(b - 32 if 97 <= b <= 122 else b for b in x)
                    for x in ZC.split_labels(name)) + b'\x00'


def generic(wire):
    return ['\\#', str(len(wire)), wire.hex().upper()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0

    # Canonical name folding: native and generic encodings converge for the
    # RFC 4034 section 6.2 / RFC 6840 section 5.1 types.
    fold_cases = [
        ('NS', ['Foo.COM.'], b''.join([upper_name('Foo.COM.')])),
        ('CNAME', ['Foo.COM.'], upper_name('Foo.COM.')),
        ('PTR', ['Foo.COM.'], upper_name('Foo.COM.')),
        ('DNAME', ['Foo.COM.'], upper_name('Foo.COM.')),
        ('MX', ['10', 'Mail.COM.'], struct.pack('>H', 10) + upper_name('Mail.COM.')),
        ('SRV', ['1', '2', '443', 'Srv.COM.'], struct.pack('>HHH', 1, 2, 443) + upper_name('Srv.COM.')),
        ('RP', ['Host.COM.', 'Txt.COM.'], upper_name('Host.COM.') + upper_name('Txt.COM.')),
        ('SOA', ['Ns1.COM.', 'Host.COM.', '1', '2', '3', '4', '5'],
         upper_name('Ns1.COM.') + upper_name('Host.COM.') + struct.pack('>IIIII', 1, 2, 3, 4, 5)),
        ('NAPTR', ['100', '10', 'U', 'E2U+sip', '!x!', 'Sip.COM.'],
         struct.pack('>HH', 100, 10) + ZC.single_char_string('U') +
         ZC.single_char_string('E2U+sip') + ZC.single_char_string('!x!') + upper_name('Sip.COM.')),
        ('RRSIG', ['A', '15', '2', '300', '20270114000000', '20261215000000', '12345',
                   'Signer.COM.', 'AQ=='],
         None),
    ]
    for rtype, tokens, upper_wire in fold_cases:
        native = ZC.rdata_wire(rtype, tokens)
        if rtype == 'RRSIG':
            end = ZC._wire_name_end(native, 18)
            upper_wire = native[:18] + upper_name('Signer.COM.') + native[end:]
        gen = ZC.rdata_wire(rtype, generic(upper_wire))
        if native != gen:
            raise AssertionError(f'{rtype} canonical folding mismatch: {native.hex()} != {gen.hex()}')
        checks += 1
    # NSEC next name is not folded (RFC 6840 section 5.1).
    nsec_wire = upper_name('Next.COM.') + bytes.fromhex('000140')
    if ZC.rdata_wire('NSEC', generic(nsec_wire)) != nsec_wire:
        raise AssertionError('NSEC generic next name was folded')
    checks += 1
    # Newer types are not universally folded.
    svcb_wire = struct.pack('>H', 1) + upper_name('Target.COM.')
    if ZC.rdata_wire('SVCB', generic(svcb_wire)) != svcb_wire:
        raise AssertionError('SVCB generic target name was folded')
    checks += 1

    # Preserve-case name-bearing types: native and generic must keep the same
    # mixed-case label octets (RFC 3597 / RFC 6840 newer-type rule).
    preserve_cases = [
        ('SVCB', ['1', 'MiXeD.Example.'],
         struct.pack('>H', 1) + ZC.wire_name_preserve('MiXeD.Example.')),
        ('HTTPS', ['1', 'MiXeD.Example.'],
         struct.pack('>H', 1) + ZC.wire_name_preserve('MiXeD.Example.')),
        ('IPSECKEY', ['10', '3', '0', 'GaTeWaY.Example.'],
         bytes([10, 3, 0]) + ZC.wire_name_preserve('GaTeWaY.Example.')),
        ('HIP', ['3', '200100107B1A74DF365639CC39F1D578',
                 base64.b64encode(bytes(range(64))).decode('ascii'), 'RvS.Example.'],
         struct.pack('>BBH', 16, 3, 64) + bytes.fromhex('200100107B1A74DF365639CC39F1D578') +
         bytes(range(64)) + ZC.wire_name_preserve('RvS.Example.')),
        ('DSYNC', ['CDS', 'NOTIFY', '5359', 'TaRgEt.Example.'],
         struct.pack('>HBH', 59, 1, 5359) + ZC.wire_name_preserve('TaRgEt.Example.')),
        ('AMTRELAY', ['10', '1', '3', 'ReLaY.Example.'],
         bytes([10, 0x83]) + ZC.wire_name_preserve('ReLaY.Example.')),
        ('DELEG', ['server-name=Ns1.Example.'],
         struct.pack('>HH', 3, len(ZC.wire_name_preserve('Ns1.Example.'))) + ZC.wire_name_preserve('Ns1.Example.')),
        ('DELEGPARAM', ['include-delegparam=PaRaM.Example.'],
         struct.pack('>HH', 4, len(ZC.wire_name_preserve('PaRaM.Example.'))) + ZC.wire_name_preserve('PaRaM.Example.')),
        ('NSEC', ['NeXt.Example.', 'A'],
         ZC.wire_name_preserve('NeXt.Example.') + bytes.fromhex('000140')),
    ]
    for rtype, tokens, mixed_wire in preserve_cases:
        native = ZC.rdata_wire(rtype, tokens)
        gen = ZC.rdata_wire(rtype, generic(mixed_wire))
        if native != mixed_wire or gen != mixed_wire:
            raise AssertionError(f'{rtype} mixed-case preservation mismatch: '
                                 f'native={native.hex()} generic={gen.hex()} want={mixed_wire.hex()}')
        if ZC.canonical_rdata_wire(rtype, mixed_wire) != mixed_wire:
            raise AssertionError(f'{rtype} canonicalizer folded newer-type name')
        checks += 1
    # Relative embedded names resolve without folding first-label case.
    rel_native = ZC.rdata_wire('SVCB', ['1', 'MiXeD'], origin='example.')
    rel_expect = struct.pack('>H', 1) + ZC.wire_name_preserve('MiXeD.example.')
    if rel_native != rel_expect:
        raise AssertionError(f'SVCB relative preserve mismatch: {rel_native.hex()} != {rel_expect.hex()}')
    checks += 1

    # SSHFP fingerprint type lengths, native and generic.
    for alg in (1, 2, 3, 4):
        for fptype, length in ((1, 20), (2, 32)):
            good = bytes(range(length))
            native = ZC.rdata_wire('SSHFP', [str(alg), str(fptype), good.hex()])
            gen = ZC.rdata_wire('SSHFP', generic(bytes([alg, fptype]) + good))
            if native != gen or len(native) != 2 + length:
                raise AssertionError('SSHFP valid length mismatch')
            checks += 1
            short = good[:-1]
            for mode, tokens in (('native', [str(alg), str(fptype), short.hex()]),
                                 ('generic', generic(bytes([alg, fptype]) + short))):
                try:
                    ZC.rdata_wire('SSHFP', tokens)
                    raise AssertionError(f'SSHFP short {mode} accepted')
                except ZC.RdataError:
                    checks += 1
    if ZC.rdata_wire('SSHFP', ['\\#', '3', '0402FF'], validate=False) != bytes([4, 2, 0xFF]):
        raise AssertionError('SSHFP validate=False mutation path failed')
    checks += 1

    # TLSA/SMIMEA fields and matching-type lengths, native and generic.
    for rtype in ('TLSA', 'SMIMEA'):
        for usage in (0, 1, 2, 3):
            for selector in (0, 1):
                for matching, length in ((1, 32), (2, 64)):
                    data = bytes(range(length))
                    native = ZC.rdata_wire(rtype, [str(usage), str(selector), str(matching), data.hex()])
                    gen = ZC.rdata_wire(rtype, generic(bytes([usage, selector, matching]) + data))
                    if native != gen:
                        raise AssertionError(f'{rtype} native/generic mismatch')
                    checks += 1
                exact = ZC.rdata_wire(rtype, [str(usage), str(selector), '0', 'AABB'])
                if exact != bytes([usage, selector, 0, 0xAA, 0xBB]):
                    raise AssertionError(f'{rtype} exact encoding mismatch')
                checks += 1
        bad_cases = [
            [str(4), '0', '1', 'AA' * 32],
            ['3', '2', '1', 'AA' * 32],
            ['3', '0', '3', 'AA' * 32],
            ['3', '0', '0', ''],
            ['3', '0', '1', 'AA' * 31],
            ['3', '0', '2', 'AA' * 63],
        ]
        for toks in bad_cases:
            try:
                ZC.rdata_wire(rtype, toks)
                raise AssertionError(f'{rtype} bad native accepted: {toks[:3]}')
            except (ZC.RdataError, ValueError):
                checks += 1
        for wire in (bytes([3, 0, 1]) + b'\x00' * 31, bytes([3, 0, 2]) + b'\x00' * 63,
                     bytes([4, 0, 1]) + b'\x00' * 32, bytes([3, 0, 0])):
            try:
                ZC.rdata_wire(rtype, generic(wire))
                raise AssertionError(f'{rtype} bad generic accepted')
            except ZC.RdataError:
                checks += 1
    if ZC.rdata_wire('TLSA', ['\\#', '4', '030101FF'], validate=False) != bytes.fromhex('030101FF'):
        raise AssertionError('TLSA validate=False mutation path failed')
    checks += 1
    # Unknown TLSA/SMIMEA parameter assignments are distinguished from
    # structural wire errors by UnsupportedRdataError.
    try:
        ZC.rdata_wire('TLSA', ['4', '0', '1', 'AA' * 32])
        raise AssertionError('TLSA usage 4 accepted')
    except ZC.UnsupportedRdataError:
        checks += 1
    except Exception as exc:
        raise AssertionError(f'TLSA usage 4 raised {type(exc).__name__}: {exc}')
    try:
        ZC.rdata_wire('TLSA', ['3', '0', '1', 'AA' * 31])
        raise AssertionError('TLSA SHA-256 length 31 accepted')
    except ZC.UnsupportedRdataError:
        raise AssertionError('TLSA SHA-256 length 31 classified as unsupported')
    except ZC.RdataError:
        checks += 1

    with tempfile.TemporaryDirectory(prefix='generic-', dir=args.work_dir) as td:
        # Generic DNSKEY, NSEC and RRSIG in a signed algorithm-19 vector zone.
        src = os.path.join(REPO, 'fixtures', 'vectors', 'vector.test.alg19-draft07.signed')
        converted = os.path.join(td, 'vector-generic.signed')
        out_lines = []
        converted_types = set()
        for line in open(src):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] in ('DNSKEY', 'NSEC', 'RRSIG'):
                wire = ZC.rdata_wire(parts[3], parts[4].split())
                line = '\t'.join(parts[:4] + ['\\#', str(len(wire)), wire.hex().upper()]) + '\n'
                converted_types.add(parts[3])
            out_lines.append(line)
        open(converted, 'w').writelines(out_lines)
        if converted_types != {'DNSKEY', 'NSEC', 'RRSIG'}:
            raise AssertionError(f'vector conversion missed types: {converted_types}')
        ds = open(os.path.join(REPO, 'fixtures', 'vectors',
                               'vector.test.alg19-draft07.ds')).read().split()[6]
        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay-vector')
        p = run([sys.executable, os.path.join(REPO, 'Assay'), converted, ds,
                 '--require-algorithms', '19', '--at-time', '20261220000000',
                 '--mtl-draft', '07', '--json'], env=env)
        if p.returncode != 0 or '"ok": true' not in p.stdout:
            raise AssertionError(f'generic vector Assay failed\n{p.stdout[-1200:]}\n{p.stderr}')
        checks += 1

        # Generic NSEC3, NSEC3PARAM, DNSKEY, RRSIG, SOA and ZONEMD in a fresh
        # NSEC3 signed zone; Assay and ZonedUp must both accept it.
        ksk = os.path.join(td, 'ksk.pem')
        zsk = os.path.join(td, 'zsk.pem')
        open(ksk, 'w').write(test_ec_keys.ED25519_KSK_PEM)
        open(zsk, 'w').write(test_ec_keys.ED25519_ZSK_PEM)
        zone = os.path.join(td, 'n3.test.zone')
        open(zone, 'w').write('''$ORIGIN n3.test.
$TTL 300
@ IN SOA ns1.n3.test. hostmaster.n3.test. 2026122001 300 60 86400 300
@ IN NS ns1.n3.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
''')
        signed = os.path.join(td, 'n3.signed')
        dsfile = os.path.join(td, 'n3.ds')
        p = run([sys.executable, os.path.join(REPO, 'Mint'), zone, '--algorithm', '15',
                 '--ksk', ksk, '--zsk', zsk, '--nsec3', '--zonemd', 'sha384',
                 '--zonemd', 'sha512', '--inception', '20261215000000',
                 '--expiration', '20270114000000', '--out', signed, '--ds-out', dsfile,
                 '--work-dir', os.path.join(td, 'sign'), '--quiet'])
        if p.returncode != 0:
            raise AssertionError(f'Mint NSEC3 failed\n{p.stderr}')
        generic_zone = os.path.join(td, 'n3-generic.signed')
        out_lines = []
        converted_types = set()
        for line in open(signed):
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 5 and parts[3] in ('DNSKEY', 'RRSIG', 'NSEC3', 'NSEC3PARAM',
                                                'SOA', 'ZONEMD'):
                wire = ZC.rdata_wire(parts[3], parts[4].split())
                line = '\t'.join(parts[:4] + ['\\#', str(len(wire)), wire.hex().upper()]) + '\n'
                converted_types.add(parts[3])
            out_lines.append(line)
        open(generic_zone, 'w').writelines(out_lines)
        if converted_types != {'DNSKEY', 'RRSIG', 'NSEC3', 'NSEC3PARAM', 'SOA', 'ZONEMD'}:
            raise AssertionError(f'NSEC3 conversion missed types: {converted_types}')
        checks += 1
        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay-n3')
        p = run([sys.executable, os.path.join(REPO, 'Assay'), generic_zone,
                 '--profile', 'complete', '--require-algorithms', '15',
                 '--at-time', '20261220000000', '--json'], env=env)
        if p.returncode != 0 or '"ok": true' not in p.stdout:
            raise AssertionError(f'generic NSEC3 Assay failed\n{p.stdout[-1200:]}\n{p.stderr}')
        checks += 1
        p = run([sys.executable, os.path.join(REPO, 'ZonedUp'), '--require-all', generic_zone])
        if p.returncode != 0 or 'valid=2' not in p.stdout:
            raise AssertionError(f'generic SOA/ZONEMD ZonedUp failed\n{p.stdout[-800:]}\n{p.stderr}')
        checks += 1

        # Mint accepts an RFC 3597 generic SOA as input.
        soa_wire = ZC.rdata_wire('SOA', ['ns1.g.test.', 'hostmaster.g.test.', '7', '300',
                                         '60', '86400', '300'])
        gzone = os.path.join(td, 'g.test.zone')
        open(gzone, 'w').write('''$ORIGIN g.test.
$TTL 300
@ IN SOA \\# %d %s
@ IN NS ns1.g.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
''' % (len(soa_wire), soa_wire.hex().upper()))
        p = run([sys.executable, os.path.join(REPO, 'Mint'), gzone, '--algorithm', '15',
                 '--ksk', ksk, '--zsk', zsk, '--inception', '20261215000000',
                 '--expiration', '20270114000000', '--out', os.path.join(td, 'g.signed'),
                 '--work-dir', os.path.join(td, 'sign-g'), '--quiet'])
        if p.returncode != 0:
            raise AssertionError(f'Mint generic SOA failed\n{p.stderr}')
        checks += 1

        # Mixed-case SVCB: generic-signed zone verifies when the record is
        # rewritten in native presentation with identical signatures.
        svcb_zone = os.path.join(td, 'svcb.test.zone')
        svcb_wire = struct.pack('>H', 1) + ZC.wire_name_preserve('MiXeD.example.')
        open(svcb_zone, 'w').write('''$ORIGIN svcb.test.
$TTL 300
@ IN SOA ns1.svcb.test. hostmaster.svcb.test. 2026122001 300 60 86400 300
@ IN NS ns1.svcb.test.
@ IN A 192.0.2.10
ns1 IN A 192.0.2.53
svc IN SVCB \\# %d %s
''' % (len(svcb_wire), svcb_wire.hex().upper()))
        svcb_signed = os.path.join(td, 'svcb.signed')
        p = run([sys.executable, os.path.join(REPO, 'Mint'), svcb_zone, '--algorithm', '15',
                 '--ksk', ksk, '--zsk', zsk, '--inception', '20261215000000',
                 '--expiration', '20270114000000', '--out', svcb_signed,
                 '--work-dir', os.path.join(td, 'sign-svcb'), '--quiet'])
        if p.returncode != 0:
            raise AssertionError(f'Mint generic SVCB failed\n{p.stderr}')
        svcb_native = os.path.join(td, 'svcb-native.signed')
        out_lines = []
        for line in open(svcb_signed):
            if '\tSVCB\t' in line:
                parts = line.rstrip('\n').split('\t')
                line = '\t'.join(parts[:4] + ['1', 'MiXeD.example.']) + '\n'
            out_lines.append(line)
        open(svcb_native, 'w').writelines(out_lines)
        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay-svcb')
        for zone_path in (svcb_signed, svcb_native):
            p = run([sys.executable, os.path.join(REPO, 'Assay'), zone_path,
                     '--profile', 'complete', '--require-algorithms', '15',
                     '--at-time', '20261220000000', '--json'], env=env)
            if p.returncode != 0 or '"ok": true' not in p.stdout:
                raise AssertionError(f'SVCB Assay failed for {zone_path}\n{p.stdout[-1000:]}\n{p.stderr}')
            checks += 1

        # Escaped owner name: Mint, Assay and ZonedUp agree on canonical wire.
        escaped_zone = os.path.join(td, 'edge.test.zone')
        open(escaped_zone, 'w').write('''$ORIGIN edge.test.
$TTL 300
@ IN SOA ns.edge.test. hostmaster.edge.test. 2026122101 300 60 86400 300
@ IN NS ns.edge.test.
ns IN A 192.0.2.53
a\\046b IN A 192.0.2.5
''')
        escaped_signed = os.path.join(td, 'edge.signed')
        p = run([sys.executable, os.path.join(REPO, 'Mint'), escaped_zone, '--algorithm', '15',
                 '--ksk', ksk, '--zsk', zsk, '--zonemd', 'sha384',
                 '--inception', '20261215000000', '--expiration', '20270114000000',
                 '--out', escaped_signed, '--work-dir', os.path.join(td, 'sign-edge'), '--quiet'])
        if p.returncode != 0:
            raise AssertionError(f'Mint escaped-name zone failed\n{p.stderr}')
        env = dict(os.environ)
        env['ASSAY_WORK'] = os.path.join(td, 'assay-edge')
        p = run([sys.executable, os.path.join(REPO, 'Assay'), escaped_signed,
                 '--profile', 'complete', '--require-algorithms', '15',
                 '--at-time', '20261220000000', '--json'], env=env)
        if p.returncode != 0 or '"ok": true' not in p.stdout:
            raise AssertionError(f'Assay escaped-name zone failed\n{p.stdout[-1000:]}\n{p.stderr}')
        checks += 1
        p = run([sys.executable, os.path.join(REPO, 'ZonedUp'), '--require-all', escaped_signed])
        if p.returncode != 0 or 'valid=1' not in p.stdout:
            raise AssertionError(f'ZonedUp escaped-name zone failed\n{p.stdout[-800:]}\n{p.stderr}')
        checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
