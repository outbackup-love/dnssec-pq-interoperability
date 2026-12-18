#!/usr/bin/env python3
"""RFC 4701 DHCID checks, including the RFC examples and the flow-lab lease."""
import argparse
import base64
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, 'tools'))
import dhcid  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    cases = [
        ('example1-duid', '00010006412df166010203040506', 'chi6.example.com.', 'duid',
         'AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA='),
        ('example2-option', '010708090a0b0c', 'chi.example.com.', 'option',
         'AAEBOSD+XR3Os/0LozeXVqcNc7FwCfQdWL3b/NaiUDlW2No='),
        ('example3-chaddr', '01010203040506', 'client.example.com.', 'chaddr',
         'AAABxLmlskllE0MVjd57zHcWmEH3pCQ6VytcKD//7es/deY='),
        ('flow-v4-lease', 'ff:3f:57:7a:2b:00:01:00:01:32:b4:c7:06:fa:16:3e:73:b4:f5',
         'client.thirteen.sk8scott.love.', 'auto',
         'AAIBO6cJACXLVfGxKnDGXSOT4GNuBGzdwuswZlmrarMvPMo='),
        ('flow-v6-lease', '00:01:00:01:32:b4:c7:06:fa:16:3e:73:b4:f5',
         'client.thirteen.sk8scott.love.', 'duid',
         'AAIBO6cJACXLVfGxKnDGXSOT4GNuBGzdwuswZlmrarMvPMo='),
    ]
    for label, client_id, fqdn, kind, expected in cases:
        rdata, ident_type, ident, digest = dhcid.compute(client_id, fqdn, kind)
        got = base64.b64encode(rdata).decode()
        if got != expected:
            raise AssertionError(f'{label}: {got} != {expected}')
        if len(rdata) != 35 or rdata[2] != 1:
            raise AssertionError(f'{label}: bad RDATA length or digest type')
        checks += 2
    # dnsmasq lease parsing picks the newest matching family.
    lease_file = os.path.join(args.work_dir, 'dhcp.leases')
    with open(lease_file, 'w') as f:
        f.write('1797613496 c6:e0:3f:57:7a:2b 10.99.0.19 * '
                'ff:3f:57:7a:2b:00:01:00:01:32:b4:c7:06:fa:16:3e:73:b4:f5\n')
        f.write('duid 00:01:00:01:32:b7:7f:f6:fa:16:3e:73:b4:f5\n')
        f.write('1797614703 1062697515 2001:db8:99::1c0 * '
                '00:01:00:01:32:b4:c7:06:fa:16:3e:73:b4:f5\n')
    fam, cid = dhcid.lease_client_id(lease_file, '4')
    if fam != '4' or not cid.startswith('ff:'):
        raise AssertionError(f'v4 lease parse bad: {fam} {cid}')
    fam, cid = dhcid.lease_client_id(lease_file, '6')
    if fam != '6' or cid.startswith('ff:'):
        raise AssertionError(f'v6 lease parse bad: {fam} {cid}')
    if cid != '00:01:00:01:32:b4:c7:06:fa:16:3e:73:b4:f5':
        raise AssertionError(f'v6 DUID wrong: {cid}')
    checks += 2
    print(f'PASS {checks} checks')


if __name__ == '__main__':
    main()
