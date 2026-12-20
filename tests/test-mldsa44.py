#!/usr/bin/env python3
"""Direct checks for mldsa44.py and Mint's draft 07 MTL construction.

Covers cSHAKE128 boundary known-answer vectors, canonical rung
decomposition, unaligned rungs, large (>4096 byte) ladders, duplicate-SID
ladder retention, exact-tail reuse, cross-key isolation, condensed expansion
and malformed signature/ladder framing.

Runs offline with --work-dir; all temporary files stay in that directory.
"""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def load_module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


pq = load_module('mldsa44', os.path.join(REPO, 'mldsa44.py'))
mint = load_module('mint_mldsa44_test', os.path.join(REPO, 'Mint'))

KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
OTHER_SEED = '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f'


def fill_pattern(length, mul, add):
    return bytes((i * mul + add) & 0xFF for i in range(length))


def gen_key(td, name, seed):
    path = os.path.join(td, name)
    p = subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                        '-pkeyopt', f'hexseed:{seed}', '-out', path],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f'openssl genpkey failed: {p.stderr}')
    return path


def leaf_hash(sid, rnd, idx, msg):
    return pq.cshake128(sid + rnd + struct.pack('>Q', idx) + b'\x00' + msg,
                        16, s=b'MTLLEAF')


def node_hash(sid, left, right, hl, hr):
    return pq.cshake128(sid + struct.pack('>QQ', left, right) + hl + hr,
                        16, s=b'MTLINT')


def make_ladder(key, sid, rungs, td):
    unsigned = (struct.pack('>H', 0) + sid + struct.pack('>H', len(rungs)) +
                b''.join(struct.pack('>QQ', l, r) + h for l, r, h in rungs))
    inner = key.sign(unsigned, td, deterministic=True)
    return unsigned + struct.pack('>I', len(inner)) + inner


def condensed(sid, rnd, leaf, rl, rr, siblings):
    return (struct.pack('>H', 0) + sid + rnd +
            struct.pack('>QQQH', leaf, rl, rr, len(siblings)) +
            b''.join(siblings))


def expect_fail(result, needle, label):
    path_ok, sig_ok, out = result
    if path_ok or sig_ok:
        raise AssertionError(f'{label}: expected failure, got {result}')
    if needle not in out:
        raise AssertionError(f'{label}: expected {needle!r} in {out!r}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--work-dir', required=True)
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)
    checks = 0
    with tempfile.TemporaryDirectory(prefix='mldsa44-tests-', dir=args.work_dir) as td:
        # cSHAKE128 known-answer vectors, including rate-boundary and
        # multi-block customization strings (same vectors as BIND).
        if pq.cshake128(bytes.fromhex('00010203'), 16,
                        s=b'Email Signature').hex() != 'c1c36925b6409a04f1b504fcbca9d82b':
            raise AssertionError('NIST cSHAKE128 sample mismatch')
        checks += 1
        leaf_lengths = [
            (0, '32f19e07d4b6773f0ce3c95d03e834b7'),
            (1, '8cc9afa9d242c1996a14059006d7c87d'),
            (135, 'c1a1ce4fe4447c1e72a350accead469f'),
            (136, 'db42f2040bdaf3967c6dac6b91b74dbf'),
            (167, '4736c8f3dcd44aab21518b8341ccd2ef'),
            (168, '8adc2d853586b732fd664eb690a2112b'),
            (169, '7eadaaed1253f0a8b95fadb19b8ac0eb'),
            (271, '0b7bfda75dda4a36b2635396d0e3cac8'),
            (272, '223bac6b8e1cc49a47e73b69757c1ca4'),
            (335, 'baa5f5a25c2ef10ae2417feae603f863'),
            (336, 'e1cb3681eb355cd3cc4d062fa68960a3'),
            (512, 'b7d2977a2ab496ae21d4cca57a7f81de'),
        ]
        for length, expected in leaf_lengths:
            out = pq.cshake128(fill_pattern(length, 7, 3), 16, s=b'MTLLEAF')
            if out.hex() != expected:
                raise AssertionError(f'MTLLEAF length {length} mismatch: {out.hex()}')
            checks += 1
        int_lengths = [
            (0, 'a935c51e91d989cd555faf20e8776655'),
            (168, '430432bb6f3a304f91d1a4d7f49e6cd8'),
            (169, 'af336aed880f2605c86ed6afbb557786'),
            (512, 'dc99fdb8ec06ce9152505a50a01123d3'),
        ]
        for length, expected in int_lengths:
            out = pq.cshake128(fill_pattern(length, 7, 3), 16, s=b'MTLINT')
            if out.hex() != expected:
                raise AssertionError(f'MTLINT length {length} mismatch: {out.hex()}')
            checks += 1
        custom_lengths = [
            (1, 'adc7d8fce73300d305d9ebf12ece86a8'),
            (7, '11072295bc761b775520b4d5b3268eb3'),
            (167, '8874684f6a1c52e2d262a813cf9bc02c'),
            (168, '62689f159aab6e39183f30aa06dfb35a'),
            (169, '63868fc9eeccb399af11d531ad5ddfa1'),
            (200, 'a341642ec136fba1242c2a6c3b1ecccb'),
            (400, 'b2c1559cbccf59310bd75a8323f264ed'),
        ]
        data = fill_pattern(200, 1, 0)
        for clen, expected in custom_lengths:
            out = pq.cshake128(data, 16, s=fill_pattern(clen, 37, 11))
            if out.hex() != expected:
                raise AssertionError(f'custom length {clen} mismatch: {out.hex()}')
            checks += 1
        empty_custom = fill_pattern(200, 1, 0)
        if pq.cshake128(empty_custom, 16).hex() != '0c4234ca1e31801ae606f8b8d8e0665c':
            raise AssertionError('empty customization SHAKE128 fallback mismatch')
        checks += 1

        key1 = mint.SignerKey(gen_key(td, 'key1.pem', ZSK_SEED), 256, 19)
        key2 = mint.SignerKey(gen_key(td, 'key2.pem', OTHER_SEED), 256, 19)

        # Single-leaf shape: draft 07 full signature is exactly 2568 octets.
        sid = bytes(range(0x10, 0x30))
        rnd = bytes(range(0x30, 0x40))
        results, rungs, ladder_len = mint.full_mtl_signatures(
            [b'single leaf'], key1, td, sid=sid, randomizers=[rnd],
            deterministic=True, draft='07')
        single = results[0]['sig']
        if len(single) != 2568 or results[0]['rung'] != (0, 0) or results[0]['siblings'] != 0:
            raise AssertionError(f'single-leaf shape wrong: len={len(single)} '
                                 f'rung={results[0]["rung"]} sibs={results[0]["siblings"]}')
        if rungs != [(0, 0, leaf_hash(sid, rnd, 0, b'single leaf'))]:
            raise AssertionError('single-leaf ladder rung hash mismatch')
        path_ok, sig_ok, out = pq.mtl_verify(b'single leaf', single, key1.pub, td, draft='07')
        if not (path_ok and sig_ok):
            raise AssertionError(f'single-leaf signature failed: {path_ok}/{sig_ok}/{out}')
        checks += 1
        results05, _, _ = mint.full_mtl_signatures(
            [b'single leaf'], key1, td, sid=sid, randomizers=[rnd],
            deterministic=True, draft='05')
        if len(results05[0]['sig']) != 2569:
            raise AssertionError(f'draft 05 single-leaf length {len(results05[0]["sig"])}')
        checks += 1

        # Canonical binary rung decomposition and every leaf for N=1..19,63..65.
        for n in list(range(1, 20)) + [63, 64, 65]:
            messages = [f'msg-{n}-{i}'.encode() for i in range(n)]
            nsid = hashlib.sha256(f'sid-{n}'.encode()).digest()
            nrands = [hashlib.sha256(f'rnd-{n}-{i}'.encode()).digest()[:16]
                      for i in range(n)]
            res, nrungs, _ = mint.full_mtl_signatures(
                messages, key1, td, sid=nsid, randomizers=nrands,
                deterministic=True, draft='07')
            expected = []
            left = 0
            for bit in range(n.bit_length() - 1, -1, -1):
                if n & (1 << bit):
                    right = left + (1 << bit) - 1
                    expected.append((left, right))
                    left = right + 1
            if [(l, r) for l, r, _ in nrungs] != expected:
                raise AssertionError(f'N={n}: rungs {[(l, r) for l, r, _ in nrungs]} != {expected}')
            cache = {}
            for item, message in zip(res, messages):
                path_ok, sig_ok, out = pq.mtl_verify(
                    message, item['sig'], key1.pub, td, draft='07', ladder_cache=cache)
                if not (path_ok and sig_ok):
                    raise AssertionError(f'N={n} leaf {item["leaf"]} failed: {out}')
            checks += 1

        # Unaligned perfect-binary rung (1,2) with one sibling.
        usid = bytes([0x70]) * 32
        rnd1, rnd2 = bytes([0x21]) * 16, bytes([0x22]) * 16
        msg1, msg2 = b'unaligned left leaf', b'unaligned right leaf'
        h1, h2 = leaf_hash(usid, rnd1, 1, msg1), leaf_hash(usid, rnd2, 2, msg2)
        rung_hash = node_hash(usid, 1, 2, h1, h2)
        ladder = make_ladder(key1, usid, [(1, 2, rung_hash)], td)
        cache = {}
        for leaf, rndv, msgv, sib in ((1, rnd1, msg1, h2), (2, rnd2, msg2, h1)):
            cond = condensed(usid, rndv, leaf, 1, 2, [sib])
            path_ok, sig_ok, out = pq.mtl_verify(
                msgv, cond + ladder, key1.pub, td, draft='07', ladder_cache=cache)
            if not (path_ok and sig_ok):
                raise AssertionError(f'unaligned rung leaf {leaf} failed: {out}')
        checks += 1
        bad = bytearray(condensed(usid, rnd1, 1, 1, 2, [h2]) + ladder)
        bad[76] ^= 1
        expect_fail(pq.mtl_verify(msg1, bytes(bad), key1.pub, td, draft='07', ladder_cache=cache),
                    'Merkle path mismatch', 'unaligned tampered sibling')
        checks += 1
        bad_ladder = bytearray(ladder)
        bad_ladder[36 + 16] ^= 1
        expect_fail(pq.mtl_verify(msg1, condensed(usid, rnd1, 1, 1, 2, [h2]) + bytes(bad_ladder),
                                  key1.pub, td, draft='07', ladder_cache=cache),
                    'Merkle path mismatch', 'unaligned tampered rung hash')
        checks += 1
        expect_fail(pq.mtl_verify(msg2, condensed(usid, rnd1, 1, 1, 2, [h2]) + ladder,
                                  key1.pub, td, draft='07', ladder_cache=cache),
                    'Merkle path mismatch', 'unaligned wrong message')
        checks += 1

        # 130-rung ladder longer than 4096 bytes (4196-byte ladder body).
        lsid = bytes([0xA5]) * 32
        lrnd = bytes([0x5A]) * 16
        lmsg = b'large ladder message'
        lhash = leaf_hash(lsid, lrnd, 0, lmsg)
        lrungs = [(i, i, lhash if i == 0 else b'\x00' * 16) for i in range(130)]
        big_ladder = make_ladder(key1, lsid, lrungs, td)
        if len(big_ladder) - 4 - 2420 != 4196:
            raise AssertionError('130-rung ladder body is not 4196 bytes')
        big_cond = condensed(lsid, lrnd, 0, 0, 0, [])
        big_full = big_cond + big_ladder
        big_cache = {}
        path_ok, sig_ok, out = pq.mtl_verify(
            lmsg, big_full, key1.pub, td, draft='07', ladder_cache=big_cache)
        if not (path_ok and sig_ok):
            raise AssertionError(f'130-rung ladder failed: {out}')
        checks += 1
        expanded, out = pq.mtl_expand(big_cond, lmsg, key1.pub, td, draft='07',
                                      ladder_cache=big_cache)
        if expanded != big_full:
            raise AssertionError(f'130-rung expansion mismatch: {out}')
        checks += 1
        stored = [entry for entries in big_cache.values()
                  for entry in entries.values()]
        if not any(len(entry['signed_ladder']) == 4196 for entry in stored):
            raise AssertionError('large ladder was not retained in cache')
        checks += 1

        # Duplicate SID with two different authenticated ladders: both remain
        # usable and expansion returns the matching full signature.
        dsid = bytes([0x33]) * 32
        dmsg1, dmsg2 = b'duplicate sid one', b'duplicate sid two'
        drnd1, drnd2 = bytes([0x11]) * 16, bytes([0x22]) * 16
        dl1 = make_ladder(key1, dsid, [(0, 0, leaf_hash(dsid, drnd1, 0, dmsg1))], td)
        dl2 = make_ladder(key1, dsid, [(0, 0, leaf_hash(dsid, drnd2, 0, dmsg2))], td)
        dc1 = condensed(dsid, drnd1, 0, 0, 0, [])
        dc2 = condensed(dsid, drnd2, 0, 0, 0, [])
        df1, df2 = dc1 + dl1, dc2 + dl2
        dup_cache = {}
        for label, msg, sig in (('full1', dmsg1, df1), ('full2', dmsg2, df2),
                                ('condensed1', dmsg1, dc1), ('condensed2', dmsg2, dc2)):
            path_ok, sig_ok, out = pq.mtl_verify(
                msg, sig, key1.pub, td, draft='07', ladder_cache=dup_cache)
            if not (path_ok and sig_ok):
                raise AssertionError(f'duplicate SID {label} failed: {out}')
            checks += 1
        exp1, out = pq.mtl_expand(dc1, dmsg1, key1.pub, td, draft='07', ladder_cache=dup_cache)
        if exp1 != df1:
            raise AssertionError(f'duplicate SID expansion mismatch: {out}')
        checks += 1

        # Exact authenticated tail reuse and altered-tail rejection.
        esid = bytes([0x44]) * 32
        ernd = bytes([0x55]) * 16
        emsg = b'exact tail reuse message'
        el = make_ladder(key1, esid, [(0, 0, leaf_hash(esid, ernd, 0, emsg))], td)
        ec = condensed(esid, ernd, 0, 0, 0, [])
        ef = ec + el
        count = {'calls': 0}
        orig_verify = pq.mldsa_verify

        def counting_verify(*a, **kw):
            count['calls'] += 1
            return orig_verify(*a, **kw)

        pq.mldsa_verify = counting_verify
        try:
            reuse_cache = {}
            path_ok, sig_ok, out = pq.mtl_verify(
                emsg, ef, key1.pub, td, draft='07', ladder_cache=reuse_cache)
            if not (path_ok and sig_ok) or count['calls'] != 1:
                raise AssertionError(f'first full verification count={count["calls"]}: {out}')
            checks += 1
            path_ok, sig_ok, out = pq.mtl_verify(
                emsg, ef, key1.pub, td, draft='07', ladder_cache=reuse_cache)
            if not (path_ok and sig_ok) or count['calls'] != 1:
                raise AssertionError(f'exact tail was not reused: count={count["calls"]} {out}')
            checks += 1
            altered = bytearray(ef)
            altered[-1] ^= 1
            path_ok, sig_ok, out = pq.mtl_verify(
                emsg, bytes(altered), key1.pub, td, draft='07', ladder_cache=reuse_cache)
            if sig_ok or count['calls'] != 2:
                raise AssertionError(f'altered tail accepted or not checked: '
                                     f'{path_ok}/{sig_ok}/{count} {out}')
            checks += 1
            path_ok, sig_ok, out = pq.mtl_verify(
                emsg, ec, key1.pub, td, draft='07', ladder_cache=reuse_cache)
            if not (path_ok and sig_ok) or count['calls'] != 2:
                raise AssertionError(f'retained ladder broken after altered tail: {out}')
            checks += 1
        finally:
            pq.mldsa_verify = orig_verify

        # Cross-key isolation in the ladder cache.
        iso_cache = {}
        path_ok, sig_ok, out = pq.mtl_verify(
            dmsg1, df1, key1.pub, td, draft='07', ladder_cache=iso_cache)
        if not (path_ok and sig_ok):
            raise AssertionError(f'isolation setup failed: {out}')
        expect_fail(pq.mtl_verify(dmsg1, dc1, key2.pub, td, draft='07',
                                  ladder_cache=iso_cache),
                    'condensed signature has no signed ladder', 'cross-key condensed reuse')
        checks += 1
        path_ok, sig_ok, out = pq.mtl_verify(
            dmsg1, df1, key2.pub, td, draft='07', ladder_cache=iso_cache)
        if not path_ok or sig_ok:
            raise AssertionError(f'full signature verified under wrong key: {path_ok}/{sig_ok}/{out}')
        checks += 1

        # Malformed framing and ladder cases.
        def full_parts(sig):
            parsed = pq._parse_signature(sig, '07')[0]
            tail_off = 76 + 16 * parsed['sibs']
            lcount = struct.unpack('>H', sig[tail_off + 34:tail_off + 36])[0]
            return parsed, tail_off, lcount

        # use a 3-message signature so the ladder has two rungs
        m3 = [b'three-a', b'three-b', b'three-c']
        r3 = [bytes([0x10 + i]) * 16 for i in range(3)]
        s3 = bytes([0x66]) * 32
        res3, _, _ = mint.full_mtl_signatures(
            m3, key1, td, sid=s3, randomizers=r3, deterministic=True, draft='07')
        sig3 = res3[0]['sig']
        msg3 = m3[0]
        parsed3, tail3, lcount3 = full_parts(sig3)

        def mutate(offset, data):
            b = bytearray(sig3)
            b[offset:offset + len(data)] = data
            return bytes(b)

        def expect_parse_fail(sig, needle, label):
            expect_fail(pq.mtl_verify(msg3, sig, key1.pub, td, draft='07'),
                        needle, label)

        expect_parse_fail(mutate(0, b'\x00\x01'), 'condensed flags not zero',
                          'condensed flags low byte')
        expect_parse_fail(mutate(0, b'\x01\x00'), 'condensed flags not zero',
                          'condensed flags high byte')
        expect_parse_fail((b'\x01' + sig3)[:len(sig3)], 'condensed flags not zero',
                          'draft 05 prefix under draft 07')
        expect_parse_fail(sig3[:40], 'signature too short', 'truncated signature')
        expect_parse_fail(sig3[:80], 'truncated condensed signature',
                          'truncated condensed siblings')
        expect_parse_fail(mutate(74, struct.pack('>H', 65)),
                          'sibling hash count too large', 'sibling count > 64')
        expect_parse_fail(mutate(50, struct.pack('>Q', (1 << 64) - 1)),
                          'rung does not contain leaf index', 'leaf outside rung')
        expect_parse_fail(mutate(66, struct.pack('>Q', parsed3['rung_right'] + 1)),
                          'rung size does not match sibling count', 'rung width mismatch')
        expect_parse_fail(mutate(tail3, b'\x00\x01'), 'ladder flags/SID mismatch',
                          'ladder flags low byte')
        expect_parse_fail(mutate(tail3, b'\x01\x00'), 'ladder flags/SID mismatch',
                          'ladder flags high byte')
        expect_parse_fail(mutate(tail3 + 2, bytes([sig3[tail3 + 2] ^ 1])),
                          'ladder flags/SID mismatch', 'ladder SID mismatch')
        expect_parse_fail(mutate(tail3 + 34, b'\x00\x00'), 'empty ladder',
                          'empty ladder')
        expect_parse_fail(mutate(tail3 + 34, b'\xff\xff'), 'truncated ladder',
                          'rcount 65535 truncated')
        # Rung order: inverted, descending, overlapping and duplicate.
        rung0 = tail3 + 36
        rung1 = tail3 + 36 + 32
        take0 = sig3[rung0:rung0 + 32]
        take1 = sig3[rung1:rung1 + 32]
        expect_parse_fail(mutate(rung0, struct.pack('>QQ', 1, 0)),
                          'ladder rung indexes reversed', 'rung inverted')
        swapped = bytearray(sig3)
        swapped[rung0:rung0 + 32] = take1
        swapped[rung1:rung1 + 32] = take0
        expect_parse_fail(bytes(swapped),
                          'ladder rungs overlap or are out of order', 'rungs descending')
        l0, r0 = struct.unpack('>QQ', sig3[rung0:rung0 + 16])
        l1, r1 = struct.unpack('>QQ', sig3[rung1:rung1 + 16])
        expect_parse_fail(mutate(rung1, struct.pack('>QQ', r0, r1)),
                          'ladder rungs overlap or are out of order', 'rungs overlapping')
        expect_parse_fail(mutate(rung1, struct.pack('>QQ', l0, r0)),
                          'ladder rungs overlap or are out of order', 'rungs duplicate')
        # Inner signature lengths and truncation/trailing octets.
        roff = tail3 + 36 + 32 * lcount3
        for bad_len in (0, 1, 2419, 2421, 0xffffffff):
            expect_parse_fail(mutate(roff, struct.pack('>I', bad_len)),
                              'inner signature length is not 2420',
                              f'inner signature length {bad_len}')
            checks += 1
        expect_parse_fail(sig3[:-1], 'trailing bytes or truncated inner signature',
                          'truncated inner signature')
        expect_parse_fail(sig3 + b'\x00', 'trailing bytes or truncated inner signature',
                          'trailing octet after full')
        expect_parse_fail(sig3 + ladder, 'trailing bytes or truncated inner signature',
                          'second ladder appended')
        condensed3 = sig3[:76 + 16 * parsed3['sibs']]
        expect_parse_fail(condensed3 + b'\x00', 'signature too short for ladder',
                          'trailing octet after condensed')
        checks += 1
        # nsib == 64 accepts the full index space and rejects other bounds.
        s64 = (struct.pack('>H', 0) + s3 + bytes(16) +
               struct.pack('>QQQH', (1 << 64) - 1, 0, (1 << 64) - 1, 64) +
               bytes(16 * 64))
        parsed64, err = pq._parse_signature(s64, '07')
        if err or parsed64['sibs'] != 64:
            raise AssertionError(f'nsib=64 bounds rejected: {err}')
        checks += 1
        s64_bad = bytearray(s64)
        s64_bad[58:66] = struct.pack('>Q', 1)
        if pq._parse_signature(bytes(s64_bad), '07')[1] != 'rung size does not match sibling count':
            raise AssertionError('nsib=64 with nonzero rung_left accepted')
        checks += 1
        # Public key and inner signature length checks in mldsa_verify.
        ok, msg = pq.mldsa_verify(b'x', key1.pub[:-1], bytes(2420), td)
        if ok or 'public key length 1311' not in msg:
            raise AssertionError(f'wrong public key length not rejected: {msg}')
        checks += 1
        ok, msg = pq.mldsa_verify(b'x', key1.pub, bytes(2419), td)
        if ok or 'signature length 2419' not in msg:
            raise AssertionError(f'wrong signature length not rejected: {msg}')
        checks += 1

        # 33 independent ladders retained in one cache.
        many_cache = {}
        many = []
        for i in range(33):
            msid = bytes([0x80 + i]) * 32
            mrnd = bytes([0x40 + i]) * 16
            mmsg = f'many ladder {i}'.encode()
            ml = make_ladder(key1, msid, [(0, 0, leaf_hash(msid, mrnd, 0, mmsg))], td)
            mc = condensed(msid, mrnd, 0, 0, 0, [])
            many.append((mc, mmsg))
            path_ok, sig_ok, out = pq.mtl_verify(
                mmsg, mc + ml, key1.pub, td, draft='07', ladder_cache=many_cache)
            if not (path_ok and sig_ok):
                raise AssertionError(f'many ladder {i} full failed: {out}')
        for i, (mc, mmsg) in enumerate(many):
            path_ok, sig_ok, out = pq.mtl_verify(
                mmsg, mc, key1.pub, td, draft='07', ladder_cache=many_cache)
            if not (path_ok and sig_ok):
                raise AssertionError(f'many ladder {i} condensed failed: {out}')
        checks += 1

        # Concurrent verification callers sharing one workspace must not
        # overwrite each other's OpenSSL intermediate files.
        parsed = pq._parse_signature(single, '07')[0]
        tail_off = 76 + 16 * parsed['sibs']
        lcount = struct.unpack('>H', single[tail_off + 34:tail_off + 36])[0]
        roff = tail_off + 36 + 32 * lcount
        inner_msg = bytes(single[tail_off:roff])
        inner_sig = bytes(single[roff + 4:roff + 4 + 2420])
        results = []
        errors = []

        def worker():
            try:
                results.append(pq.mldsa_verify(inner_msg, key1.pub, inner_sig, td)[0])
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if errors or len(results) != 8 or not all(results):
            raise AssertionError(f'concurrent verification failed: errors={errors} results={results}')
        checks += 1

        # Optional native cSHAKE128 backend: build the C helper in the work
        # directory, compare primitives and end-to-end verification with the
        # Python reference, and check CLI selection/fallback behaviour.
        cc = shutil.which('cc') or shutil.which('gcc')
        if cc:
            native_lib = os.path.join(td, 'libmtlcshake.so')
            p = subprocess.run([cc, '-O2', '-shared', '-fPIC', '-Wall', '-Wextra',
                                '-o', native_lib,
                                os.path.join(REPO, 'csrc', 'mtlcshake.c')],
                               capture_output=True, text=True)
            if p.returncode != 0:
                raise AssertionError(f'native cSHAKE build failed: {p.stderr}')
            checks += 1
            native_cases = []
            for length in (0, 1, 135, 136, 167, 168, 169, 271, 272, 512):
                data = fill_pattern(length, 7, 3)
                for custom in (b'', b'MTLLEAF', b'MTLINT', b'Email Signature',
                               fill_pattern(200, 37, 11)):
                    for outlen in (16, 32):
                        native_cases.append((data, outlen, b'', custom))
            for nlen in (0, 1, 32, 168):
                for slen in (0, 1, 168):
                    native_cases.append((fill_pattern(200, 1, 0), 16,
                                         fill_pattern(nlen, 13, 5),
                                         fill_pattern(slen, 37, 11)))
            expected = [pq.cshake128(data, outlen, n=n, s=custom)
                        for data, outlen, n, custom in native_cases]
            if pq.configure_hash_backend('native', lib_path=native_lib) != 'native':
                raise AssertionError('native backend was not selected')
            for idx, ((data, outlen, n, custom), want) in enumerate(
                    zip(native_cases, expected)):
                got = pq.cshake128(data, outlen, n=n, s=custom)
                if got != want:
                    raise AssertionError(f'native cSHAKE case {idx} mismatch: '
                                         f'{got.hex()} != {want.hex()}')
            checks += 1
            # Direct MTL verification under the native backend.
            native_cache = {}
            path_ok, sig_ok, out = pq.mtl_verify(
                emsg, ef, key1.pub, td, draft='07', ladder_cache=native_cache)
            if not (path_ok and sig_ok):
                raise AssertionError(f'native MTL verification failed: {out}')
            path_ok, sig_ok, out = pq.mtl_verify(
                emsg, ec, key1.pub, td, draft='07', ladder_cache=native_cache)
            if not (path_ok and sig_ok):
                raise AssertionError(f'native condensed MTL verification failed: {out}')
            checks += 1
            pq.configure_hash_backend('python')
            missing = os.path.join(td, 'missing-libmtlcshake.so')
            if pq.configure_hash_backend('auto', lib_path=missing) != 'python':
                raise AssertionError('auto backend did not fall back to python')
            checks += 1
            try:
                pq.configure_hash_backend('native', lib_path=missing)
            except RuntimeError:
                pass
            else:
                raise AssertionError('native backend accepted a missing library')
            checks += 1
            # CLI --hash-backend native matches the Python reference output.
            fixture = os.path.join(REPO, 'fixtures', 'vectors',
                                   'vector.test.alg19-draft07.signed')
            base_cmd = [sys.executable, os.path.join(REPO, 'Assay'), fixture,
                        '--profile', 'complete', '--require-algorithms', '19',
                        '--at-time', '20261220000000', '--json', '--mtl-draft', '07']
            env_py = dict(os.environ)
            env_py['ASSAY_WORK'] = os.path.join(td, 'assay-native-py')
            py_out = subprocess.run(base_cmd + ['--hash-backend', 'python'],
                                    capture_output=True, text=True, env=env_py)
            env_nat = dict(os.environ)
            env_nat['ASSAY_WORK'] = os.path.join(td, 'assay-native-c')
            env_nat['MTL_CSHAKE_LIB'] = native_lib
            nat_out = subprocess.run(base_cmd + ['--hash-backend', 'native'],
                                     capture_output=True, text=True, env=env_nat)
            if (py_out.returncode != 0 or nat_out.returncode != 0
                    or py_out.stdout != nat_out.stdout
                    or '"ok": true' not in nat_out.stdout):
                raise AssertionError(f'native Assay CLI mismatch\n'
                                     f'py={py_out.stdout[-500:]}\nnative={nat_out.stdout[-500:]}\n'
                                     f'err={nat_out.stderr}')
            checks += 1

    print(f'PASS {checks} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
