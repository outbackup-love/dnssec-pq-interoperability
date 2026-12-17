"""Shared ML-DSA-44 and MTL full-signature verification helpers.

Used by Assay and Chain-ganger for algorithms 18 and 19.  cSHAKE128 is
implemented from SP 800-185; ML-DSA-44 verification is delegated to OpenSSL.
MTL draft 05 is the default and starts the RRSIG signature with the 0x01
MTL-Type octet.  Draft 07 omits that octet and starts with the condensed
signature Flags field.
"""
import hashlib
import os
import struct
import subprocess

# ---------- Keccak / cSHAKE128 (SP 800-185) ----------
MASK = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak_f(a):
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= RC[rnd]


def keccak(data, outlen, rate=168, suffix=0x04):
    state = [0] * 25
    msg = bytearray(data)
    msg.append(suffix)
    while len(msg) % rate != 0:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], 'little')
        keccak_f(state)
    out = b''
    while len(out) < outlen:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, 'little')
        if len(out) < outlen:
            keccak_f(state)
    return out[:outlen]


def left_encode(x):
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), 'big')
    return bytes([len(b)]) + b


def encode_string(s):
    return left_encode(len(s) * 8) + s


def bytepad(x, w):
    z = left_encode(w) + x
    return z + b'\x00' * ((w - len(z) % w) % w)


def cshake128(data, outlen, n=b'', s=b''):
    if not n and not s:
        return hashlib.shake_128(data).digest(outlen)
    return keccak(bytepad(encode_string(n) + encode_string(s), 168) + data, outlen)


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def mldsa_verify(msg, pub, sig, workdir):
    oid = bytes.fromhex('0609608648016503040311')  # id-ml-dsa-44
    algid = bytes.fromhex('300b') + oid
    bitstr = b'\x03' + der_len(len(pub) + 1) + b'\x00' + pub
    spki = b'\x30' + der_len(len(algid) + len(bitstr)) + algid + bitstr
    os.makedirs(workdir, exist_ok=True)
    pub_der = os.path.join(workdir, 'pq-pub.der')
    msg_bin = os.path.join(workdir, 'pq-msg.bin')
    sig_bin = os.path.join(workdir, 'pq-sig.bin')
    pub_pem = os.path.join(workdir, 'pq-pub.pem')
    open(pub_der, 'wb').write(spki)
    open(msg_bin, 'wb').write(msg)
    open(sig_bin, 'wb').write(sig)
    subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-in', pub_der,
                    '-out', pub_pem], check=True, capture_output=True)
    p = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pub_pem,
                        '-rawin', '-in', msg_bin, '-sigfile', sig_bin],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def _parse_signed_ladder(data, expected_sid):
    if len(data) < 38:
        return None, 'signature too short for ladder'
    lflags, lsid = struct.unpack('>H', data[0:2])[0], data[2:34]
    if lflags != 0 or lsid != expected_sid:
        return None, 'ladder flags/SID mismatch'
    rcount = struct.unpack('>H', data[34:36])[0]
    if rcount == 0:
        return None, 'empty ladder'
    roff = 36
    if len(data) < roff + 32 * rcount + 4:
        return None, 'truncated ladder'
    rungs = {}
    for _ in range(rcount):
        l, r = struct.unpack('>QQ', data[roff:roff + 16])
        if l > r:
            return None, 'ladder rung indexes reversed'
        rungs[(l, r)] = data[roff + 16:roff + 32]
        roff += 32
    signed_ladder = data[:roff]
    siglen = struct.unpack('>I', data[roff:roff + 4])[0]
    if siglen != 2420:
        return None, 'inner signature length is not 2420'
    if roff + 4 + siglen != len(data):
        return None, 'trailing bytes or truncated inner signature'
    inner_sig = data[roff + 4:roff + 4 + siglen]
    return {'signed_ladder': signed_ladder, 'rungs': rungs, 'inner_sig': inner_sig}, None


def mtl_verify(msg, sig, pubkey, workdir, draft='05', ladder_cache=None):
    if draft not in ('05', '07'):
        return False, False, f'unsupported MTL draft {draft}'
    if draft == '05':
        if not sig or sig[0] != 1:
            return False, False, 'not full (0x01)'
        b = sig[1:]
    else:
        if not sig:
            return False, False, 'empty signature'
        b = sig
    if len(b) < 76:
        return False, False, 'signature too short'
    flags, sid = struct.unpack('>H', b[0:2])[0], b[2:34]
    if flags != 0:
        return False, False, 'condensed flags not zero'
    randomizer = b[34:50]
    leaf = struct.unpack('>Q', b[50:58])[0]
    rung_left = struct.unpack('>Q', b[58:66])[0]
    rung_right = struct.unpack('>Q', b[66:74])[0]
    sibs = struct.unpack('>H', b[74:76])[0]
    if sibs > 64:
        return False, False, 'sibling hash count too large'
    expected_size = 1 << sibs
    if rung_right < rung_left or (rung_right - rung_left + 1) != expected_size:
        return False, False, 'rung size does not match sibling count'
    if (leaf & ~(expected_size - 1)) != rung_left:
        return False, False, 'rung left index does not contain leaf'
    condensed_len = 76 + 16 * sibs
    if len(b) < condensed_len:
        return False, False, 'truncated condensed signature'
    siblings = [b[76 + 16 * i:76 + 16 * (i + 1)] for i in range(sibs)]
    tail = b[condensed_len:]
    cache_key = (sid, pubkey)
    if tail:
        ladder, err = _parse_signed_ladder(tail, sid)
        if err:
            return False, False, err
        reused = False
    else:
        if draft == '05':
            return False, False, 'signature too short for ladder'
        ladder = ladder_cache.get(cache_key) if ladder_cache is not None else None
        if ladder is None:
            return False, False, 'condensed signature has no signed ladder'
        reused = True
    rungs = ladder['rungs']
    signed_ladder = ladder['signed_ladder']
    inner_sig = ladder['inner_sig']

    leaf_data = sid + randomizer + struct.pack('>Q', leaf) + b'\x00' + msg
    h = cshake128(leaf_data, 16, s=b'MTLLEAF')
    matched = False
    if sibs == 0:
        if (leaf, leaf) != (rung_left, rung_right):
            return False, False, 'zero-sibling path has wrong rung'
        matched = h == rungs.get((rung_left, rung_right))
    else:
        for i in range(1, sibs + 1):
            li = leaf & ~((1 << i) - 1)
            ri = li + (1 << i) - 1
            mid = li + (1 << (i - 1))
            sib = siblings[i - 1]
            data = sid + struct.pack('>QQ', li, ri)
            data += (h + sib) if leaf < mid else (sib + h)
            h = cshake128(data, 16, s=b'MTLINT')
            if i == sibs:
                if (li, ri) != (rung_left, rung_right):
                    return False, False, 'path did not end at target rung'
                matched = (h == rungs.get((rung_left, rung_right)))
    if not matched:
        return False, False, 'Merkle path mismatch'
    if reused:
        return matched, True, 'signed ladder reused for SID ' + sid.hex()
    ok, out = mldsa_verify(signed_ladder, pubkey, inner_sig, workdir)
    if ok and ladder_cache is not None:
        ladder_cache[cache_key] = ladder
    return matched, ok, out
