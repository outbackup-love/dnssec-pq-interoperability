#!/usr/bin/env python3
"""Independent DNSSEC chain verifier from the root trust anchor to a child zone.

Verifies:
  root DNSKEY (RSA/SHA-256, alg 8) against root-anchors.txt trust anchors
  love. DS/DNSKEY (alg 13 ECDSA P-256)
  sk8scott.love. DS/DNSKEY (alg 13)
  child DS RRset and child DNSKEY DS digest matches (13/18/19)
  child zone signatures by verify-mtl19.py (8/13/18/19)

Uses live authoritative DNS via `dig`, OpenSSL for RSA/ECDSA, and has no
Verisign/Mtl/Unbound code.
"""
import argparse
import base64
import datetime
import hashlib
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(description='Independent DNSSEC chain verifier')
ap.add_argument('zone', nargs='?', default=os.path.join(
    HERE, "../../../evidence/alg19-testzones-20261214/zone/quanta-classic.sk8scott.love.signed"))
ap.add_argument('root_anchor', nargs='?', default=os.path.join(HERE, "root-anchors.txt"))
ap.add_argument('--strict-chain', action='store_true', default=True,
                help='require a DS-matched key to sign the child DNSKEY RRset')
ap.add_argument('--at-time', default=None,
                help='evaluation time as YYYYMMDDHHMMSS or Unix time (default: now)')
args = ap.parse_args()
ZONE = args.zone
ROOT_ANCHOR = args.root_anchor
VERIFY = os.path.join(HERE, "verify-mtl19.py")
WORK = os.environ.get("CHAIN_WORK", "/home/drives/agents/scratch/alg19/verify-chain-run")
os.makedirs(WORK, exist_ok=True)


def parse_eval_time(value):
    if value is None or value == '' or value == 'now':
        return int(time.time())
    if value.isdigit() and len(value) == 14:
        return int(datetime.datetime.strptime(value, '%Y%m%d%H%M%S')
                   .replace(tzinfo=datetime.timezone.utc).timestamp())
    return int(value)


EVAL_TIME = parse_eval_time(args.at_time)

TYPE = {"A": 1, "NS": 2, "SOA": 6, "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48}


def wire_name(name):
    name = name.rstrip(".").lower()
    out = b""
    if name:
        for label in name.split("."):
            out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_int(x):
    if isinstance(x, int):
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    else:
        b = x.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + der_len(len(b)) + b


def keytag(rdata):
    s = 0
    for i, b in enumerate(rdata):
        s += b if (i & 1) else b << 8
    s += (s >> 16) & 0xffff
    return s & 0xffff


def rdata_wire(rr):
    if rr["type"] == "DNSKEY":
        flags, proto, alg = (int(rr["rdata"][0]), int(rr["rdata"][1]), int(rr["rdata"][2]))
        key = base64.b64decode("".join(rr["rdata"][3:]))
        return struct.pack(">HBB", flags, proto, alg) + key
    if rr["type"] == "DS":
        kt, alg, dt = (int(rr["rdata"][0]), int(rr["rdata"][1]), int(rr["rdata"][2]))
        return struct.pack(">HBB", kt, alg, dt) + bytes.fromhex(rr["rdata"][3])
    raise ValueError(rr["type"])


def signed_message(rrset, rsig):
    data = (struct.pack(">HBBIIIH", TYPE[rsig["covered"]], rsig["alg"], rsig["labels"],
                        rsig["ottl"], rsig["exp"], rsig["inc"], rsig["tag"]) +
            wire_name(rsig["signer"]))
    for rr in sorted(rrset, key=rdata_wire):
        rd = rdata_wire(rr)
        data += (wire_name(rr["owner"]) +
                 struct.pack(">HHIH", TYPE[rr["type"]], 1, rsig["ottl"], len(rd)) + rd)
    return data


def ecdsa_verify(msg, pub, sig):
    if len(pub) != 64 or len(sig) != 64:
        return False, f"bad ECDSA lengths {len(pub)}/{len(sig)}"
    algid = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
    bitstr = b"\x03" + der_len(len(pub) + 2) + b"\x00\x04" + pub
    spki = b"\x30" + der_len(len(algid) + len(bitstr)) + algid + bitstr
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    body = der_int(r) + der_int(s)
    der = b"\x30" + der_len(len(body)) + body
    open(f"{WORK}/ec-pub.der", "wb").write(spki)
    open(f"{WORK}/ec-msg.bin", "wb").write(msg)
    open(f"{WORK}/ec-sig.der", "wb").write(der)
    subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER",
                    "-in", f"{WORK}/ec-pub.der", "-out", f"{WORK}/ec-pub.pem"],
                   check=True, capture_output=True)
    p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{WORK}/ec-pub.pem",
                        "-signature", f"{WORK}/ec-sig.der", f"{WORK}/ec-msg.bin"],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def rsa_verify(msg, pub, sig):
    if not pub:
        return False, "empty RSA key"
    if pub[0] == 0:
        elen = int.from_bytes(pub[1:3], "big")
        e = pub[3:3 + elen]
        n = pub[3 + elen:]
    else:
        elen = pub[0]
        e = pub[1:1 + elen]
        n = pub[1 + elen:]
    if not e or not n:
        return False, "bad RSA key"
    algid = bytes.fromhex("300d06092a864886f70d0101010500")
    rsapub = der_int(n) + der_int(e)
    rsapub_seq = b"\x30" + der_len(len(rsapub)) + rsapub
    bitstr = b"\x03" + der_len(len(rsapub_seq) + 1) + b"\x00" + rsapub_seq
    spki = b"\x30" + der_len(len(algid) + len(bitstr)) + algid + bitstr
    open(f"{WORK}/rsa-pub.der", "wb").write(spki)
    open(f"{WORK}/rsa-msg.bin", "wb").write(msg)
    open(f"{WORK}/rsa-sig.bin", "wb").write(sig)
    subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER",
                    "-in", f"{WORK}/rsa-pub.der", "-out", f"{WORK}/rsa-pub.pem"],
                   check=True, capture_output=True)
    p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{WORK}/rsa-pub.pem",
                        "-signature", f"{WORK}/rsa-sig.bin", f"{WORK}/rsa-msg.bin"],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def dig_short(server, name, rtype, dnssec=False):
    cmd = ["dig", "+short"]
    if dnssec:
        cmd += ["+dnssec", "+tcp"]
    cmd += ["+time=5", "+tries=2", "@" + server, name, rtype]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if not any(line.strip() and not line.startswith(";") for line in p.stdout.splitlines()):
        raise RuntimeError(f"dig failed {name} {rtype} @{server}: {p.stderr.strip()[:120]}")
    return p.stdout


def parse_rrset(out, owner, rtype):
    owner = owner.lower()
    if not owner.endswith("."):
        owner += "."
    rrset, sigs = [], []
    for raw in out.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        p = line.split()
        if not p:
            continue
        if p[0] == rtype:
            covered = p[0]
            alg = int(p[1])
            labels = int(p[2])
            ottl = int(p[3])
            exp = int(datetime.datetime.strptime(p[4], "%Y%m%d%H%M%S")
                      .replace(tzinfo=datetime.timezone.utc).timestamp())
            inc = int(datetime.datetime.strptime(p[5], "%Y%m%d%H%M%S")
                      .replace(tzinfo=datetime.timezone.utc).timestamp())
            tag = int(p[6])
            signer = p[7].lower()
            sig = base64.b64decode("".join(p[8:]))
            sigs.append({"owner": owner, "type": "RRSIG", "covered": covered, "alg": alg,
                         "labels": labels, "ottl": ottl, "exp": exp, "inc": inc,
                         "tag": tag, "signer": signer, "sig": sig})
        elif rtype == "DNSKEY":
            flags, proto, alg = int(p[0]), int(p[1]), int(p[2])
            key = "".join(p[3:])
            rrset.append({"owner": owner, "type": "DNSKEY",
                          "rdata": [str(flags), str(proto), str(alg), key]})
        elif rtype == "DS":
            kt, alg, dt = int(p[0]), int(p[1]), int(p[2])
            digest = "".join(p[3:]).upper()
            rrset.append({"owner": owner, "type": "DS",
                          "rdata": [str(kt), str(alg), str(dt), digest]})
        else:
            raise RuntimeError(f"unexpected dig line for {rtype}: {line[:80]}")
    if not rrset or not sigs:
        raise RuntimeError(f"missing RRset or RRSIG for {owner} {rtype}")
    return rrset, sigs


def keymap_of(rrset):
    m = {}
    for rr in rrset:
        flags, proto, alg = int(rr["rdata"][0]), int(rr["rdata"][1]), int(rr["rdata"][2])
        key = base64.b64decode("".join(rr["rdata"][3:]))
        rdata = struct.pack(">HBB", flags, proto, alg) + key
        m[keytag(rdata)] = (flags, alg, key)
    return m


def parse_anchor(path):
    m = {}
    for raw in open(path):
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        p = line.split()
        if "DNSKEY" not in p:
            continue
        i = p.index("DNSKEY")
        flags, proto, alg = int(p[i + 1]), int(p[i + 2]), int(p[i + 3])
        key = base64.b64decode("".join(p[i + 4:]))
        rdata = struct.pack(">HBB", flags, proto, alg) + key
        m[keytag(rdata)] = (flags, alg, key)
    if not m:
        raise RuntimeError("no root DNSKEY in anchor file")
    return m


def verify_sigs(rrset, sigs, keys, label, expected_signer=None, require_tags=None):
    ok = True
    valid_tags = set()
    for rsig in sigs:
        if expected_signer is not None and rsig["signer"] != expected_signer.lower():
            print(f"  {label}: signer mismatch {rsig['signer']} != {expected_signer}")
            ok = False
            continue
        if not (rsig["inc"] <= EVAL_TIME <= rsig["exp"]):
            state = "not yet valid" if EVAL_TIME < rsig["inc"] else "expired"
            print(f"  {label}: RRSIG tag={rsig['tag']} {state} at evaluation time")
            ok = False
            continue
        if rsig["tag"] not in keys:
            print(f"  {label}: no key for RRSIG tag {rsig['tag']}")
            ok = False
            continue
        flags, alg, pub = keys[rsig["tag"]]
        if alg != rsig["alg"]:
            print(f"  {label}: key alg {alg} != RRSIG alg {rsig['alg']}")
            ok = False
            continue
        msg = signed_message(rrset, rsig)
        if alg == 13:
            good, out = ecdsa_verify(msg, pub, rsig["sig"])
        elif alg == 8:
            good, out = rsa_verify(msg, pub, rsig["sig"])
        else:
            good, out = False, f"unsupported algorithm {alg}"
        print(f"  {label}: RRSIG tag={rsig['tag']} alg={alg} {'OK' if good else 'FAIL'} ({out})")
        ok &= good
        if good:
            valid_tags.add(rsig["tag"])
    if not valid_tags:
        print(f"  {label}: no valid signature")
        ok = False
    if require_tags is not None and not (valid_tags & set(require_tags)):
        print(f"  {label}: no valid signature from anchored key(s) {sorted(require_tags)}")
        ok = False
    return ok, valid_tags


def matching_ds(child_apex, child_keys, ds_rrset):
    matched = []
    for ds in ds_rrset:
        kt, alg, dt = int(ds["rdata"][0]), int(ds["rdata"][1]), int(ds["rdata"][2])
        digest = ds["rdata"][3].upper()
        hit = None
        for tag, (flags, ka, key) in child_keys.items():
            if flags == 257 and tag == kt and ka == alg:
                rdata = struct.pack(">HBB", flags, 3, ka) + key
                if dt == 2:
                    exp = hashlib.sha256(wire_name(child_apex) + rdata).hexdigest().upper()
                elif dt == 1:
                    exp = hashlib.sha1(wire_name(child_apex) + rdata).hexdigest().upper()
                else:
                    exp = "UNSUPPORTED"
                if exp == digest:
                    hit = tag
                    break
        if hit is None:
            print(f"  DS {kt} {alg} {dt} does not match any child KSK")
            return None
        print(f"  DS {kt} {alg} {dt}: matches child KSK tag {hit}")
        matched.append((alg, hit))
    return matched


def discover_servers(zone):
    try:
        ns_names = [x.strip() for x in dig_short("1.1.1.1", zone, "NS").splitlines() if x.strip()]
        addrs = []
        for ns in ns_names:
            try:
                addrs += [x.strip() for x in dig_short("1.1.1.1", ns, "A").splitlines() if x.strip()]
            except Exception:
                pass
        if addrs:
            return addrs
    except Exception as exc:
        print(f"  NS discovery failed for {zone}: {exc}")
    return ["1.1.1.1"]


def fetch(servers, name, rtype):
    last = None
    for srv in servers:
        try:
            out = dig_short(srv, name, rtype, dnssec=True)
            return parse_rrset(out, name, rtype), srv
        except Exception as exc:
            last = exc
    raise RuntimeError(f"could not fetch {name} {rtype}: {last}")


def child_dnskeys_from_zone(path):
    keys = {}
    apex = None
    for raw in open(path):
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        p = line.split()
        if len(p) > 7 and p[3] == "DNSKEY":
            owner = p[0].lower()
            apex = apex or owner
            flags, proto, alg = int(p[4]), int(p[5]), int(p[6])
            key = base64.b64decode("".join(p[7:]))
            rdata = struct.pack(">HBB", flags, proto, alg) + key
            keys[keytag(rdata)] = (flags, alg, key, owner)
    if not apex:
        raise RuntimeError("no DNSKEY in child zone")
    return apex, keys


def main():
    print(f"zone: {ZONE}")
    print(f"root anchor: {ROOT_ANCHOR}")
    anchor_keys = parse_anchor(ROOT_ANCHOR)
    print("root anchors:", {k: (v[0], v[1], len(v[2])) for k, v in anchor_keys.items()})

    # 1. Root DNSKEY anchored by root-anchors.txt.
    (root_rr, root_sigs), srv = fetch(["198.41.0.4"], ".", "DNSKEY")
    root_keys = keymap_of(root_rr)
    print(f"root DNSKEY from {srv}: {len(root_rr)} keys")
    anchor_present = [t for t, (f, a, k) in anchor_keys.items()
                      if t in root_keys and root_keys[t] == (f, a, k)]
    if not anchor_present:
        print("FAIL: no root anchor key present in root DNSKEY RRset")
        return 1
    ok, valid_root = verify_sigs(root_rr, root_sigs, root_keys, "root DNSKEY",
                                 expected_signer=".", require_tags=anchor_present)
    if not ok:
        return 1

    prev_keys = root_keys
    prev_servers = ["198.41.0.4"]
    prev_name = "."

    apex, child_keys = child_dnskeys_from_zone(ZONE)
    labels = apex.rstrip(".").split(".")
    zones = [".".join(labels[i:]) + "." for i in range(len(labels) - 1, 0, -1)]
    if not zones or zones[-1] != apex:
        zones.append(apex)

    for zi, zone in enumerate(zones):
        print(f"\n== {zone} ==")
        (ds_rr, ds_sigs), ds_srv = fetch(prev_servers, zone, "DS")
        print(f"DS from {ds_srv}")
        ok, _ = verify_sigs(ds_rr, ds_sigs, prev_keys, f"DS {zone}",
                            expected_signer=prev_name)
        if not ok:
            return 1

        if zi == len(zones) - 1:
            # Final child from local signed zone: verify all signatures with the
            # independent verifier, then match parent DS to local KSKs.
            print("child DNSKEY from signed zone file")
            local = {tag: (f, a, k) for tag, (f, a, k, owner) in child_keys.items()}
            matched = matching_ds(apex, local, ds_rr)
            if not matched:
                return 1
            signer_arg = ",".join(f"{alg}:{tag}" for alg, tag in matched)
            cmd = [sys.executable, VERIFY, ZONE,
                   '--require-dnskey-signers', signer_arg]
            if args.at_time:
                cmd += ['--at-time', args.at_time]
            p = subprocess.run(cmd, capture_output=True, text=True,
                               env={**os.environ, "MTL19_WORK": WORK})
            tail = "\n".join(p.stdout.strip().splitlines()[-6:])
            print(tail)
            if p.returncode != 0 or "PASS" not in p.stdout:
                print("FAIL: child zone verifier failed or no DS-matched KSK signed DNSKEY")
                return 1
            print("PASS")
            return 0

        servers = discover_servers(zone)
        print(f"authoritative candidates: {servers[:4]}")
        (dnskey_rr, dnskey_sigs), key_srv = fetch(servers, zone, "DNSKEY")
        keys = keymap_of(dnskey_rr)
        print(f"DNSKEY from {key_srv}: {len(dnskey_rr)} keys")
        ok, valid_tags = verify_sigs(dnskey_rr, dnskey_sigs, keys, f"DNSKEY {zone}",
                                     expected_signer=zone)
        if not ok:
            return 1
        matched = matching_ds(zone, keys, ds_rr)
        if not matched:
            return 1
        matched_tags = {tag for _alg, tag in matched}
        if not (valid_tags & matched_tags):
            print(f"FAIL: no DS-matched KSK signed DNSKEY for {zone}")
            return 1
        prev_keys, prev_servers, prev_name = keys, servers, zone

    print("FAIL: chain ended unexpectedly")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("FAIL:", exc)
        sys.exit(1)
