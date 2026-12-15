#!/usr/bin/env python3
"""Independent DNSSEC chain verifier from the root trust anchor to a child zone.

Verifies:
  root DNSKEY (RSA/SHA-256, alg 8) against root-anchors.txt trust anchors
  love. DS/DNSKEY (alg 13 ECDSA P-256)
  sk8scott.love. DS/DNSKEY (alg 13)
  child DS RRset and child DNSKEY DS digest matches (7/8/10/13/14/15/16/18/19)
  child zone signatures by verify-mtl19.py (7/8/10/13/14/15/16/18/19)

Uses live authoritative DNS via `dig`, OpenSSL for RSA/ECDSA, and has no
Verisign/Mtl/Unbound code.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(description='Independent DNSSEC chain verifier')
ap.add_argument('zone', nargs='?', default=os.path.join(
    HERE, "..", "evidence", "alg19-testzones-20261214", "zone",
    "quanta-classic.sk8scott.love.signed"))
ap.add_argument('root_anchor', nargs='?', default=os.path.join(HERE, "root-anchors.txt"))
ap.add_argument('--strict-chain', action='store_true', default=True,
                help='require a DS-matched key to sign the child DNSKEY RRset')
ap.add_argument('--require-algorithms', default='',
                help='optional comma-separated child algorithms for coverage; default from child DNSKEYs')
ap.add_argument('--at-time', default=None,
                help='evaluation time as YYYYMMDDHHMMSS or Unix time (default: now)')
ap.add_argument('--json', action='store_true',
                help='append a JSON result object as the final stdout line')
args = ap.parse_args()
ZONE = args.zone
ROOT_ANCHOR = args.root_anchor
VERIFY = os.path.join(HERE, "verify-mtl19.py")
WORK = os.environ.get("CHAIN_WORK", os.path.join(os.getcwd(), "chain-work"))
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
RSA_VERIFY_HASH = {7: "sha1", 8: "sha256", 10: "sha512"}
ECDSA_VERIFY = {13: ("sha256", 32), 14: ("sha384", 48)}
EDDSA_VERIFY = {15: 32, 16: 57}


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


def key_id(rdata):
    return hashlib.sha256(rdata).hexdigest()


def owner_label_count(owner):
    name = owner.rstrip('.').lower()
    if not name:
        return 0
    labels = name.split('.')
    if labels and labels[0] == '*':
        return len(labels) - 1
    return len(labels)


def key_is_usable(k):
    return (k['proto'] == 3 and (k['flags'] & 0x0100) != 0 and
            (k['flags'] & 0x0080) == 0)


def finish(code, chain_ok, crypto_ok, coverage_ok, denial_ok=None):
    print(f"CHAIN {'PASS' if chain_ok else 'FAIL'}")
    print(f"CRYPTO {'PASS' if crypto_ok else 'FAIL'}")
    print(f"COVERAGE {'PASS' if coverage_ok else 'FAIL'}")
    if denial_ok is None:
        print('DENIAL NOT_CHECKED')
    else:
        print(f"DENIAL {'PASS' if denial_ok else 'FAIL'}")
    print('ZONEMD NOT_CHECKED')
    print('PASS' if code == 0 else 'FAIL')
    if args.json:
        print(json.dumps({
            'chain_ok': bool(chain_ok),
            'crypto_ok': bool(crypto_ok),
            'coverage_ok': bool(coverage_ok),
            'denial_ok': denial_ok,
            'ok': code == 0,
        }, sort_keys=True))
    return code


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


def ecdsa_verify(msg, pub, sig, hash_name="sha256", size=32):
    if len(pub) != 2 * size or len(sig) != 2 * size:
        return False, f"bad ECDSA lengths {len(pub)}/{len(sig)}"
    if size == 32:
        algid = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
    else:
        algid = bytes.fromhex("301006072a8648ce3d020106052b81040022")
    bitstr = b"\x03" + der_len(len(pub) + 2) + b"\x00\x04" + pub
    spki = b"\x30" + der_len(len(algid) + len(bitstr)) + algid + bitstr
    r = int.from_bytes(sig[:size], "big")
    s = int.from_bytes(sig[size:], "big")
    body = der_int(r) + der_int(s)
    der = b"\x30" + der_len(len(body)) + body
    open(f"{WORK}/ec-pub.der", "wb").write(spki)
    open(f"{WORK}/ec-msg.bin", "wb").write(msg)
    open(f"{WORK}/ec-sig.der", "wb").write(der)
    subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER",
                    "-in", f"{WORK}/ec-pub.der", "-out", f"{WORK}/ec-pub.pem"],
                   check=True, capture_output=True)
    p = subprocess.run(["openssl", "dgst", f"-{hash_name}", "-verify", f"{WORK}/ec-pub.pem",
                        "-signature", f"{WORK}/ec-sig.der", f"{WORK}/ec-msg.bin"],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def eddsa_verify(msg, pub, sig, alg):
    size = EDDSA_VERIFY[alg]
    expected_sig = 64 if alg == 15 else 114
    if len(pub) != size or len(sig) != expected_sig:
        return False, f"bad EdDSA lengths {len(pub)}/{len(sig)}"
    oid = bytes.fromhex("06032b6570" if alg == 15 else "06032b6571")
    algid = b"\x30" + der_len(len(oid)) + oid
    bitstr = b"\x03" + der_len(len(pub) + 1) + b"\x00" + pub
    spki = b"\x30" + der_len(len(algid) + len(bitstr)) + algid + bitstr
    open(f"{WORK}/ed-pub.der", "wb").write(spki)
    open(f"{WORK}/ed-msg.bin", "wb").write(msg)
    open(f"{WORK}/ed-sig.bin", "wb").write(sig)
    subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER",
                    "-in", f"{WORK}/ed-pub.der", "-out", f"{WORK}/ed-pub.pem"],
                   check=True, capture_output=True)
    p = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey",
                        f"{WORK}/ed-pub.pem", "-rawin", "-in", f"{WORK}/ed-msg.bin",
                        "-sigfile", f"{WORK}/ed-sig.bin"],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip() + p.stderr.strip()


def rsa_verify(msg, pub, sig, hash_name="sha256"):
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
    p = subprocess.run(["openssl", "dgst", f"-{hash_name}", "-verify", f"{WORK}/rsa-pub.pem",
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


def keys_from_rrset(rrset):
    keys = []
    for rr in rrset:
        flags, proto, alg = int(rr["rdata"][0]), int(rr["rdata"][1]), int(rr["rdata"][2])
        key = base64.b64decode("".join(rr["rdata"][3:]))
        rdata = struct.pack(">HBB", flags, proto, alg) + key
        keys.append({
            "owner": rr.get("owner", ".").lower(),
            "flags": flags, "proto": proto, "alg": alg, "key": key,
            "rdata": rdata, "tag": keytag(rdata), "keyid": key_id(rdata),
        })
    return keys


def parse_anchor(path):
    keys = []
    for raw in open(path):
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        p = line.split()
        if "DNSKEY" not in p:
            continue
        i = p.index("DNSKEY")
        owner = p[0].lower()
        flags, proto, alg = int(p[i + 1]), int(p[i + 2]), int(p[i + 3])
        key = base64.b64decode("".join(p[i + 4:]))
        rdata = struct.pack(">HBB", flags, proto, alg) + key
        keys.append({
            "owner": owner, "flags": flags, "proto": proto, "alg": alg,
            "key": key, "rdata": rdata, "tag": keytag(rdata),
            "keyid": key_id(rdata),
        })
    if not keys:
        raise RuntimeError("no root DNSKEY in anchor file")
    return keys


def verify_sigs(rrset, sigs, keys, label, expected_signer=None,
                require_keyids=None, required_algs=None):
    crypto_ok = True
    coverage_ok = True
    auth_ok = True
    valid_keyids = set()
    valid_algs = set()
    if not rrset:
        print(f"  {label}: empty RRset")
        return {'crypto_ok': False, 'coverage_ok': False, 'auth_ok': False,
                'valid_keyids': set(), 'valid_algs': set()}
    rr_owner = rrset[0]["owner"].lower()
    rr_type = rrset[0]["type"]
    expected_labels = owner_label_count(rr_owner)
    by_key = {}
    for k in keys:
        if key_is_usable(k):
            by_key.setdefault((k["alg"], k["tag"]), []).append(k)
    for rsig in sigs:
        if expected_signer is not None and rsig["signer"].lower() != expected_signer.lower():
            print(f"  {label}: signer mismatch {rsig['signer']} != {expected_signer}")
            crypto_ok = False
            continue
        if rsig["covered"] != rr_type:
            print(f"  {label}: RRSIG covered type {rsig['covered']} != RRset type {rr_type}")
            crypto_ok = False
            continue
        if rsig["labels"] != expected_labels:
            print(f"  {label}: RRSIG labels {rsig['labels']} != expected {expected_labels}")
            crypto_ok = False
            continue
        if not (rsig["inc"] <= EVAL_TIME <= rsig["exp"]):
            state = "not yet valid" if EVAL_TIME < rsig["inc"] else "expired"
            print(f"  {label}: RRSIG tag={rsig['tag']} {state} at evaluation time")
            crypto_ok = False
            continue
        candidates = [k for k in by_key.get((rsig["alg"], rsig["tag"]), [])
                      if expected_signer is None or k["owner"].lower() == expected_signer.lower()]
        if not candidates:
            print(f"  {label}: no usable key for RRSIG tag {rsig['tag']} alg {rsig['alg']}")
            crypto_ok = False
            continue
        msg = signed_message(rrset, rsig)
        matched = set()
        for k in candidates:
            if k["alg"] in ECDSA_VERIFY:
                hash_name, size = ECDSA_VERIFY[k["alg"]]
                good, out = ecdsa_verify(msg, k["key"], rsig["sig"],
                                         hash_name=hash_name, size=size)
            elif k["alg"] in EDDSA_VERIFY:
                good, out = eddsa_verify(msg, k["key"], rsig["sig"], k["alg"])
            elif k["alg"] in RSA_VERIFY_HASH:
                good, out = rsa_verify(msg, k["key"], rsig["sig"],
                                       hash_name=RSA_VERIFY_HASH[k["alg"]])
            else:
                good, out = False, f"unsupported algorithm {k['alg']}"
            print(f"  {label}: RRSIG tag={rsig['tag']} alg={k['alg']} "
                  f"keyid={k['keyid'][:16]} {'OK' if good else 'FAIL'} ({out})")
            if good:
                matched.add(k["keyid"])
                valid_algs.add(k["alg"])
        if matched:
            valid_keyids |= matched
        else:
            crypto_ok = False
    if not valid_keyids:
        print(f"  {label}: no valid signature")
        crypto_ok = False
    if require_keyids is not None and not (valid_keyids & set(require_keyids)):
        print(f"  {label}: no valid signature from exact required key(s) "
              f"{sorted(require_keyids)}")
        auth_ok = False
    if required_algs:
        missing = sorted(set(required_algs) - valid_algs)
        if missing:
            print(f"  {label}: missing required algorithm signature(s): {missing}")
            coverage_ok = False
    return {'crypto_ok': crypto_ok, 'coverage_ok': coverage_ok, 'auth_ok': auth_ok,
            'valid_keyids': valid_keyids, 'valid_algs': valid_algs}


def matching_ds(child_apex, child_keys, ds_rrset):
    matched = []
    seen = set()
    for ds in ds_rrset:
        kt, alg, dt = int(ds["rdata"][0]), int(ds["rdata"][1]), int(ds["rdata"][2])
        digest = ds["rdata"][3].upper()
        hit = None
        for k in child_keys:
            if not key_is_usable(k):
                continue
            if not (k["flags"] & 0x0100):
                continue
            if k["tag"] != kt or k["alg"] != alg:
                continue
            if dt == 2:
                exp = hashlib.sha256(wire_name(child_apex) + k["rdata"]).hexdigest().upper()
            elif dt == 1:
                exp = hashlib.sha1(wire_name(child_apex) + k["rdata"]).hexdigest().upper()
            elif dt == 4:
                exp = hashlib.sha384(wire_name(child_apex) + k["rdata"]).hexdigest().upper()
            else:
                exp = "UNSUPPORTED"
            if exp == digest:
                hit = k
                break
        if hit is None:
            print(f"  DS {kt} {alg} {dt} does not match any child KSK")
            return None
        if hit["keyid"] not in seen:
            seen.add(hit["keyid"])
            matched.append(hit)
        print(f"  DS {kt} {alg} {dt}: matches child DNSKEY tag {hit['tag']} "
              f"keyid={hit['keyid'][:16]}")
    if not matched:
        print("  DS RRset matched no child KSK")
        return None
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
    keys = []
    apex = None
    for raw in open(path):
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        p = line.split()
        if len(p) > 7 and p[3].upper() == "DNSKEY":
            owner = p[0].lower()
            if apex is None:
                apex = owner
            elif owner != apex:
                raise RuntimeError(f"DNSKEY owner {owner} != {apex}")
            flags, proto, alg = int(p[4]), int(p[5]), int(p[6])
            key = base64.b64decode("".join(p[7:]))
            rdata = struct.pack(">HBB", flags, proto, alg) + key
            keys.append({
                "owner": owner, "flags": flags, "proto": proto, "alg": alg,
                "key": key, "rdata": rdata, "tag": keytag(rdata),
                "keyid": key_id(rdata),
            })
    if not apex or not keys:
        raise RuntimeError("no DNSKEY in child zone")
    return apex, keys


def main():
    print(f"zone: {ZONE}")
    print(f"root anchor: {ROOT_ANCHOR}")
    anchor_keys = parse_anchor(ROOT_ANCHOR)
    print("root anchors:", {k["tag"]: (k["flags"], k["alg"], len(k["key"])) for k in anchor_keys})

    # 1. Root DNSKEY anchored by root-anchors.txt.
    (root_rr, root_sigs), srv = fetch(["198.41.0.4"], ".", "DNSKEY")
    root_keys = keys_from_rrset(root_rr)
    print(f"root DNSKEY from {srv}: {len(root_rr)} keys")
    usable_anchors = [k for k in anchor_keys if key_is_usable(k)]
    usable_root = [k for k in root_keys if key_is_usable(k)]
    anchor_ids = {k["keyid"] for k in usable_anchors}
    root_ids = {k["keyid"] for k in usable_root}
    anchor_present = anchor_ids & root_ids
    if not usable_anchors:
        print("FAIL: no usable root anchor key (protocol/flags/revocation check)")
        return finish(1, False, True, True)
    if not anchor_present:
        print("FAIL: no exact root anchor key present in root DNSKEY RRset")
        return finish(1, False, True, True)
    root_algs = sorted({k["alg"] for k in usable_root})
    if not root_algs:
        print("FAIL: no usable root DNSKEY algorithm")
        return finish(1, False, True, True)
    res = verify_sigs(root_rr, root_sigs, root_keys, "root DNSKEY",
                      expected_signer=".", require_keyids=anchor_present,
                      required_algs=root_algs)
    chain_ok = res["auth_ok"]
    crypto_ok = res["crypto_ok"]
    coverage_ok = res["coverage_ok"]
    if not (chain_ok and crypto_ok and coverage_ok):
        return finish(1, chain_ok, crypto_ok, coverage_ok)

    prev_keys = root_keys
    prev_algs = root_algs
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
        res = verify_sigs(ds_rr, ds_sigs, prev_keys, f"DS {zone}",
                          expected_signer=prev_name, required_algs=prev_algs)
        chain_ok &= res["auth_ok"]
        crypto_ok &= res["crypto_ok"]
        coverage_ok &= res["coverage_ok"]
        if not (chain_ok and crypto_ok and coverage_ok):
            return finish(1, chain_ok, crypto_ok, coverage_ok)

        if zi == len(zones) - 1:
            # Final child from local signed zone: match parent DS to exact
            # DNSKEY RDATA, then verify the complete zone with the Assay.
            print("child DNSKEY from signed zone file")
            matched = matching_ds(apex, child_keys, ds_rr)
            if not matched:
                chain_ok = False
                return finish(1, chain_ok, crypto_ok, coverage_ok)
            child_algs = sorted({k["alg"] for k in child_keys if key_is_usable(k)})
            if not child_algs:
                print("FAIL: no usable child DNSKEY algorithm")
                chain_ok = False
                return finish(1, chain_ok, crypto_ok, coverage_ok)
            signer_arg = ",".join(
                f"{k['alg']}:{k['tag']}:{k['keyid']}" for k in matched)
            req_algs = args.require_algorithms.strip() or ",".join(str(a) for a in child_algs)
            cmd = [sys.executable, VERIFY, ZONE,
                   '--require-dnskey-signers', signer_arg,
                   '--require-algorithms', req_algs, '--json']
            if args.at_time:
                cmd += ['--at-time', args.at_time]
            p = subprocess.run(cmd, capture_output=True, text=True,
                               env={**os.environ, "MTL19_WORK": WORK})
            child_result = None
            for line in reversed(p.stdout.strip().splitlines()):
                try:
                    candidate = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if isinstance(candidate, dict) and 'ok' in candidate:
                    child_result = candidate
                    break
            tail = "\n".join(p.stdout.strip().splitlines()[-12:])
            print(tail)
            denial_ok = None
            if child_result is None:
                crypto_ok = False
                coverage_ok = False
                chain_ok = False
            else:
                if not child_result.get('crypto_ok'):
                    crypto_ok = False
                if not child_result.get('coverage_ok'):
                    coverage_ok = False
                if not child_result.get('dnskey_signers_ok'):
                    chain_ok = False
                if child_result.get('denial_ok') is False:
                    denial_ok = False
                elif child_result.get('denial_ok') is True:
                    denial_ok = True
                if not child_result.get('ok'):
                    chain_ok = False
                    crypto_ok = crypto_ok and bool(child_result.get('crypto_ok'))
                    coverage_ok = coverage_ok and bool(child_result.get('coverage_ok'))
            ok = p.returncode == 0 and chain_ok and crypto_ok and coverage_ok and denial_ok is not False
            return finish(0 if ok else 1, chain_ok, crypto_ok, coverage_ok, denial_ok)

        servers = discover_servers(zone)
        print(f"authoritative candidates: {servers[:4]}")
        (dnskey_rr, dnskey_sigs), key_srv = fetch(servers, zone, "DNSKEY")
        keys = keys_from_rrset(dnskey_rr)
        print(f"DNSKEY from {key_srv}: {len(dnskey_rr)} keys")
        zone_algs = sorted({k["alg"] for k in keys if key_is_usable(k)})
        if not zone_algs:
            print(f"FAIL: no usable DNSKEY algorithm for {zone}")
            chain_ok = False
            return finish(1, chain_ok, crypto_ok, coverage_ok)
        res = verify_sigs(dnskey_rr, dnskey_sigs, keys, f"DNSKEY {zone}",
                          expected_signer=zone, required_algs=zone_algs)
        chain_ok &= res["auth_ok"]
        crypto_ok &= res["crypto_ok"]
        coverage_ok &= res["coverage_ok"]
        if not (chain_ok and crypto_ok and coverage_ok):
            return finish(1, chain_ok, crypto_ok, coverage_ok)
        matched = matching_ds(zone, keys, ds_rr)
        if not matched:
            chain_ok = False
            return finish(1, chain_ok, crypto_ok, coverage_ok)
        matched_ids = {k["keyid"] for k in matched}
        if not (res["valid_keyids"] & matched_ids):
            print(f"FAIL: exact DS-matched KSK did not sign DNSKEY for {zone}")
            chain_ok = False
            return finish(1, chain_ok, crypto_ok, coverage_ok)
        prev_keys, prev_algs, prev_servers, prev_name = keys, zone_algs, servers, zone

    print("FAIL: chain ended unexpectedly")
    return finish(1, False, crypto_ok, coverage_ok)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("FAIL:", exc)
        sys.exit(1)
