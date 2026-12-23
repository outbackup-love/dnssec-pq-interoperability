"""Offline regression test for the archived draft-07 lab profile. Python 3.10+."""
import argparse
import base64
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "experiments/ladder-longing/data"
FIX = ROOT / "fixtures/ladder-longing/a6"

def check(condition, message):
    if not condition:
        raise AssertionError(message)

def rows(name):
    with (DATA / (name + ".csv")).open(newline="") as f:
        return list(csv.DictReader(f))

def cost(n):
    # Decompose by taking the largest remaining complete subtree each time.
    left, depths = n, []
    while left:
        d = left.bit_length() - 1
        depths.append(d)
        left -= 1 << d
    tail = 2460 + 32 * len(depths)
    proofs = 76*n + 16*sum(d*(1 << d) for d in depths)
    return proofs + n*tail, proofs + tail, 2*n-len(depths), depths[-1]

def totals(plan):
    return tuple(sum(col) for col in list(zip(*(cost(n) for n in plan)))[:3])

def model(planner):
    check(cost(127)[1] == 22608 and cost(128)[1] == 26556, "127/128 boundary")
    check(totals([127]*32+[32])[1] == 730940, "4096 fixed-127 with remainder")
    pairs = json.loads((DATA / "paired.json").read_bytes())["model"]
    check([p["swaps"] for p in pairs] == list(range(7)), "pair coverage")
    for i,p in enumerate(pairs):
        plan = [125]*i + [126]*(126-2*i) + [127]*(4+i)
        full, dedup, _ = totals(plan)
        check(full == p["full"] == 46047168 + 4032*i and dedup == p["dedup"] == 2925432, p)
    nodes, zones = rows("node-sweep"), rows("complete-zones")
    check((len(nodes),len(zones)) == (140,32), "study row counts")
    for r in nodes + zones:
        plan = [int(v) for v in r.get("batch_sizes",r["n"]).split(";")]
        check(all(v > 0 for v in plan) and sum(plan) == int(r["n"]), "partition")
        full,dedup,calls = totals(plan)
        check((full,dedup) == (int(r["full_payload_bytes"]),int(r["dedup_payload_bytes"])), plan)
        if "signature_hash_calls_total" in r:
            check(calls == int(r["signature_hash_calls_total"]), plan)
    if planner:
        spec = importlib.util.spec_from_file_location("planner", planner)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for n in [*range(1,513),1023,1024,1025,4095,4096,4097,16383,16384]:
            result = module.payload_model(n)
            check(cost(n) == tuple(result[k] for k in ("full_total_bytes", "dedup_total_bytes",
                  "hash_calls_total", "proof_depth_min")), n)
        print("PASS planner agreement at 520 sizes")
    print("PASS 172 A6 model rows, 4096 remainder and seven pair plans")

def signed_rows():
    reference = {(int(r["n"]),r["policy"]):r for r in rows("node-sweep")
                 if r["workload"] == "mixed_hot_cold"}
    for n,policy in [(31,"canonical"),(31,"frequency"),(127,"canonical"),(128,"canonical")]:
        for mode in ("full","dedup"):
            zone = FIX / f"{n}-{policy}-{mode}.signed"
            ref = reference[n,policy]
            check(hashlib.sha256(zone.read_bytes()).hexdigest() == ref["signed_sha256_"+mode], zone)
            records = [s.split() for s in zone.read_text().splitlines() if "\tRRSIG\t" in s]
            lengths = [len(base64.b64decode(r[-1],validate=True)) for r in records if r[4] != "DNSKEY"]
            check(len(records) == n+1 and len(lengths) == n and all(r[5]=="19" for r in records),zone)
            check(sum(lengths) == int(ref[mode+"_payload_bytes"]),zone)
            check(sum(x >= 2460 for x in lengths) == (1 if mode=="dedup" else n),zone)
            yield zone, FIX / f"zone-{n}.ds"

def verify(toolkit, cases, strict):
    with tempfile.TemporaryDirectory() as tmp:
        def assay(zone,ds,expected=True,alg="19"):
            cmd = [sys.executable,str(toolkit/"Assay"),str(zone),"--at-time","20261222000000",
                   "--require-algorithms",alg,"--ds-file",str(ds),"--json"]
            if alg == "19":
                cmd += ["--mtl-draft","07"]
                if strict:
                    cmd += ["--mtl-engine","strict"]
            r = subprocess.run(cmd,cwd=tmp,text=True,capture_output=True,
                               env=dict(os.environ,TMPDIR=tmp),timeout=120)
            check(r.returncode == (0 if expected else 1), (zone,r.returncode,r.stderr[-400:],r.stdout[-400:]))
            result = json.loads(r.stdout.strip().splitlines()[-1])
            check(result["profile"] == "authenticated" and result["ok"] is expected, result)
            if expected:
                check(all(result[k] for k in ("crypto_ok","coverage_ok","auth_ok","ds_ok","denial_ok")), result)
            else:
                check(not result["crypto_ok"] and result["ds_ok"], result)
        for zone, ds in cases:
            assay(zone,ds)
        control = toolkit/"fixtures/vectors/vector.test.alg18.signed"
        assay(control,control.with_suffix(".ds"),alg="18")
        original, ds = cases[3]
        lines = original.read_text().splitlines()
        # Reverse signature records only, putting condensed records before the carrier.
        indexes = [i for i,s in enumerate(lines) if "\tRRSIG\t" in s]
        for i,s in zip(indexes,[lines[i] for i in reversed(indexes)]):
            lines[i] = s
        copy = Path(tmp)/"reordered.signed"
        copy.write_text("\n".join(lines)+"\n")
        assay(copy,ds)
        changed = Path(tmp)/"changed.signed"
        check("192.0.2.10\n" in copy.read_text(), "control A record")
        changed.write_text(copy.read_text().replace("192.0.2.10\n","192.0.2.11\n",1))
        assay(changed,ds,False)
    print("PASS authenticated Assay on eight A6 zones, algorithm 18 control, reordered signatures and changed-data rejection")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--toolkit",type=Path,default=ROOT)
    ap.add_argument("--data-only",action="store_true")
    ap.add_argument("--planner",action="store_true")
    ap.add_argument("--strict",action="store_true")
    args = ap.parse_args()
    if args.data_only and args.strict:
        ap.error("--strict requires verification")
    tk = args.toolkit.resolve()
    model(tk/"tools/nodeset_planner.py" if args.planner else None)
    cases = list(signed_rows())
    print("PASS eight historical zone hashes and decoded signature payloads")
    for path in (ROOT/"tools/check-ladder-lifecycle.py",DATA/"replay.py",DATA/"round10.py"):
        subprocess.run([sys.executable,str(path)],check=True)
    if not args.data_only:
        verify(tk,cases,args.strict)

if __name__ == "__main__":
    main()
