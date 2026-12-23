"""Stream the archived A7 placement map, checking costs without the original signer."""
import csv
import gzip
import hashlib
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "fixtures/ladder-longing/a7"
MAPPING = ROOT / "c7-mapping-all-variants.jsonl.gz"

def require(ok, label):
    if not ok:
        raise ValueError(label)

def rung(n, leaf):
    start = 0
    ordinal = 0
    for depth in range(n.bit_length()-1,-1,-1):
        size = 1 << depth
        if n & size:
            if start <= leaf < start+size:
                return ordinal,start,start+size-1,size,depth
            ordinal += 1
            start += size
    raise ValueError("invalid leaf")

def main():
    index = json.loads((ROOT/"c7-mapping-index.json").read_bytes())
    info = index["combined_file"]
    require(hashlib.sha256(MAPPING.read_bytes()).hexdigest()==info["gzip_file_sha256"],"gzip")
    with (ROOT/"wave1-variant-summary.csv").open(newline="") as f:
        summary = {r["variant"]:r for r in csv.DictReader(f) if r["algorithm"]=="19"}
    require(len(summary)==16 and set(summary)==set(index["variants"]), "variant names")
    hot_a = {"s3bench.mtl.lab.","ns1.s3bench.mtl.lab."}
    hot_a.update(f"r{i:05d}.s3bench.mtl.lab." for i in range(14))
    stream = hashlib.sha256()
    remaining = set(summary)
    with gzip.open(MAPPING,"rb") as f:
        for _ in range(16):
            h = hashlib.sha256()
            leaves, sets, hot = set(),{},set()
            total = hcount = hdepth = cdepth = 0
            for i in range(16384):
                line = f.readline()
                stream.update(line)
                h.update(line)
                row = json.loads(line)
                if i==0:
                    name = row["variant"]
                    remaining.remove(name)
                    ref = summary[name]
                require(row["variant"]==name and row["message_index"]==i and row["series_id"]==ref["series_id"], (name,i))
                node,leaf,n = row["node_set_index"], row["leaf_index"], row["node_set_size"]
                identity = n,row["node_set_sid"]
                require(sets.setdefault(node,identity)==identity and (node,leaf) not in leaves,(name,i))
                leaves.add((node,leaf))
                depth = row["proof_depth"]
                require(rung(n,leaf)==tuple(row[k] for k in ("rung_index","rung_l","rung_r","rung_size","proof_depth")), (name,i))
                require(row["siblings"]==depth==row["rung_depth"] and row["full_carrier"]==(leaf==0), (name,i))
                proof = 76+16*depth
                full = proof+2460+32*n.bit_count()
                dedup = full if leaf==0 else proof
                size = full if ref["mode"]=="full" else dedup
                require((full,dedup,size)==(row["signature_length_full"],row["signature_length_dedup"],row["signature_length"]), (name,i))
                total += size
                if (i<16 if ref["hot_set"]=="original" else row["owner"] in hot_a and row["rr_type"]=="A"):
                    hcount += 1
                    hot.add(node)
                    hdepth += depth
                else:
                    cdepth += depth
            require(h.hexdigest()==index["variants"][name]["content_sha256"]==ref["mapping_sha256"],name)
            require(len(sets)==int(ref["node_sets"]) and sum(n for n,sid in sets.values())==16384,name)
            require(hcount==16 and len(hot)==int(ref["hot_ladders"]),name)
            weighted = .75*hdepth/16 + .25*cdepth/(16384-16)
            require(math.isclose(weighted,float(ref["weighted_depth"])) and total==int(ref["actual_signature_payload_bytes"]),name)
            print(name,len(hot),"hot ladders",round(weighted,6),"weighted depth",total,"bytes")
        require(not remaining and not f.read(1) and stream.hexdigest()==info["content_sha256"],"combined")
    print("PASS 262144 historical mappings, 16 layouts including carriage and workload variants")

if __name__=="__main__":
    main()
