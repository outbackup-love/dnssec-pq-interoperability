"""Check the A10 index against the published rows and optionally all local zones."""
import argparse
import csv
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "experiments/ladder-longing/data"
INDEX = ROOT / "fixtures/ladder-longing/a10.json"
EXPECTED = "9f7e11724e72cef8819092845afcdaec82bbbb17004c1b00fe000308ed537f1f"

def require(ok, detail):
    if not ok:
        raise ValueError(detail)

def rows(name):
    with (DATA / name).open(newline="") as f:
        return list(csv.DictReader(f))

def digest(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()

def index():
    require(digest(INDEX) == EXPECTED, "A10 index differs from source")
    manifest = json.loads(INDEX.read_bytes())
    seen = {}
    for seq in manifest["sequences"]:
        name = seq["sequence_id"]
        require(re.fullmatch(r"[a-z0-9-]+", name), name)
        require([e["event"] for e in seq["events"]] == list(range(1,33)), name)
        for i, entry in enumerate([seq["baseline"]] + seq["events"]):
            path = name + "/" + (f"event-{i:02d}.signed" if i else "baseline.signed")
            require(entry["path"] == "work/fixtures-c10/" + path, path)
            require((name,i) not in seen, path)
            require(re.fullmatch("[a-f0-9]{64}", entry["sha256"]), path)
            if i:
                require(entry["serial"] == seq["initial_serial"] + i, path)
                require(entry["renewal_event"] == (i == 19), path)
            seen[name,i] = (path, entry)
    require(len(seen) == 264 and sum(d["bytes"] for _,d in seen.values()) == 1040444224, "inventory")
    updates = rows("updates.csv")
    lookup = lambda r: (r["sequence"], int(r["event"]))
    require(len(updates) == 256 and {lookup(r) for r in updates} == {k for k in seen if k[1]}, "events")
    for r in updates:
        path,e = seen[lookup(r)]
        require((e["serial"],e["sha256"],e["ixfr_downstream_bytes"],e["class"]) ==
                (int(r["serial"]),r["zone_sha256"],int(r["ixfr"]),r["kind"]),path)
        require(int(r["payload"]) + 2 * int(r["frames"]) == int(r["ixfr"]), path)
    phases = rows("longitudinal.csv")
    require(len(phases) == len({(lookup(r),r["block"]) for r in phases}) == 225,"phase count")
    for r in phases:
        require(seen[lookup(r)][1]["sha256"] == r["zone_sha256"], lookup(r))
    return seen.values()

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zones",type=Path,help="local fixtures-c10 directory, read only")
    args = ap.parse_args()
    entries = index()
    print("PASS 264 index entries, 256 IXFR events, 225 resolver phase references")
    if args.zones is None:
        print("Index only. No external zone files read.")
        return
    root = args.zones.resolve(strict=True)
    bad = []
    for path,e in entries:
        p = root / path
        if (p.parent.is_symlink() or p.is_symlink() or not p.is_file()
                or p.stat().st_size != e["bytes"] or digest(p) != e["sha256"]):
            bad.append(path)
    if bad:
        raise SystemExit(f"{len(bad)} missing or mismatched entries, first five {bad[:5]}")
    print("PASS 264 local signed zone sizes and hashes. No DNS signature verification performed.")

if __name__ == "__main__":
    main()
