"""Reconstruct selected A6 signed zones in a NEW directory, using A5 r2 and A6."""
import argparse
import csv
import hashlib
import shutil
import sys
import tempfile
from pathlib import Path

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("a5", type=Path)
    ap.add_argument("a6", type=Path)
    ap.add_argument("out", type=Path)
    args = ap.parse_args()
    sys.path.insert(0, str(args.a6.resolve() / "scripts"))
    import a6lib as lab
    toolkit = lab.load_toolkit(str(args.a5.resolve()))
    data = Path(__file__).resolve().parents[1] / "experiments/ladder-longing/data"
    with (data / "node-sweep.csv").open(newline="") as f:
        rows = {(int(r["n"]), r["policy"]): r for r in csv.DictReader(f)
                if r["workload"] == "mixed_hot_cold"}
    with tempfile.TemporaryDirectory() as wd:
        tmp = Path(wd)
        output = tmp / "output"
        output.mkdir()
        keys = lab.ensure_keys(wd)  # published counting seeds, never operational
        for n in (31, 127, 128):
            zone, _ = lab.write_zone_for_n(str(output), n)
            work = tmp / str(n)
            sk = lab.skeleton_for_zone(toolkit, zone, *keys, str(work))
            shutil.copyfile(work / "skeleton.ds", output / f"zone-{n}.ds")
            wl = lab.make_workload(n, "mixed_hot_cold", 20261222)
            for policy in (("canonical", "frequency") if n == 31 else ("canonical",)):
                batches = lab.assignment_policy([n], wl["weights"], wl["train_windows"],
                                                policy, seed=20261222, tag=f"node-{n}")
                for mode in ("full", "dedup"):
                    dest = output / f"{n}-{policy}-{mode}.signed"
                    lab.sign_assignment(toolkit, sk, batches, mode == "dedup", str(dest), str(work))
                    if hashlib.sha256(dest.read_bytes()).hexdigest() != rows[n, policy]["signed_sha256_"+mode]:
                        raise ValueError(f"Different from recorded A6 bytes for {dest.name}")
        shutil.copytree(output, args.out)
    print("Reproduced eight signed zones matching the A6 hashes.")

if __name__ == "__main__":
    main()
