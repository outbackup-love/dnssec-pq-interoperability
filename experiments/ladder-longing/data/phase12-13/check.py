#!/usr/bin/env python3
"""Offline checks for the Ladder Longing Phase 12/13 publication tables."""
import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def fail(message):
    raise SystemExit(f"FAIL: {message}")


def check(condition, message):
    if not condition:
        fail(message)


def rows(name):
    with (ROOT / name).open(newline="") as handle:
        return list(csv.DictReader(handle))


def near(value, target, tol=0.002):
    return abs(float(value) - target) <= tol


def verify_hashes():
    sums = {}
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ")
        check(Path(name).name == name, f"unexpected SHA256SUMS path: {name}")
        sums[name] = digest
    for name, digest in sums.items():
        path = ROOT / name
        check(path.is_file(), f"missing file: {name}")
        check(hashlib.sha256(path.read_bytes()).hexdigest() == digest,
              f"hash mismatch: {name}")
    listed = set(sums)
    present = {p.name for p in ROOT.iterdir()
               if p.is_file() and p.name != "SHA256SUMS"}
    check(listed == present, "SHA256SUMS does not list every public data file")
    print(f"PASS SHA256SUMS: {len(sums)} files")


def verify_no_local_paths():
    for path in sorted(ROOT.glob("*.csv")):
        text = path.read_text()
        for marker in ("/home/", "/tmp/", "BEGIN PRIVATE KEY", "ssh-"):
            check(marker not in text, f"local or private marker {marker!r} in {path.name}")
    print("PASS no local paths or private markers in CSV tables")


def verify_phase12():
    signing = rows("phase12-signing.csv")
    check(len(signing) == 128, "phase12-signing row count")
    check(len({r["cell"] for r in signing}) == 16, "phase12-signing cell count")
    check(sorted({r["host"] for r in signing}) ==
          ["R710", "hammerbarn", "kenzie", "queensland"], "signing hosts")
    check(all(r["pairs"] == "18" for r in signing), "signing pair count")
    for host, expected in {
        "R710": -15.748, "kenzie": -17.755,
        "queensland": -17.570, "hammerbarn": -16.808,
    }.items():
        row = next(r for r in signing
                   if r["host"] == host
                   and r["cell"] == "codec-4096-127-dedup-plain"
                   and r["metric"] == "wall_ns")
        check(near(row["paired_change_pct"], expected), f"signing headline {host}")

    verify = rows("phase12-verification.csv")
    check(len(verify) == 80, "phase12-verification row count")
    check(len({r["cell"] for r in verify}) == 10, "verification cell count")
    check(all(r["pairs"] == "18" for r in verify), "verification pair count")
    check("dir" not in verify[0], "internal path column present")
    r710 = next(r for r in verify
                if r["host"] == "R710"
                and r["cell"] == "ordinary-128-0-dedup-plain"
                and r["metric"] == "wall_ns")
    check(near(r710["paired_change_pct"], 21.496), "R710 stale-bytecode anchor")
    print("PASS Phase 12 signing and verification tables")


def verify_tokenizer():
    cells = rows("phase13-tokenizer-cells.csv")
    check(len(cells) == 39, "tokenizer cell count")
    check(sorted({r["host"] for r in cells}) == ["R710", "queensland"], "tokenizer hosts")
    mode_pairs = rows("phase13-tokenizer-mode-pairs.csv")
    check(len(mode_pairs) == 17, "tokenizer mode pair count")
    expected = {
        "N512-alg19-ordinary-full-p025": (271.424371, 172.641491, 191.468117, 91.479526),
        "N512-alg19-ordinary-dedup-p025": (152.807491, 141.645879, 75.576619, 63.544215),
        "N4096-alg19-ordinary-full-p025": (1740.247307, 939.345661, 1594.523447, 803.227263),
        "N4096-alg19-ordinary-dedup-p025": (778.815782, 675.975504, 679.103709, 575.742395),
    }
    for fixture, values in expected.items():
        row = next(r for r in cells
                   if r["host"] == "queensland" and r["fixture_id"] == fixture)
        got = tuple(float(row[k]) for k in (
            "fresh_reference_wall_median_ms",
            "fresh_candidate_wall_median_ms",
            "persistent_reference_wall_median_ms",
            "persistent_candidate_wall_median_ms"))
        check(all(near(a, b, 0.01) for a, b in zip(got, values)),
              f"tokenizer values {fixture}")
    print("PASS Phase 13 tokenizer tables")


def verify_scoped():
    sustained = rows("phase13-sustained-aggregate.csv")
    check(len(sustained) == 12, "sustained aggregate count")
    check(all(r["all_ok"] == "True" and r["verdict_chains_equal"] == "True"
              for r in sustained), "sustained verdict flags")
    waves = rows("phase13-sustained-waves.csv")
    check(len(waves) == 36, "sustained wave count")
    check(all(r["all_ok"] == "True" for r in waves), "sustained wave flags")
    long10 = rows("phase13-longrun-10k.csv")
    check(len(long10) == 2, "10k longrun count")
    long50 = rows("phase13-longrun-50k.csv")
    check(len(long50) == 1, "50k longrun count")
    check(near(long50[0]["rss_delta_kib_med"], 5360), "50k RSS delta")
    crossover = rows("phase13-crossover.csv")
    check(len(crossover) == 10, "crossover count")
    check(crossover[0]["n"] == "1" and crossover[0]["persistent_wins_all_waves"] == "False",
          "crossover N=1")
    check(all(r["persistent_wins_all_waves"] == "True" for r in crossover[1:]),
          "crossover N>=2")
    print("PASS Phase 13 scoped verifier tables")


def verify_lifecycle():
    decision = rows("phase13-lifecycle-decision.csv")
    check(len(decision) == 70, "lifecycle decision row count")
    check(sorted({r["cache_size"] for r in decision}) ==
          ["128k", "160k", "192k", "224k", "256k", "384k", "512k"], "cache sizes")
    check(sorted({r["width"] for r in decision}, key=int) ==
          ["1", "4", "6", "8", "10", "12", "14", "16", "24", "32"], "widths")
    w8 = next(r for r in decision if r["cache_size"] == "128k" and r["width"] == "8")
    check(near(w8["event96_hit_rate_median"], 0.9867), "128k width8 hit")
    check(near(w8["event96_fresh_auth_per_1000_median"], 13.289), "128k width8 auth")
    check(w8["peak_event_bytes"] == "766215", "128k width8 peak")
    w32 = next(r for r in decision if r["cache_size"] == "128k" and r["width"] == "32")
    check(w32["peak_event_bytes"] == "267506", "128k width32 peak")
    w1 = next(r for r in decision if r["cache_size"] == "128k" and r["width"] == "1")
    check(w1["peak_event_bytes"] == "5785129", "128k width1 peak")
    check(w1["total_96_event_bytes"] == "18279178", "128k width1 total")
    print("PASS Phase 13 lifecycle decision table")


def main():
    verify_hashes()
    verify_no_local_paths()
    verify_phase12()
    verify_tokenizer()
    verify_scoped()
    verify_lifecycle()
    print("PASS Ladder Longing Phase 12/13 publication tables")


if __name__ == "__main__":
    main()
