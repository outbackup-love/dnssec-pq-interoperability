"""Build & test the research port on temporary copies. No server dependencies."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
ROOT = HERE.parents[1]

def check_sweep(new, label):
    def key(r):
        return int(r["n"]),r["workload"],r["policy"]
    with (DATA / (label+".csv")).open(newline="") as f:
        expected = {key(r):r for r in csv.DictReader(f)}
    rows = json.loads((new / (label+".json")).read_bytes())["rows"]
    if len(rows)!=len(expected) or set(map(key,rows))!=set(expected):
        raise ValueError(label+" changed row coverage")
    unique = set()
    for r in rows:
        saved = expected[key(r)]
        for mode in ("full","dedup"):
            s = r["signing"][mode]
            if (s["signed_sha256"] != saved["signed_sha256_"+mode]
                    or s["actual_signature_payload_bytes"] != int(saved[mode+"_payload_bytes"])
                    or s["assay"]["ok"] is not True or not s["payload_model_matches"]):
                raise ValueError((key(r),mode))
            strict = s.get("assay_strict")
            if mode == "full" and saved.get("assay_strict_ok")=="True" and not strict:
                raise ValueError(("missing required strict result",key(r),mode))
            if strict is not None and strict.get("ok") is not True:
                raise ValueError(("strict",key(r),mode))
            unique.add(s["signed_sha256"])
    print(f"PASS {label} {len(rows)} rows and {len(unique)} distinct signed zones",flush=True)

def run(source, temp, extended, tree):
    a,b,c = [temp / name for name in ("a5","b5","a6")]
    for d in (a,b,c):
        shutil.copytree(HERE/"harness"/d.name,d,ignore=shutil.ignore_patterns("__pycache__","*.so","work"))
    tk = a / "toolkit"
    tk.mkdir()
    for item in ["Assay","Mint","ZonedUp","Zone-Codecs","csrc/mtlcshake.c","csrc/mtlcshake.h",
                 "tools/mtl_incremental.py","tools/nodeset_planner.py","tools/verify-vectors.py",
                 *[f.name for f in source.glob("*.py")]]:
        (tk/item).parent.mkdir(exist_ok=True)
        shutil.copyfile(source/item,tk/item)
    shutil.copytree(source/"fixtures/vectors",tk/"fixtures/vectors")
    (b/"reference/toolkit").mkdir(parents=True)
    shutil.copytree(tk/"csrc",b/"reference/toolkit/csrc")
    (c/"work").mkdir()
    (c/"fixtures").mkdir()
    sparse = a/"experiments/sparse"
    env = {k:v for k,v in os.environ.items() if not k.startswith(("MTL_", "B5_", "PYTHON", "ASSAY_"))}
    env.update(LADDER_TEST_TREE=tree,TMPDIR=str(temp),PYTHONDONTWRITEBYTECODE="1", MTL_TOOLKIT=str(tk),
               MTL_CSHAKE_LIB=str(tk/"libmtlcshake.so"), MTL_SPARSE_DIR=str(sparse),
               B5_ZSK=str(a/"fixtures/zsk.pem"),B5_FIXTURE=str(a/"fixtures/a19full-1024.signed"),
               PYTHONPATH=str(tk)+os.pathsep+str(sparse))
    def cmd(*args, output=None):
        subprocess.run(args,check=True,env=env,cwd=temp,stdout=output)
    py = sys.executable
    cmd("bash",a/"scripts/build.sh")
    cmd(py,a/"scripts/make_fixtures.py")
    for line in (a/"fixture-hashes.txt").read_text().splitlines():
        sha,name=line.split()
        if hashlib.sha256((a/"fixtures"/name).read_bytes()).hexdigest()!=sha:
            raise ValueError("A5 fixture mismatch "+name)
    for suite in ("tests_p4","tests_operation","tests_a5","tests_strict"):
        extra = [env["B5_FIXTURE"]] if suite == "tests_strict" else []
        cmd(py,a/"tests"/(suite+".py"),*extra,temp/(suite+".json"))
    cmd(py,sparse/"tests_sparse.py",temp/"sparse.json")
    for v in ("alg19-vectors","alg19-draft07-vectors"):
        cmd(py,tk/"tools/verify-vectors.py",tk/"fixtures/vectors"/(v+".json"),"--work-dir",temp/v)
    cmd("bash",b/"native/build.sh")
    cmd(py,b/"native/tests_native_reuse.py",temp/"native.json")
    cmd(py,c/"tests/tests_a6.py","--a5-root",a)
    cmd(py,ROOT/"tests/test-ladder-longing.py","--toolkit",tk,"--strict","--planner")
    cmd(py,ROOT/"tools/rebuild-ladder-fixtures.py",a,c,temp/"rebuilt")
    for f in (ROOT/"fixtures/ladder-longing/a6").iterdir():
        if f.is_file() and f.suffix in (".signed",".ds",".zone") and f.read_bytes()!=(temp/"rebuilt"/f.name).read_bytes():
            raise ValueError(f.name)
    if extended:
        cmd(py,c/"scripts/a6_run.py","--part","all","--a5-root",a)
        for label in ("node-sweep","complete-zones"):
            check_sweep(c/"results", label)
        for name in ("paired","ties"):
            result = temp/(name+".json")
            with result.open("wb") as f:
                cmd(py,DATA/(name+".py"),a,c,output=f)
            if json.loads(result.read_bytes())!=json.loads((DATA/result.name).read_bytes()):
                raise ValueError("changed "+name)
            print("PASS "+name)
    print("PASS isolated research suites")

if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--toolkit",type=Path,default=ROOT)
    ap.add_argument("--extended",action="store_true",help="repeat the two sweeps and the 16k pair and tie controls")
    ap.add_argument("--native-rungs",action="store_true",help="use native-packed in A6 signing, paired and tie experiments")
    args = ap.parse_args()
    tree = "native-packed" if args.native_rungs else "packed"
    print("A6 builder", tree, flush=True)
    if not (args.toolkit/"tools/nodeset_planner.py").is_file():
        ap.error("supply a toolkit with the research port or the frozen A5 r2 toolkit")
    with tempfile.TemporaryDirectory(prefix="ladder-") as tmp:
        run(args.toolkit.resolve(),Path(tmp),args.extended,tree)
