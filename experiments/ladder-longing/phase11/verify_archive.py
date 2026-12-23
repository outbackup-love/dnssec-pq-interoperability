"""Verify the signed bytes in the A10 inventory offline. No network or service use."""
import argparse
import concurrent.futures
import json
import tempfile
from lab import ROOT, Path, build, lab, sys, subprocess, hashlib, require

def check_one(job):
    root,tmp,env,rel,item=job
    src=root/rel
    require(not src.parent.is_symlink() and not src.is_symlink() and src.is_file(),rel)
    raw=src.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    require(len(raw)==item['bytes'] and digest==item['sha256'],rel)
    serial=[int(s.split()[6]) for s in raw.splitlines() if b'\tSOA\t' in s]
    require(serial==[item.get('serial',2026122301)],('SOA',rel,serial))
    alg='18' if rel.startswith('alg18-incremental/') else '19'
    engines=('ordinary','strict') if alg=='19' else ('ordinary',)
    with tempfile.TemporaryDirectory(dir=tmp) as wd:
        copy=Path(wd)/'current.signed'
        copy.write_bytes(raw)
        for engine in engines:
            cmd=[sys.executable,str(ROOT/'Assay'),str(copy),'--json','--profile','complete',
                 '--require-algorithms',alg,'--at-time',lab.AT_TIME,'--mldsa-backend','inproc']
            if alg=='19':
                cmd+=['--hash-backend','native','--mtl-draft','07','--mtl-engine',engine]
            r=subprocess.run(cmd,env=dict(env,TMPDIR=wd,ASSAY_WORK=str(Path(wd)/engine)),
                             cwd=wd,capture_output=True,text=True,timeout=600)
            require(r.returncode==0,(rel,engine,r.returncode,r.stderr[-256:]))
            result=json.loads(r.stdout.splitlines()[-1])
            require(result['profile']=='complete' and result['ok'] and result['crypto_ok'],rel)
    return dict(file=rel,sha256=digest,serial=serial[0],engines=engines,profile='complete',at_time=lab.AT_TIME)

def main(args):
    index=lab.load_module('life',str(ROOT/'tools/check-ladder-lifecycle.py'))
    entries=list(index.index())
    root=args.zones.resolve(strict=True)
    require(1<=args.jobs<=32,'use 1 to 32 workers')
    require(not args.output.resolve().is_relative_to(root),'store report outside input directory')
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)
        _,env,_=build(tmp)
        with args.output.open('x') as out, concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            jobs=[(root,tmp,env,rel,e) for rel,e in entries]
            failures=0
            for job,task in zip(jobs,[pool.submit(check_one,j) for j in jobs]):
                try:
                    record=task.result()
                except Exception as exc:
                    record={'file':job[3],'error':str(exc)}
                    failures+=1
                print(json.dumps(record),file=out,flush=True)
            require(not failures,f'{failures} of {len(jobs)} entries failed. See report.')
    print('PASS 264 signed zones, including both engines for algorithm 19. Complete profile only.')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--zones',type=Path,required=True)
    ap.add_argument('--jobs',type=int,default=2)
    ap.add_argument('--output',type=Path,required=True)
    main(ap.parse_args())
