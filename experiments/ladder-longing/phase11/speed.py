"""A paired experiment using actual Mint signatures. Run independently on each host."""
import argparse
import json
import platform
import random
import resource
import statistics
import tempfile
import time
from lab import (Path,ROOT,HERE,sys,os,hashlib,subprocess,build,sha,signer,
                 input_set,require,sign_cli,verify,lab)

BASE='packed'
TEST='native-packed'

def children_cpu():
    r=resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((r.ru_utime+r.ru_stime)*1e9)

def sample(kind,tmp,env,keys,mint,key,n,mode,plan,tree,data):
    msgs,sid,rnds=data
    if kind=='builder':
        fn=mint._select_tree(tree)
        cpu=time.process_time_ns()
        t=time.perf_counter_ns()
        sigs,_,_=fn(msgs,key,str(tmp),sid=sid,randomizers=rnds,deterministic=True,
                    draft='07',dedup=(mode=='dedup'))
        wall=time.perf_counter_ns()-t
        used=time.process_time_ns()-cpu
        h=hashlib.sha256()
        for s in sigs:
            h.update(len(s['sig']).to_bytes(4,'big'))
            h.update(s['sig'])
        identity=h.hexdigest()
    else:
        opt=['--mtl-batch-sign','--mtl-plan-batch-size',str(plan)] if plan else []
        if kind=='planning':
            # Both arms use packed. Explicit 4096 reproduces old preflight.
            if tree==BASE:
                opt += ['--mtl-plan-candidates-max','4096']
            tree=BASE
        (tmp/'trial.signed').unlink(missing_ok=True)
        (tmp/'trial.ds').unlink(missing_ok=True)
        cpu=children_cpu()
        t=time.perf_counter_ns()
        sign_cli(tmp,env,keys,n,tree,mode,opt)
        wall=time.perf_counter_ns()-t
        used=children_cpu()-cpu
        identity=sha(tmp/'trial.signed')+'+'+sha(tmp/'trial.ds')
    require(wall>0 and used>0,'timer resolution')
    return dict(wall_ns=wall,cpu_ns=used,identity=identity)

def stats(values):
    return dict(median=statistics.median(values),minimum=min(values),maximum=max(values),
                faster=sum(v<1 for v in values),pairs=len(values))

def summary(records,expected):
    groups={}
    for r in records:
        if r['wave']:
            groups.setdefault(r['cell'],[]).append(r)
    require(set(groups)==set(expected['cells']),'missing cell')
    out={}
    for name,rows in groups.items():
        require(len(rows)==expected['waves']*expected['pairs'] and
                len({(r['wave'],r['pair']) for r in rows})==len(rows),name)
        require(len({r[t]['identity'] for t in (BASE,TEST) for r in rows})==1,name)
        cell={}
        for metric in ('wall_ns','cpu_ns'):
            ratios=[r[TEST][metric]/r[BASE][metric] for r in rows]
            cell[metric]=dict(stats(ratios),
                by_wave=[statistics.median(q for q,r in zip(ratios,rows) if r['wave']==i)
                         for i in range(1,expected['waves']+1)],
                by_first={t:statistics.median(q for q,r in zip(ratios,rows) if r['first']==t)
                          for t in (BASE,TEST)},
                baseline_ns=statistics.median(r[BASE][metric] for r in rows),
                candidate_ns=statistics.median(r[TEST][metric] for r in rows))
        out[name]=cell
    return out

def main(args,tmp):
    lib,env,meta=build(tmp)
    mint,keys,key=signer(tmp,lib)
    rng=random.Random(args.seed)
    if args.cpu is not None:
        os.sched_setaffinity(0,{args.cpu})
    sizes=[int(n) for n in args.sizes.split(',')]
    require(len(set(sizes))==len(sizes) and all(12<=n<=65536 for n in sizes),'sizes')
    cells=[(k,n,m,0) for k in ('builder','cli') for n in sizes for m in ('full','dedup')]
    if 4096 in sizes:
        cells += [(k,4096,'dedup',b) for k in ('cli','planning') for b in (127,128)]
    if args.only!='both':
        cells=[cell for cell in cells if cell[0]==args.only]
    require(cells,'include 4096 in --sizes to measure planning')
    def label(cell):
        return '-'.join(map(str,cell))
    for n in sizes:
        lab.write_zone_for_n(str(tmp),n)
    model=next((l.split(':',1)[-1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines()
                if l.startswith('model name')),platform.machine())
    meta['arms']={'builder/cli':'packed versus native-packed','planning':'packed 4096 comparison rows versus packed selected only'}
    meta.update(host_label=args.host,cpu=model,allowed_cpus=sorted(os.sched_getaffinity(0)),
                kernel=platform.release(),python=sys.version,seed=args.seed,
                openssl=subprocess.check_output(['openssl','version'],text=True).strip(),
                pairs=args.pairs,waves=args.waves,cells=list(map(label,cells)),
                sources={str(f.relative_to(ROOT)):sha(f) for f in [ROOT/'Mint',ROOT/'Assay',
                         ROOT/'csrc/mtlcshake.c',ROOT/'tools/nodeset_planner.py',ROOT/'csrc/mtlcshake.h',ROOT/'mldsa_inproc.py',
                         HERE/'lab.py',HERE/'speed.py',Path(lab.__file__)]})
    dest=args.out
    dest.mkdir(parents=True,exist_ok=False)
    (dest/'host.json').write_text(json.dumps(meta,indent=2)+'\n')
    rows=[]
    identities={}
    with (dest/'pairs.jsonl').open('x') as f:
        for wave in range(0,args.waves+1):
            rng.shuffle(cells)
            for cell in cells:
                name=label(cell)
                data=input_set(cell[1])
                order=[BASE,TEST]*(args.pairs//2) if wave else [BASE]
                rng.shuffle(order)
                for i,first in enumerate(order):
                    row=dict(wave=wave,pair=i,cell=name,first=first)
                    for tree in (first,TEST if first==BASE else BASE):
                        r=sample(cell[0],tmp,env,keys,mint,key,*cell[1:],tree,data)
                        require(identities.setdefault(name,r['identity'])==r['identity'],('bytes',name,tree))
                        row[tree]=r
                    if not wave and cell[0]!='builder':
                        for engine in ('ordinary','strict'):
                            verify(tmp,env,engine)
                    rows.append(row)
                    print(json.dumps(row),file=f,flush=True)
            print('finished', 'warmup' if not wave else f'wave {wave}',flush=True)
    report=summary(rows,meta)
    (dest/'summary.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    for cell,v in sorted(report.items()):
        print(cell,'candidate/base wall %.4f  cpu %.4f'%(v['wall_ns']['median'],v['cpu_ns']['median']))

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--host',required=True,help='public-safe host label')
    ap.add_argument('--out',required=True,type=Path,help='new output directory')
    ap.add_argument('--cpu',type=int)
    ap.add_argument('--seed',type=int,default=20261223)
    ap.add_argument('--sizes',default='127,128,1024,4096,16384')
    ap.add_argument('--waves',type=int,default=3)
    ap.add_argument('--pairs',type=int,default=6,help='even number per wave')
    ap.add_argument('--only',choices=('builder','cli','planning','both'),default='both')
    args=ap.parse_args()
    require(args.pairs>=2 and args.pairs%2==0 and args.waves>=1,'need even pairs and positive waves')
    with tempfile.TemporaryDirectory() as td:
        main(args,Path(td))
