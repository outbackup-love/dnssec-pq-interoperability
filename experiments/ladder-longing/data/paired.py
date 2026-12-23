"""Draft-07 pair substitution. Python 3.10+, A5 r2 built, A6 source.
Usage: python paired.py A5_ROOT A6_ROOT > paired.json
Offline deterministic fixtures only. All temporary signing data is discarded.
"""
import sys,json,math,tempfile,os,hashlib
from pathlib import Path
if len(sys.argv)!=3:raise SystemExit(__doc__)
a5,a6=[Path(x).resolve() for x in sys.argv[1:]]
sys.path.insert(0,str(a6/'scripts'))
import a6lib as L

def slots(k):
 return [i for i in reversed(range(k.bit_length())) if k & (1<<i) for _ in range(2**i)]

def model(changes):
 sizes=[125]*changes+[126]*(126-2*changes)+[127]*(4+changes)
 # rank all slots by depth, then batch, then position, just as in A6
 table=sorted((d,b,p,76+16*d+2460+32*n.bit_count()) for b,n in enumerate(sizes) for p,d in enumerate(slots(n)))
 assert len(table)==16384 and len(sizes)==130
 weights=[.75/16]*16+[.25/(16384-16)]*(16384-16)
 return sizes,dict(swaps=changes,zero_slots=sum(d==0 for d,b,p,l in table),
  hot_ladders=len({b for d,b,p,l in table[:16]}),
  weighted_depth=math.fsum(w*t[0] for w,t in zip(weights,table)),
  weighted_full_signature_bytes=math.fsum(w*t[3] for w,t in zip(weights,table)),
  depth_sum=sum(t[0] for t in table),full=sum(t[3] for t in table),
  dedup=sum(76+16*d for d,b,p,l in table)+sum(2460+32*k.bit_count() for k in sizes))

def main():
 tk=L.load_toolkit(str(a5))
 ref=next(r for r in json.loads((a6/'results/complete-zones.json').read_text())['rows'] if r['n']==16384 and r['policy']=='frequency_adaptive')
 out={'profile':'mixed_hot_cold','seed':20261222,'messages':16384,'model':[model(i)[1] for i in range(7)],'runs':[]}
 with tempfile.TemporaryDirectory() as wd:
  fx=os.path.join(wd,'fixtures');os.makedirs(fx)
  ksk,zsk=L.ensure_keys(fx)
  zone,sha=L.write_zone_for_n(fx,16384)
  out['unsigned_sha256']=sha
  sk=L.skeleton_for_zone(tk,zone,ksk,zsk,wd)
  wl=L.make_workload(16384,'mixed_hot_cold',20261222)
  for changes in [0,6]:
   sizes,expected=model(changes)
   batches=L.assign_frequency(sizes,wl['weights'])
   assert abs(L.metrics_for_assignment(batches,wl['weights'],wl['test_windows'])['weighted_depth_mean']-expected['weighted_depth'])<1e-6
   for mode in ('full','dedup'):
    dest=os.path.join(wd,'trial.signed')
    result=L.sign_assignment(tk,sk,batches,mode=='dedup',dest,wd)
    assert result['actual_signature_payload_bytes']==expected[mode]
    if changes==0:assert result['signed_sha256']==ref['signing'][mode]['signed_sha256']
    verdicts={}
    for engine in ('ordinary','strict'):
     verdicts[engine]=L.assay_verify(tk,dest,os.path.join(wd,'assay-'+engine),engine=engine)['ok']
     assert verdicts[engine],(changes,mode,engine)
    out['runs'].append(dict(swaps=changes,mode=mode,assay_complete=verdicts,**{k:result[k] for k in ('signed_sha256','actual_signature_payload_bytes','signature_count','node_sets')}))
 print(json.dumps(out,indent=2))
if __name__=='__main__':main()
