#!/usr/bin/env python3
"""Recalculate Ladder Longing from the publication tables. Python 3.10+, offline."""
import csv
import json
import math
import statistics as stats
from pathlib import Path

root = Path(__file__).resolve().parent

def read(name):
    with (root / (name + '.csv')).open(newline='') as fh:
        return list(csv.DictReader(fh))

def check(condition, label):
    if not condition:
        raise ValueError(label)

def med(rows, field, **match):
    values = [float(row[field]) for row in rows
              if all(row[k] == v for k, v in match.items())]
    return stats.median(values)

def depths(n):
    # Set bits give the widths of the canonical perfect subtrees.
    return [i for i in reversed(range(n.bit_length())) if n & (1 << i)
            for _ in range(1 << i)]

def payload(plan):
    full = compact = 0
    for n in plan:
        proofs = n * 76 + 16 * sum(depths(n))
        ladder = 2460 + 32 * n.bit_count()
        full += proofs + n * ladder
        compact += proofs + ladder
    return full, compact

def pairs(k):
    plan = [125]*k + [126]*(126-2*k) + [127]*(4+k)
    positions = sorted((d,b,i) for b,n in enumerate(plan)
                       for i,d in enumerate(depths(n)))
    h = positions[:16]
    w = .75 * stats.mean(t[0] for t in h) + .25 * stats.mean(t[0] for t in positions[16:])
    return [w,len(set(t[1] for t in h)),*payload(plan)]

def main():
    rows = read('resolver')
    check(len(rows)==64,'C5 run count')
    print('C5 retained runs',len(rows))
    for field in ['queries','fallback']:
        print(field,sum(int(r[field]) for r in rows))
    for kind in ['positive','negative']:
        for transport in ['tcp','udp']:
            def value(variant,state='warm',metric='cpu'):
                return med(rows,metric,variant=variant,state=state,workload=kind,transport=transport)
            alg='alg19-full-adaptive'
            w,c,control=value(alg),value(alg,'cold'),value('alg18')
            print(kind, transport, '19 warm / disabled / 18 CPU us', w,c,control,
                  'warm change %.2f%%'%(100*(w/control-1)),
                  'RX difference (B)',value(alg,metric='received')-value('alg18',metric='received'),
                  'linear warm fraction %.4f'%((c-control)/(c-w)))
    hist=read('depth')
    check(len(hist)==56,'eight runs by seven depths')
    for run in rows:
        if run['variant']!='alg19-full-adaptive' or run['workload']!='positive': continue
        a=[x for x in hist if x['state']==run['state'] and x['transport']==run['transport']
           and x['repeat']==run['rep']]
        count=sum(int(x['queries']) for x in a)
        check(len(a)==7 and count==int(run['queries']),'depth counts')
        check(sum(int(x['queries'])*int(x['received']) for x in a)==count*float(run['received']),'total RX')
        for x in a:
            d=int(x['depth'])
            check(int(x['received'])==2840+(16*d if d!=6 else 0)+(49 if run['transport']=='udp' else 0),'depth RX')
            check(int(x['queries'])==int(x['cycles'])*[8,12,24,48,96,180,128][d],'cycles')
    print('Adaptive positive TCP depth 0 and 6 both 2840 B. All 8 positive histograms reconciled.')
    b=read('branch')
    for cap in ('1024','4096'):
        for metric in ('cpu_us','qps'):
            ratios=[]
            for v,w in sorted(set((r['variant'],r['workload']) for r in b)):
                def val(k):
                    return med(b,metric,variant=v,workload=w,label=k)
                ratios.append(val(cap)/val('count'))
            print('B6',cap,metric,'relative change %+.2f%%'%(100*(stats.geometric_mean(ratios)-1)))
    previous=read('previous')
    for w in ('sequential','repeated_hot'):
        print('C4',w,'CPU us for 18, 19 adaptive',
              *(med(previous,'cpu',variant=v,workload=w) for v in ('alg18','alg19-full-adaptive')))
    for name in ('complete-zones','node-sweep'):
        rows=read(name)
        for r in rows:
            plan=list(map(int,r.get('batch_sizes',r['n']).split(';')))
            check(sum(plan)==int(r['n']),'batch sizes')
            check(payload(plan)==(int(r['full_payload_bytes']),int(r['dedup_payload_bytes'])),'payload')
        print(name,len(rows),'payload matches')
    for n in (256,1024,4096,16384):
        r=next(row for row in read('complete-zones') if row['n']==str(n) and row['policy']=='canonical_adaptive')
        ds=[d for size in map(int,r['batch_sizes'].split(';')) for d in depths(size)]
        def weighted(a):
            return .75*stats.mean(a[:16])+.25*stats.mean(a[16:])
        print(n,'original / random expectation / frequency',weighted(ds),stats.mean(ds),weighted(sorted(ds)))
    for n in range(2,1024,4):
        f,d=payload([n,n])
        check(payload([n-1,n+1])==(f+32*n,d),'pair identity '+str(n))
        check(2*sum(depths(n))-sum(depths(n-1))-sum(depths(n+1))==2,'depth identity')
    print('256 pair identities checked for n = 4m + 2, up to 1022')
    pair=json.loads((root/'paired.json').read_text())
    for row in pair['model']:
        k=row['swaps']
        w,h,f,d=pairs(k)
        check(math.isclose(w,row['weighted_depth']) and (h,f,d)==(row['hot_ladders'],row['full'],row['dedup']),'pair')
        print('swaps',k,'weighted steps %.6f'%w,'hot ladders',h,'full',f,'dedup',d)
    print('Six-swap change %.3f%%'%(100*(pairs(6)[0]/pairs(0)[0]-1)))
    ties=json.loads((root/'ties.json').read_text())
    check(ties['unsigned_sha256']==pair['unsigned_sha256'],'same unsigned input')
    sizes=[126]*126+[127]*4
    for r in ties['controls']:
        def rank(position):
            d,b,i=position
            if d!=1: return d,0,b,i
            if r['order']=='apart': return d,int(sizes[b]!=126),i,b
            return d,int(sizes[b]!=127),b,i
        slots=sorted(((d,b,i) for b,n in enumerate(sizes) for i,d in enumerate(depths(n))),key=rank)
        hot=sorted(set(b for _,b,_ in slots[:16]))
        check(hot==r['hot_batches'] and len(hot)==r['hot_ladders'],'tie order')
        def expectation(vals): return .75*stats.mean(vals[:16])+.25*stats.mean(vals[16:])
        depth=expectation([d for d,b,i in slots])
        length=expectation([2536+32*sizes[b].bit_count()+16*d for d,b,i in slots])
        check(math.isclose(depth,r['weighted_depth']) and math.isclose(length,r['weighted_full_signature_bytes']),'tie model')
        for mode,total in zip(('full','dedup'),payload(sizes)):
            check(r['outputs'][mode]['actual_signature_payload_bytes']==total,'tie payload')
        print(r['order'],len(hot),'ladders, weighted depth %.6f, full signature %.3f B'%(depth,length))
    for name, groups in [('Together',[3]*4+[2]*2), ('A6',[2]*6+[1]*4), ('Apart or swaps',[1]*16)]:
        print(name,'expected distinct ladders in 16 hot-only iid draws %.4f'%sum(1-(1-g/16)**16 for g in groups))
    print('A5 4096-message plan',payload([127]*32+[32]))
    print('Model and table replay complete. Signed-output checks require the separate A5/A6 experiment.')

if __name__=='__main__':
    main()
