"""Audit one or more independent result directories. Never pool machines."""
import argparse
from collections import Counter
import json
from pathlib import Path
from speed import summary,BASE,TEST,require,ROOT,sha

def audit(path):
    meta=json.loads((path/'host.json').read_text())
    rows=[json.loads(s) for s in (path/'pairs.jsonl').read_text().splitlines()]
    pairs=meta['pairs']
    require(pairs>0 and pairs%2==0 and meta['waves']>0,'invalid design')
    require(len(rows)==len(meta['cells'])*(1+pairs*meta['waves']),'incomplete')
    for name in meta['cells']:
        cell=[r for r in rows if r['cell']==name]
        require(sum(1 for r in cell if r['wave']==0)==1,'missing warmup')
        for w in range(1,meta['waves']+1):
            group=[r for r in cell if r['wave']==w]
            require(Counter(r['first'] for r in group)=={BASE:pairs//2,TEST:pairs//2},(name,w))
            require(sorted(r['pair'] for r in group)==list(range(pairs)),(name,w))
        require(len({r[a]['identity'] for a in [BASE,TEST] for r in cell})==1,name)
    for r in rows:
        require(all(r[a][k]>0 for a in (BASE,TEST) for k in ('wall_ns','cpu_ns')),r['cell'])
    result=summary(rows,meta)
    require(result==json.loads((path/'summary.json').read_text()),'published summary differs')
    print('\n',path.name,meta['host_label'],meta['cpu'])
    if any(not (ROOT/k).is_file() or sha(ROOT/k)!=v for k,v in meta['sources'].items()
           if not Path(k).is_absolute() and '..' not in Path(k).parts):
        print('Source tree has changed since measurement')
    print('cell | pairs | wall change % | CPU change % | CPU wins | CPU ratios by wave')
    for name,v in sorted(result.items()):
        wall,cpu=v['wall_ns'],v['cpu_ns']
        print(f"{name} | {cpu['pairs']} | {100*(wall['median']-1):+.2f} | "
              f"{100*(cpu['median']-1):+.2f} | {cpu['faster']} | "+
              ' '.join(f'{q:.3f}' for q in cpu['by_wave']))

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('results',type=Path,nargs='+')
    for path in ap.parse_args().results:
        audit(path)
