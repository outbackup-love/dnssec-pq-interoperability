"""Recalculate the principal publication tables, using only Python 3.10+."""
import collections, csv, hashlib, statistics as s
from pathlib import Path
root=Path(__file__).resolve().parent
def rows(name):
    with (root/(name+'.csv')).open(newline='') as f:
        return list(csv.DictReader(f))
def groups(data,*cols):
    out=collections.defaultdict(list)
    for r in data:
        out[tuple(r[x] for x in cols)].append(r)
    return out
def require(ok):
    if not ok: raise ValueError('Evidence consistency check failed')
def main():
    for line in (root/'SHA256SUMS').read_text().splitlines():
        digest,name=line.split('  ')
        require(Path(name).name==name and hashlib.sha256((root/name).read_bytes()).hexdigest()==digest)
    print('Hashes match. Signing CPU ms / downstream bytes')
    hashes={}
    for (name,),rs in groups(rows('updates'),'sequence').items():
        require([int(r['event']) for r in rs]==list(range(1,33)))
        for r in rs:
            require(int(r['ixfr'])==int(r['payload'])+2*int(r['frames']))
            hashes[name,r['event']]=r['zone_sha256']
        for sample in [rs,[r for r in rs if r['kind']!='renewal']]:
            print(name,len(sample),round(1000*sum(float(r['seconds']) for r in sample),4),sum(int(r['ixfr']) for r in sample))
    for r in rows('secondary'):
        require(r['secondary_matches_primary_axfr']=='True' and r['secondary_serial_after']==r['new_serial'] and r['direct_downstream_bytes']==r['secondary_upstream_to_client_bytes'])
    print('Resolver median paired ratios 19/18, min, max, wins, n')
    for k,rs in groups(rows('external'),'host','zones','mib').items():
        v={(r['pair'],r['algorithm']):r for r in rs if r['ok']=='True'}
        ratios=[]
        for (b,j),r in v.items():
            if j=='19' and (b,'18') in v:
                t=v[b,'18']
                require(t['request_hash']==r['request_hash'])
                ratios.append(float(r['cpu_s'])*int(t['validations'])/float(t['cpu_s'])/int(r['validations']))
        print(k,*[round(x,4) for x in (s.median(ratios),min(ratios),max(ratios))],sum(x<1 for x in ratios),len(ratios))
    print('Resolver checkpoints / median fresh authentications, bytes, us per validation')
    for k,rs in groups(rows('longitudinal'),'sequence','event').items():
        require(len(rs)==5 and all(k[1]=='0' or hashes[k]==r['zone_sha256'] for r in rs))
        print(k,s.median(int(r['inner']) for r in rs),s.median(int(r['cache_bytes']) for r in rs),round(s.median(1e6*float(r['cpu_s'])/int(r['validations']) for r in rs),2))
    mix=rows('mixed')
    for k,rs in groups(mix,'host','allocation','warm').items():
        print(k,'hit % / us per query',round(s.median(100*int(r['hits'])/int(r['queries']) for r in rs),2),round(s.median(float(r['cpu_q']) for r in rs),2))
    for col in ('frozen','constant'):
        error=[float(r[col])-float(r['cpu_val']) for r in mix if int(r['validations'])]
        print('Mixed MAE',col,len(error),s.mean(map(abs,error)))
    for k,rs in groups(rows('holdout'),'host').items():
        e=[float(r['predicted'])-float(r['actual']) for r in rs]
        print(k,'C8 median predicted minus measured, MAE',s.median(e),s.mean(map(abs,e)))
    for name,cols in [('placement',('kib','plan')),('transport',('algorithm','mode'))]:
        for k,rs in groups(rows(name),*cols).items():
            print(k,'median CPU us/validation',s.median(float(r['cpu_val']) for r in rs))
if __name__=='__main__': main()
