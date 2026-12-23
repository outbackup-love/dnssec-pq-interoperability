"""Compare complete objects, CLI signed files, DS outputs and operation counts."""
import json
import tempfile
from lab import Path, build, signer, input_set, require, sign_cli, verify, lab, sha

def main(tmp):
    lib,env,_=build(tmp)
    mint,keys,key=signer(tmp,lib)
    sizes=[*range(1,34),*(2**k+d for k in range(6,13) for d in (-1,0,1))]
    for n in sizes:
        msgs,sid,rnds=input_set(n)
        for draft,dedup in [('05',False),('07',False),('07',True)]:
            params=dict(draft=draft,dedup=dedup,sid=sid,randomizers=rnds,deterministic=True)
            def make(tree):
                return mint._select_tree(tree)(msgs,key,str(tmp),**params)
            old=make('packed')
            require(old==make('native-packed'),(n,draft,dedup))
            if n<=33:
                require(old==make('legacy'),('legacy',n,draft,dedup))
    print('PASS',len(sizes)*3,'packed comparisons including draft 05 and draft 07. Legacy also compared through 33.')
    mint.configure_hash_backend('python')
    try:
        mint._select_tree('native-packed')
    except ValueError:
        pass
    else:
        raise ValueError('silently used wrong backend')
    fields=('cshake128_calls_total','cshake128_calls_native','cshake128_calls_native_prefix',
            'keccak_f_calls','keccak_f_native_calls','ml_dsa_sign_calls_total')
    for n,extra in [(31,()),(127,()),(128,()),(256,('--mtl-batch-sizes','63,64,129','--mtl-batch-sign')),
                    (31,('--zonemd','sha384','--zonemd','sha512'))]:
        lab.write_zone_for_n(str(tmp),n)
        for mode in ('full','dedup'):
            for tree in ('packed','native-packed'):
                doc=tmp/(tree+'.json')
                doc.unlink(missing_ok=True)
                sign_cli(tmp,env,keys,n,tree,mode,extra,doc)
                result=json.loads(doc.read_text())
                c=result['counters']
                current=(sha(tmp/'trial.signed'),sha(tmp/'trial.ds'),[c[k] for k in fields])
                if tree=='packed':
                    expected=current
                else:
                    require(current==expected and c['mint_native_rungs']>0,(n,mode,current,expected))
                    for engine in ('ordinary','strict'):
                        verify(tmp,env,engine)
    for n in (31,127,128):
        for options in [('--mtl-plan-batch-size','16'),('--mtl-batch-sizes',f'12,{n-12}'),
                        ('--mtl-plan','dedup','--mtl-plan-max-batch','24')]:
            args=('--mtl-batch-sign',*options)
            reports=[]
            outputs=[]
            for test in ('regular','old','report','only'):
                more=[]
                if test=='old':
                    more=['--mtl-plan-candidates-max',str(n)]
                if test in ('report','only'):
                    more=['--mtl-plan-out',str(tmp/'plan.json')]
                if test=='only':
                    more.append('--mtl-plan-only')
                sign_cli(tmp,env,keys,n,'packed','dedup',(*args,*more))
                if test!='only':
                    outputs.append((sha(tmp/'trial.signed'),sha(tmp/'trial.ds')))
                if test in ('report','only'):
                    plan=json.loads((tmp/'plan.json').read_bytes())
                    data=[k['preflight'] for k in plan['keys'] if k['batch_plan_applied']]
                    require(len(data)==1 and data[0]['candidate_count']==n+1,(test,n))
                    reports.append(data)
            require(len(set(outputs))==1 and reports[0]==reports[1],(n,options))
    print('PASS nine planner comparisons including report, plan-only and explicit previous behaviour')
    print('PASS 10 signed zone, DS and counter pairs, 20 DS-pinned Assay checks, Python mode guard')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        main(Path(d))
