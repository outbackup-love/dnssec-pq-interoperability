"""Extra tie-order controls on the A6 frequency plan. Same usage as paired.py.
python3 ties.py A5_ROOT A6_ROOT > ties.json
Run in the same folder as paired.py with assertions enabled.
"""
import sys, tempfile, json, os, math
from pathlib import Path
from paired import a5, a6, L, model

def main():
    tk = L.load_toolkit(str(a5))
    sizes, ref = model(0)
    workload = L.make_workload(16384,'mixed_hot_cold',20261222)
    weights = workload['weights']
    experiments = []
    with tempfile.TemporaryDirectory() as wd:
        fixtures = os.path.join(wd, 'fixtures')
        os.makedirs(fixtures)
        ksk,zsk = L.ensure_keys(fixtures)
        zone,sha = L.write_zone_for_n(fixtures,16384)
        sk = L.skeleton_for_zone(tk,zone,ksk,zsk,wd)
        for name, expected in [('together',6),('apart',16)]:
            def rank(s):
                b,d,p = s['batch'],s['depth'],s['pos']
                if d==1 and name=='together':
                    return d, int(sizes[b]!=127), b,p
                if d==1 and name=='apart':
                    return d, int(sizes[b]!=126), p,b
                return d,0,b,p
            slots = sorted(L.all_slots(sizes),key=rank)
            batches = L._batches_from_slot_map(sizes,zip(slots,range(16384)))
            hot = {s['batch'] for s in slots[:16]}
            assert len(hot)==expected
            metrics = L.metrics_for_assignment(batches,weights,workload['test_windows'])
            assert metrics['weighted_depth_mean']==round(ref['weighted_depth'],6)
            wdepth=math.fsum(w*s['depth'] for w,s in zip(weights,slots))
            assert math.isclose(wdepth,ref['weighted_depth'])
            wbytes = math.fsum(w*(2536+32*sizes[s['batch']].bit_count()+16*s['depth'])
                               for w,s in zip(weights,slots))/math.fsum(weights)
            if name=='apart':
                assert math.isclose(wbytes,ref['weighted_full_signature_bytes'])
            entry = dict(order=name,hot_ladders=len(hot),hot_batches=sorted(hot),
                         weighted_depth=wdepth,
                         weighted_full_signature_bytes=wbytes, outputs={})
            for mode in ['full','dedup']:
                dest=os.path.join(wd,'trial.signed')
                result=L.sign_assignment(tk,sk,batches,mode=='dedup',dest,wd)
                assert result['actual_signature_payload_bytes']==ref[mode]
                verdicts={engine:L.assay_verify(tk,dest,os.path.join(wd,'assay-'+engine),
                          engine=engine)['ok'] for engine in ['ordinary','strict']}
                assert all(verdicts.values())
                entry['outputs'][mode]=dict(assay_complete=verdicts,
                    **{k:result[k] for k in ('signed_sha256','actual_signature_payload_bytes','signature_count','node_sets')})
            experiments.append(entry)
    print(json.dumps(dict(unsigned_sha256=sha,controls=experiments),indent=2))

if __name__=='__main__':
    main()
