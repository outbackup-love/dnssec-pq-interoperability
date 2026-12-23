"""Isolated, deterministic lab setup. Never read operational keys."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'harness/a6/scripts'))
import a6lib as lab

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def require(ok,detail):
    if not ok:
        raise ValueError(detail)

def build(tmp):
    lib = tmp/'libmtlcshake.so'
    flags = ['-O2','-shared','-fPIC','-Wall','-Wextra','-Werror']
    cc = os.getenv('CC','gcc')
    subprocess.run([cc,*flags,'-o',str(lib),str(ROOT/'csrc/mtlcshake.c')],check=True)
    env = {k:v for k,v in os.environ.items() if not k.startswith(('ASSAY_', 'MTL_', 'PYTHON', 'LADDER_'))}
    env.update(TMPDIR=str(tmp),MTL_CSHAKE_LIB=str(lib),PYTHONDONTWRITEBYTECODE='1')
    return lib,env,dict(cc=subprocess.check_output([cc,'--version'],text=True).splitlines()[0],
                        flags=flags,lib_sha256=sha(lib))

def signer(tmp,lib):
    require('MTL_COUNTERS_OUT' not in os.environ, 'unset MTL_COUNTERS_OUT for timed runs')
    sys.path.insert(0,str(ROOT))
    mint=lab.load_module('mint_lab',str(ROOT/'Mint'))
    mint.configure_hash_backend('native',str(lib))
    mint.configure_mldsa_backend('inproc')
    keys=lab.ensure_keys(str(tmp))
    key=mint.SignerKey(keys[1],256,19)
    return mint,keys,key

def input_set(n):
    # Synthetic builder workload with variable message lengths. No DNS framing.
    h=hashlib.shake_256(f'ladder-phase11/{n}'.encode())
    buf=h.digest(32+n*16)
    return ([hashlib.shake_128(i.to_bytes(8,'big')).digest(64+i%128) for i in range(n)],
            buf[:32],[buf[i:i+16] for i in range(32,len(buf),16)])

def sign_cli(tmp,env,keys,n,tree,mode,extra=(),counts=None):
    args=[sys.executable,str(ROOT/'Mint'),str(tmp/f'zone-{n}.zone'),'--algorithm','19',
          '--mtl-draft','07','--mtl-tree',tree,'--hash-backend','native','--mldsa-backend','inproc',
          '--ksk',keys[0],'--zsk',keys[1],'--inception',lab.INCEPTION,'--expiration',lab.EXPIRATION,
          '--deterministic','--seed-hex',lab.SIGN_SEED,'--out',str(tmp/'trial.signed'),
          '--ds-out',str(tmp/'trial.ds'),'--quiet','--work-dir',str(tmp/'work'),*extra]
    if mode=='dedup':
        args.append('--mtl-dedup')
    if counts:
        env=dict(env,MTL_COUNTERS_OUT=str(counts))
    subprocess.run(args,check=True,env=env,cwd=tmp,stdout=subprocess.DEVNULL,timeout=600)

def verify(tmp,env,engine):
    import json
    args=[sys.executable,str(ROOT/'Assay'),str(tmp/'trial.signed'),'--require-algorithms','19',
          '--ds-file',str(tmp/'trial.ds'),'--at-time',lab.AT_TIME,'--mtl-draft','07',
          '--hash-backend','native','--mldsa-backend','inproc','--mtl-engine',engine,'--json']
    r=subprocess.run(args,env=env,cwd=tmp,check=True,capture_output=True,text=True,timeout=600)
    j=json.loads(r.stdout.splitlines()[-1])
    require(j['ok'] and j['ds_ok'] and j['profile']=='authenticated',j)
