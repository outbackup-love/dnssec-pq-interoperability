import subprocess, json, re, base64, datetime, concurrent.futures, collections, time, os
ZONES = {
 'thirteen.postquantum.love': {'auth':'139.99.227.152','nsg':'23.128.97.53'},
 'eighteen.postquantum.love': {'auth':'139.99.227.152','nsg':'23.128.97.53'},
 'nineteen.postquantum.love': {'auth':'139.99.227.152','nsg':'23.128.97.53'},
 'draft07.postquantum.love': {'auth':'139.99.227.152','nsg':'23.128.97.53'},
 'quantum-pentagon.postquantum.love': {'auth':'139.99.227.152','nsg':'23.128.97.53'},
 '9teen-bind.outbackup.love': {'auth':'103.100.37.56','nsg':'23.128.97.53'},
}
RESOLVERS = {'auth_primary':None,'ns_global':'23.128.97.53','cloudflare':'1.1.1.1','google':'8.8.8.8','quad9':'9.9.9.9'}
QUERIES = [('A','apex','A'),('AAAA','apex','AAAA'),('DNSKEY','apex','DNSKEY'),('NXDOMAIN_A','nx-dedup-measure-20261220','A'),('SOA','apex','SOA')]
REPEATS=5
BASE=['+dnssec','+time=5','+tries=1','+bufsize=1232','+nocookie']
def run_dig(server, qname, qtype, extra):
    cmd=['dig','@'+server]+BASE+extra+[qname,qtype]
    t0=time.time()
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
        out=p.stdout; err=p.stderr
    except Exception as e:
        out=''; err=repr(e)
    wall=(time.time()-t0)*1000
    return cmd, out, err, wall
def parse(out, qtype):
    d={'status':None,'flags':None,'msgsize':None,'querytime_ms':None,'counts':None,'serial':None,'rrsig':[]}
    m=re.search(r'status: ([A-Z]+),.*?flags: ([a-z0-9 ]+?); QUERY: (\d+), ANSWER: (\d+), AUTHORITY: (\d+), ADDITIONAL: (\d+)', out)
    if m:
        d['status']=m.group(1); d['flags']=m.group(2).split(); d['counts']={'query':int(m.group(3)),'answer':int(m.group(4)),'authority':int(m.group(5)),'additional':int(m.group(6))}
    m=re.search(r'MSG SIZE\s+rcvd:\s*(\d+)', out)
    if m: d['msgsize']=int(m.group(1))
    m=re.search(r'Query time: (\d+) msec', out)
    if m: d['querytime_ms']=int(m.group(1))
    sections=[]
    for name in ['ANSWER','AUTHORITY']:
        mm=re.search(rf'{name} SECTION:\n(.*?)(?:\n\n|\Z)', out, re.S)
        if mm: sections.append(mm.group(1))
    txt='\n'.join(sections)
    # join wrapped lines: a line belonging to an RR starts with non-space and contains IN
    records=[]
    for line in txt.splitlines():
        if not line.strip(): continue
        if re.search(r'\sIN\s+', line): records.append(line)
        elif records: records[-1]+=' '+line.strip()
    for rec in records:
        m=re.search(r'\sIN\s+SOA\s+\S+\s+\S+\s+(\d+)\s', rec)
        if m: d['serial']=m.group(1)
        m=re.search(r'\sIN\s+RRSIG\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S.*)$', rec)
        if m:
            alg=int(m.group(2)); keytag=int(m.group(7)); sig=re.sub(r'\s+','',m.group(9))
            try: raw=len(base64.b64decode(sig))
            except Exception: raw=None
            d['rrsig'].append({'alg':alg,'raw_bytes':raw,'keytag':keytag,'covered':m.group(1)})
    d['rrsig'].sort(key=lambda x:(x['alg'],x['covered'],x['raw_bytes'] or 0))
    return d
tasks=[]
for zone,zinfo in ZONES.items():
    for resname in RESOLVERS:
        if resname=='auth_primary': server=zinfo['auth']
        elif resname=='ns_global': server=zinfo['nsg']
        else: server=RESOLVERS[resname]
        for qlabel,host,qtype in QUERIES:
            qname=zone if host=='apex' else f'{host}.{zone}'
            for i in range(REPEATS):
                tasks.append((zone,resname,server,qlabel,qname,qtype,i,'tcp',['+tcp']))
                if qlabel!='SOA':
                    tasks.append((zone,resname,server,qlabel,qname,qtype,i,'udp_probe',['+notcp','+ignore']))
print('tasks',len(tasks), flush=True)
def work(t):
    zone,resname,server,qlabel,qname,qtype,i,mode,extra=t
    cmd,out,err,wall=run_dig(server,qname,qtype,extra)
    p=parse(out,qtype)
    p.update({'zone':zone,'resolver':resname,'server':server,'query':qlabel,'qname':qname,'qtype':qtype,'repeat':i,'mode':mode,'cmd':cmd,'wall_ms':round(wall,1),'error':err.strip() or None})
    return p, out, err
started=datetime.datetime.now(datetime.timezone.utc)
results=[]; raw_by_zone=collections.defaultdict(list)
with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
    futs={ex.submit(work,t):t for t in tasks}
    for n,f in enumerate(concurrent.futures.as_completed(futs),1):
        t=futs[f]
        try:
            p,out,err=f.result()
        except Exception as e:
            p={'zone':t[0],'resolver':t[1],'query':t[3],'mode':t[7],'repeat':t[6],'qname':t[4],'qtype':t[5],'error':repr(e)}
            out=''; err=''
        p['captured_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
        results.append(p)
        raw_by_zone[t[0]].append((t,p,out,err))
done=datetime.datetime.now(datetime.timezone.utc)
os.makedirs('raw/dig',exist_ok=True)
for zone,items in raw_by_zone.items():
    with open(f'raw/dig/{zone}.log','w') as fh:
        for t,p,out,err in sorted(items,key=lambda x:(x[0][1],x[0][3],x[0][6],x[0][7])):
            fh.write(f"===== {t[1]} @{t[2]} {t[4]} {t[5]} rep={t[6]} mode={t[7]} {' '.join(t[8])}\n")
            fh.write(out)
            if err: fh.write('STDERR: '+err+'\n')
with open('raw/dns_fresh.json','w') as fh:
    json.dump({'started_utc':started.isoformat(),'done_utc':done.isoformat(),'repeats':REPEATS,'zones':{k:v['auth'] for k,v in ZONES.items()},'resolvers':RESOLVERS,'results':results},fh,indent=1)
print('done',started.isoformat(),done.isoformat(),'results',len(results), flush=True)
