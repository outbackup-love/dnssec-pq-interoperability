import re, json, base64, glob, collections, datetime
def parse(out):
    d={'status':None,'flags':None,'msgsize':None,'querytime_ms':None,'counts':None,'serial':None,'rrsig':[],'ede':None}
    m=re.search(r'status: ([A-Z]+),', out)
    if m: d['status']=m.group(1)
    m=re.search(r'flags: ([a-z0-9 ]+); QUERY: (\d+), ANSWER: (\d+), AUTHORITY: (\d+), ADDITIONAL: (\d+)', out)
    if m:
        d['flags']=m.group(1).split()
        d['counts']={'query':int(m.group(2)),'answer':int(m.group(3)),'authority':int(m.group(4)),'additional':int(m.group(5))}
    m=re.search(r'MSG SIZE\s+rcvd:\s*(\d+)', out)
    if m: d['msgsize']=int(m.group(1))
    m=re.search(r'Query time: (\d+) msec', out)
    if m: d['querytime_ms']=int(m.group(1))
    m=re.search(r'EDE:\s*(\d+)(?:\s*\(([^)]*)\))?', out)
    if m: d['ede']={'code':int(m.group(1)), 'text': (m.group(2) or '')}
    sections=[]
    for name in ['ANSWER','AUTHORITY']:
        mm=re.search(rf'{name} SECTION:\n(.*?)(?:\n\n|\Z)', out, re.S)
        if mm: sections.append(mm.group(1))
    txt='\n'.join(sections)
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
# parse raw logs, merge with metadata from dns_fresh
old=json.load(open('raw/dns_fresh.json'))
meta={}
for r in old['results']:
    key=(r['zone'],r['resolver'],r['query'],r['repeat'],r['mode'])
    meta[key]=r
entries={}
for path in glob.glob('raw/dig/*.log'):
    txt=open(path).read()
    parts=re.split(r'^===== ', txt, flags=re.M)
    for part in parts:
        if not part.strip(): continue
        head, _, body=part.partition('\n')
        h=re.match(r'(\S+) @(\S+) (\S+) (\S+) rep=(\d+) mode=(\S+) ?(.*)$', head.strip())
        if not h: continue
        resolver, server, qname, qtype, rep, mode, extras=h.groups()
        zone=[z for z in old['zones'] if qname==z or qname.endswith('.'+z)][0]
        ql='NXDOMAIN_A' if qname.startswith('nx-dedup') else qtype
        if qtype=='A' and qname==zone: ql='A'
        key=(zone,resolver,ql,int(rep),mode)
        p=parse(body)
        p.update({'zone':zone,'resolver':resolver,'server':server,'query':ql,'qname':qname,'qtype':qtype,'repeat':int(rep),'mode':mode,'error':None})
        if key in meta: p['captured_utc']=meta[key].get('captured_utc')
        if key in meta and meta[key].get('error'): p['error']=meta[key]['error']
        # preserve wall/cmd if available
        if key in meta:
            for k in ('wall_ms','cmd'):
                if k in meta[key]: p[k]=meta[key][k]
        entries[key]=p
res=list(entries.values())
print('reparsed', len(res), 'of', len(old['results']))
old['results']=res
json.dump(old,open('raw/dns_fresh.json','w'),indent=1)
