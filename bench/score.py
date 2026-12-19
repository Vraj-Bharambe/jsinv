"""Score retire.js and jsinv output against the file names (see run.sh).
A hit = right library AND exact version at that file."""
import json,re,sys,os
def n(s):
    s=re.sub(r'[^a-z0-9]','',s.lower())
    s={'angularjs':'angular','embersource':'ember','ckeditor4':'ckeditor','pdfjsdist':'pdfjs','momentjs':'moment','underscorejs':'underscore','backbonejs':'backbone','mustachejs':'mustache','chartjs':'chart','chartjs2':'chart','videojs':'video','vuejs':'vue','reactjs':'react','d3js':'d3','svelteinternal':'svelte','jqueryvalidate':'jqueryvalidation','jqueryvalidationplugin':'jqueryvalidation','protobuf':'protobufjs','uaparser':'uaparserjs','quilleditor':'quill','knockoutjavascriptlibrary':'knockout','jqueryjavascriptlibrary':'jquery'}.get(s,s)
    return s[:-2] if s.endswith('js') and s not in('pdfjs','uaparserjs','protobufjs') else s
chunkmap=dict(l.split() for l in open('chunkmap.txt'))
def truth(fname):
    b=os.path.basename(fname); b=chunkmap.get(b,b[:-3] if b.endswith('.js') else b)
    p,v=b.rsplit('_',1); p=p.replace('_','/'); return p,v
files=sorted(os.listdir('corpus/plain'))
def retire(path):
    d=json.load(open(path)); r={}
    for f in d['data']:
        t=truth(f['file'])
        for x in f.get('results',[]):
            r.setdefault(t,[]).append((x['component'],x['version'],{ (v['identifiers'].get('githubID') or (v['identifiers'].get('CVE') or [None])[0] or v['identifiers'].get('retid') or v['identifiers'].get('summary')) for v in x.get('vulnerabilities',[])}))
    return r
def jsinv(path):
    d=json.load(open(path)); r={}
    for c in d['components']:
        ids={v.get('id') or v.get('cve') or v.get('summary') for v in c.get('vulnerabilities',[])}
        for l in c['locations']:
            r.setdefault(truth(l['file']),[]).append((c['component'],c['version'],ids))
    return r
def score(r):
    ident=vul=0; adv=0; wrong=0; hits=set()
    for b in files:
        t=truth(b); got=r.get(t,[])
        ok=[g for g in got if n(g[0])==n(t[0].split('/')[-1]) and g[1]==t[1]]
        if ok:
            ident+=1; hits.add(t); ids=set().union(*[g[2] for g in ok]); adv+=len(ids); vul+= bool(ids)
        others=[g for g in got if n(g[0])!=n(t[0].split('/')[-1]) or g[1]!=t[1]]
        wrong+=len(others)
    return ident,vul,adv,wrong,hits
res={}
for c in ['plain','min','chunk']:
    for name,fn,p in [('retire std',retire,f'out/retire-{c}-std.json'),('retire deep',retire,f'out/retire-{c}-deep.json'),('jsinv no db',jsinv,f'out/jsinv-{c}-nodb.json'),('jsinv +retire',jsinv,f'out/jsinv-{c}-retire.json'),('jsinv +retire+osv',jsinv,f'out/jsinv-{c}-full.json')]:
        i,v,a,w,h=score(fn(p)); res[(c,name)]=h
        print(f'{c:6} {name:18} identified={i:2}/{len(files)} flagged_vuln={v:2} advisories={a:4} other_reports={w}')
    rd=res[(c,'retire deep')]; jf=res[(c,'jsinv +retire+osv')]
    print('   retire-deep only:',sorted(rd-jf),' jsinv only:',sorted(jf-rd))
def cves_r(path):
    d=json.load(open(path)); r={}
    for f in d['data']:
        t=truth(f['file'])
        for x in f.get('results',[]):
            if n(x['component'])==n(t[0].split('/')[-1]) and x['version']==t[1]:
                s=r.setdefault(t,set())
                for v in x.get('vulnerabilities',[]): s.update(v['identifiers'].get('CVE') or [])
    return r
def cves_j(path):
    d=json.load(open(path)); r={}
    for c in d['components']:
        for l in c['locations']:
            t=truth(l['file'])
            if n(c['component'])==n(t[0].split('/')[-1]) and c['version']==t[1]:
                s=r.setdefault(t,set())
                for v in c['vulnerabilities']: s.update(re.findall(r'CVE-\d+-\d+',v.get('cve','')))
    return r
print('\nCVEs on files both found (retire.js --deep vs jsinv + retire.js + OSV)')
for c in ['plain','min','chunk']:
    R=cves_r(f'out/retire-{c}-deep.json'); J=cves_j(f'out/jsinv-{c}-full.json')
    common=[t for t in R if t in J]
    print(f'{c:6} files={len(common)} retire={sum(len(R[t]) for t in common)} jsinv={sum(len(J[t]) for t in common)} jsinv_only={sum(len(J[t]-R[t]) for t in common)} retire_only={sum(len(R[t]-J[t]) for t in common)}')
if len(sys.argv)>1:
    c=sys.argv[1]
    R=retire(f'out/retire-{c}-deep.json'); J=jsinv(f'out/jsinv-{c}-full.json')
    for b in files:
        t=truth(b)
        print(t, '| R:', [(g[0],g[1]) for g in R.get(t,[])], '| J:', sorted({(g[0],g[1]) for g in J.get(t,[])}))
