import sys,json,datetime,hashlib,copy,pathlib
from collections import Counter
import pipeline
from adapter import adapt
P=pathlib.Path;root,out=map(P,sys.argv[1:]);native=pipeline.parse
def dump(p,d):p.write_text(json.dumps(d,ensure_ascii=False,indent=2)+'\n')
def load(p):return json.loads(p.read_text())
def run(name):
 x=pipeline.execute(root/'bundles','enriched',datetime.datetime.fromisoformat('2026-12-15T10:05:00+01:00'))
 dest=out/name;dest.mkdir()
 for k,v in x.items():dump(dest/(k+'.json'),v)
run('before')
trace=[]
def patched(text,command,**kw):
 e=native(text,command,**kw)
 if command!='show running-config':return e
 dev=e['device']
 if dev not in ('R1','R2','R3'):return e
 cfg=root/'inputs'/f'{dev}.cfg'
 if hashlib.sha256(cfg.read_bytes()).hexdigest()!=e['sha256']:return e
 ttp=load(out/dev/'parsing.json');ir=load(out/dev/'ir.json')
 before=len(e['unparsed_line_numbers'])
 e,rows=adapt(e,text,ttp,ir)
 trace.append({'device':dev,'before':before,'after':len(e['unparsed_line_numbers']),'origins':dict(Counter(r['origin'] for r in rows)),'lines':rows})
 return e
pipeline.parse=patched
run('after')
dump(out/'trace.json',trace)
# Negative cases: an unknown command remains unresolved, corrupted TTP and conflicting address rejected,
# a command error is never qualified, a non-terminal end is not ignored.
text=(root/'inputs/R1.cfg').read_text();ttp=load(out/'R1/parsing.json');ir=load(out/'R1/ir.json')
def base(s):return native(s,'show running-config',device='R1')
neg=[]
def check(n,v):
 assert v,n
 neg.append(n)
s=text+'\nunsupported-new-directive\n';e,_=adapt(base(s),s,ttp,ir)
check('Unknown command and nonterminal end retained',len(e['unparsed_line_numbers'])==2)
bad=copy.deepcopy(ttp);bad['nodes']['8']['text']='different'
try:adapt(base(text),text,bad,ir)
except ValueError:neg.append('Corrupted source rejected')
else:raise AssertionError('corrupted source accepted')
bad=copy.deepcopy(ttp);bad['records']['49']['values']['address']='192.0.2.90'
try:adapt(base(text),text,bad,ir)
except ValueError:neg.append('Conflicting TTP IPv4 rejected')
else:raise AssertionError('conflict accepted')
badir=copy.deepcopy(ir);badir['interfaces'][0]['ipv4']['addresses'][0]['prefix_length']=24
try:adapt(base(text),text,ttp,badir)
except ValueError:neg.append('Conflicting normalized IR prefix rejected')
else:raise AssertionError('IR conflict accepted')
bad=copy.deepcopy(ttp);bad['ambiguous_lines']=[8]
e,_=adapt(base(text),text,bad,ir);check('Ambiguous line stays unresolved',8 in e['unparsed_line_numbers'])
s='% Invalid input detected';e,_=adapt(base(s),s,ttp,ir);check('Command error remains error',e['status']=='COMMAND_ERROR')
dump(out/'negative_tests.json',neg)
