"""Opt-in, synthetic-only policy assessment. Native CIS/NDTS output never overwritten."""
import argparse,collections,csv,hashlib,ipaddress,json,pathlib,re,subprocess,sys,copy
P=pathlib.Path;ROOT=P(__file__).resolve().parent
def load(p):return json.loads(P(p).read_text())
def dump(p,o):P(p).write_text(json.dumps(o,ensure_ascii=False,indent=2)+'\n')
def sha(p):return hashlib.sha256(P(p).read_bytes()).hexdigest()
def assessment(verdict,reason,refs):return {'verdict':verdict,'reason':reason,'refs':refs}
def unknown(reason):return assessment('UNKNOWN',reason,[])
def aux(profile,ir,policy):
 if policy.get('aux_inventory_complete') is not True or policy.get('aux_hardware_present') is not False:return unknown('Inventaire AUX non déclaré complet')
 text=profile['operational']['outputs'].get('show line','')
 lines=text.strip().splitlines()
 if not lines or lines[0]!='Tty Typ':return unknown('Format SHOW non reconnu')
 rows=[re.fullmatch(r'(\d+) (CTY|VTY|AUX|TTY)',x) for x in lines[1:]]
 if not all(rows) or len({x[1] for x in rows})!=len(rows):return unknown('Inventaire ambigu')
 if [x[2] for x in rows].count('CTY')!=1 or [x[2] for x in rows].count('VTY')!=16 or any(x[2]=='AUX' for x in rows):return unknown('Inventaire AUX contradictoire/incomplet')
 if any(x['name'].lower().startswith('aux ') for x in ir['system']['management']['lines']):return unknown('Configuration AUX contradictoire')
 return assessment('NOT_APPLICABLE','Inventaire physique simulé exhaustif sans AUX; exception LAB explicite',['show line','IR.system.management.lines','qualification_policy.json'])
def vty_acl(ir,parsing,policy):
 try:
  subnet=ipaddress.IPv4Network(policy['management_subnet']);ls=[x for x in ir['system']['management']['lines'] if x['name'].startswith('vty ')]
  if sorted(x['name'] for x in ls)!=['vty 0 4','vty 5 15']:return unknown('Inventaire VTY non exhaustif')
  names={x['access_list'] for x in ls}
  if len(names)!=1 or None in names:return unknown('ACL VTY ambiguë')
  name=next(iter(names));records=parsing['records'];bindings=[]
  for r in records.values():
   if r['rule']!='services_access_class':continue
   root=records[str(r['root_line'])]
   if root['values']['name'].startswith('vty '):bindings.append((root['values']['name'],r['values']['acl'],r['values']['direction'],r['source_line']))
  if {(x[0],x[1],x[2]) for x in bindings}!={('vty 0 4',name,'in'),('vty 5 15',name,'in')} or len(bindings)!=2:return unknown('Direction ACL non démontrée')
  a=[a for a in ir['security']['acls'] if a['name']==name and a['family']=='ipv4']
  if len(a)!=1:return unknown('Définition ACL non unique')
  e=a[0]['entries'];expected=[('permit',{'kind':'wildcard','address':str(subnet.network_address),'wildcard_mask':str(subnet.hostmask)}),('deny',{'kind':'any','address_family':None})]
  if len(e)!=2 or [(x['action'],x['source']) for x in e]!=expected or [x['sequence'] for x in e]!=[10,20] or any(x.get(k) for x in e for k in ('protocol','destination','source_port','destination_port','unparsed_clauses','tcp_established')):return unknown('Politique ACL non démontrée par ce profil borné')
  return assessment('PASS','ACL IPv4 entrante sur les 16 VTY, autorise exclusivement le sous-réseau de gestion LAB puis deny any',[{'line':x[3]} for x in bindings]+['IR.security.acls','qualification_policy.json'])
 except (KeyError,ValueError,TypeError,AttributeError):return unknown('Données ACL invalides')
def cdp(ir,show,network,dev):
 # The command is a new synthetic observation, not independently collected.
 if not re.fullmatch(r'Global CDP information:\n\s*Sending CDP packets every 60 seconds\n\s*Sending a holdtime value of 180 seconds\n\s*Sending CDPv2 advertisements is enabled\n?',show):return unknown('État CDP global non établi')
 if ir['system'].get('ip_services',{}).get('cdp_global_enabled') is False:return unknown('État CDP contradictoire')
 if not any(l['status']=='RECIPROCAL_OBSERVATIONS' and any(x[0]==dev for x in l['endpoints']) for l in network['links']):return unknown('Observation topologique non corroborée')
 return assessment('FAIL','CDP actif dans le scénario simulé; la règle CIS exige sa désactivation',['show cdp (synthétique)','NDTS.IR.links'])
def aaa(g,p4,device):
 try:
  pol=p4['policy']; bindings=[x for x in pol['value']['rule_bindings']['NDTS-8.5'] if x['key']==[device]]
  if not(pol['manifest_verified'] and pol['source_binding_verified']) or len(bindings)!=1:return unknown('Politique non liée')
  b=bindings[0]
  if b!={'key':[device],'required':True,'profile':'block_c_bounded_v1','primary':'local','method_list':'default','allowed_fallback':[]}:return unknown('Profil AAA non pris en charge')
  caps=[(sid,s) for sid,s in g['sources'].items() if s['device']==device and s['command']=='show running-config']
  if len(caps)!=1:return unknown('Capture absente ou multiple')
  sid,s=caps[0]
  if s['origin']!='SYNTHETIC_FIXTURE' or not s['identity_attested'] or s['completeness']!='ATTESTED' or s['status']!='PARTIAL' or s['unparsed_line_numbers'] or s['snapshot']!=g['snapshot'] or not g['snapshot_attested']:return unknown('Source non qualifiée')
  r=next(r for r in p4['rules'] if r['rule_id']=='NDTS-8.5');i=next(i for i in r['instances'] if i['key']==[device])
  for cat in ('aaa','config'):
   e=i['evidence'][cat]
   if e['status']!='SOURCE_QUALIFIED' or e['refs']!=[{'device':device,'kind':'capture','ref':{'source_id':sid}}]:return unknown('Preuve P4 non qualifiée')
  rows=[x for v in g['devices'][device]['families'].values() for x in v if x['ref']['source_id']==sid]
  mode=[x for x in rows if x['kind']=='aaa_new_model'];login=[x for x in rows if x['kind']=='aaa_login' and x['value']['name']=='default']
  if len(mode)!=1 or len(login)!=1:return unknown('AAA local absent ou ambigu')
  methods=login[0]['value']['methods'].split()
  if not methods or any(x not in ('local','none','enable','line') for x in methods):return unknown('Chaîne non prise en charge')
  return assessment('PASS' if methods==['local'] else 'FAIL','Politique LAB: méthode default exclusivement locale, sans fallback; ne prouve pas une authentification réelle',[x['ref'] for x in mode+login]+[{'policy_sha256':pol['sha256']}])
 except (KeyError,StopIteration,TypeError,AttributeError):return unknown('Données AAA invalides')
def main():
 p=argparse.ArgumentParser();p.add_argument('--engine',type=P,required=True);p.add_argument('--out',type=P,required=True);a=p.parse_args()
 out=a.out.resolve();engine=a.engine.resolve()/'cisco_final/engine';g=load(out/'after/ir.json')['networks'][0];p4=load(out/'after/p4.json')['networks'][0];policy=load(ROOT/'qualification_policy.json')
 assert policy['synthetic'] is True and policy['scope']=='CISCO_TRIANGLE_ONLY'
 reports=[];checks=[];nd=[]
 def check(n,v):
  if not v:raise AssertionError(n)
  checks.append(n)
 for dev in ('R1','R2','R3'):
  rr=ROOT/'reference'/dev;dd=out/dev;ir=load(dd/'ir.json');parsing=load(dd/'parsing.json');q=load(rr/'lab_profile_enriched.json');cfg=ROOT/'inputs'/f'{dev}.cfg'
  check(dev+' sources et politique liées',policy['devices'][dev]['config_sha256']==sha(cfg) and policy['devices'][dev]['profile_sha256']==sha(rr/'lab_profile_enriched.json') and q['synthetic'] and q['snapshot_sha256']==load(rr/'lab_profile.json')['snapshot_sha256'])
  showfile=ROOT/'supplement'/dev/'show_cdp.txt';check(dev+' SHOW CDP simulé lié',sha(showfile)==policy['devices'][dev]['show_cdp_sha256'])
  subprocess.run([sys.executable,str(engine/'audit_cli.py'),'--ir',str(dd/'ir.json'),'--mode','complete','--declare-complete','--assume-ios15-defaults','--lab-profile',str(rr/'lab_profile_enriched.json'),'--out',str(dd/'native_enriched')],cwd=engine,check=True)
  original=load(dd/'native/complete.json');enriched=load(dd/'native_enriched/complete.json')
  by={r['cis_id']:r for r in original['controls']};native={r['cis_id']:r for r in enriched['controls']}
  check(dev+' STRICT et verdicts connus inchangés',all(r['status']==native[k]['status'] and (r['conditional_status']=='UNKNOWN' or r['conditional_status']==native[k]['conditional_status']) for k,r in by.items()))
  check(dev+' uRPF NA natif sous exception LAB',native['3.1.4']['conditional_status']=='NOT_APPLICABLE')
  aux_result=aux(q,ir,policy['devices'][dev]);acl_result=vty_acl(ir,parsing,policy);cdp_result=cdp(ir,showfile.read_text(),g,dev)
  supplemental={**{k:aux_result for k in ('1.2.3','1.2.6','1.2.11')},'1.2.4':acl_result,'2.1.2':cdp_result}
  for k,r in native.items():
   n=r['conditional_status'];v=supplemental.get(k) if n=='UNKNOWN' else None
   reports.append({'device':dev,'id':'CIS-'+k,'strict':r['status'],'before':by[k]['conditional_status'],'native_enriched':n,'lab_combined':v['verdict'] if v else n,'qualification':'LAB_COMPLEMENTARY' if v else 'NATIVE_CONDITIONAL','reason':v['reason'] if v else r['conditional_reason'],'refs':v['refs'] if v else []})
  for k in original['manual_controls']:reports.append({'device':dev,'id':'CIS-'+k,'strict':'MANUAL','before':'MANUAL','native_enriched':'MANUAL','lab_combined':'MANUAL','qualification':'MANUAL','reason':'Contrôle manuel','refs':[]})
  ar=aaa(g,p4,dev);nd.append({'device':dev,'id':'NDTS-8.5','native':'UNKNOWN',**ar})
  check(dev+' AUX NA, ACL PASS, CDP FAIL, AAA PASS',aux_result['verdict']=='NOT_APPLICABLE' and acl_result['verdict']=='PASS' and cdp_result['verdict']=='FAIL' and ar['verdict']=='PASS')
 # Negative tests: no PASS/NA with conflicting or missing evidence; AAA fallback is FAIL.
 dev='R1';q=load(ROOT/'reference'/dev/'lab_profile_enriched.json');ir=load(out/dev/'ir.json');parsing=load(out/dev/'parsing.json')
 bad=copy.deepcopy(q);bad['operational']['outputs']['show line']+='17 AUX\n';check('AUX présente bloque NA',aux(bad,ir,policy['devices'][dev])['verdict']=='UNKNOWN')
 bad=copy.deepcopy(parsing);bad['records']['86']['values']['direction']='out';check('ACL sortante bloque PASS',vty_acl(ir,bad,policy)['verdict']=='UNKNOWN')
 check('SHOW CDP manquant reste UNKNOWN',cdp(ir,'',g,dev)['verdict']=='UNKNOWN')
 bad=copy.deepcopy(ir);bad['system']['ip_services']['cdp_global_enabled']=False;check('Contradiction CDP bloque FAIL',cdp(bad,(ROOT/'supplement'/dev/'show_cdp.txt').read_text(),g,dev)['verdict']=='UNKNOWN')
 bad=copy.deepcopy(g);sid=next(sid for sid,s in bad['sources'].items() if s['device']==dev and s['command']=='show running-config');bad['sources'][sid]['unparsed_line_numbers']=[1];check('AAA source partielle bloque PASS',aaa(bad,p4,dev)['verdict']=='UNKNOWN')
 bad=copy.deepcopy(g);r=next(x for rs in bad['devices'][dev]['families'].values() for x in rs if x['kind']=='aaa_login');r['value']['methods']='local none';check('AAA fallback non autorisé FAIL',aaa(bad,p4,dev)['verdict']=='FAIL')
 base=load(out/'summary.json')
 native_ndts=load(out/'after/audit.json')['networks'][0]['rules']
 nr=[]
 for r in native_ndts:
  for i in r['instances']:
   v=next((x for x in nd if r['rule_id']=='NDTS-8.5' and i['key']==[x['device']] and i['verdict']=='UNKNOWN'),None)
   nr.append({'id':r['rule_id'],'key':i['key'],'native':i['verdict'],'lab_combined':v['verdict'] if v else i['verdict'],'qualification':'LAB_COMPLEMENTARY' if v else 'NATIVE','reason':v['reason'] if v else i.get('reason'),'refs':v['refs'] if v else i.get('refs',[])})
 check('Exactement trois candidats AAA appliqués',sum(x['qualification']=='LAB_COMPLEMENTARY' for x in nr)==3)
 dump(out/'ndts_lab_combined.json',nr)
 with (out/'ndts_lab_comparatif.csv').open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(nr[0]));w.writeheader();w.writerows(nr)

 def counts(k):return dict(collections.Counter(x[k] for x in reports))
 summary={'execution':base['execution'],'scope':'SYNTHETIC_CONDITIONAL_ONLY','cis_before':counts('before'),'cis_native_enriched':counts('native_enriched'),'cis_lab_combined':counts('lab_combined'),'ndts_native':base['ndts_after'],'ndts_lab_combined':{**base['ndts_after'],'UNKNOWN':base['ndts_after']['UNKNOWN']-sum(x['verdict']!='UNKNOWN' for x in nd),'PASS':base['ndts_after']['PASS']+sum(x['verdict']=='PASS' for x in nd),'FAIL':base['ndts_after']['FAIL']+sum(x['verdict']=='FAIL' for x in nd)},'ndts_global_native':base['global_after'],'checks':checks,'bridge_checks':base['checks'],'bridge_negative_tests':base['negative_tests'],'limitations':['Native CIS and NDTS results retained separately','No real device collection; supplementary SHOW is synthetic','No generalized IOS support; pinned triangle only','Global NDTS UNKNOWN unchanged']}
 check('CIS 270 contrôles et 0 UNKNOWN combiné',len(reports)==270 and summary['cis_lab_combined'].get('UNKNOWN',0)==0)
 check('NDTS 155 instances et 0 UNKNOWN combiné',sum(summary['ndts_lab_combined'].values())==155 and summary['ndts_lab_combined']['UNKNOWN']==0 and collections.Counter(x['lab_combined'] for x in nr)==collections.Counter({k:v for k,v in summary['ndts_lab_combined'].items() if v}))
 dump(out/'qualification_summary.json',summary);dump(out/'cis_lab_combined.json',reports);dump(out/'ndts_aaa_lab_complementary.json',nd)
 with (out/'cis_lab_comparatif.csv').open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(reports[0]));w.writeheader();w.writerows(reports)
 print(json.dumps(summary,ensure_ascii=False))
if __name__=='__main__':main()
