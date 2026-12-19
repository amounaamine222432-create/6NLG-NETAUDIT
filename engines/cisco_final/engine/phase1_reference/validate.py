import json,csv,pathlib,collections
p=pathlib.Path(__file__).resolve().parent
r=json.loads((p/'registry_87.json').read_text()); rows=r['controls']; ids=[x['cis_id'] for x in rows]
assert len(ids)==len(set(ids))==87
assert {x['cis_id'] for x in r['manual_controls']}=={'3.1.2','3.2.1','3.2.2'}
assert not set(ids)&{x['cis_id'] for x in r['manual_controls']}
for x in rows:
 assert set(x['verdicts'])=={'PASS','FAIL','UNKNOWN','NOT_APPLICABLE'}
 assert all(x['verdicts'].values()) and x['ir_paths'] and x['cis_audit_procedure']
 assert x['automatic_application'] is False and not x['approved_profiles']
 assert x['normative_status']=='REVIEW_REQUIRED'
with (p/'matrix_87.csv').open(encoding='utf-8-sig') as f: assert [x['cis_id'] for x in csv.DictReader(f,delimiter=';')]==ids
assert [x['cis_id'] for x in json.loads((p/'review_queue.json').read_text())]==ids
assert sum(x['source_status']=='CISCO_RECHECKED_SCOPE_PENDING' for x in rows)==r['counts']['cisco_rechecked_scope_pending']
print(json.dumps(r['counts'],indent=2)); print('STRUCTURE OK — validation normative non acquise')
