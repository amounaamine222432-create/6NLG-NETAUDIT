"""Bounded Cisco IOS TTP -> NDTS P2 typed-evidence adapter.
Never replaces native records, invents attestations, or assigns verdicts.
"""
import re,hashlib,ipaddress
# TTP rule -> NDTS evidence kind and fields; parent context explicit.
M={
'admin_authentication_enable':('cfg_aaa_enable',None,{'name':'name','method':'methods'}),
'admin_authorization_exec':('cfg_aaa_exec',None,{'name':'name','method':'methods'}),
'services_password_encryption_on':('cfg_password_encryption',None,{'enabled':'enabled'}),
'catalogue_password_minimum':('cfg_password_length',None,{'length':'length'}),
'services_timestamp':('cfg_timestamps',None,{'type':'category','format':'format','options':'options'}),
'services_domain':('cfg_domain',None,{'domain':'domain'}),
'admin_ssh_timeout':('cfg_ssh_timeout',None,{'seconds':'seconds'}),
'admin_ssh_retries':('cfg_ssh_retries',None,{'retries':'retries'}),
'services_http_off':('cfg_http',None,{'enabled':'enabled'}),
'services_https_off':('cfg_https',None,{'enabled':'enabled'}),
'services_source_route_off':('cfg_source_route',None,{'enabled':'enabled'}),
'services_global_bootp_off':('cfg_bootp',None,{'enabled':'enabled'}),
'services_global_pad_off':('cfg_pad',None,{'enabled':'enabled'}),
'services_logging_buffered_severity':('cfg_logging_buffer',None,{'size':'size','severity':'severity'}),
'services_logging':('cfg_logging_host',None,{'address':'address'}),
'services_logging_trap':('cfg_logging_trap',None,{'severity':'severity'}),
'services_logging_on':('cfg_logging_enabled',None,{'enabled':'enabled'}),
'services_console_severity':('cfg_logging_console',None,{'severity':'severity','enabled':'enabled'}),
'services_logging_source':('cfg_logging_source',None,{'interface':'interface'}),
'services_ntp_source':('cfg_ntp_source',None,{'interface':'source'}),
'admin_snmp_disable':('cfg_snmp_disabled',None,{'enabled':'enabled'}),
'services_global_keepalives_in_on':('cfg_tcp_keepalive_in',None,{'enabled':'enabled'}),
'services_global_keepalives_out_on':('cfg_tcp_keepalive_out',None,{'enabled':'enabled'}),
'services_global_dhcp_off':('cfg_dhcp',None,{'enabled':'enabled'}),
'services_global_identd_off':('cfg_identd',None,{'enabled':'enabled'}),
'services_user':('cfg_local_secret_user',None,{'username':'username','privilege':'privilege','credential_type':'credential_type','credential_format':'credential_format'}),
'if_description':('cfg_description','interface',{'description':'value'}),
'if_redirects':('cfg_redirects','interface',{'enabled':'enabled'}),
'if_proxyarp':('cfg_proxyarp','interface',{'enabled':'enabled'}),
'if_ospf_network':('cfg_ospf_network','interface',{'type':'network_type'}),
'if_no_ipv4':('cfg_no_ipv4','interface',{'empty':'empty'}),
'ospf_router_id':('cfg_router_id','routing_process',{'address':'router_id'}),
'ospf_passive':('cfg_passive_interface','routing_process',{'name':'interface'}),
'services_line':('cfg_line',None,{'name':'name'}),
'services_timeout':('cfg_exec_timeout','cfg_line',{'minutes':'minutes','seconds':'seconds'}),
'services_login':('cfg_login_binding','cfg_line',{'method':'method'}),
'services_access_class':('cfg_access_class','cfg_line',{'acl':'acl','direction':'direction'}),
'services_transport':('cfg_transport','cfg_line',{'protocols':'transports'}),
}
def adapt(e,text,ttp,ir):
 if e['command']!='show running-config' or e['status']!='PARTIAL':return e,[]
 lines=text.splitlines(); nodes=ttp['nodes']; records=ttp['records']; ambiguous=set(ttp['ambiguous_lines'])
 if hashlib.sha256(text.encode()).hexdigest()!=e['sha256']:raise ValueError('raw hash mismatch')
 if ir['system']['identity']['hostname']!=e['device']:raise ValueError('IR identity mismatch')
 # Every node must point at its actual source. No import of guessed or altered lines.
 for k,n in nodes.items():
  i=int(k)
  if not 1<=i<=len(lines) or n['line']!=i:raise ValueError('TTP source mismatch')
  actual=lines[i-1].strip(); safe=re.sub(r'^(username \S+ privilege \d+ secret [0589]) \S+$',r'\1 __ADMIN_SECRET_PRESENT__',actual)
  if n['text'].strip() not in (actual,safe):raise ValueError('TTP source mismatch')
 for k,r in records.items():
  if k not in nodes or r['source_line']!=int(k) or r['root_line']!=nodes[k]['root']:raise ValueError('TTP record provenance')
 native={r['line']:r for r in e['records']}
 # Independent consistency checks for all native interface addresses with normalized TTP.
 for r in e['records']:
  if r['kind']=='ip_address':
   rr=records.get(str(r['line']),{})
   if rr.get('rule')!='if_ipv4' or any(rr['values'].get(k)!=r['value'][k] for k in ('address','mask')):raise ValueError('TTP/native IPv4 conflict')
   parent=records.get(str(rr['root_line']),{})
   if parent.get('values',{}).get('name')!=(r.get('context') or {}).get('interface'):raise ValueError('TTP/native interface conflict')
   name=parent['values']['name']; addr=ipaddress.IPv4Interface(r['value']['address']+'/'+r['value']['mask'])
   found=[i for i in ir['interfaces'] if i['name']==name]
   if len(found)!=1 or not any(q['address']==str(addr.ip) and q['prefix_length']==addr.network.prefixlen for q in found[0]['ipv4']['addresses']):raise ValueError('Normalized IR/native IPv4 conflict')
 # Exact scope for supplemental commands currently absent in both parsers.
 extra=[]; unresolved=[]; trace=[]
 for i in e['unparsed_line_numbers']:
  raw=lines[i-1];k=str(i);r=records.get(k); node=nodes.get(k);context=None
  if raw.strip()=='!' or (raw.strip()=='end' and not any(x.strip() for x in lines[i:])):
   trace.append({'line':i,'origin':'STRUCTURAL_DELIMITER','kind':None});continue
  if i in ambiguous:unresolved.append(i);continue
  if r and r['rule'] in M:
   kind,expected,fields=M[r['rule']]
   if expected:
    parent=records.get(str(r['root_line']),{})
    v=parent.get('values',{})
    if expected=='interface' and parent.get('rule')=='if_header':context={'kind':expected,'interface':v['name']}
    elif expected=='routing_process' and parent.get('rule')=='ospf_header':context={'kind':expected,'protocol':'ospf','process':v['process']}
    elif expected=='cfg_line' and parent.get('rule')=='services_line':context={'kind':expected,'name':v['name']}
    else:unresolved.append(i);continue
    if not raw[0].isspace() or node['parent'] is None:unresolved.append(i);continue
   elif raw[0].isspace():unresolved.append(i);continue
   if not set(fields.values())<=r['values'].keys():unresolved.append(i);continue
   value={dst:r['values'][src] for dst,src in fields.items()}
   origin='CISCO_TTP'
  elif not r and raw in ('no service tcp-small-servers','no service udp-small-servers','no service finger'):
   kind='cfg_disabled_service';value={'service':raw[3:]};origin='BOUNDED_SUPPLEMENT'
  elif not r and raw.strip()=='no ip unreachables' and raw[0].isspace() and node:
   par=records.get(str(node['root']),{})
   if par.get('rule')!='if_header':unresolved.append(i);continue
   kind='cfg_disabled_interface_service';value={'service':'ip unreachables'};context={'kind':'interface','interface':par['values']['name']};origin='BOUNDED_SUPPLEMENT'
  else:unresolved.append(i);continue
  extra.append({'kind':kind,'line':i,'value':value,'context':context,'command_parameters':e.get('command_parameters',{})})
  trace.append({'line':i,'origin':origin,'kind':kind,'ttp_rule':r['rule'] if r else None})
 assert not set(native)&{x['line'] for x in extra}
 e['records']=sorted(e['records']+extra,key=lambda x:x['line'])
 e['unparsed_line_numbers']=unresolved
 return e,trace
