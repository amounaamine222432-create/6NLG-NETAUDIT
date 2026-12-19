(() => {
  'use strict';
  const el = id => document.getElementById(id);
  const form = el('analyzeForm');
  const input = el('configuration');
  const csrf = document.body.dataset.csrf;
  const labels = { source:'Configuration source', parsing:'Parsing TTP', ir:'Normalisation IR', audit:'Audit CIS90', failures:'Failles détectées' };
  const stages = { parsing:'stageParsing', normalization:'stageNormalization', audit:'stageAudit' };
  const state = {source:'', parsing:null, ir:null, audit:null, downloads:{}, current:'source', filename:''};
  let snapshots={}, initialFile=null, fusionLinks={};
  const text = (node, value) => { node.textContent = value; };
  const clear = node => { while (node.firstChild) node.removeChild(node.firstChild); };
  function stage(name, status) { const item = el(stages[name]); item.dataset.status=status; text(item.lastElementChild, status==='done'?'TERMINÉ':status==='running'?'EN COURS…':status==='error'?'ERREUR':'EN ATTENTE'); }
  function pretty(value) { return JSON.stringify(value, null, 2); }
  function code(value) { const pre=document.createElement('pre'); pre.className='code'; text(pre,value); return pre; }
  function node(tag,className,value){const item=document.createElement(tag);if(className)item.className=className;if(value!==undefined)text(item,String(value));return item;}
  function group(parent,heading,value){const box=node('div','detail-card');box.append(node('h3','',heading));box.append(value);parent.append(box);return box;}
  function sectionName(id){return id.startsWith('1.')?'Administration, AAA et SNMP':id.startsWith('2.')?'Services et accès':id.startsWith('3.')?'Interfaces et routage':'Autre';}
  function deviceSummary(){
    const box=el('deviceCard');clear(box);
    const ir=state.ir||{};const identity=ir.system?.identity||{};
    const heading=node('div','device-heading');heading.append(node('strong','',identity.hostname||state.filename||'Équipement Cisco IOS'));
    heading.append(node('span','device-pill',(state.audit?.configuration_scope==='COMPLETE')?'Configuration déclarée complète':'Extrait partiel'));
    box.append(heading);
    const details=node('div','device-facts');
    const info=[['Version IOS',ir.device?.software_version],['Interfaces',(ir.interfaces||[]).length]];
    info.filter(([,value])=>value!==null&&value!==undefined).forEach(([name,value])=>{const entry=node('div','');entry.append(node('small','',name),node('b','',value));details.append(entry);});box.append(details);
  }
  function distribution(){const bar=el('auditDistribution');clear(bar);clear(el('verdictLegend'));const counts=state.audit?.counts||{};const sum=Object.values(counts).reduce((a,b)=>a+(Number(b)||0),0);if(!sum)return;
    for(const key of ['PASS','FAIL','UNKNOWN','NOT_APPLICABLE']){const value=Number(counts[key]||0);if(value){const slice=node('div','bar-slice '+key);slice.style.width=(value/sum*100)+'%';slice.title=key+': '+value;bar.append(slice);}}

  }
  function csvExport(){if(!state.audit)return;const fields=['cis_id','status','reason','evidence_origin','control_scope','ir_paths','strict_status','conditional_status','assumptions','conditional_source','remediation'];const escape=value=>'"'+String(Array.isArray(value)?value.join(' | '):(value??'')).replace(/"/g,'""')+'"';const rows=[fields.join(','),...state.audit.automated.map(item=>fields.map(k=>escape(item[k])).join(','))];const blob=new Blob(['\uFEFF'+rows.join('\r\n')],{type:'text/csv;charset=utf-8'});const url=URL.createObjectURL(blob);const link=document.createElement('a');link.href=url;link.download='6nlg_cis90_'+el('snapshotView').value+'.csv';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  function showRuleList(filterFailed) {
    const container=el('rulesContent'); clear(container);
    const results=state.audit?.automated || [];
    const status=filterFailed?'FAIL':el('statusFilter').value;
    const query=el('searchRule').value.trim().toLowerCase();const family=el('familyFilter').value;
    const selected=results.filter(x => (status==='ALL'||x.status===status) && (family==='ALL'||x.cis_id.startsWith(family+'.')) && (!query||(`${x.cis_id} ${x.title||''} ${x.reason} ${(x.ir_paths||[]).join(' ')}`).toLowerCase().includes(query)));
    text(el('resultCount'),selected.length+' / '+results.length+' contrôles affichés');
    if(!selected.length){const p=document.createElement('p');text(p,'Aucune règle pour ces critères.');container.append(p);return;}
    let last='';selected.forEach(x=>{const familyName=sectionName(x.cis_id);if(last!==familyName){container.append(node('h3','family-heading',familyName));last=familyName;}
      const card=document.createElement('details');card.className='adaptive-rule';const summary=node('summary');const id=document.createElement('strong');text(id,x.cis_id);const badge=document.createElement('span');badge.className='badge '+x.status;text(badge,x.status);const detail=document.createElement('div');const title=document.createElement('strong');text(title,x.title||'Contrôle CIS');detail.append(title);const reason=document.createElement('p');text(reason,x.reason);detail.append(reason);
      const paths=document.createElement('small');text(paths,'Preuves IR : '+(x.ir_paths||[]).join(', '));detail.append(paths);
      if(x.status==='UNKNOWN')detail.append(node('small','evidence-warning','Limite de l’audit statique : '+(x.static_limitation||x.evidence_required||'information absente ou portée non déterminable dans ce fichier.')));
      if(x.status==='UNKNOWN'&&x.missing_information)detail.append(node('small','','Information non démontrable : '+x.missing_information));
      if(x.conditional_only)detail.append(node('small','evidence-warning','Hypothèses : '+(x.assumptions||[]).join(' | ')+' ; source : '+(x.conditional_source||'non renseignée')));
      if(x.evidence_origin)detail.append(node('small','','Origine : '+x.evidence_origin));
      if(x.status==='FAIL'&&x.remediation){const remediation=document.createElement('details');const summary=document.createElement('summary');text(summary,'Voir la remédiation recommandée');const body=document.createElement('pre');body.className='code';text(body,x.remediation);remediation.append(summary,body);detail.append(remediation);}summary.append(id,badge,node('span','',x.title||'Contrôle CIS'));card.append(summary,detail);container.append(card);});
  }
  function tableOf(headers, rows){const t=node('table','adaptive-table');const head=node('tr');headers.forEach(x=>head.append(node('th','',x)));t.append(head);for(const row of rows){const tr=node('tr');row.forEach(x=>tr.append(node('td','',x??'—')));t.append(tr);}return t;}
  function observed(v){if(v===null||v===undefined)return false;if(Array.isArray(v))return v.length>0;if(typeof v==='object')return Object.values(v).some(observed);return true;}
  function flat(v,path='',rows=[]){if(v===null||v===undefined)return rows;if(Array.isArray(v)&&!v.length){rows.push([path,'Liste vide explicite']);return rows;}if(typeof v==='object'){for(const [k,x] of Object.entries(v))flat(x,path?path+' / '+k:k,rows);}else rows.push([path,typeof v==='boolean'?(v?'Activé / vrai':'Désactivé / faux'):v]);return rows;}
  function structuredDetails(title,headers,rows){const d=node('details','raw-details');d.append(node('summary','',title),tableOf(headers,rows));return d;}
  function jsonView(data, label){
    const root=el('content');clear(root);
    if(data===null||data===undefined){root.append(node('p','','Aucune donnée disponible.'));return;}
    const value=pretty(data);
    root.append(node('p','hint',label+' · JSON intégral expurgé, champs null et listes vides conservés.'));
    const toolbar=node('div','json-toolbar');const copy=node('button','secondary-button','Copier le JSON');copy.type='button';
    const feedback=node('span','hint','');feedback.setAttribute('role','status');
    copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(value);text(feedback,'JSON copié.');}catch(e){text(feedback,'Copie indisponible : sélectionner le texte manuellement.');}});
    toolbar.append(copy,feedback);const pre=code(value);pre.classList.add('json-full');pre.tabIndex=0;root.append(toolbar,pre);
  }
  function parsingView(){jsonView(state.parsing,'Parsing TTP');}
  function irView(){jsonView(state.ir,'Normalisation IR');}
  function select(tab) {
    state.current=tab;document.querySelectorAll('.tab').forEach(button=>button.classList.toggle('active',button.dataset.tab===tab));
    text(el('viewTitle'),labels[tab]);el('filters').classList.toggle('hidden',!(tab==='audit'||tab==='failures'));if(!(tab==='audit'||tab==='failures'))text(el('resultCount'),'');
    el('controles').classList.toggle('hidden',!state.audit || !(tab==='audit'||tab==='failures'));el('dataPanel').classList.toggle('hidden',tab==='audit'||tab==='failures');el('familyNav').querySelector('[data-action=failures]').classList.toggle('hidden',!state.audit?.counts?.FAIL);
    if(tab==='audit'||tab==='failures'){showRuleList(tab==='failures');el('controles').scrollIntoView({behavior:'smooth',block:'start'});return;}
    if(tab==='parsing'){parsingView();return;}if(tab==='ir'){irView();return;}
    clear(el('content'));const data=tab==='source'?state.source:tab==='parsing'?state.parsing:state.ir;
    el('content').append(code(typeof data==='string'?data:pretty(data||{'status':'En attente de cette étape'})));
  }
  function kpis(){
    const totals=state.audit?.counts||{};
    const fill=(id,pairs)=>{clear(el(id));for(const [name,value] of pairs){const tile=node('div','kpi');tile.append(node('strong','',value),node('small','',name));el(id).append(tile);}};
    fill('parsingKpis',[['Enregistrements TTP',state.parsing?.record_count??'—'],['Lignes non reconnues',state.parsing?.unmatched_count??'—'],['Lignes ambiguës',(state.parsing?.ambiguous_lines||[]).length]]);
    el('auditHeading').classList.toggle('hidden',!state.audit);el('kpis').classList.toggle('hidden',!state.audit);fill('kpis',[['PASS',totals.PASS??'—'],['FAIL',totals.FAIL??'—'],['UNKNOWN',totals.UNKNOWN??'—'],['N/A',totals.NOT_APPLICABLE??'—']]);deviceSummary();distribution();
  }
  const titles={configurations_html:'01 · Configurations',parsing_html:'02 · Parsing TTP',ir_html:'03 · Normalisation IR',audit_html:'04 · Audit CIS90',final_static_html:'05 · Rapport final consolidé'};
  function setDownloads(){const root=el('downloadLinks');clear(root);const links=Object.keys(fusionLinks).length?fusionLinks:(snapshots.initial?.downloads||{});for(const [k,label] of Object.entries(titles)){if(!links[k])continue;const a=node('a','',label+' ↓');a.href=links[k];a.download='';root.append(a);}if(!root.childElementCount)root.append(node('span','hint','Aucun rapport disponible.'));}
  async function post(url,data){const response=await fetch(url,{method:'POST',headers:{'X-CSRF-Token':csrf},body:data});let body;try{body=await response.json();}catch(e){throw Error('Erreur HTTP '+response.status);}if(!response.ok||!body.ok)throw Error(body.error||'Erreur HTTP '+response.status);return body;}
  function displaySnapshot(key){const r=snapshots[key];if(!r)return;Object.assign(state,{source:r.source_preview,parsing:r.parsing,ir:r.ir,audit:r.audit||null,filename:r.file});el('snapshotView').value=key;document.querySelectorAll('.tab').forEach(b=>{if(['audit','failures'].includes(b.dataset.tab))b.classList.toggle('hidden',!r.audit||(b.dataset.tab==='failures'&&!r.audit.counts.FAIL));});text(el('snapshotNotice'),r.audit?(r.audit_options.complete?'Complétude déclarée, sans defaults.':'Extrait partiel, sans defaults.'):'Complément seul : parsing et normalisation, sans audit indépendant.');text(el('resultTitle'),({initial:'Configuration initiale',supplementary:'Configuration supplémentaire',merged:'Configuration fusionnée'})[key]);kpis();select(!r.audit&&['audit','failures'].includes(state.current)?'source':state.current);}
  function adminMessage(r){const req=r.requirements;text(el('adminMessage'),req.message);text(el('baseComparison'),(r===snapshots.merged?'Fusionnée : ':'Initiale : ')+req.unknown+' contrôles UNKNOWN · '+(r.audit_options.complete?'complétude déclarée':'périmètre partiel'));el('missingBlock').classList.toggle('hidden',!req.unknown);const root=el('adminRequests');clear(root);for(const x of req.controls){const c=node('article','detail-card');c.append(node('strong','',x.cis_id+' · '+x.title),node('p','',x.reason),node('p','',x.cfg_request));for(const y of x.other_evidence||[])c.append(node('small','',y.question));root.append(c);}if(!req.controls.length)root.append(node('p','','Aucun UNKNOWN automatisé.'));}
  function reset(){document.dispatchEvent(new CustomEvent('netaudit:audit-reset'));state.current="source";snapshots={};initialFile=null;fusionLinks={};el('snapshotView').options[1].disabled=true;el('snapshotView').options[2].disabled=true;el('snapshotView').value='initial';el('fusionForm').reset();clear(el('fusionResult'));clear(el('adminRequests'));text(el('fusionFeedback'),'');el('complement').classList.add('hidden');el('results').classList.add('hidden');setDownloads();Object.keys(stages).forEach(s=>stage(s,'idle'));}
  input.addEventListener('change',()=>text(el('fileLabel'),input.files[0]?.name||'Choisir une configuration IOS'));
  document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>select(b.dataset.tab)));
  el('snapshotView').addEventListener('change',()=>displaySnapshot(el('snapshotView').value));
  for(const id of ['statusFilter','familyFilter'])el(id).addEventListener('change',()=>select(state.current));el('searchRule').addEventListener('input',()=>select(state.current));
  el('rulesNavLink').addEventListener('click',e=>{if(!state.audit){e.preventDefault();el('analyse').scrollIntoView({behavior:'smooth',block:'start'});text(el('feedback'),'Importez une configuration et lancez un audit avant de consulter les contrôles.');return;}select('audit');});
  el('familyNav').querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{el('statusFilter').value='ALL';el('familyFilter').value=b.dataset.action==='failures'?'ALL':b.dataset.family;select(b.dataset.action==='failures'?'failures':'audit');}));
  el('newAnalysis').addEventListener('click',()=>{if(el('analyzeBtn').disabled||el('fusionButton').disabled)return;reset();form.reset();text(el('fileLabel'),'Choisir une configuration IOS');text(el('feedback'),'En attente d’un fichier…');el('analyse').scrollIntoView({behavior:'smooth'});});
  const navLinks=[...document.querySelectorAll('.sidebar .side-link')];navLinks.forEach(link=>link.addEventListener('click',()=>navLinks.forEach(item=>item.classList.toggle('active',item===link))));
  form.addEventListener('submit',async e=>{if(document.body.dataset.vendor!=='cisco')return;e.preventDefault();if(el('fusionButton').disabled)return;const file=input.files[0];if(!file)return;reset();const button=el('analyzeBtn');button.disabled=true;const fd=new FormData();fd.append('file',file);fd.append('complete',String(el('complete').checked));fd.append('defaults','false');Object.keys(stages).forEach(s=>stage(s,'running'));text(el('feedback'),'Parsing, normalisation et audit en cours…');try{const r=await post('/api/stage/audit',fd);initialFile=file;snapshots.initial=r;Object.keys(stages).forEach(s=>stage(s,'done'));el('results').classList.remove('hidden');displaySnapshot('initial');adminMessage(r);el('complement').classList.remove('hidden');document.dispatchEvent(new CustomEvent('netaudit:audit-ready',{detail:{id:r.identifier,requirements:r.requirements}}));setDownloads();text(el('feedback'),'Audit initial terminé · 87 règles automatisées, sans defaults.');}catch(e){Object.keys(stages).forEach(s=>stage(s,'error'));text(el('feedback'),e.message);}finally{button.disabled=false;}});
  document.addEventListener('netaudit:batch-done',e=>{const r=e.detail;if(!r.merged)return;snapshots.merged=r.merged;el('snapshotView').options[2].disabled=false;displaySnapshot('merged');adminMessage(r.merged);fusionLinks={};setDownloads();});
  el('fusionForm').addEventListener('submit',async e=>{e.preventDefault();if(!initialFile||!snapshots.initial||el('analyzeBtn').disabled)return;const file=el('supplementFile').files[0];if(!file)return;const button=el('fusionButton');button.disabled=true;const root=el('fusionResult');clear(root);delete snapshots.supplementary;delete snapshots.merged;fusionLinks={};el('snapshotView').options[1].disabled=true;el('snapshotView').options[2].disabled=true;displaySnapshot('initial');adminMessage(snapshots.initial);setDownloads();text(el('fusionFeedback'),'Parsing du complément → normalisation → fusion → réaudit en cours…');try{const fd=new FormData();fd.append('initial',initialFile);fd.append('file',file);fd.append('same_snapshot',String(el('sameSnapshot').checked));fd.append('merged_complete',String(el('mergedComplete').checked));fd.append('defaults','false');const r=await post('/api/fusion/'+snapshots.initial.identifier,fd);snapshots.supplementary=r.supplementary;el('snapshotView').options[1].disabled=false;fusionLinks=r.downloads;const m=r.merge;root.append(node('h3','','Fusion : '+m.status),node('p','',m.events.length+' événements · '+m.conflicts.length+' conflits / blocages'));const detail=node('details','raw-details');detail.append(node('summary','','Provenance et blocages par ligne'),tableOf(['Type','Action','Source','Ligne','Source existante','Ligne existante'],[...m.events.map(x=>['Événement',x.action,x.source,x.line,x.existing_source,x.existing_line]),...m.conflicts.map(x=>['Conflit',x.action,x.source,x.line,x.existing_source,x.existing_line])]));root.append(detail);if(r.merged){snapshots.merged=r.merged;el('snapshotView').options[2].disabled=false;const c=r.comparison;root.append(node('h3','','Comparaison avant / après'),node('p','',c.resolved+' UNKNOWN résolus ; '+c.new_unknown+' nouveaux UNKNOWN.'));if(c.before_complete!==c.after_complete)root.append(node('p','evidence-warning','Périmètre modifié : l’effet de la fusion et de la complétude n’est pas isolé.'));const table=node('table','');const head=node('tr','');for(const v of ['Verdict','Initial','Fusionné'])head.append(node('th','',v));table.append(head);for(const k of ['PASS','FAIL','UNKNOWN','NOT_APPLICABLE']){const tr=node('tr','');for(const v of [k,c.before[k],c.after[k]])tr.append(node('td','',v));table.append(tr);}root.append(table);const matrix=node('table','');const mh=node('tr','');for(const v of ['Verdict initial / final','PASS','FAIL','UNKNOWN','NOT_APPLICABLE'])mh.append(node('th','',v));matrix.append(mh);for(const from of ['PASS','FAIL','UNKNOWN','NOT_APPLICABLE']){const tr=node('tr','');tr.append(node('th','',from));for(const to of ['PASS','FAIL','UNKNOWN','NOT_APPLICABLE'])tr.append(node('td','',String(c.transitions[from+' -> '+to]||0)));matrix.append(tr);}root.append(node('h3','','Matrice des transitions (87 contrôles)'),matrix);const u=c.before.UNKNOWN;root.append(node('p','', 'Résolution des UNKNOWN : '+(u?(100*c.resolved/u).toFixed(2)+' %':'sans objet')+' · PASS : '+(c.transitions['UNKNOWN -> PASS']||0)+' · FAIL : '+(c.transitions['UNKNOWN -> FAIL']||0)+' · N/A : '+(c.transitions['UNKNOWN -> NOT_APPLICABLE']||0)+' · Restants : '+(c.transitions['UNKNOWN -> UNKNOWN']||0)));const details=node('details','raw-details');details.append(node('summary','','Transitions détaillées'),tableOf(['CIS','Avant','Après','Justification'],c.controls.filter(x=>x.before!==x.after).map(x=>[x.cis_id,x.before,x.after,x.reason])));root.append(details);displaySnapshot('merged');adminMessage(r.merged);text(el('fusionFeedback'),'Fusion et réaudit terminés.');}else{displaySnapshot('supplementary');text(el('fusionFeedback'),'Fusion bloquée : aucun audit final produit.');}setDownloads();}catch(e){text(el('fusionFeedback'),e.message);}finally{button.disabled=false;}});
})();
