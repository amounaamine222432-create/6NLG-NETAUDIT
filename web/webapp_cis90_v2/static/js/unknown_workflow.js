(() => {
  'use strict';
  const el = id => document.getElementById(id);
  const csrf = document.body.dataset.csrf;
  let auditId = null;
  let rules = [];
  const node = (tag, txt, klass='') => {
    const e=document.createElement(tag);
    e.textContent=txt;
    if(klass)e.className=klass;
    return e;
  };
  const summary = el('unknownSummary');
  function render() {
    const root = el('unknownCards'); root.replaceChildren();
    const q=el('unknownSearch').value.toLowerCase().trim();
    const shown=rules.filter(x=>(`${x.cis_id} ${x.title||''} ${x.reason||''}`).toLowerCase().includes(q));
    summary.textContent=`${rules.length} UNKNOWN identifiés · ${shown.length} affichés. Le verdict STRICT est conservé.`;
    for (const rule of shown) {
      const card=node('details','','unknown-rule');
      card.append(node('summary',`${rule.cis_id} · ${rule.title||'Contrôle CIS'} · UNKNOWN`));
      const content=node('div','','unknown-rule-body');
      content.append(node('p',`Cause : ${rule.reason||'Preuve insuffisante'}`));
      content.append(node('p',rule.cfg_request||'Informations complémentaires à fournir.'));
      for(const cmd of (rule.commands||[])) {
        const row=node('div','','unknown-command');
        row.append(node('code',cmd));
        const b=node('button','Copier','secondary-button');b.type='button';
        b.addEventListener('click',()=>{
          if(navigator.clipboard?.writeText){navigator.clipboard.writeText(cmd).then(()=>{b.textContent='Copié';}).catch(()=>{b.textContent='Sélectionner la commande';});}
          else b.textContent='Sélectionner la commande';
        });
        row.append(b);content.append(row);
      }
      content.append(node('small',rule.command_scope||'Commande de collecte, non de correction.'));
      for(const extra of rule.other_evidence||[])content.append(node('p',`Contexte complémentaire : ${extra.question||''}`));
      const jump=node('button','Importer une preuve pour cette règle','secondary-button');jump.type='button';
      jump.addEventListener('click',()=>el('unknownCfgFiles').focus());content.append(jump);
      card.append(content);root.append(card);
    }
    if(!shown.length)root.append(node('p','Aucun contrôle UNKNOWN à afficher.'));
  }
  document.addEventListener('netaudit:audit-ready',e=>{
    auditId=e.detail.id;rules=e.detail.requirements?.controls||[];
    el('unknown-resolver').classList.remove('hidden');render();
  });
  document.addEventListener('netaudit:audit-reset',()=>{
    auditId=null;rules=[];el('unknown-resolver').classList.add('hidden');
    el('unknownCards').replaceChildren();el('unknownBatchResults').replaceChildren();
    el('unknownBatchForm').reset();el('unknownBatchStatus').textContent='';
  });
  el('unknownSearch').addEventListener('input',render);
  el('unknownBatchForm').addEventListener('submit',async e=>{
    e.preventDefault();if(!auditId)return;
    const initial=el('configuration').files[0];
    const cfg=[...el('unknownCfgFiles').files],show=[...el('unknownShowFiles').files];
    const status=el('unknownBatchStatus'),out=el('unknownBatchResults'),button=el('unknownBatchButton');
    if(!initial){status.textContent='Configuration initiale indisponible.';return;}
    if(!cfg.length&&!show.length){status.textContent='Choisir au moins une preuve.';return;}
    const fd=new FormData();
    fd.append('initial',initial);fd.append('same_snapshot',String(el('unknownSameSnapshot').checked));
    fd.append('merged_complete',String(el('unknownComplete').checked));
    for(const f of cfg)fd.append('cfg_files',f);
    for(const f of show)fd.append('show_files',f);
    fd.append('show_manifest',el('unknownShowManifest').value.trim());
    fd.append('show_collected_at',el('unknownShowCollectedAt').value.trim());
    button.disabled=true;out.replaceChildren();status.textContent='Qualification des fichiers et fusion en cours…';
    try {
      const res=await fetch('/api/unknown/batch/'+encodeURIComponent(auditId),{
        method:'POST',headers:{'X-CSRF-Token':csrf},body:fd
      });
      const data=await res.json();if(!res.ok||!data.ok)throw Error(data.error||'Import impossible');
      status.textContent=`${data.cfg_files.length} fichier(s) CFG ; ${data.operational_evidence.length} fichier(s) SHOW ; fusion ${data.merge_status}.`;
      out.append(node('h3','Rapport de traitement'));
      for(const x of data.cfg_files)out.append(node('p',`${x.name} : ${x.status} · ${(x.conflicts||[]).length} conflit(s).`));
      for(const x of data.operational_evidence)out.append(node('p',`${x.name} : importé pour qualification opérationnelle.`));
      if(data.operational_review){
        const o=data.operational_review;
        out.append(node('h3','Qualification opérationnelle · '+o.mode));
        out.append(node('p',`Identité du routeur : ${o.hostname_verified?'confirmée par le nom dans SHOW VERSION':'non confirmée'} · fraîcheur 24 h : ${o.fresh_24h?'oui':'non'}.`));
        for(const [cmd,state] of Object.entries(o.commands||{}))out.append(node('p',`${cmd} : ${state}`));
        for(const [key,fact] of Object.entries(o.facts||{}))out.append(node('p',`${key} : ${fact.status} · ${fact.value===null?'indéterminé':String(fact.value)}`));
        const assessed=(o.controls||[]).filter(x=>x.evidence_origin==='OPERATIONAL_OBSERVATION');
        for(const x of assessed)out.append(node('p',`Candidat CIS ${x.cis_id} : ${x.candidate_verdict} (${x.reason_code}) — sans remplacement du STRICT.`));
        out.append(node('p','Ces verdicts sont CANDIDATS et nécessitent revue : la déclaration de fichiers ne certifie ni l’authenticité ni l’intégrité de la collecte sur équipement.'));
      }
      if(data.comparison){
        const c=data.comparison;
        out.append(node('p',`${c.resolved} UNKNOWN résolus par fusion CFG ; ${c.new_unknown} nouvel(aux) UNKNOWN.`));
        if(c.before_complete!==c.after_complete)out.append(node('p','Attention : périmètre de complétude modifié, comparaison non attribuable uniquement à la fusion.'));
        document.dispatchEvent(new CustomEvent('netaudit:batch-done',{detail:data}));
      }
      if(data.merged){rules=data.merged.requirements?.controls||[];render();}
      // auditId remains the original snapshot: each batch is independently replayed against it.
      if(data.merge_status==='BLOCKED')out.append(node('p','Fusion interrompue : aucun nouveau verdict émis.'));
    } catch(err){status.textContent=err.message;}
    finally{button.disabled=false;}
  });
})();
