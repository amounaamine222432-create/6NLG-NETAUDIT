(() => {
'use strict';
const vendor=document.body.dataset.vendor;if(!['fortinet','juniper'].includes(vendor))return;
const $=id=>document.getElementById(id),csrf=document.body.dataset.csrf;
let current=null, initial=null, file=null, source='', evidence=null, deviceId='', busy=false;
const el=(tag,txt,cls)=>{const e=document.createElement(tag);if(txt!==undefined)e.textContent=String(txt);if(cls)e.className=cls;return e;};
const reveal=id=>$(id).classList.remove('hidden');
function stage(s){for(const id of ['stageParsing','stageNormalization','stageAudit']){const e=$(id);e.dataset.status=s;e.lastElementChild.textContent=s==='done'?'TERMINÉ':s==='running'?'EN COURS':'ERREUR';}}
function tree(value){if(value===null||typeof value!=='object')return el('span',JSON.stringify(value));const root=el('div');for(const [k,v] of Object.entries(value)){if(v!==null&&typeof v==='object'){const d=el('details');d.append(el('summary',k+' ('+Object.keys(v).length+')'),tree(v));root.append(d);}else{const p=el('p');p.append(el('strong',k+' : '),el('span',JSON.stringify(v)));root.append(p);}}return root;}
function view(tab){if(!current)return;document.querySelectorAll('[data-vtab]').forEach(b=>b.classList.toggle('active',b.dataset.vtab===tab));$('vendorViewTitle').textContent=({source:'Configuration originale',diagnostics:'Diagnostics natifs du parsing et mapping',ir:'RouterContractV1 — normalisation'})[tab];const root=$('vendorView');root.replaceChildren();if(tab==='source')root.append(el('pre',source));else if(current[tab])root.append(tree(current[tab]));else root.append(el('p','Artefact non produit par le moteur.'));}
function guidance(r){const t=(r.title+' '+r.reason).toLowerCase();if(vendor==='fortinet'){if(/routing|route|bgp|ospf/.test(t))return 'get router info routing-table all';if(/version|firmware/.test(t))return 'get system status';return 'show full-configuration';}if(/routing|route|bgp|ospf/.test(t))return 'show route summary';if(/version|software/.test(t))return 'show version';return 'show configuration | display set';}
function card(r,unknown=false){const c=el('article',undefined,'detail-card');c.append(el('h3',r.id+' · '+r.title),el('p','Verdict : '+r.verdict),el('p','Motif natif : '+(r.reason||'Non fourni')),el('p','Référence : '+(r.reference||'Non fournie')),el('p','Lignes : '+(r.lines?.join(', ')||'Non fournies')));if(unknown){c.append(el('p','Collecte indicative : '+guidance(r)));const b=el('button','Importer une preuve','secondary-button');b.type='button';b.onclick=()=>{$('vendorComplement').scrollIntoView();$('vendorExtraZip').click();};c.append(b);}return c;}
function rules(){if(!current)return;const q=$('vendorRuleSearch').value.toLowerCase(),f=$('vendorVerdictFilter').value;const rows=current.controls.filter(r=>(f==='ALL'||r.verdict===f)&&(r.id+' '+r.title+' '+r.reason).toLowerCase().includes(q));$('vendorRuleCount').textContent=rows.length+' / '+current.controls.length;$('vendorRules').replaceChildren(...rows.map(r=>card(r)));}
function download(name,data){const u=URL.createObjectURL(new Blob([data],{type:'application/json'}));const a=el('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);}


function installLabSelector(){

    const form = $('analyzeForm');

    const panel = el(
        'section', undefined, 'detail-card'
    );

    panel.append(
        el('h3', 'Mode de qualification'),
        el('p',
            'Mode normal par défaut. '
            + 'Les profils LAB sont synthétiques '
            + 'et réservés aux configurations de référence.')
    );

    const select = el('select');
    select.id = 'vendorLabFixture';

    const profiles = vendor === 'fortinet'
        ? [
            'fortigate-compliant',
            'fortigate-noncompliant'
          ]
        : [
            'juniper-junos-compliant',
            'juniper-junos-noncompliant'
          ];

    const normal = el('option', 'Audit normal');
    normal.value = '';
    select.append(normal);

    for(const profile of profiles){
        const option = el('option', 'LAB : ' + profile);
        option.value = profile;
        select.append(option);
    }

    const confirm = el('input');
    confirm.type = 'checkbox';
    confirm.id = 'vendorLabConfirm';
    confirm.disabled = true;

    const label = el('label');

    label.append(
        confirm,
        el('span',
            ' Je confirme utiliser un scénario '
            + 'LAB synthétique.')
    );

    select.onchange = () => {
        confirm.checked = false;
        confirm.disabled = !select.value;
    };

    panel.append(select, label);

    form.append(panel);
}

installLabSelector();


function renderComplementarity(){

    const host = $('vendorCompare');
    const c = current?.complementarity;

    host.replaceChildren();

    if(!c){
        host.append(el(
            'p',
            'Aucune preuve complémentaire analysée.'
        ));
        return;
    }

    const panel = el(
        'section', undefined, 'detail-card'
    );

    panel.append(
        el('h3', 'Résolution des UNKNOWN'),
        el('p', 'Mode de preuve : ' + c.mode)
    );

    const before = c.native_unknown;
    const resolved = c.candidate_resolved;
    const remaining =
        c.hypothetical_remaining_unknown;

    const percent = before
        ? (100 * resolved / before).toFixed(2)
        : '0.00';

    const summary = el('div');

    for(const [label, value] of [
        ['UNKNOWN natifs', before],
        ['Candidats résolus', resolved],
        ['UNKNOWN hypothétiques', remaining],
        ['Réduction hypothétique', percent + ' %']
    ]){
        const row = el('p');
        row.append(
            el('strong', label + ' : '),
            el('span', value)
        );
        summary.append(row);
    }

    panel.append(summary);

    const progress = el('progress');
    progress.max = 100;
    progress.value = Number(percent);
    progress.style.width = '100%';

    panel.append(progress);

    if(c.mode === 'LAB_SYNTHETIC'){
        panel.append(el(
            'p',
            'LAB SYNTHÉTIQUE — aucune conformité réelle démontrée.'
        ));
    }

    panel.append(el(
        'p',
        'Verdicts natifs préservés : '
        + (c.actual_verdicts_unchanged ? 'OUI' : 'NON')
    ));

    panel.append(el(
        'p',
        'Application automatique : NON'
    ));

    panel.append(el(
        'p',
        'Preuves indépendamment vérifiées : '
        + (
            c.evidence_truth_independently_verified
            ? 'OUI' : 'NON'
        )
    ));

    const table = el('table');
    table.style.width = '100%';

    const head = el('thead');
    const hr = el('tr');

    for(const label of [
        'Contrôle',
        'Verdict natif',
        'Candidat',
        'Qualification'
    ]){
        hr.append(el('th', label));
    }

    head.append(hr);
    table.append(head);

    const body = el('tbody');

    for(const r of c.candidates || []){

        const row = el('tr');

        for(const value of [
            r.id,
            r.static_verdict,
            r.candidate_verdict,
            r.qualification
        ]){
            row.append(el('td', value || '—'));
        }

        body.append(row);
    }

    table.append(body);
    panel.append(table);

    const exportBtn = el(
        'button',
        'Exporter la complémentarité JSON',
        'secondary-button'
    );

    exportBtn.type = 'button';

    exportBtn.onclick = () => download(
        'complementarity.json',
        JSON.stringify(c, null, 2)
    );

    panel.append(exportBtn);
    host.append(panel);
}


function render(){reveal('vendorResults');reveal('vendorUnknown');reveal('vendorComplement');reveal('vendorReports');$('vendorDeviceSummary').textContent=file.name+' · '+vendor;$('vendorKpis').replaceChildren(...Object.entries(current.counts).map(([k,v])=>{const c=el('div',undefined,'detail-card');c.append(el('strong',v),el('p',k));return c;}));$('vendorAuditMeta').textContent='Mode : '+current.mode+' · SHA-256 : '+current.sha256;view('source');rules();$('vendorUnknownCards').replaceChildren(...current.controls.filter(r=>r.verdict==='UNKNOWN').map(r=>card(r,true)));const ex=$('vendorExports');ex.replaceChildren();for(const [name,data] of Object.entries({audit:current,diagnostics:current.diagnostics,ir:current.ir,source})){if(data===undefined)continue;const b=el('button',name+' ↓','secondary-button');b.onclick=()=>download(name+(name==='source'?'.txt':'.json'),typeof data==='string'?data:JSON.stringify(data,null,2));ex.append(b);}}
async function run(f,ev,id,first){if(busy)return;busy=true;$('analyzeBtn').disabled=true;$('vendorReaudit').disabled=true;stage('running');$('feedback').textContent='Audit en cours…';try{const fd=new FormData();fd.append('vendor',vendor);fd.append('configuration',f);
fd.append('details','1');

const fixture = $('vendorLabFixture').value;

if(fixture){

    if(!$('vendorLabConfirm').checked){
        throw Error(
            'Confirmer le mode LAB synthétique.'
        );
    }

    fd.append('lab_fixture', fixture);
    fd.append('confirm_lab', 'true');
}
if(ev){fd.append('evidence',ev);fd.append('device_id',id);}const res=await fetch('/api/mv09/individual',{method:'POST',headers:{'X-CSRF-Token':csrf},body:fd});const data=await res.json();if(!res.ok)throw Error(data.error||res.status);const text=await f.text();file=f;source=text;evidence=ev;deviceId=id;current=data;if(first)initial=data;render();stage('done');$('feedback').textContent='Audit terminé.';if(current.complementarity){renderComplementarity();}else{$('vendorCompare').textContent=first?'':'UNKNOWN initial : '+(initial.counts.UNKNOWN||0)+' · actuel : '+(current.counts.UNKNOWN||0)+' · mode : '+current.mode;}$('vendorResults').scrollIntoView();}catch(e){stage('error');$('feedback').textContent='Échec : '+e.message;$('vendorCompare').textContent='Échec : '+e.message;}finally{busy=false;$('analyzeBtn').disabled=false;$('vendorReaudit').disabled=false;}}
$('configuration').onchange=()=>{$('fileLabel').textContent=$('configuration').files[0]?.name||'Choisir une configuration';};$('analyzeForm').onsubmit=e=>{e.preventDefault();const f=$('configuration').files[0];if(f)run(f,$('vendorEvidence').files[0],$('vendorDeviceId').value,true);};$('vendorReaudit').onclick=()=>{if(!file||!$('vendorConfirm').checked){$('vendorCompare').textContent='Confirmer le même équipement et instantané.';return;}const replacement=$('vendorReplacement').files[0];run(replacement||file,$('vendorExtraZip').files[0]||(replacement?null:evidence),$('vendorExtraId').value||deviceId,false);};document.querySelectorAll('[data-vtab]').forEach(b=>b.onclick=()=>view(b.dataset.vtab));$('vendorRuleSearch').oninput=rules;$('vendorVerdictFilter').onchange=rules;$('rulesNavLink').onclick=e=>{if(!current){e.preventDefault();$('feedback').textContent='Lancer un audit initial.';return;}reveal('controles');rules();};
})();
