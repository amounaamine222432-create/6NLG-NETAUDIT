'use strict';
(function(){
  async function wire(formId,resultId,url){
    const form=document.getElementById(formId),result=document.getElementById(resultId);
    if(!form)return;
    form.addEventListener('submit',async e=>{
      e.preventDefault();result.replaceChildren();result.textContent='Traitement en cours…';
      const btn=form.querySelector('button');btn.disabled=true;
      try{
        const r=await fetch(url,{method:'POST',headers:{'X-CSRF-Token':document.body.dataset.csrf},body:new FormData(form)});
        const data=await r.json();result.replaceChildren();
        if(!r.ok){result.textContent='Erreur : '+(data.error||r.status);return;}
        function show(o,root){
          if(o===null||typeof o!=='object'){root.textContent=String(o);return;}
          const pre=document.createElement('pre');pre.textContent=JSON.stringify(o,null,2);pre.className='json-preview';root.appendChild(pre);
        }
        show(data,result);
      }catch(ex){result.textContent='Connexion au moteur impossible : '+ex.message;}
      finally{btn.disabled=false;}
    });
  }
  wire('indForm','indResult','/api/mv09/individual');
  wire('topForm','topResult','/api/mv09/topology');
  wire('collForm','collResult','/api/mv09/collective');
})();
