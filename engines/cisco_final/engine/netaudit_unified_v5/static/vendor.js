'use strict';
document.getElementById('vendorSelect').addEventListener('change', e=>{
  if(!document.getElementById('results').classList.contains('hidden')&&!confirm('Changer de constructeur et démarrer une nouvelle analyse ?')){e.target.value=new URLSearchParams(location.search).get('vendor')==='huawei'?'huawei':'cisco';return;}
  location.assign(e.target.value==='huawei'?'/?vendor=huawei#analyse':'/#analyse');
});
