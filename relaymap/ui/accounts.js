// Labels and methods only. A group is a reviewed assignment, never a credential record.
terms.set('ssh_key','SSH key');
terms.set('credential_reflected','Credential in SSH output');
terms.set('api_credential_reflected','Credential in API output');
terms.set('account_assignment_changed','Account assignment changed');
const groupsView={section:'Collection',key:'accounts',name:'Accounts',symbol:'layers',
  title:'Account assignments',heading:'Collection by reviewed account',placeholder:'Search account label or login method'};
descriptions.accounts='Connection attempts and accepted logins refer to this run only. A file import has no login. Select a label for its assigned devices.';
const previousAccountView=standardView;
const previousAccountCount=countFor;
const previousAccountChange=changeRun;
const previousAccountMetrics=metrics;
function displayAccount(row) {
  const records=run.connections.devices.filter(d=>d.account===row.account);
  showModal(row.account,human(row.auth_method)+' · '+number(records.length)+' listed devices',false);
  const table=element('div'),bar=element('div');
  $('detail').append(note('Reviewed assignment',
    'This label records the intended login group. It does not identify an individual username or establish who operated the device.','info'),table,bar);
  const confirmed=d=>d.retained?'Prior evidence':d.authenticated==null?'Unknown':d.authenticated?'Yes':'No';
  grid(table,bar,[col('Device','device',d=>button(d.device,()=>inspect(d.device,'@session'))),
    col('Address','host'),col('Transport','mode',d=>human(d.mode)),col('Stage','outcome',d=>human(d.outcome)),
    col('Login / API result',confirmed),col('Parsed','parsed'),col('Gaps',d=>d.gaps.length)],records);
}
standardView=function(key) {
  if (run.connections.accounts && key==='accounts') {
    const groups=run.connections.accounts;
    return rowSet([
      col('Label','account',r=>button(r.account,()=>displayAccount(r))),
      col('Method','auth_method',r=>human(r.auth_method)),col('Devices','listed'),col('Retained','retained'),
      col('Attempts','attempted'),col('Logins / API results','authenticated'),
      col('Uncertain','unknown'),col('Devices with gaps','device_gaps')
    ],groups,{filters:makeFilters(groups.map(a=>a.auth_method),'All methods'),filter:a=>a.auth_method});
  }
  const result=previousAccountView(key);
  if (run.connections.accounts && key==='connections') {
    result.columns.splice(1,0,col('Account','account',r=>button(r.account,
      ()=>displayAccount(run.connections.accounts.find(g=>g.account===r.account)))),
      col('Login method','auth_method',r=>human(r.auth_method)));
  }
  return result;
};
countFor=function(key){
  if (key==='accounts') return run.connections.accounts?.length;
  return previousAccountCount(key);
};
metrics=function(){
  if (view.key!=='accounts'||!run.connections.accounts) return previousAccountMetrics();
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  const groups=run.connections.accounts;
  const total=key=>groups.reduce((sum,g)=>sum+g[key],0);
  metric('Account groups',number(groups.length),number(total('listed'))+' devices','layers','teal');
  metric('Connection attempts',number(total('attempted')),number(total('retained'))+' prior devices','linked','blue','connections');
  metric('Accepted',number(total('authenticated')),'Login or verified API result','check','violet','connections');
  metric('Devices with gaps',number(total('device_gaps')),number(total('unknown'))+' uncertain outcomes','gaps','amber','gaps');
};
changeRun=function(index){
  const previous=view?.key;
  previousAccountChange(index);
  const position=pages.findIndex(p=>p.key==='accounts');
  if (position>=0) pages.splice(position,1);
  const grouped=run.connections.accounts;
  if (grouped) pages.splice(pages.findIndex(p=>p.key==='connections')+1,0,groupsView);
  navigation();
  select(previous==='accounts'&&grouped?'accounts':(pages.some(p=>p.key===view?.key)?view.key:'inventory'));
};
function accountReceipt(){
  const detail=$('detail');
  if (!dialog.open || detail.querySelector('#accountReceipt') || !detail.querySelector('.facts') ||
      !$('datasets').querySelector('[data-key="@session"][aria-pressed=true]')) return;
  const index=runs.length===2?($('identity').textContent.startsWith('Before')?0:1):active;
  const row=runs[index].connections.devices.find(v=>v.device===$('modalTitle').textContent);
  if (!row?.account) return;
  const label=note('Assigned account · '+row.account,human(row.auth_method)+
    (row.retained?' · Earlier transaction retained':'')+
    (['files','toolkit'].includes(row.mode)?' · File import only':''),'info');
  label.id='accountReceipt';
  detail.querySelector('.facts').after(label);
}
new MutationObserver(accountReceipt).observe($('detail'),{childList:true});
changeRun(active);
