// Conditional requests use saved decisions and never construct a command in the browser.
const queryPage={section:'Collection',key:'vlanQueries',name:'VLAN queries',symbol:'layers',
  title:'VLAN queries',heading:'Per-VLAN spanning tree',placeholder:'Search VLAN, device or request reason'};
const queryOriginalView=standardView,queryOriginalMetrics=metrics,queryOriginalChange=changeRun,
  queryOriginalSelect=select,queryOriginalCount=countFor;
descriptions.vlanQueries='Each request needs one active VLAN in the same device transaction. Open a decision to compare the prerequisite row with the receipt.';
for(const [k,v] of [
  ['vlan_not_observed','VLAN absent from list'],['vlan_ambiguous','Multiple VLAN entries'],
  ['vlan_inventory_unavailable','VLAN list unavailable'],['vlan_state_unconfirmed','Active state unconfirmed'],
  ['unconfirmed_tree_layout','Unconfirmed STP layout'],['vlan_scope_mismatch','VLAN header mismatch'],
  ['unknown_tree_protocol','Unsupported tree protocol'],['virtual_topology_unresolved','Virtual port channel topology unverified'],
  ['vlan_not_selected','VLAN outside selected requests'],['root_detail_disagreement','Different root port, number or cost'],
  ['root_detail_unconfirmed','Root port information incomplete']
]) terms.set(k,v);
const originalVlanPort=vlanPortBody;
vlanPortBody=function(host,item) {
  originalVlanPort(host,item);
  if (!item.header?.root_port) return;
  const h=item.header;
  host.append(keyValues([['Header root cost',h.root_cost],['Header port',h.root_port],
    ['Header port ID',h.port_id],['Source lines',number(h.cost_line)+' and '+number(h.port_line)]]));
};
for (const snapshot of runs) for (const q of snapshot.switching?.queries||[])
  terms.set(q.dataset,'STP · VLAN '+q.vlan);
function queryOutcome(row) {
  if (row.phase==='dependency') return 'withheld';
  if (row.delivery==='not_sent') return 'not_sent';
  if (row.status==='ok') return 'parsed';
  return 'failed';
}
function queryMark(row) {
  const code=queryOutcome(row);
  return tag(human(code),code==='parsed'?'good':code==='failed'?'bad':'warn');
}
function openQueryPath(row) {
  vlanChoice=row.vlan;vlanTable='links';
  if (vlanTo===row.device) vlanTo='';
  vlanFrom=row.device;
  if (dialog.open) dialog.close();
  select('switching');
}
function queryEvidence(row) {
  showModal('VLAN '+row.vlan+' · '+row.device,platformNames.get(row.platform)||row.platform,false);
  const parent=row.basis,host=$('detail');
  const heading=element('div',null,'vlanOutcome');
  heading.append(queryMark(row),element('code',row.command,'mono'));
  host.append(heading);
  const earlier=row.earlier?'Earlier or recovered transaction':'This collection';
  const result=queryOutcome(row);
  if (result==='withheld') {
    host.append(note(human(parent.reason),'RelayMap neither read a response file for this query nor sent it to the device.','notice'));
  } else if (result==='not_sent') {
    host.append(note('No request dispatched',human(row.error),'notice'));
  } else if (result==='failed') {
    host.append(note('No accepted row set',human(row.error),'notice'));
  }
  host.append(element('h3','VLAN list'),keyValues([
    ['Selection',row.vlan],['Observed state',parent.state],['Unique source row',parent.row],
    ['Eligibility',parent.reason?human(parent.reason):'Active row confirmed'],['Time basis',earlier]
  ]));
  vlanSources(host,[{device:row.device,...parent}]);
  host.append(element('h3','Request receipt'),keyValues([
    ['Table',row.dataset],['Delivery',human(row.delivery)],['Outcome',human(row.phase)],
    ['Captured',iso(row.captured)],['Parsed records',row.count],['Reason',row.error?human(row.error):null]
  ]));
  if (row.sha256) vlanSources(host,[row]);
  else host.append(button('Inspect receipt →',()=>inspect(row.device,row.dataset)));
  if (result==='parsed'&&run.switching.pages.some(item=>item.vlan===row.vlan)) {
    const actions=element('div',null,'vlanOutcome');
    actions.append(button('Review VLAN '+row.vlan+' links →',()=>openQueryPath(row)));
    host.append(actions);
  }
}
standardView=function(key) {
  if (key!=='vlanQueries'||!run.switching?.queries) return queryOriginalView(key);
  const records=run.switching.queries;
  return rowSet([
    col('Device','device',r=>button(r.device,()=>queryEvidence(r))),
    col('VLAN','vlan',r=>mono(r.vlan)),col('Decision',queryOutcome,queryMark),
    col('Reported state',r=>r.basis.state),col('Source row',r=>r.basis.row,r=>r.basis.row?
      button('Row '+r.basis.row,()=>inspect(r.device,'vlans',r.basis.row)):'—'),
    col('Reason','error',r=>r.error?human(r.error):'—'),col('Rows','count'),
    action('Record',r=>button('Inspect →',()=>queryEvidence(r))),
    col('Selected command','command',r=>mono(r.command)),col('Delivery','delivery',r=>human(r.delivery)),
    col('Earlier','earlier',r=>r.earlier?'Yes':'No'),col('VLAN list SHA-256',r=>r.basis.sha256,
      r=>r.basis.sha256?mono(r.basis.sha256.slice(0,12)+'…'):'—'),hashCol
  ],records,{filters:makeFilters(records.map(queryOutcome),'All decisions'),filter:queryOutcome,
    search:r=>[r.device,r.vlan,r.platform,r.command,r.dataset,r.basis.state,r.basis.reason,human(r.error),
      r.error,queryOutcome(r),r.basis.sha256,r.sha256]});
};
metrics=function() {
  if (view.key!=='vlanQueries'||!run.switching?.queries) return queryOriginalMetrics();
  const rows=run.switching.queries;
  const count=key=>rows.filter(r=>queryOutcome(r)===key).length;
  const devices=new Set(rows.map(r=>r.device));
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Selected',number(rows.length),number(devices.size)+' devices','layers','blue');
  metric('Parsed',number(count('parsed')),number(rows.reduce((sum,r)=>sum+(r.count||0),0))+' STP rows','check','teal');
  metric('Withheld',number(count('withheld')),'VLAN prerequisite','gaps','amber');
  metric('Other gaps',number(count('failed')+count('not_sent')),number(rows.filter(r=>r.earlier).length)+' earlier selections','table','violet');
};
countFor=function(key) {
  return key==='vlanQueries'?run.switching?.queries?.length:queryOriginalCount(key);
};
select=function(key) {
  if (key==='vlanQueries'&&!run.switching?.queries) key='inventory';
  queryOriginalSelect(key);
  if (run.switching?.queries&&['inventory','switching'].includes(view.key))
    $('extra').append(button('Review VLAN queries →',()=>select('vlanQueries')));
  if (view.key==='vlanQueries')
    $('extra').append(button('Explore VLAN paths →',()=>select('switching')));
};
changeRun=function(index) {
  const previous=pages.indexOf(queryPage);
  if (previous!==-1) pages.splice(previous,1);
  if (runs[index].switching?.queries) pages.splice(pages.findIndex(p=>p.key==='inventory')+1,0,queryPage);
  queryOriginalChange(index);
};
changeRun(active);
if (location.hash==='#vlan-queries'&&run.switching?.queries) select('vlanQueries');
