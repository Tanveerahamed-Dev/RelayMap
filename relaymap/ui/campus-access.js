// RelayMap's Cisco access view. Every source button is an exact table coordinate.
const edgeAccessPage={section:'Collection',key:'campusAccess',name:'Cisco access',symbol:'edgeAccess',
 title:'Cisco access evidence',heading:'Access points',placeholder:'Filter a device, AP, address, port or reason'};
art.edgeAccess='M4 18h16v3H4z M12 18V9 M8 13a6 6 0 0 1 0-8 M16 13a6 6 0 0 0 0-8 M5 16a10 10 0 0 1 0-14 M19 16a10 10 0 0 0 0-14';
const edgeBase={navigation,select,standardView,metrics,countFor};
const edgePane=element('section',null,'edgePane');
edgePane.id='edgePane';edgePane.setAttribute('aria-label','Cisco access comparison');$('metrics').after(edgePane);
const edgeGroups={aps:'Access points',neighbors:'AP neighbors',bindings:'DHCP snooping',disabled:'Disabled ports',coverage:'Coverage'};
const edgeTerms={
 ap_summary:'Controller APs',ap_cdp:'AP CDP neighbors',disabled_ports:'Disabled ports',snooping:'DHCP snooping',
 aligned:'Aligned',conflict:'Conflict',review:'Review',reported:'Reported',disabled:'Disabled',current:'This run',
 port_listed_disabled:'Port on disabled list',conflicting_port_state:'Also reported connected',
 peer_port_differs:'Controller and lease ports differ',peer_name_differs:'Switch name differs',learned_port_differs:'Learned on another port',
 neighbor_address_unmatched:'Neighbor IP outside the observed switches',neighbor_missing:'No controller neighbor row',
 binding_missing:'No lease for Ethernet MAC',binding_table_unavailable:'No matching DHCP table available',
 binding_address_differs:'Lease address differs',binding_mac_differs:'Lease MAC differs',multiple_table_matches:'Multiple MAC rows',
 registration_unconfirmed:'Registration unconfirmed',duplicate_ap_address:'Repeated AP address',shared_neighbor_port:'More than one AP neighbor on this port',
 ap_address_missing:'AP address missing or unusable',ap_mac_missing:'Ethernet MAC unusable',invalid_binding_address:'Binding address unusable',
 invalid_binding_mac:'Binding MAC unusable',earlier_or_recovered:'Earlier or recovered evidence',position_unobserved:'Switch had no eligible session',
 disabled_evidence_missing:'Disabled-port table unavailable',port_vlan_unresolved:'Access VLAN unconfirmed',mac_not_observed:'No matching MAC entry',
 zero_lease:'Zero reported lease',port_state_missing:'No matching port state',switch_name_missing:'No usable reported hostname'
};
const edgeText=k=>edgeTerms[k]||human(k);
const edgeReason=r=>r.reasons?.map(edgeText).join(' · ')|| (r.reason?human(r.reason):'');
const edgeTag=r=>tag(edgeText(r.status),r.status==='aligned'||r.status==='ok'?'good':r.status==='reported'?'quiet':'warn');
const edgeCaption=r=>r.ap || r.interface || r.device;
let edgeGroup='aps',edgeOwner=null,edgeChoice=0;
function edgeDetail(r) {
  const index=active;
  showModal(edgeCaption(r),r.device+' · '+edgeText(r.dataset)+' · '+edgeText(r.basis),false);
  const pane=$('detail');
  const summary=element('div',null,'edgeLine');
  summary.append(edgeTag(r),element('strong',edgeReason(r)||'No conflict identified in these records'));
  pane.append(summary);
  if(r.status==='aligned')pane.append(note('Scope of this check','The selected records agree. They do not establish a live attachment or successful forwarding.','notice'));
  if(r.native) {
    pane.append(element('h3','Original parsed row'),keyValues(Object.entries(r.native)));
    pane.append(element('h3','Evidence rows'));
    const refs=element('div',null,'edgeRefs');
    for(const ref of r.evidence) {
      const source=button('',()=>inspect(ref.device,ref.dataset,ref.row,index),'edgeRef');
      source.append(element('strong',ref.device+' · '+edgeText(ref.dataset)+' · row '+ref.row+' →'),element('code',ref.sha256));
      source.dataset.source=ref.dataset;
      refs.append(source);
    }
    pane.append(refs);
    if(r.limited_references)pane.append(note('Multiple candidates','At most four supporting rows from each ambiguous lookup appear here. Review the complete original table.','notice'));
  } else pane.append(button('Open selection →',()=>inspect(r.device,r.dataset,null,index)));
}
function edgeFocus(data) {
  const cards=element('section',null,'edgeFocus');
  const choices=data.aps;
  const row=choices[edgeChoice];
  if(!row)return cards;
  const top=element('div',null,'edgeLine');
  const pick=picker(choices.map((r,i)=>[String(i),r.ap+' · '+r.device]),String(edgeChoice),'edgePick');
  pick.setAttribute('aria-label','Inspect an access point');
  pick.onchange=()=>{edgeChoice=Number(pick.value);cards.replaceWith(edgeFocus(data));$('edgePick').focus({preventScroll:true});};
  top.append(element('h3','AP and switch comparison'),pick,edgeTag(row));
  const flow=element('div',null,'edgeFlow');
  function item(heading,primary,secondary) {
    const cell=element('div',null,'edgeStep');
    cell.append(element('small',heading),element('strong',primary||'Unknown'),element('span',secondary||'No matching evidence'));
    flow.append(cell);
  }
  item('AP Ethernet',row.native.mac_address,row.ip);
  item('Controller neighbor',row.peer,row.interface);
  item('Switch observations',row.switch,row.port_error||row.port_state);
  item('DHCP and MAC',row.vlan?'VLAN '+row.vlan:null,row.learned_port?'Learned on '+row.learned_port:'No single learned port');
  const line=element('div',null,'edgeNote');
  line.dataset.state=row.status;
  line.append(element('span',edgeReason(row)||'The recorded identity, address, VLAN and port agree. Forwarding remains unverified.'),
    button('Review '+row.evidence.length+' source '+(row.evidence.length===1?'row':'rows')+' →',()=>edgeDetail(row)));
  cards.append(top,flow,line);
  return cards;
}

function edgeTables(data) {
  edgePane.replaceChildren();
  if(edgeOwner!==run.id){
    edgeOwner=run.id;
    edgeGroup=Object.keys(edgeGroups).find(k=>data[k].length)||'coverage';
    edgeChoice=Math.max(0,data.aps.findIndex(r=>r.status==='conflict'));
  }
  if(data.truncated)edgePane.append(note('Comparison withheld','The source tables exceed the '+number(data.limit)+' row limit for this view. Review coverage and the original technology tables.','notice'));
  if(edgeGroup==='aps' && data.aps.length)edgePane.append(edgeFocus(data));
  const tabs=element('div',null,'edgeTabs');
  for(const [key,title] of Object.entries(edgeGroups)) {
    const b=button(title+'  '+number(data.counts[key]),()=>{
      edgeGroup=key;
      select('campusAccess');
      edgePane.querySelector('[aria-pressed=true]').focus({preventScroll:true});
    },'edgeTab');
    b.setAttribute('aria-pressed',String(edgeGroup===key));
    b.dataset.group=key;
    b.disabled=!data.counts[key];
    tabs.append(b);
  }
  edgePane.append(tabs);
  $('tableTitle').textContent=edgeGroups[edgeGroup];
  const items=data[edgeGroup];
  const first=col('Source','device',r=>button(r.device,()=>inspect(r.device,r.dataset,r.row)));
  const status=col('Result','status',edgeTag);
  const evidence=action('Evidence',r=>button('Inspect →',()=>edgeDetail(r)));
  const reasons=col('Reason',edgeReason);
  const primary=col('Access point','ap',r=>button(r.ap,()=>{
    if(edgeGroup==='aps'){
      edgeChoice=items.indexOf(r);
      edgePane.querySelector('.edgeFocus').replaceWith(edgeFocus(data));
      $('edgePick').focus();
    } else edgeDetail(r);
  }));
  const source=col('Basis','basis',r=>edgeText(r.basis));
  const scope=col('Switch candidate','switch');
  const native=field=>r=>r.native?.[field];
  const port=col('Reported port','interface');
  const digestCol=col('SHA-256',r=>r.evidence?.[0]?.sha256||r.sha256,r=>{
    const h=r.evidence?.[0]?.sha256||r.sha256;
    return h?mono(h.slice(0,12)+'…'):'—';
  });
  const columns={
    aps:[primary,status,evidence,scope,port,col('AP IP','ip'),col('Ethernet MAC',native('mac_address')),col('Radio MAC',native('radio_mac')),
      col('VLAN','vlan'),col('Learned port','learned_port'),col('State',native('state')),first,reasons],
    neighbors:[primary,status,evidence,col('Reported switch','peer'),col('Neighbor IP','peer_ip'),port,scope,col('AP IP','ip'),first,reasons],
    bindings:[first,status,evidence,col('IPv4','ip'),col('MAC','mac'),port,col('VLAN','vlan'),col('Learned port','learned_port'),
      col('Lease (s)',native('lease')),col('Port state','port_state'),reasons],
    disabled:[first,port,status,evidence,col('Reason on device',native('port_error')),col('Native status',native('status')),
      col('Port state','port_state'),reasons],
    coverage:[first,col('Selection','dataset',r=>edgeText(r.dataset)),status,evidence,col('Rows','rows'),reasons]
  }[edgeGroup];
  columns.push(source,digestCol);
  return rowSet(columns,items,{filters:[['','All results'],...[...new Set(items.map(r=>r.status))].map(k=>[k,edgeText(k)])],
    filter:r=>r.status,search:r=>[r.device,r.switch,r.dataset,r.ap,r.ip,r.mac,r.interface,r.status,r.peer,
      r.peer_ip,r.basis,r.port_error,r.port_state,r.sha256,r.vlan,r.learned_port,edgeReason(r),...(r.reasons||[]),
      ...(r.evidence||[]).map(e=>e.sha256),...Object.values(r.native||{})]});
}
navigation=function(){
  const index=pages.indexOf(edgeAccessPage);
  if(index!==-1)pages.splice(index,1);
  if(run.access)pages.splice(pages.findIndex(p=>p.key==='gaps'),0,edgeAccessPage);
  edgeBase.navigation();
};
metrics=function(){
  if(!run.access||view.key!=='campusAccess')return edgeBase.metrics();
  const d=run.access;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Access points',d.truncated?'—':number(d.counts.aps),d.truncated?'Summary withheld':number(d.counts.neighbors)+' reported neighbors','edgeAccess','blue');
  metric('Aligned',d.truncated?'—':number(d.aligned),'AP and switch evidence','table','teal');
  metric('DHCP bindings',d.truncated?'—':number(d.counts.bindings),d.truncated?'Summary withheld':number(d.counts.disabled)+' disabled-port rows','details','violet');
  metric('Review',d.truncated?'—':number(d.review),number(d.unavailable)+' missing tables · '+(d.truncated?'no joins':number(d.context_gaps)+' context gaps'),'gaps','amber');
};
standardView=function(key){
  if(key!=='campusAccess'||!run.access)return edgeBase.standardView(key);
  $('hint').textContent='Compare reported AP identity, lease, learned address and port. These observations do not prove a live forwarding path.';
  return edgeTables(run.access);
};
countFor=function(key){return key==='campusAccess'?run.access?.review:edgeBase.countFor(key)};
select=function(key){
  if(key==='campusAccess'&&!run.access)key='inventory';
  edgePane.hidden=key!=='campusAccess';
  if(edgePane.hidden)edgePane.replaceChildren();
  edgeBase.select(key);
  if(run.access&&view.key==='inventory')$('extra').append(button('Cisco access →',()=>select('campusAccess')));
};
changeRun(active);
if(location.hash==='#campus-access'&&run.access)select('campusAccess');
