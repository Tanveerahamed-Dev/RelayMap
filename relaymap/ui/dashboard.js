// Optional Dashboard evidence. A stack and a serial are distinct observation scopes.
const networkPage={section:'Dashboard',key:'networkEvidence',name:'Network evidence',symbol:'layers',
  title:'Network evidence',heading:'Configured routes',placeholder:'Search owner, network, name or address'};
const netTabs=[
  ['static_routes','Static routes','A subnet match uses only the same owner and explicit VRF. A configured route cannot establish forwarding.'],
  ['interfaces','L3 interfaces','Switch and stack interfaces are separate from appliance VLANs. An address by itself cannot establish reachability.'],
  ['wireless','Wireless','Each row is one basic service set reported by an AP. Visibility, enablement and broadcasting are distinct observations.'],
  ['aggregations','Link aggregation','A member can be associated with a port only by exact network, serial and port ID. Group forwarding state is unknown.'],
  ['spanning_tree','Spanning tree','These settings describe configured priorities. The active root and forwarding roles are unknown.'],
  ['network_coverage','Coverage','This view covers the nine additional operations when selected. Open API requests for every recorded operation.']
];
let netKey='static_routes';
const netBar=element('section',null,'netBar');
netBar.id='networkTables';
netBar.setAttribute('aria-label','Dashboard network tables');
$('metrics').after(netBar);
const netPlainMetrics=metrics,netPlainView=standardView,netPlainChange=changeRun,netPlainChoice=select;
for (const [k,v] of [
  ['subnet_candidate','Subnet candidate'],['unknown_vrf','Unknown VRF'],['no_usable_vrf_interface','No matching VRF'],
  ['config_and_status','Config and status'],['network_coverage','Collection coverage'],
  ['static_routes','Static routes'],['switch_stp','STP settings'],['wireless_status','AP SSID status'],
  ['appliance_vlans','Appliance VLANs'],['switch_interfaces','Switch interfaces'],
  ['stack_interfaces','Stack interfaces'],['no_verified_target','No verified target']
]) terms.set(k,v);
function networkFlag(value) {
  return value===true?'Yes':value===false?'No':'—';
}
function networkRelation(state) {
  const quiet=['subnet_candidate','available','config_and_status','empty','disabled','ok'].includes(state);
  return tag(human(state),quiet?'quiet':'warn');
}
function netRecord(ref) {
  if (!ref) return 'No matching record';
  return 'Request '+ref.request+' · row '+ref.row+(ref.item?' · item '+ref.item:'');
}
function networkSource(item) {
  showModal(human(netKey),item.networkId+' · '+human(item.scope)+' · '+label(item.owner),false);
  const holder=$('detail'), ref=item.evidence;
  const values=item.data||{};
  const primary=element('div',null,'netActions');
  primary.append(requestLink(ref.request,netRecord(ref)+' →'));
  if (item.scope==='device') primary.append(deviceLink(item.owner));
  holder.append(primary,element('code',ref.sha256,'hash'));
  if (item.relation || item.use) holder.append(note(human(item.relation||item.use),
    netTabs.find(x=>x[0]===netKey)[2],'info'));
  holder.append(element('h3','Selected fields'));
  const pairs=Object.entries(values).filter(([k])=>k!=='stpBridgePriority');
  if (item.id) pairs.unshift(['id',item.id]);
  holder.append(keyValues(pairs));
  if (item.interface_evidence) {
    const linked=item.interface_evidence;
    const owned=run.network_tables.interfaces.find(r=>r.evidence.request===linked.request&&r.evidence.row===linked.row);
    holder.append(element('h3','Interface in the same scope'),requestLink(linked.request,netRecord(linked)+' →'));
    if (owned) holder.append(keyValues(Object.entries(owned.data)));
  }
  if (item.scope==='stack') {
    const query=run.network_tables.network_coverage.find(c=>c.request===ref.request);
    if (query?.membership) holder.append(element('h3','Verified member selection'),
      requestLink(query.membership.request,'Stack inventory · row '+query.membership.row+' →'),
      keyValues([['Assigned switches',query.membership.verified_serials]]));
  }
  if (netKey==='aggregations') {
    const links=element('div',null,'netActions');
    if (item.config) links.append(requestLink(item.config.request,'Port configuration · row '+item.config.row+' →'));
    if (item.telemetry) links.append(requestLink(item.telemetry.request,'Port status · row '+item.telemetry.row+' →'));
    if (links.children.length) holder.append(element('h3','Switch evidence'),links);
  }
  if (netKey==='spanning_tree'&&values.stpBridgePriority)
    localTable(holder,'Priority settings',[col('Priority','stpPriority'),col('Switches','switches'),
      col('Stacks','stacks'),col('Profiles','switchProfiles')],values.stpBridgePriority,'No priority rows returned');
}
function netSelection(key) {
  netKey=key;
  select('networkEvidence');
  netBar.querySelector('[aria-pressed="true"]')?.focus({preventScroll:true});
}
function netTable(data) {
  const [key,title,description]=netTabs.find(([name])=>name===netKey);
  const rows=data[key];
  const overflow=data.truncated.includes(key);
  $('tableTitle').textContent=title;
  $('hint').textContent=description+(overflow?' Showing the first '+number(rows.length)+' of '+
    number(data.totals[key])+' records. Inspect the stored projections for the complete inputs.':'');
  for (const [name,caption] of netTabs) {
    const tab=button(caption,()=>netSelection(name),'netTab');
    tab.dataset.net=name;
    tab.setAttribute('aria-pressed',String(name===key));
    netBar.append(tab);
  }
  const network=col('Network','networkId');
  const owner=col('Owner','owner',r=>stack(r.owner,human(r.scope)));
  const kind=col('Scope','scope',r=>human(r.scope));
  const source=col('Request',r=>r.evidence.request,r=>button('#'+r.evidence.request+' →',()=>networkSource(r)));
  const field=(name,k)=>col(name,r=>r.data[k]);
  const vrf=col('VRF',r=>r.data.vrf?.name,r=>stack(r.data.vrf?.name,r.data.vrf?.id?'ID '+r.data.vrf.id:null));
  const filters={filters:makeFilters(rows.map(r=>r.networkId),'All networks'),filter:r=>r.networkId,
    empty:'No matching records',detail:'Check Coverage to distinguish omitted operations, empty responses and missing evidence.',
    search:r=>[r.owner,r.scope,r.networkId,r.operation,r.data,r.relation,r.state,r.id,r.status,r.use,r.error]};
  const show=(cols)=>rowSet(cols,rows,filters);
  if (key==='static_routes') return show([owner,
    col('Destination',r=>r.data.subnet,r=>stack(mono(r.data.subnet),r.data.name)),vrf,
    col('Next hop',r=>r.scope==='network'?r.data.gatewayIp:r.data.nextHopIp),
    col('Assessment','relation',r=>networkRelation(r.relation)),source,network,kind,
    ...(rows.some(r=>r.data.managementNextHop)?[field('Management next hop','managementNextHop')]:[])]);
  if (key==='interfaces') return show([owner,field('Name','name'),vrf,
    col('Address',r=>r.scope==='network'?r.data.applianceIp:r.data.interfaceIp),
    field('Subnet','subnet'),col('VLAN',r=>r.scope==='network'?r.data.id:r.data.vlanId),
    col('For matching','use',r=>networkRelation(r.use)),source,network,kind]);
  if (key==='wireless') return show([
    col('AP serial','owner',r=>deviceLink(r.owner)),field('SSID','ssidName'),field('Number','ssidNumber'),
    field('Band','band'),field('Channel','channel'),field('BSSID','bssid'),
    ...[['Enabled','enabled'],['Visible','visible'],['Broadcasting','broadcasting']].map(([name,k])=>
      col(name,r=>r.data[k],r=>networkFlag(r.data[k]))),source,network,field('Width','channelWidth'),field('Power','power')
  ]);
  if (key==='aggregations') return show([network,col('Group ID','id'),field('Switch','serial'),field('Port','portId'),
    col('Records','relation',r=>networkRelation(r.relation)),col('Reported state','status'),source]);
  if (key==='spanning_tree') return show([network,
    col('RSTP enabled',r=>r.data.rstpEnabled,r=>networkFlag(r.data.rstpEnabled)),
    col('Priorities',r=>r.data.stpBridgePriority?.map(p=>p.stpPriority)),source]);
  return show([network,owner,kind,col('Operation','operation'),
    col('Outcome','state',r=>networkRelation(r.state)),col('Rows','records'),
    col('Request','request',r=>requestLink(r.request)),col('Reason','error',r=>r.error?human(r.error):'—'),
    action('Stack inventory',r=>r.membership?requestLink(r.membership.request,'Row '+r.membership.row+' →'):'—')]);
}
function networkSearch() {
  const shared=run.controller.shared.filter(source=>source.status==='ok').map(source=>({
    name:source.switchStackId||source.networkId,shared:source.switchStackId?'Stack':'Network',
    results:[source]
  }));
  const sources=[...devices,...shared];
  const available=sources.flatMap(s=>s.results.filter(r=>r.status==='ok').map(r=>r.dataset));
  return {filters:makeFilters(available,'All datasets'),custom:(query,filter)=>rowSet([
    col('Owner',x=>x.device.name,x=>x.device.shared?stack(x.device.name,x.device.shared):deviceLink(x.device.name)),
    col('Dataset',x=>x.device.results[x.index].dataset),col('Row',x=>x.position+1),
    col('Matching fields',fieldsText,x=>element('div',fieldsText(x),'excerpt')),
    action('Evidence',x=>{
      const result=x.device.results[x.index];
      if (!x.device.shared) return button('Inspect row →',()=>inspect(x.device.name,result.dataset,x.position+1));
      return button('Inspect row →',()=>{
        showModal(human(result.dataset),x.device.name+' · row '+(x.position+1),false);
        const obj=result.rows[x.position];
        $('detail').append(requestLink(result.request),keyValues(Object.entries(obj)));
      });
    })
  ],fleetRows(sources,query,filter))};
}
const beforeSharedCompare=compareDetail;
compareDetail=function(item) {
  if (!item.shared) return beforeSharedCompare(item);
  showModal(human(item.dataset)+' · '+human(item.kind),human(item.shared.kind)+' · '+label(item.shared.owner),false);
  const host=$('detail');
  const bindings=[['Organization',item.shared.organizationId],['Network',item.shared.networkId],['Operation',item.shared.operation]];
  if (item.shared.kind==='stack')
    bindings.push(['Stack members before',item.before_members],['Stack members after',item.after_members]);
  host.append(keyValues(bindings));
  if (item.kind==='stack_membership_changed')
    host.append(note('Membership changed','This stack ID has different verified members. Row changes were withheld.','notice'));
  for (const [when,index,values,count] of [['before',0,item.old_sample,item.removed],['after',1,item.new_sample,item.added]]) {
    const ordinal=item[when+'_request'];
    host.append(element('h3',human(when)+' · '+human(item[when])));
    if (ordinal) host.append(button('Request '+ordinal+' →',()=>requestDetail(ordinal,index)));
    if (item[when+'_sha256']) host.append(element('code',item[when+'_sha256'],'hash'));
    if (values?.length) {
      host.append(element('p',number(values.length)+' of '+number(count)+' differing rows','muted'));
      localTable(host,human(item.dataset),columnsOf(values).map(k=>col(k,k)),values,'No rows');
    } else if (!values) host.append(element('p','No comparable row set.','muted'));
  }
};
standardView=function(key) {
  if (key==='networkEvidence'&&run.network_tables) return netTable(run.network_tables);
  if (key==='search'&&run.network_tables) return networkSearch();
  const result=netPlainView(key);
  if (key==='changes'&&result?.columns&&payload.changes?.datasets.some(r=>r.shared)) {
    result.columns[0]=col('Owner',r=>r.shared?r.shared.owner:r.device,
      r=>r.shared?stack(r.shared.owner,human(r.shared.kind)+' · '+r.shared.networkId):stack(r.device,r.host));
  }
  return result;
};
metrics=function() {
  if (view.key!=='networkEvidence'||!run.network_tables) return netPlainMetrics();
  const data=run.network_tables,c=run.controller;
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  metric('API requests',number(c.requests.length),'All selected operations','table','blue','requests');
  metric('Device datasets',number(devices.reduce((n,d)=>n+d.results.length,0)),'Scoped to a serial','devices','teal','tables');
  metric('Shared datasets',number(c.shared.length),'Stack or network scope','layers','violet');
  metric('Review items',number(c.issues.length),number(c.shared.filter(r=>r.error).length)+' shared gaps','gaps','amber','issues');
};
select=function(key) {
  if (key==='networkEvidence'&&!run.network_tables) key='inventory';
  netBar.hidden=key!=='networkEvidence';
  netBar.replaceChildren();
  netPlainChoice(key);
  if (run.network_tables && !run.controller.incomplete && $('summary').textContent==='Complete coverage')
    $('summary').replaceChildren(tag('Requests accepted','good'));
  if (run.network_tables&&view.key==='inventory') $('extra').append(button('Network evidence →',()=>netSelection(netKey)));
};
changeRun=function(index) {
  const previous=apiPages.indexOf(networkPage);
  if (previous!==-1) apiPages.splice(previous,1);
  const data=runs[index].network_tables;
  if (data) {
    apiPages.splice(0,0,networkPage);
    const next=netTabs.find(([key])=>key!=='network_coverage'&&data.totals[key]>0);
    if (!view||view.key!=='networkEvidence') netKey=next?next[0]:'network_coverage';
  }
  netPlainChange(index);
};
const plainNetworkRequest=requestDetail;
requestDetail=function(ordinal,index=active){
  plainNetworkRequest(ordinal,index);
  const req=runs[index].controller.requests[ordinal-1];
  if (req?.switchStackId&&dialog.open)
    $('detail').prepend(keyValues([['Stack ID',req.switchStackId]]));
};
changeRun(active);
