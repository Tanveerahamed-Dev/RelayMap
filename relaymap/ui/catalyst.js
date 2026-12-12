// Controller evidence, never an instruction to connect to a returned address.
const centerPage = {section:'Collection',key:'catalyst',name:'Catalyst Center',symbol:'centerMesh',
  title:'Catalyst Center',heading:'Controller evidence',placeholder:'Search name, ID, port or reason'};
art.centerMesh='M8 3h8v6H8z M3 15h6v6H3z M15 15h6v6h-6z M12 9v3 M6 15v-3h12v3';
platformNames.set('cisco_catalyst_center','Cisco Catalyst Center');
origins.set('catalyst_files','Catalyst Center files');
origins.set('catalyst_https','Catalyst Center HTTPS');
for (const [key,value] of [
  ['catalyst','Catalyst Center'],['catalyst_links','Controller links'],
  ['ids_and_port_match','IDs and port agree'],['corroborated','Corroborated'],
  ['uncorroborated','Unconfirmed'],['conflicting_port_peers','Multiple peers on a port'],
  ['different_interface_owner','Port belongs to another device'],
  ['no_inventory_id','Device absent from inventory'],['no_interface_id','Interface ID unmatched'],
  ['no_topology_node','Missing topology node'],['port_label_differs','Port names differ'],
  ['no_observations','No observations'],['port_label_unknown','Port name unavailable'],
  ['interface_count_differs','Interface count differs'],['controller_source_changed','Controller source changed'],
  ['inventory_count_changed','Inventory count changed'],['interface_count_changed','Interface count changed'],
  ['unverified_interface_pages','Interface pages incomplete'],['duplicate_page_id','Repeated ID'],
  ['unexpected_page_length','Unexpected page length'],['no_inventory','No inventory returned'],
  ['orphan_interface','Owner absent from inventory'],['unbound_node','Node absent from inventory']
]) terms.set(key,value);
const baseCenter={navigation,standardView,metrics,countFor,select,snapshotInfo};
const centerHidden=new Set(['connections','topology','neighbors','components','peers','endpoint','path']);
const centerPane=element('section',null,'centerPane');
centerPane.id='centerPane';
centerPane.setAttribute('aria-label','Catalyst Center collection');
$('metrics').after(centerPane);
let centerTab='links',centerFocus='',centerRows=null;
const centerName=id=>centerRows?.inventory.get(id)?.native.hostname||id||'Missing ID';
const centerAddress=id=>centerRows?.inventory.get(id)?.native.managementIpAddress;
const centerStatus=state=>tag(human(state),['corroborated','ids_and_port_match','matched'].includes(state)?'good':'warn');
const centerLabel=(name,detail)=>{
  const box=element('span',null,'ccStack');
  box.append(element('strong',name||'—'),element('small',detail||'—'));
  return box;
};
function centerChange(tab,focus=null) {
  const prior=window.scrollY;
  centerTab=tab;
  if (focus!=null) centerFocus=focus;
  select('catalyst');
  $('cc-'+tab)?.focus({preventScroll:true});
  window.scrollTo(0,prior);
}
function centerReceipt(n,index=active) {
  const source=runs[index],entry=source.catalyst.receipts[n-1],live=(source.original_source||source.source)==='catalyst_https';
  showModal('Request '+number(n),human(entry.key)+' · '+human(entry.step),false);
  const box=$('detail');
  box.append(keyValues([['Source',origins.get(source.original_source||source.source)],
    ['Controller',source.scope.controller],['Port',source.scope.port],
    [live?'GET path':'Reference path',entry.path],['Input file',live?null:entry.file],
    ['Start offset',entry.offset],['Page limit',entry.limit],['HTTP status',entry.http_status],
    ['Recorded',iso(entry.captured)],['Elapsed',elapsed(entry.elapsed_ms)],['Stored bytes',number(entry.stored_bytes)],
    ['Read error',entry.error?human(entry.error):null]]));
  if (!entry.response_sha256) {
    box.append(note('No retained response','Only the failed step is recorded.','notice'));
    return;
  }
  box.append(element('h3','responses/'+n+'.json'),element('code',entry.response_sha256,'hash'));
  const control=element('input');control.type='file';control.accept='.json';control.id='ccVerify';
  control.setAttribute('aria-label','Check a local response against the receipt');
  const message=element('p','Choose the saved response to check its bytes locally.','muted');
  message.setAttribute('role','status');
  box.append(message,control);
  let sequence=0;
  control.onchange=async()=>{
    const ticket=++sequence,f=control.files[0];
    if (!f||f.size!==entry.stored_bytes) {message.textContent='File size differs from this receipt.';return;}
    try {
      const hash=await crypto.subtle.digest('SHA-256',await f.arrayBuffer());
      const actual=Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('');
      if (ticket===sequence) message.textContent=actual===entry.response_sha256?'SHA-256 verified':'Digest mismatch';
    } catch {if(ticket===sequence) message.textContent='Local file check unavailable. Use Catalyst Center evidence.';}
  };
}
function centerTrace(panel,result,items,index) {
  panel.replaceChildren();
  if (!result.source_rows?.length) return;
  const selected=new Set(items);
  const refs=result.source_rows.filter((_,i)=>selected.has(result.rows[i]));
  const receipt=new Map();
  for (const ref of refs) if (ref) receipt.set(ref.request,(receipt.get(ref.request)||0)+1);
  const controls=element('div',null,'ccActions');
  if (result.digest_kind==='projection') panel.append(note('Combined projection',
    'The digest covers selected values, their source positions and the page hashes. Open a request to check an original file.','info'));
  for (const [key,total] of receipt) {
    const caption='Request '+key+' · '+(refs.length===1?'Source row '+refs[0].row:total+' selected '+(total===1?'row':'rows'));
    controls.append(button(caption+' →',()=>centerReceipt(key,index)));
  }
  panel.append(controls);
}
function centerLinkDetail(index) {
  const state=run.catalyst,check=state.link_checks[index-1],link=state.topology.links[index-1];
  showModal('Reported link '+index,centerName(link.source)+'  →  '+centerName(link.target),false);
  const panel=$('detail');
  panel.append(centerStatus(check.state),
    note('One controller view','Device IDs, interface owners, port labels and available address evidence are checked separately. The controller cannot establish a working data path.','info'),
    button('Request '+check.request+' · Link row '+check.row+' →',()=>centerReceipt(check.request)));
  for (const [side,end] of [['Start',check.left],['End',check.right]]) {
    const first=side==='Start',host=end.device;
    const node=end.node_row&&state.topology.nodes[end.node_row-1];
    const native=centerRows.inventory.get(host)?.native;
    panel.append(element('h3',side+' · '+centerName(host)),centerStatus(end.state),
      keyValues([['Device ID',host],['Node row',end.node_row],['Node address',node?.ip],
        ['Management address',native?.managementIpAddress],['Port ID',end.port],
        ['Reported port',first?link.startPortName:link.endPortName]]));
    const bar=element('div',null,'ccActions');
    if (native) bar.append(button('Inventory row →',()=>inspect(host,'devices',1)));
    if (end.interface_row) bar.append(button('Interface row →',()=>inspect(host,'interfaces',end.interface_row)));
    if (end.interface_request) {
      const record=centerRows.byInterface.get(end.port);
      if (record) panel.append(keyValues([['Interface owner',record.deviceId],['Interface name',record.portName]]));
      bar.append(button('Request '+end.interface_request+' · Source row '+end.interface_source_row+' →',
        ()=>centerReceipt(end.interface_request)));
    }
    panel.append(bar);
  }
  panel.append(element('h3','Reported fields'),keyValues(Object.entries(link)));
}
function centerData() {
  const state=run.catalyst,inventory=new Map(),ports=[],byInterface=new Map();
  for (const device of devices) {
    const [first]=device.results;
    const native=first.rows[0];
    inventory.set(device.name,{native,device:device.name,status:device.status,ref:first.source_rows[0]});
    const table=device.results.find(r=>r.dataset==='interfaces');
    if (table) table.rows.forEach((p,i)=>{
      byInterface.set(p.id,p);
      ports.push({device:device.name,native:p,ref:table.source_rows[i],row:i+1,kind:'matched'});
    });
  }
  for (const item of state.orphan_interfaces) {
    byInterface.set(item.record.id,item.record);
    ports.push({device:item.record.deviceId,native:item.record,ref:item,row:null,kind:'orphan_interface'});
  }
  const issues=run.assurance.review.filter(x=>x.check==='controller_association').map(x=>({
    reason:x.detail,device:x.native_id,detail:x.subject,ref:{request:x.source_request,row:x.source_row},open:()=>centerIssue(x)}));
  return {inventory,ports,byInterface,issues};
}
function centerIssue(issue) {
  const row=issue.source_row,n=issue.source_request;
  if (issue.group==='links') return centerLinkDetail(row);
  if (issue.group==='devices') return inspect(issue.native_id,'devices',1);
  if (issue.group==='interfaces') {
    const orphan=run.catalyst.orphan_interfaces.find(x=>x.request===n&&x.row===row);
    return centerPort(orphan.record,orphan);
  }
  const node=run.catalyst.topology.nodes[row-1];
  showModal('Topology node '+row,'No corresponding inventory record',false);
  $('detail').append(keyValues(Object.entries(node)),button('Open request '+n+' →',()=>centerReceipt(n)));
}
function centerPort(native,ref) {
  showModal(native.portName||'Interface','No matching inventory device',false);
  $('detail').append(keyValues(Object.entries(native)),
    button('Request '+ref.request+' · Source row '+ref.row+' →',()=>centerReceipt(ref.request)));
}

function centerPortsMap() {
  const meta=run.catalyst;
  if (!meta.link_checks.length) {
    const reason=!run.scope.topology?'Topology was outside this plan.':
      meta.halt?'Collection stopped. Inspect the last request.':'A response with no reported links cannot establish isolation.';
    centerPane.append(note('No link rows',reason,'info'));return;
  }
  const routes=new Map();
  for (const check of meta.link_checks) {
    for (const side of new Set([check.left.device,check.right.device])) {
      if (!side) continue;
      if (!routes.has(side)) routes.set(side,[]);
      routes.get(side).push(check);
    }
  }
  if (!routes.size) return;
  const ranked=[...routes.keys()].sort((a,b)=>routes.get(b).length-routes.get(a).length||
    Number(!byName.has(a))-Number(!byName.has(b))||centerName(a).localeCompare(centerName(b)));
  if (!routes.has(centerFocus)) centerFocus=ranked.find(key=>byName.has(key))||ranked[0];
  const box=element('div',null,'ccMap');
  const menu=element('select');menu.id='ccFocus';menu.setAttribute('aria-label','Focus on device');
  for (const key of ranked) menu.add(new Option(centerName(key)+' · '+routes.get(key).length,key));
  menu.value=centerFocus;
  menu.onchange=()=>centerChange('links',menu.value);
  const head=element('div',null,'ccMapHead');
  const intro=element('div');
  intro.append(element('h3','Reported links by device'),
    element('p','Select a link to inspect both owners. The table below includes every reported pair.'));
  head.append(intro,menu);box.append(head);
  const graph=element('div',null,'ccGraph');
  const origin=element('div',null,'ccNode');
  const main=byName.has(centerFocus)?
    button(centerName(centerFocus),()=>inspect(centerFocus,'devices',1)):element('strong',centerName(centerFocus));
  origin.append(icon('devices',25),main,element('span',centerAddress(centerFocus)||'Address unavailable'));
  graph.append(origin);
  const paths=element('div',null,'ccPaths');
  const selected=routes.get(centerFocus);
  for (const check of selected.slice(0,5)) {
    const forward=centerFocus===check.left.device;
    const claim=meta.topology.links[check.row-1];
    const peer=forward?check.right.device:check.left.device;
    const item=button('',()=>centerLinkDetail(check.row),'ccPath');
    item.dataset.state=check.state;
    const local=forward?claim.startPortName:claim.endPortName;
    const remote=forward?claim.endPortName:claim.startPortName;
    const cable=element('span',null,'ccCable');
    cable.append(element('b',local||'—'),element('i'),element('b',remote||'—'));
    const title=check.state==='corroborated'?'Corroborated':'Review';
    item.append(cable,centerLabel(centerName(peer),centerAddress(peer)),tag(title,title==='Review'?'warn':'good'));
    item.title='Reported link '+check.row+' · '+human(check.state);
    paths.append(item);
  }
  graph.append(paths);
  box.append(graph);
  if (selected.length>5) box.append(element('small','Showing five of '+number(selected.length)+' reports. Search below for all records.'));
  centerPane.append(box);
}
function centerCountView() {
  const meta=run.catalyst;
  const bar=element('div',null,'ccCounters');
  for (const [name,t] of Object.entries(meta.tables)) {
    const item=element('div',null,'ccCount');
    const title=element('div',null,'ccCountTitle');
    title.append(element('h3',human(name)),tag(t.stable?'Counts match':'Unverified',t.stable?'good':'warn'));
    const flow=element('div',null,'ccFlow');
    for (const [heading,value] of [['Before',t.before],['Pages',t.pages],['Read',t.seen],['After',t.after]]) {
      const block=element('div');
      block.append(element('small',heading),element('strong',number(value)));
      flow.append(block);
    }
    item.append(title,flow);bar.append(item);
  }
  centerPane.append(bar);
}
function centerBody() {
  const state=run.catalyst, model=centerRows;
  centerPane.replaceChildren();
  const nav=element('div',null,'ccTabs');
  const links=state.link_checks;
  const sections=[
    ['links','Topology',links.length,'IDs and port names support a controller report. Physical connectivity is unverified.'],
    ['ports','Interfaces',model.ports.length,'Open a port to review its device ID and page. An unbound interface stays separate.'],
    ['requests','Requests',state.receipts.length,'Counts can agree even if individual records changed while paging. Open a receipt to verify the original bytes.'],
    ['issues','Review',model.issues.length,'These rows need investigation. Missing evidence cannot establish a fault.']
  ];
  for (const [key,title,n,hint] of sections) {
    const tab=button(title+' · '+number(n),()=>centerChange(key),'ccTab');
    tab.id='cc-'+key;
    tab.setAttribute('aria-pressed',String(key===centerTab));nav.append(tab);
    if (key===centerTab) {$('tableTitle').textContent=title;$('hint').textContent=hint;}
  }
  centerPane.append(nav);
  if (state.halt) centerPane.append(note('Collection stopped',human(state.halt)+'. Inspect the last receipt before using these records.','notice'));
  if (centerTab==='requests') {
    centerCountView();
    const records=state.receipts.map(item=>({...item,sha256:item.response_sha256,kind:item.error?'failed':'parsed'}));
    const live=(run.original_source||run.source)==='catalyst_https';
    return rowSet([
      col('Request','ordinal',r=>button('No. '+r.ordinal,()=>centerReceipt(r.ordinal))),
      col('Table','key',r=>human(r.key)),col('Step','step',r=>human(r.step)),
      col('Offset','offset'),col('Limit','limit'),col('Read','kind',r=>badge(r.kind)),
      col('Bytes','stored_bytes',r=>number(r.stored_bytes)),
      ...(live?[col('HTTP','http_status')]:[]),
      col('Elapsed ms','elapsed_ms'),hashCol,col('Reason','error',r=>r.error?human(r.error):'—'),
      ...(!live?[col('File','file')]:[]),col(live?'GET path':'Reference path','path')
    ],records,{filters:makeFilters(records.map(r=>r.key),'All requests'),filter:r=>r.key});
  }
  if (centerTab==='issues') {
    return rowSet([
      col('Reason','reason',r=>button(human(r.reason),r.open)),
      col('Device',r=>centerName(r.device)),col('Observation','detail'),
      col('Request',r=>r.ref.request,r=>button('No. '+r.ref.request,()=>centerReceipt(r.ref.request))),
      col('Source row',r=>r.ref.row),col('Controller ID','device')
    ],model.issues,{filters:makeFilters(model.issues.map(i=>i.reason),'All reasons'),filter:r=>r.reason,
      empty:'No association warnings',detail:'Use Requests to check the selected scope and any interrupted reads.'});
  }
  if (centerTab==='ports') {
    const prop=key=>r=>r.native[key];
    const open=r=>r.row?inspect(r.device,'interfaces',r.row):centerPort(r.native,r.ref);
    return rowSet([
      col('Device',r=>centerName(r.device)),col('Port',prop('portName'),r=>button(r.native.portName||'View port',()=>open(r))),
      col('Association','kind',r=>centerStatus(r.kind)),col('IPv4',prop('ipv4Address')),col('Mask',prop('ipv4Mask')),
      col('Admin',prop('adminStatus')),col('Status',prop('status')),col('MAC',prop('macAddress')),
      col('Request',r=>r.ref.request,r=>button('No. '+r.ref.request,()=>centerReceipt(r.ref.request))),
      col('Source row',r=>r.ref.row),col('Interface ID',prop('id')),col('Device ID','device')
    ],model.ports,{filters:makeFilters(model.ports.map(p=>p.kind),'All interfaces'),filter:r=>r.kind,
      empty:'No verified interface pages',detail:state.tables.interfaces?'Check the interface count and page receipts.':'Interfaces were outside this plan.'});
  }
  centerPortsMap();
  const report=check=>state.topology.links[check.row-1];
  return rowSet([
    col('Link','row',r=>button('Link '+r.row,()=>centerLinkDetail(r.row))),
    col('Evidence','state',r=>centerStatus(r.state)),
    col('Start',r=>centerName(r.left.device)),col('Start port',r=>report(r).startPortName),
    col('End',r=>centerName(r.right.device)),col('End port',r=>report(r).endPortName),
    col('Start check',r=>r.left.state,r=>human(r.left.state)),col('End check',r=>r.right.state,r=>human(r.right.state)),
    col('Source ID',r=>r.left.device),col('Target ID',r=>r.right.device),
    col('Request','request',r=>button('No. '+r.request,()=>centerReceipt(r.request)))
  ],links,{filters:makeFilters(links.map(r=>r.state),'All links'),filter:r=>r.state,
           empty:'No matching controller links',detail:'Check the filter, scope and collection receipts.'});
}

navigation=function() {
  const prior=pages.indexOf(centerPage);
  if (prior!==-1) pages.splice(prior,1);
  centerRows=null;
  centerFocus='';
  if (run.catalyst) {
    centerRows=centerData();
    centerTab=run.catalyst.link_checks.length?'links':run.catalyst.halt?'requests':
      centerRows.ports.length?'ports':'requests';
    pages.splice(1,0,centerPage);
  }
  baseCenter.navigation();
  if (run.catalyst) for (const b of $('views').querySelectorAll('button[data-view]'))
    if (centerHidden.has(b.dataset.view)) b.hidden=true;
};
standardView=function(key) {
  if (!run.catalyst) return baseCenter.standardView(key);
  if (key==='catalyst') return centerBody();
  if (key==='inventory') {
    const list=[...centerRows.inventory.values()];
    const prop=k=>r=>r.native[k];
    $('tableTitle').textContent='Managed devices';
    $('hint').textContent='Select a device to check its source. A management address does not establish a login.';
    return rowSet([
      col('Device',prop('hostname'),r=>button(r.native.hostname||r.device,()=>inspect(r.device,'devices',1))),
      col('Management IP',prop('managementIpAddress'),r=>mono(prop('managementIpAddress')(r))),
      col('Location',prop('locationName')),col('Platform',prop('platformId')),col('Software',prop('softwareVersion')),
      col('Reported interfaces',prop('interfaceCount')),col('Serial',prop('serialNumber')),
      col('Collection','status',r=>badge(r.status)),col('Reachability',prop('reachabilityStatus')),
      col('Request',r=>r.ref.request,r=>button('No. '+r.ref.request,()=>centerReceipt(r.ref.request))),
      col('Device ID','device')
    ],list,{filters:makeFilters(list.map(d=>d.status),'All outcomes'),filter:r=>r.status,
      empty:'No inventory rows confirmed',detail:'Choose Catalyst Center to inspect the count and page receipts.'});
  }
  if (key==='addresses') $('hint').textContent='Reported management and interface addresses. Check the native source field to distinguish them.';
  if (key==='interfaces') $('hint').textContent='Only ports with a known owner appear here. Open Catalyst Center → Interfaces for every observed interface.';
  if (key==='gaps') $('hint').textContent='Per-device data gaps. Catalyst Center also lists collection stops and unmatched associations.';
  return baseCenter.standardView(key);
};
metrics=function() {
  if (!run.catalyst||!['catalyst','inventory'].includes(view.key)) return baseCenter.metrics();
  const state=run.catalyst,ports=state.tables.interfaces;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Inventory',number(devices.length),number(state.tables.devices.pages)+' pages read','devices','blue','inventory');
  metric('Interfaces',ports?.stable?number(ports.seen):'—',ports?number(ports.pages)+' pages read':'Outside scope','ports','violet');
  metric('Supported links',number(run.links.length)+' / '+number(state.link_checks.length),
    state.topology?'Controller reports':'No topology evidence','centerMesh','teal');
  metric('Review items',number(state.review),number(state.receipts.length)+' collection steps','gaps','amber');
};
countFor=function(key) {
  if (key==='catalyst') return run.catalyst?.review;
  return baseCenter.countFor(key);
};
select=function(key) {
  if (run.catalyst&&centerHidden.has(key)) key='catalyst';
  if (key==='catalyst'&&!run.catalyst) key='inventory';
  centerPane.hidden=key!=='catalyst';
  if (centerPane.hidden) centerPane.replaceChildren();
  baseCenter.select(key);
  if (!run.catalyst) return;
  const meta=run.catalyst;
  if (view.key==='inventory') {
    $('extra').append(button('Catalyst Center →',()=>select('catalyst')));
    if (meta.halt) $('extra').append(tag(human(meta.halt),'warn'));
  }
  $('summary').replaceChildren(meta.halt?tag('Collection stopped','warn'):
    run.source==='recovery'?tag('Recovered evidence','warn'):
    meta.incomplete?tag('Review needed','warn'):tag('Selected tables parsed','good'));
};
snapshotInfo=function() {
  if (!run.catalyst) return baseCenter.snapshotInfo();
  const state=run.catalyst;
  showModal('Catalyst Center snapshot',origins.get(run.original_source||run.source),false);
  $('detail').append(keyValues([['Snapshot',run.id],['Controller',run.scope.controller],['Port',run.scope.port],
    ['Page size',run.scope.page_size],['Device limit',run.scope.max_devices],['Interface limit',run.scope.max_interfaces],
    ['Topology requested',run.scope.topology?'Yes':'No'],['Receipts',state.receipts.length],['Stored bytes',state.stored_bytes],
    ['Review items',state.review],['Halt',state.halt],['Recovered from',run.recovered_from]]),
    element('h3','Plan SHA-256'),element('code',run.plan_sha256,'hash'),
    element('h3','Final receipt SHA-256'),element('code',state.receipt_sha256,'hash'),
    note('Controller records','No device was contacted directly. File replay times describe local processing.','info'));
};
changeRun(active);
if (location.hash==='#catalyst'&&run.catalyst) select('catalyst');
