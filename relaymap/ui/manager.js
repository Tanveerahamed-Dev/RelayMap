// Controller records remain scoped to the Manager. No outgoing links or fetches.
const managerPage={section:'Network',key:'manager',name:'SD-WAN Manager',symbol:'managerMesh',
  title:'SD-WAN Manager',heading:'BFD observations',placeholder:'Search system IP, site, device or color'};
art.managerMesh='M4 3h6v5H4z M14 3h6v5h-6z M9 16h6v5H9z M7 8v4l5 4 5-4V8M7 12h10';
const beforeManagerNavigation=navigation,beforeManagerView=standardView,beforeManagerMetrics=metrics,
  beforeManagerSelect=select,beforeManagerCount=countFor,beforeManagerInfo=snapshotInfo;
platformNames.set('cisco_sdwan_manager','Cisco SD-WAN Manager');
origins.set('manager_export','DevNet export');
origins.set('manager_files','Manager file replay');
origins.set('manager_https','Manager HTTPS');
const managerTabs=[
  ['bfd_sessions','BFD sessions','Both directions must agree on system IPs, transport colors and protocol. Endpoint addresses and ports are checked separately.'],
  ['wan_interfaces','WAN transports','Each transport keeps its reported color, interface and state. An IPv4 and IPv6 row can describe the same VPN 0 interface.'],
  ['interfaces','Interfaces','System IP, VPN and interface label stay in the scope of one reporting device.'],
  ['control_connections','Control','The selected HTTPS operation uses cached observations. A DevNet export does not identify whether its source was cached or live.'],
  ['control_connections_history','History','These are historical observations from the export. A past state cannot confirm a current connection.'],
  ['coverage','Coverage','Every selected device and dataset is accounted for. A missing or empty source cannot establish absence.'],
  ['receipts','Receipts','Inspect collection order, the original input filename or request path and the retained response hash.'],
  ['review','Review','Check missing observations and inconsistent values. A mismatch alone cannot establish its cause.']
];
const mgrHidden=new Set(['topology','neighbors','path','endpoint','peers','connections','components']);
for(const [key,title] of managerTabs) terms.set(key,title);
for(const [key,title] of [
  ['manager','SD-WAN Manager'],['controller_observation','Manager observation'],['reciprocal','Reciprocal'],
  ['one_direction','One direction'],['ambiguous_direction','Multiple candidates'],
  ['transport_endpoints_different','Different endpoints'],['peer_site_difference','Site differs'],
  ['peer_not_in_view','Peer absent from selected records'],
  ['both_families','IPv4 and IPv6'],['single_record','One record'],
  ['empty_export_or_failure','Empty or failed export'],['no_observations','Empty response'],
  ['not_an_edge','Outside edge selection'],['system_not_observed','Missing inventory ID'],
  ['manager_owner_mismatch','Response owner mismatch']
]) terms.set(key,title);
const mgrPanel=element('section',null,'mgrPanel');
mgrPanel.id='mgrPanel';mgrPanel.setAttribute('aria-label','Manager observations');
$('metrics').after(mgrPanel);
let mgrKey='bfd_sessions',mgrSource='',mgrPeer='',mgrNames=new Map();
const mgrName=address=>mgrNames.get(address)||address||'Unknown';
const mgrNative=(name,field,cell)=>col(name,r=>r.native[field],cell);
const mgrTag=value=>tag(human(value),value==='reciprocal'?'good':
  ['one_direction','ambiguous_direction'].includes(value)?'warn':'quiet');
function mgrPick(key,focus='') {
  mgrKey=key;
  const y=window.scrollY;
  select('manager');
  if (focus) {$(focus)?.focus({preventScroll:true});window.scrollTo(0,y);}
}
function mgrReceipt(ordinal,runIndex=active) {
  const record=runs[runIndex].manager, event=record.receipts[ordinal-1];
  showModal('Receipt '+number(ordinal),human(event.table)+' · '+(event.system_ip||'Inventory'),false);
  const body=$('detail');
  const live=(runs[runIndex].original_source||runs[runIndex].source)==='manager_https';
  body.append(keyValues([
    ['Source',origins.get(runs[runIndex].original_source||runs[runIndex].source)],
    [live?'GET path':'Input',live?event.path:event.file||'Single DevNet export'],
    ['System IP',event.system_ip],['HTTP status',event.http_status],['Captured',iso(event.captured)],
    ['Elapsed',elapsed(event.elapsed_ms)],['Stored bytes',number(event.stored_bytes)],['Reason',event.error?human(event.error):null]
  ]));
  if (!event.response_sha256) {
    body.append(note('No retained response','Only the collection receipt is available. No source rows were accepted.','notice'));
    return;
  }
  const file='responses/'+ordinal+'.json';
  body.append(element('h3',file),element('code',event.response_sha256,'hash'));
  const verify=element('input');verify.type='file';verify.accept='.json';verify.id='mgrFile';
  const output=element('p','No file chosen.','muted');output.setAttribute('role','status');
  verify.setAttribute('aria-label','Verify saved Manager response');
  body.append(element('p','Choose the matching local JSON to check its bytes. File contents stay local.','muted'),verify,output);
  let sequence=0;
  verify.onchange=async()=>{
    const local=++sequence;
    const f=verify.files[0];
    if (!f||f.size!==event.stored_bytes) {output.textContent='Size differs from the receipt.';return;}
    try {
      const bytes=await f.arrayBuffer(),sum=await crypto.subtle.digest('SHA-256',bytes);
      const actual=[...new Uint8Array(sum)].map(i=>i.toString(16).padStart(2,'0')).join('');
      if (sequence===local) output.textContent=actual===event.response_sha256?'SHA-256 verified':'Digest mismatch';
    } catch { if (sequence===local) output.textContent='Could not check this file.'; }
  };
}
function mgrSourceLine(host,ref,caption) {
  const link=element('div',null,'mgrProof');
  link.append(button(caption,()=>inspect(ref.device,ref.dataset,ref.row)),
    button('Receipt '+ref.receipt+' →',()=>mgrReceipt(ref.receipt)));
  host.append(link,element('code',ref.sha256,'hash'));
}
function mgrRecord(item) {
  const ref=item.evidence;
  showModal(human(ref.dataset),mgrName(item.device)+' · '+item.device,false);
  const detail=$('detail');
  if (item.historical) detail.append(note('History only','This observation is not used to complete any current connection.','notice'));
  if (item.match) {
    const bar=element('div',null,'mgrProof');
    bar.append(mgrTag(item.match));
    if (item.endpoints) bar.append(element('strong','Endpoints · '+human(item.endpoints)));
    detail.append(bar);
  }
  if (item.reasons.length) detail.append(note('Review evidence',item.reasons.map(human).join(' · '),'notice'));
  mgrSourceLine(detail,ref,'Source row '+number(ref.source_row)+' →');
  for (const [key,title] of [['opposite','Reverse observations'],['transports','Local WAN transport'],
      ['ports','Interfaces in VPN 0'],['peer_devices','Peer inventory']]) {
    const group=item[key];
    if (!group) continue;
    detail.append(element('h3',title+' · '+number(group.total)));
    for (const r of group.references) mgrSourceLine(detail,r,mgrName(r.device)+' · '+human(r.dataset)+' · row '+number(r.source_row));
    if (group.total>group.references.length) detail.append(element('p','Only the first references are shown. Review the full table.','muted'));
  }
  detail.append(element('h3','Observed fields'),keyValues(Object.entries(item.native)));
}
function mgrMatrix(data) {
  const present=new Set(data.devices.map(d=>d.device)),set=new Set();
  const cells=new Map(),id=(a,b)=>a+'|'+b;
  for (const r of data.bfd_sessions) {
    const from=r.device,to=r.native['system-ip'];
    if (!present.has(to)) continue;
    set.add(from);set.add(to);
    const key=id(from,to);
    if (!cells.has(key)) cells.set(key,[]);
    cells.get(key).push(r);
  }
  const axes=[...set].sort((a,b)=>mgrName(a).localeCompare(mgrName(b)));
  if (axes.length<2||axes.length>16) return;
  const panel=element('div',null,'mgrMatrix');
  const bar=element('div',null,'mgrProof');
  bar.append(element('strong','BFD by reporting device'),element('span','Row → column · observed directions','muted'));
  if (mgrPeer||mgrSource) bar.append(button('Clear selection',()=>{mgrPeer='';mgrSource='';mgrPick(mgrKey);}));
  const wrap=element('div',null,'mgrScroll');
  const matrix=element('table');matrix.setAttribute('aria-label','Directed BFD observations');matrix.id='mgrMatrix';
  const header=matrix.createTHead().insertRow();
  header.append(element('th','Reported by'));
  axes.forEach(ip=>{const th=element('th',mgrName(ip));th.scope='col';th.title=ip;header.append(th);});
  const rows=matrix.createTBody();
  for (const ip of axes) {
    const line=rows.insertRow(),th=element('th',mgrName(ip));
    th.scope='row';th.title=ip;line.append(th);
    for (const other of axes) {
      const cell=line.insertCell(),group=cells.get(id(ip,other))||[];
      if (!group.length) {cell.textContent='—';cell.title='No captured direction';continue;}
      const count=group.filter(r=>r.reasons.length||r.match!=='reciprocal').length;
      const pick=button(number(group.length)+(count?' · review':''),
        ()=>{mgrSource=ip;mgrPeer=other;mgrPick('bfd_sessions','mgrSource');},'mgrCell'+(count?' inspect':''));
      const text=mgrName(ip)+' to '+mgrName(other)+' · '+number(group.length)+' reports, '+number(count)+' for review';
      pick.setAttribute('aria-label',text);pick.title=text;
      pick.setAttribute('aria-pressed',String(mgrSource===ip&&mgrPeer===other));cell.append(pick);
    }
  }
  wrap.append(matrix);
  panel.append(bar,wrap,element('p','Counts describe BFD observations. A dash means no captured direction. Select a count to filter the table.','muted'));
  mgrPanel.append(panel);
}
function mgrBar(data) {
  mgrPanel.replaceChildren();
  const tabs=element('div',null,'mgrTabs');
  if (data.limited&&!['coverage','review','receipts'].includes(mgrKey)) mgrKey='coverage';
  for (const [key,labelText,hint] of managerTabs) {
    if (data.limited&&!['coverage','review','receipts'].includes(key)) continue;
    const tab=button(labelText+' · '+number(data[key].length),()=>{mgrPeer='';mgrPick(key,'mgrTab-'+key);},'mgrTab');
    tab.id='mgrTab-'+key;tab.setAttribute('aria-pressed',String(mgrKey===key));tabs.append(tab);
    if (mgrKey===key) {$('tableTitle').textContent=labelText;$('hint').textContent=hint;}
  }
  mgrPanel.append(tabs);
  if (data.limited) mgrPanel.append(note('Large capture',number(data.total_rows)+
    ' source rows. Use Technology tables for original records or Manager evidence in the CLI for the complete relationship review.','notice'));
  if (mgrKey==='bfd_sessions') mgrMatrix(data);
  const raw=data[mgrKey];
  if (mgrKey==='receipts') return raw;
  const fieldOptions=devices.map(d=>[d.name,mgrName(d.name)+' · '+d.name]);
  if (!byName.has(mgrSource)) mgrSource='';
  const source=picker([['','All reporting devices'],...fieldOptions],mgrSource,'mgrSource');
  source.setAttribute('aria-label','Reporting device');
  source.onchange=()=>{mgrSource=source.value;mgrPeer='';mgrPick(mgrKey,'mgrSource');};
  $('extra').append(source);
  if (mgrKey==='bfd_sessions'&&mgrPeer) $('extra').append(
    button('To '+mgrName(mgrPeer)+' ×',()=>{mgrPeer='';mgrPick(mgrKey,'mgrSource');}));
  return raw.filter(r=>(!mgrSource||mgrSource===r.device)&&(!mgrPeer||mgrPeer===r.native?.['system-ip']));
}
function mgrRows(data) {
  const rows=mgrBar(data);
  const device=col('Device','device',r=>stack(button(mgrName(r.device),()=>mgrRecord(r)),r.device));
  const peer=mgrNative('Peer','system-ip',r=>stack(mgrName(r.native['system-ip']),r.native['system-ip']));
  const inspectItem=action('Evidence',r=>button('Inspect →',()=>mgrRecord(r)));
  const receipt=col('Receipt',r=>r.evidence.receipt,r=>button('No. '+r.evidence.receipt,()=>mgrReceipt(r.evidence.receipt)));
  const sha=col('SHA-256',r=>r.evidence.sha256,r=>mono(r.evidence.sha256.slice(0,12)+'…'));
  const more=[inspectItem,receipt,sha];
  const selectRows={search:r=>[r.device,mgrName(r.device),r.native,r.match,r.endpoints,r.evidence,r.reasons]};
  const state=mgrNative('State','state',r=>tag(r.native.state,r.native.state==='up'?'good':'quiet'));
  const causal=col('Review','reasons',r=>r.reasons.length?r.reasons.map(human).join(' · '):'—');
  if (mgrKey==='bfd_sessions') return rowSet([
    device,peer,mgrNative('Local color','local-color'),mgrNative('Peer color','color'),state,
    col('Directions','match',r=>mgrTag(r.match)),col('Endpoints','endpoints',r=>human(r.endpoints)),inspectItem,
    mgrNative('Protocol','proto'),mgrNative('Source IP','src-ip'),mgrNative('Destination IP','dst-ip'),
    mgrNative('Source port','src-port'),mgrNative('Destination port','dst-port'),causal,receipt,sha
  ],rows,{...selectRows,filters:makeFilters(rows.map(r=>r.match),'All directions'),filter:r=>r.match});
  if (mgrKey==='interfaces') return rowSet([
    device,mgrNative('VPN','vpn-id'),mgrNative('Interface','ifname'),mgrNative('IPv4 address','ip-address'),
    mgrNative('IPv6 address','ipv6-address'),mgrNative('Family','af-type'),mgrNative('Admin','if-admin-status'),
    mgrNative('Operational','if-oper-status'),mgrNative('Speed','speed-mbps'),...more
  ],rows,{...selectRows,filters:makeFilters(rows.map(r=>r.native['vpn-id']),'All VPNs'),filter:r=>r.native['vpn-id']});
  if (mgrKey==='wan_interfaces') return rowSet([
    device,mgrNative('Interface','interface'),mgrNative('Color','color'),mgrNative('Carrier','carrier'),
    mgrNative('Admin','admin-state'),mgrNative('Operational','operation-state'),
    col('VPN 0 records','match',r=>human(r.match)),mgrNative('Private IP','private-ip'),
    mgrNative('Public IP','public-ip'),...more
  ],rows,selectRows);
  if (mgrKey==='control_connections'||mgrKey==='control_connections_history') {
    const history=mgrKey==='control_connections_history';
    const extra=history?[mgrNative('Downtime','downtime'),mgrNative('Local description','local_enum-desc'),
      mgrNative('Remote description','remote_enum-desc')]:[causal];
    return rowSet([device,peer,mgrNative('Type','peer-type'),mgrNative('Site','site-id'),
      history?mgrNative('Historical state','state'):state,mgrNative('Local color','local-color'),
      mgrNative('Remote color','remote-color'),mgrNative('Protocol','protocol'),...extra,...more],rows,selectRows);
  }
  if (mgrKey==='receipts') return rowSet([
    col('Receipt','ordinal',r=>button('No. '+r.ordinal,()=>mgrReceipt(r.ordinal))),
    col('Input','table',r=>human(r.table)),col('System IP','system_ip'),
    col('Source',r=>r.file||r.path||'DevNet export',r=>mono(r.file||r.path||'DevNet export')),
    col('HTTP','http_status'),col('Bytes','stored_bytes'),col('Error','error',r=>r.error?human(r.error):'—'),
    col('Captured','captured',r=>iso(r.captured)),col('Time','elapsed_ms',r=>elapsed(r.elapsed_ms)),hashCol
  ],rows);
  const issueKey=mgrKey==='review';
  return rowSet([
    col('Device','device',r=>r.device?stack(deviceLink(r.device,r.dataset,r.row),mgrName(r.device)):'Collection'),
    col('Table','dataset',r=>r.dataset?human(r.dataset):'—'),
    ...(issueKey?[col('Source row','row'),col('Review','reason',r=>tag(human(r.reason),'warn'))]:
      [stageCol,col('Rows','count'),col('Reason','error',r=>r.error?human(r.error):'—')]),
    col('Receipt','receipt',r=>r.receipt?button('No. '+r.receipt,()=>mgrReceipt(r.receipt)):'—'),hashCol
  ],rows,{filters:makeFilters(rows.map(r=>r.dataset),'All inputs'),filter:r=>r.dataset});
}
navigation=function() {
  const old=pages.indexOf(managerPage);
  if (old!==-1) pages.splice(old,1);
  mgrNames=new Map();mgrSource='';mgrPeer='';mgrKey='bfd_sessions';
  if (run.manager) {
    const data=run.manager.view;
    for (const d of data.devices) mgrNames.set(d.device,d.native['host-name']);
    pages.splice(pages.findIndex(p=>p.key==='interfaces'),0,managerPage);
    if (!data.bfd_sessions.length) mgrKey=data.interfaces.length?'interfaces':'coverage';
  }
  beforeManagerNavigation();
  if (run.manager) for (const item of $('views').querySelectorAll('button[data-view]')) {
    if (mgrHidden.has(item.dataset.view)) item.hidden=true;
  }
};
standardView=function(key) {
  if (!run.manager) return beforeManagerView(key);
  const data=run.manager.view;
  if (key==='manager') return mgrRows(data);
  if (key==='inventory') {
    const byIp=new Map(data.devices.map(r=>[r.device,r]));
    const records=devices.map(d=>({device:d.name,record:byIp.get(d.name),status:d.status}));
    const prop=k=>row=>row.record?.native[k];
    $('tableTitle').textContent='Manager inventory';
    $('hint').textContent='These system IPs are controller identities. No direct login was attempted. Open Manager tables for session observations.';
    return rowSet([col('Host',prop('host-name'),r=>r.record?
      button(mgrName(r.device),()=>mgrRecord(r.record)):'Not observed'),col('System IP','device',r=>mono(r.device)),
      col('Site',prop('site-id')),col('Role',prop('device-type')),col('Model',prop('device-model')),
      col('Reachability',prop('reachability')),stageCol,
      action('Evidence',r=>button('Inspect →',()=>inspect(r.device,'devices'))),col('UUID',prop('uuid'))
    ],records,{filters:makeFilters(records.map(r=>r.status),'All outcomes'),filter:r=>r.status,
      empty:'No confirmed inventory records',detail:'Inspect the Manager receipt to see the original collection outcome.'});
  }
  const base=beforeManagerView(key);
  if (['addresses','interfaces'].includes(key)&&base?.columns&&!base.columns.some(c=>c.name==='VPN'))
    base.columns.splice(2,0,col('VPN','vpn'));
  return base;
};
metrics=function() {
  if (!run.manager||!['manager','inventory'].includes(view.key)) return beforeManagerMetrics();
  const m=run.manager,a=m.view;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Inventory',number(a.devices.length)+' / '+number(m.source_devices),number(m.unselected)+' outside selection','devices','blue','inventory');
  metric('BFD pairs',number(a.reciprocal_pairs),a.limited?'Large capture':number(a.mirrored_pairs)+' mirrored endpoints','managerMesh','teal');
  metric('Source receipts',number(m.receipts.length),number(m.stored_bytes)+' bytes','details','violet');
  metric('Review items',number(a.review.length),number(m.gaps)+' coverage gaps','gaps','amber');
};
countFor=function(key){return key==='manager'?run.manager?.view.review.length:beforeManagerCount(key);};
select=function(key) {
  if (key==='manager'&&!run.manager||run.manager&&mgrHidden.has(key)) key='inventory';
  mgrPanel.hidden=key!=='manager';
  if (mgrPanel.hidden) mgrPanel.replaceChildren();
  beforeManagerSelect(key);
  if (!run.manager) return;
  const m=run.manager;
  if (view.key==='inventory') $('extra').append(button('Manager tables →',()=>mgrPick(mgrKey)));
  if (m.incomplete||m.view.review.length||m.view.limited) {
    $('summary').replaceChildren(tag(m.halt?'Collection stopped':m.incomplete?'Partial coverage':'Review observations','warn'));
  } else $('summary').replaceChildren(tag('Selected data parsed','quiet'));
};
snapshotInfo=function() {
  if (!run.manager) return beforeManagerInfo();
  const m=run.manager;
  showModal('Manager snapshot',origins.get(run.original_source||run.source),false);
  $('detail').append(keyValues([['Snapshot',run.id],['Manager',m.selection?.manager],['Port',m.selection?.port],
    ['Selected systems',m.selection?.system_ips],['Source inventory',m.source_devices],['Unselected',m.unselected],
    ['Individual tables',m.tables],['Receipts',m.receipts.length],['Stored bytes',m.stored_bytes],
    ['Withheld requests',m.withheld.length],['Coverage gaps',m.gaps],['Halt',m.halt],['Recovered from',run.recovered_from]]),
    element('h3','Last receipt SHA-256'),element('code',m.receipt_sha256,'hash'),
    note('Manager observations','No direct device sessions. History is kept separate from current observations.','info'));
};
changeRun(active);
if (location.hash==='#manager'&&run.manager) select('manager');
