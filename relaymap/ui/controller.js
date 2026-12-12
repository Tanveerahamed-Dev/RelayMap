// API-mediated evidence carries a request ordinal, never an implied SSH login.
platformNames.set('meraki_dashboard','Meraki Dashboard');
origins.set('meraki_files','Dashboard file import');
origins.set('meraki_https','Dashboard HTTPS');
for (const [key,value] of [
  ['assigned','Assigned device'],['port_config','Port configuration'],['port_status','Port status'],
  ['meraki','Meraki Dashboard'],['no_neighbor_records','No neighbor records'],
  ['controller_observation','From controller'],['controller','Controller'],
  ['source_port_conflict','Conflicting source port'],['port_id_missing','Missing port record'],
  ['neighbor_and_down_port','Neighbor on down port'],['controller_port','Controller port']
]) terms.set(key,value);

const originalPages=pages.slice();
const apiPages=[
  ['availability','Availability','devices','Controller availability','Search serial, product, status or network',
   'Availability and inventory are separate observations. Cisco documents a five-minute refresh interval.'],
  ['apiPorts','Switch ports','ports','Switch configuration and status','Search switch, port ID, VLAN or state',
   'Rows match only by full port ID and scoped serial. Enabled and connected have different meanings.'],
  ['uplinks','Uplinks','globe','Reported uplink addresses','Search device, interface or IP',
   'A public IP can be shared. It never identifies the device or authorizes a connection.'],
  ['stacks','Switch stacks','layers','Network switch stacks','Search stack ID, name or member',
   'Members remain separate observations. No synthetic stack serial or port prefixes have been created.'],
  ['requests','API requests','table','Request evidence','Search operation, serial, response or network',
   'Hashes bind the selected fields. Original bodies, pagination tokens and authentication headers are excluded.'],
  ['issues','Controller review','gaps','Controller inconsistencies','Search issue or serial',
   'Conflicting, missing or ambiguous observations are never treated as a verified absence.']
].map(([key,name,symbol,title,placeholder,description])=>{
  descriptions[key]=description;
  return {key,name,symbol,title,heading:title,placeholder,section:'Dashboard'};
});
const standardTable=standardView;
const defaultSelect=select;
const defaultInspect=inspect;
const defaultRun=changeRun;
const defaultCount=countFor;
const defaultMetrics=metrics;
const baseHeading=descriptions.inventory;
const baseHint=descriptions.neighbors;
const advisory=element('div',null,'info');
advisory.id='controllerNotice';
$('metrics').before(advisory);

function nativeRow(d,key) {
  return d.results.find(r=>r.dataset===key && r.status==='ok')?.rows[0] || {};
}
function compareReceipt(req) {
  const proof=element('details');
  proof.id='rawProof';
  const summary=element('summary','Check a local JSON file','link');
  const picker=element('input');
  picker.type='file';
  picker.accept='.json';
  picker.setAttribute('aria-label','Choose controller response');
  const outcome=element('p',null,'muted');
  outcome.setAttribute('role','status');
  const box=element('pre',null,'rawDisplay');
  box.hidden=true;
  let generation=0;
  function clear() {
    generation++;
    box.hidden=true;
    box.textContent='';
    outcome.textContent='';
  }
  proof.ontoggle=()=>{ if (!proof.open) { picker.value=''; clear(); } };
  picker.onchange=async()=>{
    clear();
    const turn=generation;
    const file=picker.files[0];
    if (!file) return;
    if (file.size>16*1024*1024) {
      outcome.textContent='File exceeds the supported projection size.';
      return;
    }
    if (!globalThis.crypto?.subtle) {
      outcome.textContent='This browser cannot calculate a local SHA-256 digest.';
      return;
    }
    try {
      const data=await file.arrayBuffer();
      const digest=await crypto.subtle.digest('SHA-256',data);
      const hash=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
      if (turn!==generation || !proof.isConnected || !dialog.open) return;
      const projection=hash===req.response_sha256;
      const original=hash===req.received_sha256;
      if (!(projection||original)) {
        outcome.textContent='SHA-256 mismatch. No matching input or projection.';
        return;
      }
      outcome.textContent='SHA-256 verified · '+(projection&&original?'Input and projection':
        original?'Original input · no preview':'Stored projection')+' · '+number(file.size)+' bytes';
      if (!projection) return;
      // A received body may contain sensitive, unselected fields. Preview selected JSON only.
      box.textContent=new TextDecoder().decode(data.slice(0,65536))
        .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g,'�');
      if (data.byteLength>65536) outcome.textContent+=' · first 64 KiB displayed';
      box.hidden=false;
    } catch { outcome.textContent='Could not verify this file.'; }
  };
  proof.append(summary,element('p','Choose the saved projection or the original response. Only selected fields can be previewed.','muted'),
    picker,outcome,box);
  return proof;
}
function requestDetail(ordinal, index=active) {
  const data=runs[index];
  const req=data.controller.requests[ordinal-1];
  if (!req) return;
  showModal('Request '+ordinal,req.operation,false);
  const panel=$('detail');
  panel.append(element('code','GET '+req.path,'command'),keyValues([
    ['Network',req.networkId],['Device serial',req.serial],['Page',req.page],
    ['Time',iso(req.captured)],['Duration',elapsed(req.elapsed_ms)],
    ['HTTP status',req.http_status||((data.original_source||data.source)==='meraki_files'?'Offline input':'No HTTP status')],
    ['Failure',req.error?human(req.error):'—'],
    ['Retry after (seconds)',req.retry_after],['Request SHA-256',req.request_sha256],
    ['Received SHA-256',req.received_sha256],['Projection SHA-256',req.response_sha256],
    ['Next page request',req.next_sha256],['Collection plan SHA-256',req.plan_sha256]
  ]));
  if (req.response_sha256) panel.append(note('Stored projection',
      'responses/'+ordinal+'.json contains selected fields. The received-body hash cannot be independently checked without the original input.','info'),compareReceipt(req));
}
function requestLink(ordinal,text) {
  return ordinal?button(text || 'Request '+ordinal+' →',()=>requestDetail(ordinal)):'—';
}
function requestValues(r) {
  return [r.operation,r.networkId,r.serial,r.error,r.path,r.ordinal,r.http_status,r.response_sha256];
}
function controllerView(key) {
  const c=run.controller;
  switch (key) {
  case 'availability': {
    const values=devices.map(d=>{
      const a=nativeRow(d,'assigned'),v=nativeRow(d,'availability');
      const report=d.results.find(r=>r.dataset==='availability');
      return {device:d.name,network:d.networkId,product:a.productType,reportedName:a.name,
              state:v.status,request:report?.request,error:report?.error||(!report?'not_requested':null)};
    });
    return rowSet([
      deviceCol,col('Reported name','reportedName'),col('Network','network'),col('Product','product'),
      col('Availability','state',r=>!r.state?tag('Unknown','warn'):tag(human(r.state),
        r.state==='online'?'good':r.state==='offline'?'bad':'warn')),
      col('Reason','error',r=>human(r.error)), action('Evidence',r=>requestLink(r.request))
    ],values,{filters:makeFilters(values.map(v=>v.state||'unknown'),'All states'),filter:r=>r.state||'unknown'});
  }
  case 'apiPorts': return rowSet([
    deviceCol,col('Port ID','portId',r=>mono(r.portId)),col('Name','name'),
    col('Admin enabled','configured_enabled'),col('Status enabled','reported_enabled'),
    col('Status','status',r=>tag(r.status||'Unknown',r.status==='Connected'?'good':'warn')),
    col('Type','type'),col('VLAN','vlan'),col('Allowed VLANs','allowedVlans'),col('Speed','speed'),col('Duplex','duplex'),
    action('Evidence',r=>noteButtons([r.config&&proof(r.config,'Config'),r.telemetry&&proof(r.telemetry,'Status')].filter(Boolean)))
  ],c.ports,{filters:makeFilters(c.ports.map(r=>r.status||'unknown'),'All states'),filter:r=>r.status||'unknown'});
  case 'uplinks': {
    const records=[];
    for (const d of devices) for (const uplink of nativeRow(d,'uplinks').uplinks||[]) {
      for (const a of uplink.addresses||[]) {
        records.push({device:d.name,dataset:'uplinks',row:1,interface:uplink.interface,network:d.networkId,
          protocol:a.protocol,mode:a.assignmentMode,address:a.address,gateway:a.gateway,public:a.public?.address,vlan:a.vlan?.id});
      }
    }
    return rowSet([deviceCol,col('Network','network'),col('Interface','interface'),col('Protocol','protocol'),
      col('Assignment','mode'),col('Address','address'),col('Gateway','gateway'),
      col('Public address','public'),col('VLAN','vlan'),inspectCol],records);
  }
  case 'stacks': return rowSet([
    col('Network','networkId'),col('Stack ID',r=>r.data.id),col('Name',r=>r.data.name),
    col('Member serials',r=>r.data.serials,r=>noteButtons((r.data.serials||[]).map(sn=>deviceLink(sn)))),
    col('Virtual MAC',r=>r.data.virtualMac),col('Monitor only',r=>r.data.isMonitorOnly),
    action('Evidence',r=>requestLink(r.request))
  ],c.stacks);
  case 'requests': return rowSet([
    col('Request','ordinal',r=>requestLink(r.ordinal,'#'+r.ordinal)),col('Network','networkId'),
    col('Operation','operation',r=>stack(r.operation,r.serial)),col('Page','page'),
    col('HTTP','http_status'),col('Elapsed','elapsed_ms',r=>elapsed(r.elapsed_ms)),
    col('Outcome',r=>r.error||'ok',r=>r.error?tag(human(r.error),'bad'):badge('ok')),
    col('Projection SHA-256','response_sha256',r=>mono(r.response_sha256?.slice(0,12)))
  ],c.requests,{filters:makeFilters(c.requests.map(r=>r.operation),'All operations'),
                 filter:r=>r.operation,search:requestValues});
  case 'issues': return rowSet([
    col('Review','code',r=>human(r.code)),col('Network','networkId'),
    col('Serial','serial',r=>deviceLink(r.serial)),col('Port','portId'),col('Operation','operation'),
    action('Evidence',r=>r.request?requestLink(r.request):r.serial?deviceLink(r.serial):'—')
  ],c.issues,{filters:makeFilters(c.issues.map(r=>r.code),'All items'),filter:r=>r.code,
              empty:'No additional controller issues here',detail:'Also check rejected sets and missing records in Collection gaps.'});
  default:return null;
  }
}

standardView=function(key){
  if (run.controller) {
    const own=controllerView(key);
    if (own) return own;
    if (key==='inventory') {
      const items=deviceRows().map(d=>({...d,reportedName:nativeRow(d,'assigned').name,
        product:nativeRow(d,'assigned').productType,
        neighborCount:nativeRow(d,'neighbors').ports?links.filter(l=>l.source===d.name).length:null}));
      return rowSet([
        col('Serial','name',d=>stack(deviceLink(d.name),d.reportedName)),
        col('LAN IP','host',d=>mono(d.host)),col('Product','product',d=>stack(d.product,label(d.model))),
        stageCol,col('Parsed',r=>r.ok+'/'+r.total,r=>meter(r.ok,r.total)),
        col('Network','networkId'),col('Neighbors','neighborCount'),action('Evidence',d=>button('Inspect →',()=>inspect(d.name)))
      ],items,{filters:makeFilters(['complete','partial','failed'],'All statuses'),filter:r=>r.status,
         search:r=>[r.name,r.host,r.networkId,r.reportedName,r.product,r.model,r.software,r.status]});
    }
    if (key==='neighbors') {
      return rowSet([
        col('Source','source',r=>deviceLink(r.source,'neighbors',1)),col('Port map key','local_port'),
        col('Reported source','reported_source'),col('Protocol','protocol'),col('Neighbor','neighbor'),
        col('Management IP','address'),col('Remote port','remote_port'),
        col('Match','match',r=>r.target?deviceLink(r.target):tag(human(r.match),'warn')),
        action('Evidence',r=>button('Inspect →',()=>inspect(r.source,'neighbors',1)))
      ],links,{filters:makeFilters(['LLDP','CDP'],'All protocols'),filter:r=>r.protocol});
    }
  }
  return standardTable(key);
};
countFor=function(key){
  if (run.controller) {
    if (key==='requests') return run.controller.requests.length;
    if (key==='issues') return run.controller.issues.length;
    if (key==='apiPorts') return run.controller.ports.length;
  }
  return defaultCount(key);
};
metrics=function(){
  if (!run.controller || !['inventory','requests','issues','availability'].includes(view.key)) return defaultMetrics();
  const data=run.controller;
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  const fail=data.requests.filter(q=>q.error).length;
  metric('Assigned devices',number(devices.length),number(run.scope.networkIds.length)+' scoped networks','devices','teal','inventory');
  metric('Accepted requests',number(data.requests.length-fail)+' / '+number(data.requests.length),number(fail)+' failed','table','blue','requests');
  metric('Switch port IDs',number(data.ports.length),'Scoped by device','ports','violet','apiPorts');
  metric('Controller issues',number(data.issues.length),number(run.assurance.gaps.length)+' device gaps','gaps','amber','issues');
};
select=function(key){
  if (run.controller && !pages.some(p=>p.key===key)) key='inventory';
  defaultSelect(key);
  if (run.controller && run.controller.incomplete) {
    $('summary').replaceChildren(tag(run.controller.halt?'Controller stopped':'Partial coverage','warn'));
  }
};
inspect=function(name,key,position,idx=active){
  const data=runs[idx];
  if (data.controller && (key==='cdp'||key==='lldp')) key='neighbors';
  defaultInspect(name,key,position,idx);
  if (!data.controller) return;
  const device=data.devices.find(d=>d.name===name);
  if (!device) return;
  const panel=$('detail');
  $('datasets').querySelector('[data-key="@session"]').textContent='Identity';
  const display=()=>{
    if (!dialog.open || panel.querySelector('#controllerProof') || $('modalTitle').textContent!==name) return;
    const selectedKey=$('datasets').querySelector('[aria-pressed=true]')?.dataset.key;
    const observation=device.results.find(r=>r.dataset===selectedKey);
    const evidence=element('section');
    evidence.id='controllerProof';
    if (observation) {
      if (observation.request) evidence.append(button('Controller request #'+observation.request+' →',
        ()=>requestDetail(observation.request,idx)));
      if (observation.source_rows?.length) evidence.append(element('p',
        'Selected response row(s) · '+observation.source_rows.slice(0,20).join(', ')+
        (observation.source_rows.length>20?'…':''),'muted'));
      panel.append(evidence);
    } else if (selectedKey==='@session') {
      const assigned=nativeRow(device,'assigned');
      evidence.append(note('Dashboard observation','No direct device session. The displayed IP is reported by the controller.','info'),
        keyValues([['Organization',device.organizationId],['Network',device.networkId],
          ['Serial',device.name],['Reported name',assigned.name],['LAN IP',device.host],
          ['MAC address',assigned.mac],['Model',assigned.model],['Firmware',assigned.firmware],
          ['Product',assigned.productType],['Source',origins.get(data.original_source||data.source)]]),
        button('View assignment →',()=>$('datasets').querySelector('[data-key="assigned"]').click()));
      panel.replaceChildren(evidence);
    }
  };
  display();
  const firstTab=$('datasets').firstElementChild;
  const observer=new MutationObserver(()=>{
    if (!firstTab?.isConnected || !dialog.open) observer.disconnect();
    else display();
  });
  observer.observe(panel,{childList:true});
  dialog.addEventListener('close',()=>observer.disconnect(),{once:true});
};
$('details').removeEventListener('click',snapshotInfo);
$('details').addEventListener('click',()=>{
  if (!run.controller) return snapshotInfo();
  const c=run.controller;
  showModal('Snapshot details',origins.get(run.source),false);
  $('detail').append(keyValues([
    ['Snapshot ID',run.id],['Start',iso(run.started)],['Finish',iso(run.finished)],
    ['Input',origins.get(run.original_source||run.source)],['Organization',run.scope.organizationId],
    ['Networks',run.scope.networkIds],['Selected operations',run.scope.operations],
    ['Controller requests',c.requests.length],['Assigned serials shown',devices.length],
    ['Direct device sessions',0],['Omitted due to size limit',c.omitted],
    ['Review items',c.issues.length],['Stopped',c.halt?human(c.halt):'—'],
    ['Incomplete evidence',c.incomplete?'Yes':'No'],['Recovered from',run.recovered_from]
  ]));
});
changeRun=function(index){
  const data=runs[index];
  pages.splice(0,pages.length,...originalPages);
  advisory.hidden=!data.controller;
  descriptions.inventory=baseHeading;
  descriptions.neighbors=baseHint;
  if (data.controller) {
    descriptions.inventory='The serial is the device key within this organization. LAN and public IPs can be shared.';
    descriptions.neighbors='Port map keys and reported source ports are separate. Reports may reflect earlier network state.';
    pages.splice(originalPages.findIndex(p=>p.key==='topology'),0,...apiPages);
    const blocked=new Set(['connections','path','endpoint','peers']);
    for (let i=pages.length-1;i>=0;i--) if (blocked.has(pages[i].key)) pages.splice(i,1);
    const c=data.controller;
    advisory.replaceChildren(element('strong','Dashboard · '+data.scope.organizationId+' · '+data.scope.networkIds.join(', ')),
      element('p','Controller data only. Availability can lag by five minutes and neighbor reports can be historical. '+
        'No device SSH sessions were opened.'+(c.halt?' Stopped · '+human(c.halt):'')));
  }
  defaultRun(index);
};
changeRun(active);
