// Source is a verification-time projection. No network or implicit file reads.
const refData=payload.reference;
const refLocal=new Map(refData.local.map(r=>[r.device,r]));
const refPage={section:'Collection',key:'reference',name:'IP Fabric comparison',symbol:'difference',
  title:'IP Fabric comparison',heading:'Device matches',placeholder:'Search names, addresses or serials'};
art.difference='M3 4h7v7H3z M14 13h7v7h-7z M14 7h6l-2-2m2 2-2 2 M10 17H4l2-2m-2 2 2 2';
const refOriginalNav=navigation,refOriginalCount=countFor,refOriginalSelect=select,
  refOriginalMetrics=metrics,refOriginalView=standardView;
const refPanel=element('section',null,'refPanel');
refPanel.id='refPanel';refPanel.setAttribute('aria-label','Reference evidence');
$('metrics').after(refPanel);
const refTests=[['hostname','Name','reported_names'],['model','Model','models'],['version','Version','software']];
const refFields=refData.devices.filter(r=>r.device).flatMap(d=>refTests.map(([key,title,prop])=>({
  record:d,device:d.device,field:title,status:d.fields[key],reference:d.reference[key],observed:refLocal.get(d.device)[prop]
})));
const refTabs=[
  ['devices','Matches',refData.devices,'A unique login address and hardware serial must identify the same device. Open a row to check both.'],
  ['fields','Fields',refFields,'Name, model and software version on paired devices. Missing values remain unknown.'],
  ['local','Local inventory',refData.local,'Retained, excluded and controller records cannot establish a current device match.'],
  ['files','Device files',refData.files,'Only consistent device files with a confirmed login and two populated ARP tables qualify.'],
  ['arp','ARP entries',refData.arp,'Literal address, MAC and interface observations. Capture time and routing scope may differ.']
];
let refTab='devices';
const refLabels=new Map([
  ['paired','Paired'],['reference_only','IP Fabric only'],['local_only','RelayMap only'],['controller','Controller record'],
  ['candidate','Unconfirmed'],['retained','Retained'],['continued','Prior transaction'],['unobserved','No parsed evidence'],
  ['recovered','From recovery'],['compatible','Compatible profile'],['conflict','Conflict'],['agree','Agree'],
  ['interface_different','Interface differs'],['mac_different','MAC differs'],['scope_unknown','Scope unknown'],
  ['only_address','Address only'],['only_serial','Serial only'],['unique_address_and_serial','Address and serial agree'],
  ['multiple_local_candidates','Multiple local candidates'],['no_candidate','No local candidate'],
  ['keys_point_to_different_devices','Address and serial identify different devices'],
  ['outside_current_observations','Outside this collection'],['duplicate_reference_key','Repeated key in the export']
]);
const refText=value=>refLabels.get(value)||human(value);
function refBadge(value) {
  return tag(refText(value),['paired','agree','compared','compatible'].includes(value)?'good':
    ['conflict','serial_conflict','mac_different','different'].includes(value)?'bad':
    ['reference_only','local_only','controller','excluded'].includes(value)?'quiet':'warn');
}
function refFilter(rows,read,empty) {
  return {filters:[['','All outcomes'],...[...new Set(rows.map(read))].sort().map(k=>[k,refText(k)])],
    filter:read,empty,detail:'Check the selected files and observation coverage. A missing row cannot establish removal.'};
}
function refGo(key) {
  const y=window.scrollY;refTab=key;select('reference');
  $('ref-'+key).focus({preventScroll:true});window.scrollTo(0,y);
}
function refFileCheck(data,title) {
  const pane=$('detail');
  pane.append(element('h3',title+' · '+number(data.bytes)+' bytes'),element('code',data.sha256,'hash'));
  const control=element('input'),status=element('p','Choose a local copy to verify the original bytes.','muted');
  status.setAttribute('role','status');control.type='file';control.id='referenceFile';
  control.setAttribute('aria-label','Check original file');pane.append(control,status);
  let ticket=0;
  control.addEventListener('change',async()=>{
    const sequence=++ticket,f=control.files[0];
    if (!f) {status.textContent='No file selected.';return;}
    if (f.size!==data.bytes) {status.textContent='File size differs.';return;}
    status.textContent='Checking…';
    try {
      const bytes=await f.arrayBuffer(),sha=await crypto.subtle.digest('SHA-256',bytes);
      const actual=[...new Uint8Array(sha)].map(i=>i.toString(16).padStart(2,'0')).join('');
      if (ticket===sequence) status.textContent=actual===data.sha256?'SHA-256 verified':'Digest mismatch';
    } catch {if (ticket===sequence) status.textContent='Local hash check unavailable. Use the verification command.';}
  });
}
function refSources() {
  const source=refData.inventory;
  showModal('Comparison sources','Only the supplied files and one verified local snapshot are compared.',false);
  const pane=$('detail');
  pane.append(keyValues([['Inventory format',source.format.toUpperCase()],['Export rows',refData.devices.length],
    ['Ignored cells',source.unprojected],['Device files',refData.files.length],['Local snapshot',run.id],
    ['Local collection',origins.get(run.source)],['Finished',iso(run.finished)]]),
    element('h3','Snapshot SHA-256'),element('code',refData.snapshot.sha256,'hash'));
  refFileCheck(source,'Inventory SHA-256');
  pane.append(note('Scope of this check','Equal recorded values do not establish product parity, the same capture time or complete network coverage. An import cannot confirm a successful live login.','info'));
}
function refDeviceSource(f) {
  showModal('Device file '+number(f.file),f.ip+' · '+refText(f.status),false);
  const pane=$('detail'),v=f.versionDetail;
  pane.append(keyValues([['Hardware serial',f.snHw],['Login recorded',f.isLoggedIn?'Yes':'No'],
    ['Inventory row',f.inventory_row],['Paired device',f.device],['Timestamp as supplied',f.timestamp],
    ['Vendor',v.vendor],['Family',v.family],['Platform',v.platform],['Model',v.model],['Version',v.version],
    ['Reference ARP rows',f.arp_present?f.source_rows:'Missing'],['Local ARP rows',f.local_rows]]));
  if (f.inventory_row) pane.append(button('View inventory row →',()=>refDecision(refData.devices[f.inventory_row-1])));
  refFileCheck(f,'Device file SHA-256');
}
function refProof(item) {
  const pane=$('detail');
  pane.append(element('h3',item.device),keyValues([
    ['Condition',refText(item.condition)],['Collection outcome',human(item.outcome)],
    ['Login address',item.login_ip],['Hardware serials',item.serials],
    ['Profile',platformNames.get(item.platform)||item.platform],['Observed names',item.reported_names],
    ['Models',item.models],['Software',item.software],['Evidence time',iso(item.source_finished)]
  ]));
  if (item.condition==='excluded') {
    pane.append(button('See exclusion →',()=>scopeDevice(run.collection_scope.entries.find(r=>r.device===item.device))));
  } else if (item.evidence.length) {
    localTable(pane,'Identity sources',[col('Table','dataset',r=>human(r.dataset)),col('Row','row'),
      hashCol,action('Evidence',r=>proof(r,'Inspect row'))],item.evidence);
  } else if (!run.controller&&!run.manager) {
    pane.append(button('Review collection →',()=>inspect(item.device,'@session')));
  }
}
function refLocalDevice(item) {
  showModal('Local inventory',refText(item.relation),false);refProof(item);
}
function refDecision(item) {
  const r=item.reference,pane=$('detail');
  showModal((r.hostname||'Unnamed device')+' · Row '+number(r.row),refText(item.reason),false);
  const intro=element('div',null,'refIntro');
  intro.append(refBadge(item.status),button('Inventory source →',refSources));
  pane.append(intro,keyValues([['Login addresses',item.addresses],['Hardware serial',r.snHw],
    ['Site',r.siteName],['Vendor',r.vendor],['Software family',r.family],['Hardware platform',r.platform],
    ['Device type',r.devType],['By address',item.by_address],['By serial',item.by_serial]]));
  if (item.device) {
    const selected=refFields.filter(f=>f.record===item);
    localTable(pane,'Recorded values',[col('Field','field'),col('IP Fabric','reference'),col('RelayMap','observed'),
      col('Finding','status',f=>refBadge(f.status))],selected);
    pane.append(note(refText(item.profile_review),'Profile context uses published family labels. It cannot independently verify the device software.','info'));
  } else {
    pane.append(keyValues([['Reference model',r.model],['Reference version',r.version]]));
    pane.append(note('Field comparison withheld','A name, an address or one hardware serial alone cannot establish a pairing.','notice'));
  }
  const candidates=[...new Set([...item.by_address,...item.by_serial])];
  if (item.address_candidates>16||item.serial_candidates>16)
    pane.append(note('Many candidates','Only the first 16 names for each key are listed here. Search Local inventory for the full set.','notice'));
  candidates.forEach(name=>refProof(refLocal.get(name)));
}
function refArpDetail(item) {
  const a=item.reference,b=item.local;
  showModal((item.ip||'Missing address')+' · '+item.device,refText(item.status),false);
  const pane=$('detail');
  pane.append(keyValues([['File number',item.file],['Reference row',a?.row],['Reference MAC',a?.mac],
    ['Reference interface',a?.intL3Name],['Observed row',b?.row],['Observed MAC',b?.mac],
    ['Observed interface',b?.interface],['Local VRF',b?.vrf],['Local VPN',b?.vpn]]));
  const links=element('div',null,'refIntro');
  links.append(button('Device file →',()=>refDeviceSource(refData.files[item.file-1])));
  if (b) links.append(proof(b,'Inspect local row'));
  pane.append(links,note('Recorded evidence','No common VRF or capture instant is assumed. A repeated address does not select a single row.','info'));
}

function refView() {
  refPanel.replaceChildren();
  const tabs=element('div',null,'refTabs');
  for (const [id,name,rows,hint] of refTabs) {
    const option=button(name,()=>refGo(id),'refTab');
    option.append(element('small',number(rows.length)));
    option.id='ref-'+id;option.setAttribute('aria-pressed',String(id===refTab));tabs.append(option);
    if (refTab===id) {$('tableTitle').textContent=name;$('hint').textContent=hint;}
  }
  tabs.append(button('Check sources →',refSources,'refSources'));refPanel.append(tabs);
  if (refTab==='devices') {
    const bar=element('div',null,'refLegend');
    const counts=refData.summary.outcomes;
    for(const [key,count] of Object.entries(counts)) {
      const palette=key==='paired'?'paired':key==='conflict'?'conflict':key==='reference_only'?'elsewhere':'review';
      const mark=element('span',null,'refPoint '+palette);
      const filter=button('',()=>{$('filter').value=$('filter').value===key?'':key;sort=null;showRows();},'refFilter');
      filter.append(mark,element('span',refText(key)),element('strong',number(count)));bar.append(filter);
    }
    refPanel.append(bar);
    if (run.controller||run.manager) refPanel.append(note('Controller snapshot',
      'A managed LAN address or system IP cannot establish a direct login address. All controller identities are withheld.','notice'));
  }
  const data=refData,status=col('Decision','status',r=>refBadge(r.status)),filter=rows=>refFilter(rows,r=>r.status);
  if (refTab==='fields') return rowSet([
    col('Device','device',r=>button(r.device,()=>refDecision(r.record))),col('Field','field'),
    status,col('IP Fabric','reference'),col('RelayMap','observed'),col('Export row',r=>r.record.reference.row)
  ],refFields,refFilter(refFields,r=>r.status,'No unique device pairs'));
  if (refTab==='files') return rowSet([
    col('File','file',r=>button('File '+number(r.file),()=>refDeviceSource(r))),col('Address','ip'),
    status,col('Serial','snHw'),col('Device','device'),col('Source rows','source_rows'),col('Local rows','local_rows'),hashCol
  ],data.files,refFilter(data.files,r=>r.status,'No matching device files'));
  if (refTab==='arp') return rowSet([
    col('Address','ip',r=>button(r.ip||'Unknown',()=>refArpDetail(r))),col('Device','device'),status,
    col('IP Fabric MAC',r=>r.reference?.mac),col('Local MAC',r=>r.local?.mac),
    col('IP Fabric interface',r=>r.reference?.intL3Name),col('Local interface',r=>r.local?.interface),
    col('File','file'),col('Export row',r=>r.reference?.row),col('Local row',r=>r.local?.row),
    action('Evidence',r=>button('Review →',()=>refArpDetail(r)))
  ],data.arp,refFilter(data.arp,r=>r.status,'No matching ARP observations'));
  if (refTab==='local') return rowSet([
    col('Device','device',r=>button(r.device,()=>refLocalDevice(r))),col('Login IP','login_ip'),
    col('Relation','relation',r=>refBadge(r.relation)),col('Source','condition',r=>refText(r.condition)),
    col('Outcome','outcome',r=>human(r.outcome)),col('Serials','serials'),col('Profile','platform')
  ],data.local,refFilter(data.local,r=>r.relation));
  return rowSet([
    col('IP Fabric',r=>r.reference.hostname,r=>stack(button(r.reference.hostname||'Row '+number(r.reference.row),
      ()=>refDecision(r)),r.reference.siteName)),status,
    col('RelayMap','device',r=>r.device?button(r.device,()=>refDecision(r)):'—'),
    col('Login address','addresses',r=>mono(r.addresses)),
    col('Hardware serial',r=>r.reference.snHw),col('Reason','reason',r=>refText(r.reason)),
    col('Row',r=>r.reference.row),col('Profile review','profile_review',r=>refText(r.profile_review))
  ],data.devices,{...filter(data.devices),search:r=>[...Object.values(r.reference),r.device,r.by_address,r.by_serial,r.reason,r.status]});
}
navigation=function() {
  if (!pages.includes(refPage)) pages.splice(1,0,refPage);
  refOriginalNav();
};
countFor=function(key) {return key==='reference'?refData.summary.inventory:refOriginalCount(key);};
standardView=function(key) {return key==='reference'?refView():refOriginalView(key);};
metrics=function() {
  if (view.key!=='reference') return refOriginalMetrics();
  const s=refData.summary;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Device pairs',number(s.paired)+' / '+number(s.inventory),'Unique IP and serial','linked','teal');
  metric('Unpaired',number(s.inventory-s.paired),'Key conflicts · '+number(s.outcomes.conflict||0),'gaps','amber');
  metric('Equal values',number(s.fields.agree||0)+' / '+number(s.field_total),
    'Different '+number(s.fields.different||0)+' · Unclear '+number((s.fields.unknown||0)+(s.fields.ambiguous||0)),'check','blue');
  metric('ARP matches',number(s.arp.agree||0)+' / '+number(s.arp_total),
    'Device files · '+number(s.compared)+' of '+number(s.files),'address','violet');
};
let refSummary=null;
select=function(key) {
  refPanel.hidden=key!=='reference';if (refPanel.hidden) refPanel.replaceChildren();
  if (refSummary) {$('summary').replaceChildren(...refSummary);refSummary=null;}
  refOriginalSelect(key);
  if (key==='reference') {
    refSummary=[...$('summary').childNodes];
    $('summary').replaceChildren(refData.summary.review?tag('Review comparison','warn'):tag('Recorded values agree','quiet'));
    $('query').placeholder=refTab==='arp'?'Search IP, MAC or interface':refPage.placeholder;
  }
};
changeRun(active);select('reference');
