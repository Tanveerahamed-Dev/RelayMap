const pages = [
  ['Collection','inventory','Devices','devices','Network inventory','Device list','Search name, IP, platform or serial'],
  ['Collection','connections','Connections','linked','Connections','Session outcomes','Search device, stage or outcome'],
  ['Collection','gaps','Collection gaps','gaps','Collection gaps','Missing and rejected results','Search command, device or reason'],
  ['Network','topology','Topology','network','Network topology','Observed links',''],
  ['Network','neighbors','Neighbors','neighbors','Neighbor observations','LLDP and CDP reports','Search device, address or port'],
  ['Network','interfaces','Interfaces','ports','Interfaces','Interface and port observations','Search interface, status or device'],
  ['Network','addresses','IP addresses','address','IP addresses','Reported interface addresses','Search IP, device or VRF'],
  ['Network','components','Components','parts','Components','Hardware inventory','Search component, part or serial'],
  ['Network','peers','Routing peers','peers','Routing peers','Reported protocol neighbors','Search peer, protocol or state'],
  ['Network','tables','Technology tables','table','Technology tables','Parsed records','Search within this dataset'],
  ['Analysis','path','Path lookup','path','Path lookup','Explore a candidate path',''],
  ['Analysis','endpoint','Endpoint lookup','target','Endpoint lookup','Find an IP or MAC address',''],
  ['Analysis','review','Review','check','Evidence review','Review candidates','Search devices or findings'],
  ['Analysis','checks','Intent checks','layers','Intent checks','Operator-defined conditions','Search rules, devices or state'],
  ['Analysis','changes','Changes','changes','Snapshot changes','Before and after','Search device, table or change'],
  ['Analysis','search','Search data','search','Search captured data','All parsed fields','Find any value, IP or MAC address']
].map(([section,key,name,symbol,title,heading,placeholder])=>({section,key,name,symbol,title,heading,placeholder}));
const descriptions={
  inventory:'Select a device to inspect its session and command evidence.',
  connections:'Address attempts are separate from successful responses. A local file import sends no commands.',
  gaps:'Missing captures and failed commands cannot establish that a table is empty.',
  topology:'Lines represent neighbor reports. VLAN continuity and delivery are unknown.',
  neighbors:'Each row is a directional report. Matches use exact names or observed IPs.',
  interfaces:'Parallel views of a port are separate observations. Labels are preserved as received.',
  addresses:'These addresses come from captured interfaces. Login addresses alone do not establish ownership.',
  components:'Hardware serial observations are separate from device identity.',
  peers:'A numeric prefix count does not supply a textual state. Blank fields remain unknown.',
  tables:'Field names come from the selected templates. Use the evidence link to inspect the original row.',
  path:'Use captured adjacency or IPv4 routing evidence. Neither mode sends packets.',
  endpoint:'Each table retains its own scope. Equal MAC addresses alone cannot prove a shared VLAN.',
  review:'Candidates need interpretation. Missing and unrequested tables are unevaluated.',
  checks:'Missing records and incompatible values are unknown. An unknown result cannot pass a check.',
  changes:'Timer-only differences and missing evidence are separate from changes in parsed values.',
  search:'Search all successful captures, then open a matching row to see its source.'
};
function countFor(key) {
  switch (key) {
  case 'inventory':return devices.length;
  case 'gaps':return run.assurance.gaps.length;
  case 'review':return run.assurance.review.length;
  case 'checks':return run.checks?.summary.fail||null;
  case 'changes':return payload.changes?.summary.rows_changed||null;
  default:return null;
  }
}
function navigation() {
  const nav=$('views');
  nav.replaceChildren();
  let section='';
  for (const page of pages) {
    if (section!==page.section) {
      section=page.section;
      nav.append(element('div',section,'groupName'));
    }
    const b=button('',()=>select(page.key),'navItem');
    b.append(icon(page.symbol),element('span',page.name));
    b.dataset.view=page.key;
    const count=countFor(page.key);
    if (count) b.append(element('small',number(count),page.key==='gaps'||page.key==='checks'?'alertCount':''));
    b.setAttribute('aria-pressed','false');
    nav.append(b);
  }
}
function metric(title,value,sub,symbol,color,go) {
  const box=go?button('',()=>select(go),'metric') :element('div',null,'metric');
  const head=element('div',null,'metricLabel');
  const shape=element('span',null,'metricSymbol '+color);
  shape.append(icon(symbol,17));
  head.append(shape,element('span',title));
  const body=element('div',null,'metricValue');
  const total=String(value).split(' / ');
  body.append(element('strong',total[0]));
  if (total.length>1) body.append(element('span',' / '+total[1]));
  box.append(head,body,element('div',sub,'metricNote'));
  $('metrics').append(box);
}
function metrics() {
  $('metrics').replaceChildren();
  $('metrics').hidden=!['inventory','connections','gaps','review','checks','changes'].includes(view.key);
  if ($('metrics').hidden) return;
  const stats=run.assurance.dataset_coverage;
  const complete=devices.filter(d=>d.status==='complete').length;
  const failed=devices.filter(d=>d.status==='failed').length;
  const partial=devices.length-failed-complete;
  const ok=stats.ok||0, missing=run.assurance.gaps.length;
  const totalRows=devices.reduce((sum,d)=>sum+d.results.reduce((a,r)=>a+(r.status==='ok'?r.rows.length:0),0),0);
  const paired=run.circuits.filter(c=>c.both_ends).length;
  const cv=run.connections;
  const d=payload.changes;
  if (view.key==='changes' && d) {
    metric('Value changes',number(d.summary.rows_changed||0),'Comparable datasets','changes','teal');
    metric('Stable tables',number(d.summary.unchanged||0),number(d.summary.timers_only||0)+' affected only by timers','table','blue');
    metric('Lost coverage',number(d.summary.coverage_lost||0),number(d.summary.coverage_gained||0)+' now available','gaps','amber');
    metric('Inventory events',number(d.inventory.length),number(d.summary.unknown||0)+' unknown datasets','devices','violet');
  } else if (view.key==='connections') {
    metric('Listed devices',number(cv.listed),'Inventory scope','devices','blue','inventory');
    metric('Contact attempts',label(cv.attempted),'Unique addresses','linked','teal');
    metric('Login or API result',label(cv.authenticated),'Accepted by device','check','violet');
    metric('Unsent commands',number(devices.flatMap(d=>d.results).filter(r=>r.delivery==='not_sent').length),
      'Excludes file imports','gaps','amber');
  } else if (view.key==='checks' && run.checks) {
    const s=run.checks.summary;
    metric('Evaluations',number(run.checks.evaluations.length),number(run.checks.checks.length)+' rules','layers','blue');
    metric('Passed',number(s.pass||0),'All applicable values met','check','teal');
    metric('Failed',number(s.fail||0),'A value contradicted a rule','gaps','red');
    metric('Unknown',number(s.unknown||0),'Insufficient evidence','search','amber');
  } else if (view.key==='review') {
    metric('Review candidates',number(run.assurance.review.length),'Requires interpretation','check','amber');
    metric('Identity conflicts',number(run.facts.identity_review.length),'No automatic merges','devices','blue');
    metric('Peer rows',number(run.facts.peers.length),'Captured observations','peers','teal','peers');
    metric('Unobserved tables',number(missing),'Requested tables only','gaps','violet','gaps');
  } else {
    metric('Complete devices',number(complete)+' / '+number(devices.length),number(partial)+' partial · '+number(failed)+' failed',
      'devices','blue','inventory');
    metric('Parsed datasets',number(ok)+' / '+number(ok+missing),number(missing)+' failed or skipped',
      'layers',missing?'amber':'teal','gaps');
    metric('Parsed records',number(totalRows),number(run.facts.addresses.length)+' interface addresses','table','violet','tables');
    metric('Reciprocal links',number(paired),number(links.length)+' neighbor observations','network','teal','topology');
  }
}
let currentTable;
function showRows() {
  const config = currentTable;
  const q=$('query').value.trim(), filter=$('filter').value;
  const data=config.custom ? config.custom(q,filter) : config;
  let items=data.items;
  if (!config.custom) {
    items=items.filter(row=>{
      if (filter && config.filter?.(row)!==filter) return false;
      if (!q) return true;
      if (config.search) return stringMatch(config.search(row),q);
      return stringMatch(data.columns.filter(c=>c.get).map(c=>c.get(row)),q);
    });
  }
  grid($('table'),$('pages'),data.columns,items,{
    empty:data.empty,detail:data.detail
  });
}
function select(key) {
  view=pages.find(p=>p.key===key) || pages[0];
  $('side').classList.remove('opened');
  $('mobileMenu').setAttribute('aria-expanded','false');
  sort=null;
  exported=null;
  currentTable=null;
  document.title=view.title+' · RelayMap';
  $('section').textContent=view.section;
  $('crumb').textContent=view.name;
  $('title').textContent=view.title;
  $('hint').textContent=descriptions[view.key];
  $('tableTitle').textContent=view.heading;
  $('count').textContent='';
  $('custom').replaceChildren();
  $('table').replaceChildren();
  $('pages').replaceChildren();
  $('extra').replaceChildren();
  $('export').hidden=true;
  for (const b of $('views').querySelectorAll('button')) {
    b.setAttribute('aria-pressed',String(b.dataset.view===view.key));
    if (b.dataset.view===view.key) b.scrollIntoView({block:'nearest',inline:'nearest'});
  }
  metrics();
  if (view.key==='changes' && payload.changes) {
    $('hint').textContent='Before '+iso(payload.changes.before_time)+' · After '+iso(payload.changes.after_time)+
      (payload.changes.caveats.length?' · '+payload.changes.caveats.map(human).join(' · '):'');
  }
  currentTable=standardView(key);
  $('controls').hidden=!currentTable;
  $('custom').hidden=Boolean(currentTable);
  if (currentTable) {
    $('query').value='';
    $('query').placeholder=view.placeholder;
    const options=currentTable.filters||[];
    $('filter').replaceChildren(...options.map(([value,text])=>new Option(text,value)));
    $('filter').hidden=options.length<2 && view.key!=='tables';
    if (view.key==='tables' && options.some(([k])=>k==='interfaces')) $('filter').value='interfaces';
    showRows();
  } else if (key==='topology') topology();
  else if (key==='path') pathSearch();
  else if (key==='endpoint') endpointSearch();
  window.scrollTo(0,0);
}
function changeRun(index) {
  active=index;
  run=runs[index];
  devices=run.devices;
  links=run.links;
  byName=new Map(devices.map(d=>[d.name,d]));
  $('snapshotPicker').value=String(active);
  $('origin').textContent=origins.get(run.source)||'Local snapshot';
  $('snapshotId').textContent=run.id;
  $('when').textContent='Captured '+iso(run.started)+'  ·  '+(origins.get(run.source)||'Local snapshot');
  $('recovery').hidden=run.source!=='recovery';
  const incomplete=run.assurance.gaps.length;
  const failed=devices.length && devices.every(d=>d.status==='failed');
  const summary=failed?tag('Collection failed','bad'):incomplete||run.source==='recovery'
    ?tag('Partial coverage','warn'):tag('Complete coverage','good');
  $('summary').replaceChildren(summary);
  navigation();
  select(view?.key || 'inventory');
}
function quickFind() {
  select('search');
  $('query').focus();
}
$('quickFind').append(icon('search',16),element('span','Find data'),element('kbd','Ctrl K'));
$('details').prepend(icon('details',16));
$('export').prepend(icon('download',16));
$('quickFind').addEventListener('click',quickFind);
$('mobileMenu').addEventListener('click',()=>{
  const expanded=$('side').classList.toggle('opened');
  $('mobileMenu').setAttribute('aria-expanded',String(expanded));
});
$('details').addEventListener('click',snapshotInfo);
$('export').addEventListener('click',exportRows);
$('query').addEventListener('input',()=>{sort=null;showRows();});
$('filter').addEventListener('change',()=>{sort=null;showRows();});
$('close').addEventListener('click',()=>dialog.close());
document.addEventListener('keydown',e=>{
  if ((e.ctrlKey||e.metaKey) && e.key.toLowerCase()==='k' && !dialog.open) {e.preventDefault(); quickFind();}
});
runs.forEach((item,i)=>{
  const prefix = runs.length===2 ? (i===0?'Before':'After'):'Snapshot';
  $('snapshotPicker').add(new Option(prefix+' · '+item.id.slice(0,8),String(i)));
});
$('snapshotPicker').disabled=runs.length<2;
$('snapshotPicker').onchange=()=>changeRun(Number($('snapshotPicker').value));
changeRun(active);
