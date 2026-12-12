'use strict';
const $=id=>document.getElementById(id);
const model=JSON.parse($('history').textContent);
const runs=model.runs;
const modal=$('panel');
const records=runs.map(r=>new Map(r.devices.map(d=>[d.slot,d])));
const series=new Map(model.bindings.map(b=>[b.slot,b]));
const order=new Map(runs.map((r,i)=>[r.id,i]));
const groups=new Map();
for (const [i,r] of runs.entries()) {
  if (!groups.has(r.family)) groups.set(r.family,[]);
  groups.get(r.family).push(i);
}
const names=new Map([
  ['files','Device files'],['toolkit','Cisco toolkit'],['live','Live devices'],
  ['meraki_files','Meraki files'],['meraki_https','Meraki Dashboard'],['recovery','Recovery'],
  ['complete','Complete'],['partial','Partial'],['failed','Failed'],['retained','Retained'],
  ['not_observed','Not observed'],['outside','Not listed'],['prior','Earlier evidence'],
  ['account_changed','Account changed'],['shared_address','Shared address'],['shared_serial','Shared serial'],
  ['serial_changed','Serial conflict'],['reused_label','Label reused'],['platform_changed','Platform changed'],
  ['serial_unconfirmed','Serial not confirmed'],
  ['duplicate_copy','Duplicate copy'],['parent_outside_history','Parent unavailable'],['id_conflict','Conflicting snapshot ID'],
  ['parent_conflict','Conflicting parent'],['unsealed','Unsealed'],['verification_failed','Verification failed'],
  ['unreadable_directory','Unreadable directory'],['scope','Scope difference'],['unavailable','Unavailable'],
  ['not_requested','Unrequested'],['same','Same rows'],['changed','Changed rows'],['gained','Coverage gained'],
  ['lost','Coverage lost'],['unknown','Unknown'],['current','Current'],['matched','Parent matched'],
  ['out_of_scope','Not listed'],['ssh_key','SSH key'],['nxapi','NX-API'],['ssh','SSH'],['eapi','eAPI'],
  ['cisco_ios','Cisco IOS / XE'],['cisco_nxos','Cisco NX-OS'],['cisco_xr','Cisco IOS XR'],
  ['arista_eos','Arista EOS'],['cisco_asa','Cisco ASA'],['juniper_junos','Juniper Junos'],
  ['huawei_vrp','Huawei VRP'],['fortinet','FortiGate'],['aruba_aoscx','Aruba AOS-CX'],
  ['paloalto_panos','PAN-OS'],['meraki_dashboard','Meraki Dashboard'],['auto','Unconfirmed'],
]);
const number=n=>n==null?'—':n.toLocaleString('en-US');
const string=value=>value==null||value===''?'—':Array.isArray(value)?value.join(', ')||'—':String(value);
function human(s) {
  const t=string(s).replace(/_/g,' ');
  return names.get(s) || t.slice(0,1).toUpperCase()+t.slice(1);
}
const tone=state=>['complete','same','gained','online','matched'].includes(state)?'good':
  ['lost','failed','offline','id_conflict','verification_failed','parent_conflict','serial_changed'].includes(state)?'bad':
  ['partial','changed','alerting','unsealed','unavailable','shared_address','account_changed'].includes(state)?'warn':
  ['retained','prior','scope','current'].includes(state)?'cold':
  ['recovery','not_observed','unknown'].includes(state)?'unknown':'quiet';
const date=value=>{
  if (!value) return '—';
  const parsed=new Date(value);
  return Number.isNaN(parsed.valueOf())?'—':parsed.toISOString().slice(0,19).replace('T',' ');
};
const short=id=>id?id.slice(0,12):'—';
const result=value=>value==null?'Unknown':value?'Yes':'No';
const familyName=key=>human(key);
const fileLabel=r=>r.folder==='.'?'Selected folder':r.folder;
function titleFor(i) {
  const label=fileLabel(runs[i]);
  if (/^RelayMap-\d{8}-\d{6}-[a-f0-9]{8}$/i.test(label)) return 'Run '+runs[i].id.slice(0,8);
  const match=/^(\d\d)-([a-z-]+)$/.exec(label);
  return match?match[1]+' · '+human(match[2].replaceAll('-',' ')):label.replace('/',' / ');
}
function el(tag,text,cls){
  const node=document.createElement(tag);
  if (text!=null) node.textContent=string(text);
  if (cls) node.className=cls;
  return node;
}
function btn(text,action,cls='link'){
  const node=el('button',text,cls);
  node.type='button';
  node.onclick=action;
  return node;
}
function stack(one,two,mono=false) {
  const wrapper=el('div');
  wrapper.append(one instanceof Node?one:el('span',one,'label'));
  if (two!=null&&two!=='') {
    const sub=el('span',two,'sub'+(mono?' mono':''));
    sub.title=string(two);wrapper.append(sub);
  }
  return wrapper;
}
function chip(state,display=human(state),action=null) {
  const node=action?btn(null,action):el('span');
  node.className='chip '+tone(state);
  node.append(el('i',null,'dot'),el('span',display));
  return node;
}
function svg(tag,attrs) {
  const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
  for (const [key,v] of Object.entries(attrs)) node.setAttribute(key,String(v));
  return node;
}
const icons={
  runs:'M3 7l9-5 9 5-9 5-9-5 M3 12l9 5 9-5 M3 17l9 5 9-5',
  devices:'M3 3h18v7H3z M3 14h18v7H3z M6 6.5h.6 M6 17.5h.6',
  rows:'M3 4h18v16H3z M3 10h18 M3 15h18 M9 10v10',
  gaps:'M12 3L2 21h20L12 3z M12 9v4 M12 17v.2',
  prior:'M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v5l4 2',
  compare:'M4 8h15l-4-4 M20 16H5l4 4',
  check:'M3 12l6 6L21 5',
};
function stat(label,value,caption,symbol,color=''){
  const node=el('div',null,'stat '+color);
  const head=el('div',null,'line');
  const mark=el('span',null,'statIcon');
  const drawing=svg('svg',{width:18,height:18,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.8','stroke-linejoin':'round','stroke-linecap':'round','aria-hidden':'true'});
  drawing.append(svg('path',{d:icons[symbol]}));mark.append(drawing);
  head.append(el('span',label),mark);
  node.append(head,el('strong',value),el('p',caption));$('summary').append(node);
}
function facts(items){
  const node=el('dl',null,'facts');
  for (const [key,value] of items) {
    const dd=el('dd');
    dd.append(value instanceof Node?value:document.createTextNode(string(value)));
    node.append(el('dt',key),dd);
  }
  return node;
}
function panel(title,caption) {
  $('dialogTitle').textContent=title;
  $('dialogCaption').textContent=caption;
  $('detail').replaceChildren();
  if (!modal.open) modal.showModal();
  modal.scrollTop=0;
  $('close').focus();
  return $('detail');
}
$('close').onclick=()=>modal.close();
function grid(holder,headers,items,cellFn,cls='',selected=-1){
  if (!items.length) {holder.append(el('div','No matching records','empty'));return;}
  const wrap=el('div',null,'tableWrap');
  wrap.tabIndex=0;
  const table=el('table',null,cls);
  const row=table.createTHead().insertRow();
  headers.forEach((value,i)=>{
    const th=el('th',null,i===selected?'current':null);
    th.scope='col';th.append(value instanceof Node?value:document.createTextNode(value));row.append(th);
  });
  const tbody=table.createTBody();
  for (const item of items) {
    const tr=tbody.insertRow();
    cellFn(item).forEach((value,i)=>{
      const td=tr.insertCell();
      if (i===selected) td.className='current';
      td.append(value instanceof Node?value:document.createTextNode(string(value)));
    });
  }
  wrap.append(table);holder.append(wrap);
  if (cls==='matrix'&&selected>0&&wrap.scrollWidth>wrap.clientWidth) {
    const th=row.children[selected];
    wrap.scrollLeft=Math.max(0,th.offsetLeft-row.children[0].offsetLeft-row.children[0].offsetWidth);
  }
}
function code(value) {return el('code',value||'—','mono');}
function dashboard(d) {return d.transport==='meraki';}
const secondary=d=>dashboard(d)?[d.organization,d.network,d.host].filter(Boolean).join(' · '):[d.host,human(d.platform)].filter(Boolean).join(' · ');
function deviceName(d){return dashboard(d)?d.reported_names[0]||d.device:d.device;}
function deviceButton(d,i) {
  return stack(btn(deviceName(d),()=>devicePanel(d,i)),secondary(d));
}
function tableProof(i,d,t) {
  const body=panel(t.name,deviceName(d)+' · '+fileLabel(runs[i]));
  body.append(facts([['Snapshot',code(runs[i].id)],['Transaction origin',code(d.origin)],['Basis',chip(d.basis)],
    ['Dataset',t.name],['Status',string(t.status)],['Rows',number(t.count)],['Reason',human(t.error)],
    ['Recorded at',date(t.captured) + (t.captured?' UTC':'')],
    [dashboard(d)?'Projection SHA-256':'Response SHA-256',code(t.response_sha256)],
    ['Parsed rows SHA-256',code(t.rows_sha256)]]),
    el('p','This report contains row counts and hashes. Verify and open the original snapshot to review individual rows and raw evidence.','note neutral'),
    el('h3','Return to observation'),btn('View '+deviceName(d)+' →',()=>devicePanel(d,i)));
}
function devicePanel(d,i){
  const r=runs[i],b=series.get(d.slot);
  const body=panel(deviceName(d),fileLabel(r)+' · '+date(r.finished)+' UTC');
  body.append(facts([['Collection',chip(d.status)],['Address',d.host],['Profile',human(d.platform)],
    ['Reported names',d.reported_names],['Models',d.models],['Software',d.software],['Serial observations',d.serials],
    ...(dashboard(d)?[['Organization',d.organization],['Network',d.network],['Availability',d.availability?chip(d.availability):'Unknown']]:
      [['Target port',d.port],['Transport',human(d.transport)],['Planned account',d.account],
       ['Connection attempted',d.basis!=='current'?'Earlier evidence':result(d.attempted)],['Login / verified API',d.basis!=='current'?'Earlier evidence':result(d.authenticated)]]),
    ['Outcome',human(d.outcome)],['Reason',human(d.reason)],
    ['Runs with new responses',b.processed_runs+' of '+b.listed_runs],
    ...(!dashboard(d)?[['Latest accepted run (UTC)',date(b.last_accepted_run)]]:[]),
    ['Last response here',date(d.last_response)],['Origin snapshot',code(d.origin)],['Device record SHA-256',code(d.record_sha256)]]));
  if (d.basis!=='current') body.append(el('div','This record is from earlier work. It does not count as a new login or response.','note'));
  if (b.flags.length)body.append(el('div','Review · '+b.flags.map(human).join(' · '),'note'));
  body.append(el('h3','Dataset evidence'));
  grid(body,['Dataset','Outcome','Rows','Recorded (UTC)','Reason'],d.tables,t=>[
    btn(t.name+' →',()=>tableProof(i,d,t)),chip(t.status==='ok'?'complete':'failed',human(t.status)),number(t.count),date(t.captured),human(t.error)]);
  body.append(el('h3','Other observations in this history'));
  const samples=(groups.get(r.family)||[]).map(index=>({index,record:records[index].get(d.slot)}));
  grid(body,['Snapshot','Processed (UTC)','Collection','Parsed'],samples,item=>[
    item.record?btn(fileLabel(runs[item.index]),()=>devicePanel(item.record,item.index)):fileLabel(runs[item.index]),
    date(runs[item.index].finished),chip(item.record?.status||'outside'),
    item.record?number(item.record.parsed)+' / '+number(item.record.requested):'—']);
}
function snapshotPanel(i){
  const r=runs[i];
  const node=panel(fileLabel(r),familyName(r.family)+' · '+date(r.finished)+' UTC');
  node.append(facts([['Snapshot ID',code(r.id)],['Snapshot SHA-256',code(r.sha256)],['Input folder',r.folder],
      ['Start (UTC)',date(r.started)],['Finish (UTC)',date(r.finished)],['Source',human(r.source)],
      ['Listed devices',number(r.listed)],['Current transactions',number(r.current)],['Earlier records',number(r.earlier)],
      ['Current datasets',number(r.parsed)+' / '+number(r.requested)],['Reported neighbors',number(r.links)],
      ['Connection attempts',number(r.attempted)],['Accepted sessions',number(r.authenticated)],
      ...(r.scope?[['Organization',r.scope.organizationId],['Networks',r.scope.networkIds],
                   ['Controller requests',number(r.requests)],['Controller issues',number(r.controller_issues)],
                   ['Stop reason',human(r.controller_stop)]]:[]),
      ...(r.parent?[['Parent ID',code(r.parent.id)],['Parent digest',code(r.parent.sha256)],['Lineage',human(r.parent.state)]]:[]),
      ...(r.continued_from?[['Continuation from',code(r.continued_from)]]:[])
    ]));
  if (r.tied_time)node.append(el('div','Another run has the same finish time. No relative order can be inferred.','note'));
  node.append(el('div','Digests check the selected files. If authenticity matters, compare a trusted digest kept separately.','note neutral'),
              el('h3','Inspect device observations'),btn('Show this run on the timeline →',()=>{modal.close();setFamily(r.family,i);activate('timeline');}));
}

const PAGE=20;
const WINDOW=7;
let activeView='timeline',family,indices=[],selected=-1,baseline=-1,windowStart=0,items=[],columns=[],modeClass='',emphasis=-1;
let pageStart=0;
const fields=(...cells)=>cells;
const column=(name,key,display,caption)=>({name,get:typeof key==='string'?r=>r[key]:key,display,caption});
const actions=(name,display)=>column(name,null,display);
const count=(values,match)=>values.reduce((n,v)=>n+Number(Boolean(match(v))),0);
const groupLabels=()=>familyName(family)+' · '+number(indices.length)+' of '+number(runs.length)+' snapshots';
function setFamily(key,start){
  family=key;
  indices=groups.get(family)||[];
  selected=indices.includes(start)?start:indices.at(-1)??-1;
  baseline=indices[indices.indexOf(selected)-1]??-1;
  windowStart=Math.max(0,indices.indexOf(selected)-WINDOW+1);
  $('source').value=family||'';
}
function filterOptions(labels,all){
  $('filter').replaceChildren(new Option(all,''));
  for (const key of labels) $('filter').add(new Option(human(key),key));
  $('filter').hidden=labels.length===0;
}
function runTitle(i) {return fileLabel(runs[i])+' · '+runs[i].sort_time.slice(0,23).replace('T',' ');}
function searchText(d) {
  return [d.device,d.host,d.platform,human(d.platform),d.account,d.organization,d.network,
          ...d.reported_names,...d.serials,...d.models,...d.software].filter(Boolean).join(' ').toLowerCase();
}
function displayRows(){
  const query=$('query').value.trim().toLowerCase(),flag=$('filter').value;
  return items.filter(item=>(!query||item.search.includes(query))&&(!flag||item.filter===flag));
}
function draw(){
  const results=displayRows(), holder=$('grid');
  if (pageStart>=results.length) pageStart=0;
  const visible=results.slice(pageStart,pageStart+PAGE);
  holder.replaceChildren();
  grid(holder,columns.map(c=>c.caption||c.name),visible,item=>columns.map(c=>c.display?c.display(item):c.get(item)),modeClass,emphasis);
  $('export').disabled=!results.length;
  const counts=results.length?number(pageStart+1)+'–'+number(pageStart+visible.length)+' of '+number(results.length):'0 results';
  const left=el('span',counts);
  const controls=el('div',null,'smallActions');
  const go=n=>{pageStart+=n;draw();$('tray').scrollIntoView({block:'start'});};
  const prev=btn('Previous',()=>go(-PAGE),'outline'),next=btn('Next',()=>go(PAGE),'outline');
  prev.disabled=pageStart===0;next.disabled=results.length<=pageStart+visible.length;
  controls.append(prev,next);
  $('pager').replaceChildren(left,controls);
  $('live').textContent=counts+' · '+$('tableTitle').textContent;
}
function safeCell(raw) {
  const text=raw==null?'':String(raw).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,' ');
  const safe=/^[\s\u200b\u200e\u200f\ufeff]*[=+\-@＝＋－＠]/u.test(text)?"'"+text:text;
  return '"'+safe.replaceAll('"','""')+'"';
}
function exportRows(){
  const cols=columns.filter(c=>c.get);
  const lines=[cols.map(c=>safeCell(c.name)).join(',')];
  for (const row of displayRows()) lines.push(cols.map(c=>safeCell(c.get(row))).join(','));
  const url=URL.createObjectURL(new Blob(['\ufeff',lines.join('\r\n')+'\r\n'],{type:'text/csv;charset=utf-8'}));
  const a=el('a');a.download='RelayMap-history-'+activeView+'.csv';a.href=url;
  document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function legend(data) {
  $('legend').hidden=false;
  const inner=el('div',null,'legendWrap');
  for(const [key,text] of data) {
    const entry=el('span',null,'legendItem '+tone(key));
    entry.append(el('i',null,'dot'),text);inner.append(entry);
  }
  $('legend').append(inner);
}
function coverageBar(r) {
  const g=svg('svg',{viewBox:'0 0 100 9',preserveAspectRatio:'none',class:'spark','aria-hidden':'true'});
  const all=r.devices.reduce((sum,d)=>sum+d.requested,0);
  const segments=[[r.parsed,'#159781'],[r.gaps,'#de8c33'],[all-r.requested,'#6995ce']];
  let x=0;
  g.append(svg('rect',{x:0,y:0,width:100,height:9,fill:'#e5eaf0'}));
  for (const [value,color] of segments) {
    if (!value||!all) continue;
    const w=100*value/all;
    g.append(svg('rect',{x,y:0,width:w,height:9,fill:color}));
    x+=w;
  }
  return g;
}
function runSelector() {
  const wrap=$('focus');wrap.hidden=false;
  const label=el('div',null,'hintLine'),left=el('div');
  const controls=el('div',null,'smallActions');
  left.append(el('h2','Collection coverage'),el('p','Usable datasets, gaps and earlier evidence. Select a snapshot to focus its column.'));
  function shift(n) {
    windowStart=Math.max(0,Math.min(indices.length-WINDOW,windowStart+n));
    selected=indices[windowStart+(n<0?0:WINDOW-1)];
    activate('timeline');
  }
  if (indices.length>WINDOW) {
    const prev=btn('← Earlier',()=>shift(-WINDOW),'outline');
    const next=btn('Later →',()=>shift(WINDOW),'outline');
    prev.disabled=!windowStart;next.disabled=indices.length<=windowStart+WINDOW;
    controls.append(prev,next);
  }
  controls.append(btn('Snapshot details →',()=>snapshotPanel(selected)));
  label.append(left,controls);
  const bar=el('div');bar.id='runBar';
  for (const i of indices.slice(windowStart,windowStart+WINDOW)) {
    const run=runs[i];
    const node=btn(null,()=>selectRun(i),'run');
    node.title=runTitle(i)+' UTC · '+run.id;
    node.dataset.run=String(i);
    node.setAttribute('aria-pressed',String(i===selected));
    const line=el('span',null,'line');
    line.append(el('span',date(run.finished).slice(11)),el('strong',number(run.parsed)+' / '+number(run.requested)));
    node.append(el('b',titleFor(i)),line,coverageBar(run));
    bar.append(node);
  }
  wrap.append(label,bar);
  const chosen=bar.querySelector('[aria-pressed=true]');
  if (chosen) bar.scrollLeft=Math.max(0,chosen.offsetLeft-bar.firstElementChild.offsetLeft-(bar.clientWidth-chosen.offsetWidth)/2);
}
function selectRun(i) {
  selected=i;
  baseline=indices[indices.indexOf(selected)-1]??-1;
  activate('timeline');
}
function timeline(){
  const r=runs[selected];
  $('title').textContent='Discovery history';
  $('subtitle').textContent=groupLabels()+' · '+date(r.finished)+' UTC';
  stat('Snapshots',number(indices.length),number(runs.length)+' verified in this history','runs','blue');
  stat('Selected devices',number(r.current)+' / '+number(r.listed),number(r.earlier)+' earlier transactions','devices');
  stat('Usable datasets',number(r.parsed)+' / '+number(r.requested),number(r.gaps)+' current gaps','rows','violet');
  stat('Not observed',number(r.states.not_observed||0),number(r.states.failed||0)+' failed collections','gaps','amber');
  runSelector();
  $('tableTitle').textContent='Device timeline';
  $('hint').textContent='Select a cell for the session and table evidence. Coverage does not establish device health.';
  $('query').placeholder='Search device, address or serial';
  const visible=indices.slice(windowStart,windowStart+WINDOW);

  const all=new Map();
  for (const i of indices) for (const d of runs[i].devices) {
    if (!all.has(d.slot)) all.set(d.slot,{entry:d,slot:d.slot,search:''});
    const track=all.get(d.slot);
    track.entry=d;track.i=i;
    track.search+=' '+searchText(d);
  }
  for (const t of all.values()) {
    const d=records[selected].get(t.slot);
    if(d) {t.entry=d;t.i=selected;}
    t.filter=d?.status||'outside';
    t.history=series.get(t.slot);
  }
  items=[...all.values()];
  modeClass='matrix';
  emphasis=visible.indexOf(selected)+1;
  columns=[
    column('Device',r=>r.entry.device,r=>deviceButton(r.entry,r.i)),
    ...visible.map(i=>{
      const header=btn(null,()=>selectRun(i),'');
      header.append(stack(titleFor(i),date(runs[i].finished).slice(5)));
      header.title=runTitle(i)+' UTC';
      return column(fileLabel(runs[i])+' · '+date(runs[i].finished)+' UTC',r=>records[i].get(r.slot)?.status||'outside',r=>{
        const d=records[i].get(r.slot);
        if (!d) return chip('outside');
        const c=chip(d.status,human(d.status),()=>devicePanel(d,i));
        c.title=d.device+' · '+titleFor(i)+' · '+number(d.parsed)+' / '+number(d.requested)+' parsed';
        c.setAttribute('aria-label',c.title+' · '+human(d.status));
        return c;
      },header);
    }),
    column('Latest in history (UTC)',r=>date(r.history.last_response),r=>r.history.last_response?
      stack(date(r.history.last_response).slice(0,10),date(r.history.last_response).slice(11)):'—')
  ];
  filterOptions([...new Set(items.map(d=>d.filter))],'All outcomes');
  legend([['complete','Usable'],['partial','Partial or missing'],['retained','Earlier evidence'],['not_observed','Not observed'],['failed','Failed'],['outside','Outside inventory']]);
}
function snapshots(){
  $('title').textContent='Verified snapshots';
  $('subtitle').textContent=groupLabels()+' · Local verification at report creation';
  const slots=new Set(indices.flatMap(i=>runs[i].devices.map(d=>d.slot)));
  stat('Verified runs',number(indices.length),number(model.candidates)+' candidates across all sources','runs','blue');
  stat('Inventory entries',number(slots.size),'Unique selections in this source','devices');
  stat('Current gaps',number(indices.reduce((n,i)=>n+runs[i].gaps,0)),'Across the listed runs','gaps','amber');
  stat('Earlier evidence',number(indices.reduce((n,i)=>n+runs[i].earlier,0)),'Device records reused or recovered','prior','violet');
  $('tableTitle').textContent='Snapshot log';
  $('hint').textContent='Open the snapshot details to check its digest and input folder. Newest first.';
  $('query').placeholder='Search folder, ID or digest';
  items=indices.slice().reverse().map(i=>{
    const r=runs[i];
    return {i,r,filter:r.source==='recovery'?'recovery':r.earlier?'prior':r.incomplete?'partial':'complete',
      search:[fileLabel(r),r.id,r.sha256,r.source,r.parent?.id].join(' ').toLowerCase()};
  });
  columns=[
    column('Snapshot',x=>fileLabel(x.r),x=>stack(btn(fileLabel(x.r),()=>snapshotPanel(x.i)),short(x.r.id),true)),
    column('Finish (UTC)',x=>date(x.r.finished)),column('Coverage','filter',x=>chip(x.filter)),
    column('Listed',x=>x.r.listed),column('Earlier',x=>x.r.earlier),column('Parsed',x=>x.r.parsed),column('Requested',x=>x.r.requested),
    column('Attempts',x=>x.r.attempted),column('SHA-256',x=>x.r.sha256,x=>code(short(x.r.sha256))),
    actions('Timeline',x=>btn('Focus →',()=>selectRun(x.i)))
  ];
  filterOptions([...new Set(items.map(x=>x.filter))],'All snapshots');
}

function comparePairs(before,after) {
  const a=records[before],b=records[after],list=[];
  const setText=values=>JSON.stringify([...new Set(values)].sort());
  for (const slot of new Set([...a.keys(),...b.keys()])) {
    const first=a.get(slot),second=b.get(slot);
    let reason=null;
    if (!first||!second) reason='scope';
    else if (first.basis!=='current'||second.basis!=='current') reason='prior';
    else if (first.platform!==second.platform) reason='platform_changed';
    else if (first.account!==second.account||first.auth_method!==second.auth_method) reason='account_changed';
    else if (first.serials.length&&second.serials.length&&setText(first.serials)!==setText(second.serials))
      reason='serial_changed';
    const search=[first,second].filter(Boolean).map(searchText).join(' ');
    const one={first,second,slot,device:second||first,search};
    if (reason) {
      list.push({...one,filter:reason,category:'scope',name:'Device',left:first?.status,right:second?.status});
      continue;
    }
    const left=new Map(first.tables.map(t=>[t.name,t])),right=new Map(second.tables.map(t=>[t.name,t]));
    for (const name of new Set([...left.keys(),...right.keys()])) {
      const x=left.get(name),y=right.get(name);
      let kind;
      if (x?.status==='ok'&&y?.status==='ok') kind=x.rows_sha256===y.rows_sha256?'same':'changed';
      else if (x?.status==='ok') kind='lost';
      else if (y?.status==='ok') kind='gained';
      else kind='unknown';
      list.push({...one,filter:kind,category:'dataset',name,x,y,left:x?.status,right:y?.status,search:search+' '+name.toLowerCase()+' '+kind});
    }
  }
  const priority=['lost','changed','gained','serial_changed','platform_changed','account_changed','scope','prior','unknown','same'];
  return list.sort((a,b)=>priority.indexOf(a.filter)-priority.indexOf(b.filter));
}
function compareDetails(row) {
  const node=panel(row.name+' · '+human(row.filter),deviceName(row.device));
  const comparable=row.category==='dataset';
  if (!comparable) node.append(el('div','These records have different scope, identity, access assignments or observation times. No row comparison is claimed.','note'));
  for (const [name,device,table,where] of [['Before',row.first,row.x,baseline],['After',row.second,row.y,selected]]) {
    node.append(el('h3',name+' · '+fileLabel(runs[where])));
    if (!device) {node.append(el('p','Outside this inventory.'));continue;}
    const details=[['Basis',human(device.basis)],['Profile',human(device.platform)],['Account label',device.account],
      ['Serial observations',device.serials],['Last response (UTC)',date(device.last_response)]];
    if (comparable) details.push(['Outcome',human(table?.status||'not_requested')],['Rows',number(table?.count)],
        ['Reason',human(table?.error)],['Row digest',code(table?.rows_sha256)],['Response digest',code(table?.response_sha256)]);
    node.append(facts(details),btn('View '+name.toLowerCase()+' observation →',()=>devicePanel(device,where)));
  }
}
function compare(){
  $('title').textContent='Compare snapshots';
  $('subtitle').textContent=groupLabels()+' · Parsed row comparisons';
  $('tableTitle').textContent='Collection differences';
  $('hint').textContent='A scope exception is one device row. A comparable device has one row per requested dataset.';
  $('query').placeholder='Search device or dataset';
  $('focus').hidden=false;
  if (indices.length<2) {
    $('focus').append(el('p','Select a source with at least two verified runs.'));filterOptions([], 'All');return;
  }
  if (indices.indexOf(selected)<1) selected=indices[1];
  if (baseline<0||indices.indexOf(baseline)>=indices.indexOf(selected)) baseline=indices[indices.indexOf(selected)-1];
  const picker=(label,key,values,value,action)=>{
    const field=el('label',label,'field'),control=el('select');
    control.id=key;
    for (const i of values) control.add(new Option(runTitle(i)+' UTC',String(i)));
    control.value=String(value);
    control.onchange=()=>{action(Number(control.value));activate('compare');};
    field.append(control);return field;
  };
  const form=el('div');form.id='compareForm';
  form.append(picker('Before','before',indices.slice(0,indices.indexOf(selected)),baseline,v=>{baseline=v;}),
      el('span','→','arrow'),picker('After','after',indices.slice(1),selected,v=>{selected=v;}));
  $('focus').append(form);
  if (runs[baseline].sort_time===runs[selected].sort_time) {
    $('focus').append(el('div','The finish times are equal. Choose two observations with a known order.','note'));
    filterOptions([],'All');return;
  }
  items=comparePairs(baseline,selected);
  const totals=key=>count(items,t=>t.filter===key);
  stat('Changed datasets',number(totals('changed')),'Includes timer or age changes','compare','blue');
  stat('Same rows',number(totals('same')),'Duplicate counts preserved','check');
  stat('Lost coverage',number(totals('lost')),number(totals('gained'))+' gained · '+number(totals('unknown'))+' unknown','gaps','amber');
  stat('Devices held out',number(count(items,t=>t.category==='scope')),'Scope or evidence differs','prior','violet');
  $('focus').append(el('p','Hashes compare parsed rows with duplicate counts, ignoring row order. A missing response does not establish removal.'));
  const outcome=(status,t)=>status==='ok'?number(t.count)+' rows':human(status||'outside');
  columns=[
    column('Device',t=>t.device.device,t=>deviceButton(t.device,t.second?selected:baseline)),column('Dataset','name'),
    column('Difference','filter',t=>chip(t.filter)),column('Before',t=>outcome(t.left,t.x)),column('After',t=>outcome(t.right,t.y)),
    actions('Evidence',t=>btn('Review →',()=>compareDetails(t)))
  ];
  filterOptions([...new Set(items.map(t=>t.filter))],'All differences');
}
function review(){
  $('title').textContent='Review findings';
  $('subtitle').textContent='All collection sources · Failed inputs supply no device rows';
  $('tableTitle').textContent='Verification and identity review';
  $('hint').textContent='Duplicate copies are counted once. Identity flags call for review and never combine different devices.';
  $('query').placeholder='Search findings or folder names';
  const excluded=model.issues.filter(r=>!['duplicate_copy','parent_outside_history'].includes(r.reason));
  stat('Verified runs',number(runs.length),number(model.candidates)+' candidates','runs','blue');
  stat('Input exceptions',number(excluded.length),'Excluded or unverified','gaps','amber');
  stat('Repeated copies',number(count(model.issues,i=>i.reason==='duplicate_copy')),'Excluded from counts','prior','violet');
  stat('Flagged entries',number(count(model.bindings,b=>b.flags.length)),'Review identity or access','devices');
  for (const item of model.issues) items.push({section:'Input',subject:item.folder,filter:item.reason,
    search:(item.folder+' '+human(item.reason)).toLowerCase()});
  for (const item of model.bindings) {
    const d=records[item.last].get(item.slot);
    for (const flag of item.flags) items.push({section:'Inventory',subject:d.device,filter:flag,d,index:item.last,
        search:searchText(d)+' '+human(flag).toLowerCase()});
  }
  for (const [i,r] of runs.entries()) {
    if (r.tied_time) items.push({section:'Time',subject:r.folder,filter:'equal_finish_time',index:i,search:r.folder.toLowerCase()});
    if (r.controller_stop||r.controller_issues) items.push({section:'Dashboard',subject:r.folder,
      filter:r.controller_stop||'controller_issues',index:i,search:r.folder.toLowerCase()});
  }
  columns=[column('Category','section'),column('Entry','subject'),
    column('Finding','filter',r=>chip(r.filter)),column('Address',r=>r.d?.host),
    column('Source',r=>r.index!=null?fileLabel(runs[r.index]):r.subject),
    actions('Details',r=>r.d?btn('Inspect →',()=>devicePanel(r.d,r.index)):
      r.index!=null?btn('Show source →',()=>snapshotPanel(r.index)):'—')];
  filterOptions([...new Set(items.map(r=>r.filter))],'All findings');
}
function activate(view){
  activeView=!runs.length?'review':view;
  for (const b of document.querySelectorAll('#views button')) {
    b.setAttribute('aria-pressed',String(b.dataset.view===activeView));
    b.disabled=!runs.length&&b.dataset.view!=='review';
  }
  items=[];columns=[];pageStart=0;modeClass='';emphasis=-1;
  $('focus').hidden=true;$('legend').hidden=true;
  $('sourceField').hidden=activeView==='review';
  $('query').value='';
  for (const id of ['summary','focus','legend','grid']) $(id).replaceChildren();
  const problems=model.issues.length;
  const findings=problems+model.bindings.reduce((n,b)=>n+b.flags.length,0)+
    count(runs,r=>r.tied_time)+count(runs,r=>r.controller_stop||r.controller_issues);
  $('reviewCount').textContent=findings?number(findings):'';
  $('alert').hidden=!problems||activeView==='review';
  if (!$('alert').hidden) $('alert').replaceChildren('Some source folders need review. ',btn('Review inputs →',()=>activate('review')));
  switch(activeView) {
  case 'timeline':
    if (indices.indexOf(selected)<windowStart||indices.indexOf(selected)>=windowStart+WINDOW)
      windowStart=Math.max(0,indices.indexOf(selected)-WINDOW+1);
    timeline();break;
  case 'snapshots':snapshots();break;
  case 'compare':compare();break;
  case 'review':review();break;
  }
  draw();
}
for (const [key,values] of groups) $('source').add(new Option(familyName(key)+' · '+values.length,key));
$('source').onchange=()=>{setFamily($('source').value);activate(activeView);};
for (const b of document.querySelectorAll('#views button')) b.onclick=()=>activate(b.dataset.view);
$('filter').onchange=$('query').oninput=()=>{pageStart=0;draw();};
$('export').onclick=exportRows;
setFamily(runs.at(-1)?.family);
activate('timeline');
