'use strict';
const $=id=>document.getElementById(id);
const data=JSON.parse($('records').textContent),summary=data.summary;
const byName=new Map(data.sites.map(s=>[s.site,s]));
const issued=data.mode==='issued';
const number=v=>v==null?'—':Number(v).toLocaleString('en-US');
const val=v=>v==null||v===''?'—':Array.isArray(v)?v.map(val).join(', ')||'—':String(v);
const sourceNames=new Map([['files','File import'],['toolkit','Toolkit'],['network','Device collection'],
  ['ssh','SSH'],['live','Live'],['meraki_files','Meraki files'],['manager_export','Manager export'],
  ['manager_files','Manager files'],['manager_https','Manager HTTPS'],['recovery','Recovery'],
  ['login_ip','Login address'],['reported_serial','Reported serial'],['device_label','Inventory label'],
  ['verification_failed','Verification failed'],['unsafe_or_unreadable','Unreadable folder'],
  ['missing_evidence','Missing evidence'],['wrong_assignment','Wrong assignment'],
  ['duplicate_snapshot','Repeated snapshot'],['wrong_site_label','Site label differs'],['mixed_times','Mixed times'],
  ['missing','No return'],['verified','Complete'],['selected','This run']]);
function human(key){
  if (sourceNames.has(key)) return sourceNames.get(key);
  const text=val(key).replaceAll('_',' ');
  return text.slice(0,1).toUpperCase()+text.slice(1);
}
const utc=value=>!value||isNaN(Date.parse(value))?'—':new Date(value).toISOString().slice(0,19).replace('T',' ')+' UTC';
function node(tag,text,cls) {
  const el=document.createElement(tag);
  if(text!=null) el.textContent=text;
  if(cls) el.className=cls;
  return el;
}
function control(text,fn,cls='link') {
  const b=node('button',text,cls);b.type='button';b.addEventListener('click',fn);return b;
}
function tag(item){
  const shade=['verified','complete'].includes(item)?'ok':['partial','mixed_times','recovery'].includes(item)?'warn':
    ['missing','missing_evidence','failed','wrong_assignment','verification_failed','unsafe_or_unreadable','wrong_site_label'].includes(item)?'bad':'';
  return node('span',human(item),'badge '+shade);
}
function stack(top,sub) {
  const wrap=node('div');
  wrap.append(top instanceof Node?top:val(top));
  if(sub) wrap.append(node('small',sub));
  return wrap;
}
function info(entries) {
  const wrap=node('dl');
  for(const [k,v] of entries) wrap.append(node('dt',k),node('dd',val(v)));
  return wrap;
}
function show(title) {
  $('detailTitle').textContent=title;$('body').replaceChildren();
  if(!$('detail').open) $('detail').showModal();
  $('detail').scrollTop=0;
  return $('body');
}
function hash(pane,label,sha) {
  if (sha) pane.append(node('h3',label),node('code',sha));
}
function openReport(site) {
  if(!site.snapshot||!Number.isInteger(site.index)||site.index<1) return node('span','Unavailable','muted');
  const anchor=node('a','Open report ↗','go');
  anchor.href='reports/'+site.index+'.html';anchor.target='_blank';anchor.rel='noopener noreferrer';
  anchor.setAttribute('aria-label','Open '+site.site+' report in a new tab');
  return anchor;
}
function basis() {
  const b=show('Review sources');
  b.append(node('p',issued?
    'Each return must match a separate job in this plan. The assigned method and command selection are checked when the original device snapshot is replayed.':
    'These labels were supplied by the operator. Snapshot verification checks captured records, but cannot establish ownership of a site label.'));
  b.append(info([['Batch',data.batch],['Sites',summary.sites],['Available reports',summary.reports],
    ['Planned devices',summary.planned],['Returned devices',summary.devices],['Earlier transactions',summary.earlier]]));
  hash(b,'Manifest SHA-256',data.manifest_sha256);
  b.append(node('p','The site receipt binds this report and its source digests. Use the verification command with the original folders and a separately trusted digest before relying on transferred copies.'));
  for(const s of data.sites) {
    const r=node('div',null,'card'),head=node('div',null,'factsTop');
    head.append(control(s.site,()=>siteInfo(s)),tag(s.state));r.append(head);
    if(s.snapshot_sha256) hash(r,'Snapshot SHA-256',s.snapshot_sha256);
    b.append(r);
  }
}
function siteInfo(s) {
  const b=show(s.site),head=node('div',null,'factsTop');
  head.append(tag(s.state),openReport(s));b.append(head);
  b.append(info([['Planned method',human(s.expected_method)],['Recorded source',human(s.source)],
    ['Devices planned',s.planned],['Devices returned',s.devices],['With data from this run',s.fresh],
    ['Earlier transactions',s.earlier],['Tables parsed',s.parsed],['Tables requested',s.requested],
    ['Neighbor observations',s.links],['Started',utc(s.started)],['Finished',utc(s.finished)],['Snapshot ID',s.snapshot]]));
  if (!s.snapshot) b.append(node('p','No device results were admitted for this site. Review the source directory and the assignment before rebuilding.'));
  else b.append(control('Filter to these devices →',()=>{$('detail').close();switchView('devices',s.site);}));
  hash(b,'Job SHA-256',s.job_sha256);hash(b,'Snapshot SHA-256',s.snapshot_sha256);hash(b,'Site report SHA-256',s.report_sha256);
}
function deviceInfo(d) {
  const b=show(d.device+' · '+d.site),head=node('div',null,'factsTop'),s=byName.get(d.site);
  head.append(tag(d.outcome),openReport(s));b.append(head);
  b.append(info([['Site',d.site],['Source',human(d.source)],['Login address',d.login_ip],['Profile',d.platform],
    ['Observed names',d.reported_names],['Reported serials',d.serials],['Models',d.models],['Software',d.software],
    ['Transaction',human(d.transaction)],['Parsed',number(d.parsed)+' / '+number(d.requested)],
    ['Evidence time',utc(d.finished)],['Original snapshot',d.origin]]));
  hash(b,'Returned snapshot SHA-256',d.snapshot_sha256);
  if(d.evidence_total) b.append(node('p',number(d.evidence.length)+' of '+number(d.evidence_total)+' identity references. Open the site report to inspect the original tables.'));
  for(const record of d.evidence) hash(b,human(record.dataset)+' · row '+record.row,record.sha256);
}
function shared(row) {
  const b=show(human(row.kind)+' · '+row.value);
  b.append(node('p','These entries belong to separate collections. A repeated value cannot establish a shared device or connectivity between sites.'));
  for(const idx of row.members) {
    const item=data.devices[idx],card=node('section',null,'card'),head=node('div',null,'factsTop');
    head.append(control(item.site+' · '+item.device,()=>deviceInfo(item)),openReport(byName.get(item.site)));
    card.append(head,info([['Login address',item.login_ip],['Profile',item.platform],['Reported serials',item.serials],
      ['Transaction',human(item.transaction)],['Finished',utc(item.finished)]]));b.append(card);
  }
}
function progress(r) {
  if(!r.requested) return '—';
  const box=node('div',number(r.parsed)+' / '+number(r.requested));
  const p=node('progress');p.max=r.requested;p.value=r.parsed;p.setAttribute('aria-label','Parsed tables');
  box.append(p);return box;
}
function stat(title,total,detail,action) {
  const b=control('',action,'stat'),head=node('span',null,'meta');
  head.append(node('span',null,'statMark'),node('span',title));b.append(head,node('strong',total),node('small',detail));
  $('totals').append(b);
}

const targets={
  sites:{name:'Sites',title:issued?'Collection returns':'Named snapshots',filter:'All outcomes',by:r=>r.state,
    hint:'Open a site to check its assignment and snapshot hashes. Table totals cover the accepted reports only.',
    columns:[['Site','site',r=>stack(control(r.site,()=>siteInfo(r)),human(r.source||r.expected_method))],
      ['Outcome','state',r=>tag(r.state)],['Devices','devices',r=>r.planned!=null?number(r.devices)+' / '+number(r.planned):number(r.devices)],
      ['Parsed tables','parsed',progress],['Earlier','earlier'],['Finished','finished',r=>utc(r.finished)],['Report',null,openReport]]},
  devices:{name:'Devices',title:'Returned devices',filter:'All sites',by:r=>r.site,
    hint:'Login addresses come from direct inventories. Controller identities and earlier transactions keep their original source.',
    columns:[['Device','device',r=>stack(control(r.device,()=>deviceInfo(r)),r.site)],['Login IP','login_ip',r=>node('span',val(r.login_ip),'mono')],
      ['Status','outcome',r=>tag(r.outcome)],['Platform','platform'],['Reported serials','serials'],['Name','reported_names'],['Model','models'],
      ['Version','software'],['Transaction','transaction',r=>human(r.transaction)],['Parsed','parsed',progress]]},
  overlaps:{name:'Overlaps',title:'Repeated values',filter:'All types',by:r=>r.kind,
    hint:'Only values seen at multiple sites are listed. Open a value to compare separate evidence records.',
    columns:[['Repeated value','value',r=>control(r.value,()=>shared(r))],['Kind','kind',r=>human(r.kind)],['Sites','sites'],
      ['Devices',r=>r.members.map(i=>data.devices[i].device)],['Records',r=>r.members.length]]}
};
const tabs=new Map(),order=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
let current='sites',offset=0,sortKey=null,direction=1;
const size=40;
function switchView(key,specific='') {
  current=key;offset=0;sortKey=null;direction=1;
  const config=targets[key],select=$('filter');
  $('title').textContent=config.title;$('hint').textContent=config.hint;$('query').value='';
  $('export').href=key+'.csv';$('export').download=key+'.csv';$('export').textContent='Download all '+config.name.toLowerCase()+' (CSV)';
  for(const [name,item] of tabs) item.setAttribute('aria-pressed',String(name===key));
  select.replaceChildren(new Option(config.filter,''));
  for (const v of [...new Set(data[key].map(config.by))].sort(order.compare))
    select.add(new Option(key==='devices'?v:human(v),v));
  if (specific&&[...select.options].some(o=>o.value===specific)) select.value=specific;
  display();
}
function display() {
  const holder=$('table'),paging=$('paging'),config=targets[current],q=$('query').value.toLowerCase().trim();
  const matchingSites=new Set();
  if(current==='sites'&&q) for(const d of data.devices)
    if ([d.device,d.login_ip,d.reported_names,d.serials].some(x=>val(x).toLowerCase().includes(q))) matchingSites.add(d.site);
  const filter=$('filter').value,items=data[current].filter(r=>{
    if (filter&&config.by(r)!==filter) return false;
    if (!q||current==='sites'&&matchingSites.has(r.site)) return true;
    const texts=current==='overlaps'?[r.value,r.sites,human(r.kind),r.members.map(i=>data.devices[i].device)]:
      current==='devices'?[r.site,r.device,r.login_ip,r.serials,r.reported_names,r.models,r.software,r.platform,human(r.outcome)]:
      [r.site,human(r.source||r.expected_method),human(r.state),r.snapshot,r.job_sha256,r.snapshot_sha256];
    return texts.some(v=>val(v).toLowerCase().includes(q));
  });
  function read(row,k){return typeof k==='function'?k(row):row[k];}
  if (sortKey!=null) items.sort((a,b)=>direction*order.compare(val(read(a,sortKey)),val(read(b,sortKey))));
  const total=items.length;
  $('count').textContent=number(total)+(total===1?' result':' results');
  holder.replaceChildren();paging.replaceChildren();
  if (!total) {
    holder.append(node('p',current==='overlaps'&&!data.overlaps.length?'No repeated values in the verified returns.':'No records for this selection.','empty'));
    return;
  }
  const table=node('table'),head=table.createTHead().insertRow(),body=table.createTBody();
  table.setAttribute('aria-label',config.title);
  for(const [title,k] of config.columns) {
    const h=node('th');h.scope='col';
    if (k!=null) {
      const sort=control(title,()=>{direction=k===sortKey?-direction:1;sortKey=k;offset=0;display();},'sort');
      if (k===sortKey) {h.setAttribute('aria-sort',direction===1?'ascending':'descending');sort.append(direction===1?' ↑':' ↓');}
      h.append(sort);
    } else h.textContent=title;
    head.append(h);
  }
  for(const row of items.slice(offset,offset+size)) {
    const tr=body.insertRow();
    for(const [,k,draw] of config.columns) {
      const cell=tr.insertCell(),value=draw?draw(row):read(row,k);
      if (value instanceof Node) cell.append(value);else cell.textContent=val(value);
    }
  }
  holder.append(table);
  if (total>size) {
    const back=control('Previous',()=>{offset-=size;display();},'secondary');
    const next=control('Next',()=>{offset+=size;display();},'secondary');
    back.disabled=offset===0;next.disabled=offset+size>=total;
    paging.append(node('span',number(offset+1)+'–'+number(Math.min(total,offset+size))+' of '+number(total)),back,next);
  }
}
$('basis').onclick=basis;$('close').onclick=()=>$('detail').close();
$('query').oninput=$('filter').onchange=()=>{offset=0;display();};
$('lead').textContent=issued?'Separate site jobs · Batch '+data.batch.slice(0,12)+' · '+number(summary.planned)+' planned devices':
  'Independently verified snapshots · Operator-assigned labels';
for (const [key,item] of Object.entries(targets)) {
  const b=control(item.name,()=>switchView(key),'tab');
  b.id='tab-'+key;b.append(node('small',number(data[key].length)));tabs.set(key,b);$('tabs').append(b);
}
stat('Verified reports',number(summary.reports)+' / '+number(summary.sites),issued?'Expected site returns':'Supplied snapshots',()=>switchView('sites'));
stat('Returned devices',number(summary.devices)+(issued?' / '+number(summary.planned):''),number(summary.fresh)+' with parsed data this run',()=>switchView('devices'));
stat('Parsed tables',number(summary.parsed)+' / '+number(summary.requested),number(summary.earlier)+' earlier transactions',()=>switchView('sites'));
stat('Shared login IPs',number(summary.addresses),number(summary.overlaps)+(summary.overlaps===1?' repeated value':' repeated values')+' across sites',()=>switchView('overlaps'));
if(summary.review){
  const band=node('div',null,'review'),body=node('div');
  const missing=summary.sites-summary.reports,partial=summary.reports-(summary.states.verified||0);
  const notes=[];
  if(missing) notes.push(number(missing)+' unavailable '+(missing===1?'return':'returns'));
  if(partial) notes.push(number(partial)+' with gaps or earlier data');
  if(summary.overlaps) notes.push(number(summary.overlaps)+' repeated '+(summary.overlaps===1?'value':'values'));
  body.append(node('strong',notes.join(' · ')),node('p','Missing results cannot establish absence. Matching names, serials or IP addresses never join separate site records.'));
  band.append(body,summary.overlaps?control('Check overlaps →',()=>switchView('overlaps')):control('Review sources →',basis));
  $('attention').append(band);
}
switchView('sites');
