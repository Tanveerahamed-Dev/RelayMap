// The collector has already recomputed the trigger of each approved transaction.
const roundsPage={section:'Collection',key:'rounds',name:'Discovery rounds',symbol:'steps',
  title:'Discovery rounds',heading:'Device decisions',placeholder:'Search devices, serials, IPs or causes'};
art.steps='M3 3h5v5H3z M16 9h5v5h-5z M3 16h5v5H3z M8 5h4v6h4 M12 11v7H8';
const roundsNav=navigation,roundsView=standardView,roundsCount=countFor,
  roundsSelect=select,roundsMetrics=metrics,roundsChange=changeRun;
const roundsPanel=element('section',null,'roundsPanel');
roundsPanel.id='roundControls';roundsPanel.setAttribute('aria-label','Discovery rounds');
$('metrics').after(roundsPanel);
const roundLabels=new Map([
  ['history_seed','History seed'],['seed','Configured seed'],['observed','Observation'],
  ['retained','Earlier transaction'],['continued','Continued'],['not_observed','No trigger'],
  ['interrupted','Interrupted'],['unverified_origin','Unverified origin'],
  ['history_serial_changed','Serial changed'],['history_serial_unconfirmed','Serial unavailable'],
  ['history_platform_unconfirmed','Profile unconfirmed'],['selected','This run']
]);
const roundHuman=k=>roundLabels.get(k)||human(k);
function roundModel(snapshot) {
  if (!snapshot.rounds) return null;
  const history=snapshot.history_seeds;
  const checks=new Map((history?.decisions||[]).map(x=>[x.device,x]));
  const earlier=new Set(snapshot.continuation?.retained||[]);
  const rows=snapshot.discovery.map((r,i)=>{
    const d=snapshot.devices[i],check=checks.get(r.device);
    const basis=r.reason==='retained'?'retained':earlier.has(r.device)?'continued':
      snapshot.source==='recovery'?'recovery':'selected';
    const group=basis==='retained'||basis==='continued'?'earlier':r.round==null?'waiting':String(r.round);
    const status=check?check.recorded_match?check.confirmed?'confirmed':'previous_match':
      check.error||'unknown':null;
    return {...r,check,status,basis,group,outcome:r.reason==='not_observed'?'not_scheduled':d.status,
      parsed:d.results.filter(x=>x.status==='ok').length,requested:d.results.length};
  });
  const sizes=new Map();
  for (const r of rows) sizes.set(r.group,(sizes.get(r.group)||0)+1);
  const groups=[...sizes.entries()].sort(([a],[b])=>sorter.compare(a,b));
  return {rows,groups,history,blocked:rows.reduce((n,r)=>n+r.conflicts,0),
    first:rows.filter(r=>r.group==='1').length,triggered:rows.filter(r=>r.reason==='observed'&&r.group!=='earlier').length};
}
const roundModels=runs.map(roundModel);
let roundFilter='';
function roundDigest(labelText,hash) {
  if (hash) $('detail').append(element('h3',labelText),element('code',hash,'hash'));
}
function roundBasis(snapshot) {
  const review=snapshot.history_seeds;
  showModal('Historical seed review','Reconstruction checks this run. Use the earlier snapshot to verify the historical source separately.',false);
  const body=$('detail'),prior=review.basis;
  body.append(keyValues([['Earlier snapshot',prior.id],['Earlier source',origins.get(prior.source)],
    ['Finished',iso(prior.finished)],['Window',review.days?number(review.days)+' days':'Since '+review.since+' UTC'],
    ['Additional starts',review.decisions.length],['Current confirmations',review.confirmed]]));
  roundDigest('Earlier snapshot SHA-256',prior.sha256);
  roundDigest('Seed review SHA-256',review.sha256);
  body.append(note('What this authorizes','Only explicitly selected inventory entries can start earlier. Each guarded device must return the same profile and serial before follow-ups.','info'));
}
function roundDetail(r,index=active) {
  const source=runs[index],check=r.check;
  const stamp=r.round?('Round '+r.round):roundHuman(r.reason);
  showModal(r.device+' · '+stamp,r.host+' · '+roundHuman(r.basis),false);
  const body=$('detail'),bar=element('div',null,'roundActions');
  bar.append(badge(r.outcome),button('Session evidence →',()=>inspect(r.device,'@session',null,index)));
  body.append(bar,keyValues([['Decision',roundHuman(r.reason)],['Approved evidence',r.eligible_via.map(human)],
    ['Parsed requests',r.parsed+' / '+r.requested],['Eligible rows',r.eligible_rows],['Conflicting rows',r.conflicts]]));
  if (check) {
    const current=check.transaction==='selected';
    body.append(note(check.recorded_match?(current?'Identity confirmed':'Earlier identity evidence'):roundHuman(check.error),
      !current?'Review the original transaction time. This is not a new confirmation.':
      check.confirmed?'Follow-up requests were eligible after the version response.':
      'No follow-up was permitted without confirmation. Check the recorded delivery of the version request.',
      check.confirmed?'info':'notice'));
    body.append(keyValues([['Expected serial',check.serial],['Earlier profile',platformNames.get(check.platform)||check.platform],
      ['Prior round',check.round],['Version captured',iso(check.captured)],['Follow-up attempts',check.after_version]]));
    const controls=element('div',null,'roundActions');
    controls.append(button('Review source →',()=>roundBasis(source)),
      button('Version evidence →',()=>inspect(r.device,'version',null,index)));
    body.append(controls);
    roundDigest('Earlier version SHA-256',check.version_sha256);
    roundDigest('Recorded version SHA-256',check.observed_sha256);
  }
  for (const [labelText,records,total] of [
    ['Earliest qualifying records',r.evidence,r.eligible_rows],['Conflicting identities',r.blocked||[],r.conflicts]
  ]) {
    if (!records.length) continue;
    localTable(body,labelText,[col('Reporting device','device'),col('Evidence','via',t=>human(t.via)),
      col('Source table','dataset'),col('Row','row'),col('Time basis',t=>roundHuman(t.basis||'selected')),
      action('Evidence',t=>button('Inspect row →',()=>inspect(t.device,t.dataset,t.row,index)))],records);
    if (records.length<total) body.append(element('p','Showing '+number(records.length)+' of '+number(total)+' records.','muted'));
  }
  if (r.reason==='not_observed') body.append(note('No qualifying observation',
    'A missing or rejected table can prevent discovery. This result cannot establish that the device is absent.','notice'));
}
function roundFlag(r) {
  const text=roundHuman(r.reason);
  return tag(text,r.reason==='observed'?'good':r.reason==='history_seed'?'blue':
    r.round==null&&r.reason!=='retained'?'warn':'quiet');
}
function roundState(r) {
  if (!r.check) return '—';
  return tag(r.check.confirmed?'Confirmed':r.check.recorded_match?'Earlier match':roundHuman(r.status),
    r.check.confirmed?'good':r.check.recorded_match?'quiet':'warn');
}

function roundControls(model) {
  roundsPanel.replaceChildren();
  const list=element('div',null,'roundList');
  for(const [key,size] of [['',model.rows.length],...model.groups]) {
    const caption=key===''?'All devices':key==='waiting'?'No round':key==='earlier'?'Earlier':'Round '+key;
    const b=button('',()=>{
      const y=window.scrollY;roundFilter=key;select('rounds');
      $('round-'+key).focus({preventScroll:true});window.scrollTo(0,y);
    },'roundButton');
    b.id='round-'+key;
    b.setAttribute('aria-pressed',String(roundFilter===key));
    b.append(element('span',caption),element('strong',number(size)));list.append(b);
  }
  roundsPanel.append(list);
  if (model.history) {
    const h=model.history,review=element('div',null,'roundReview');
    review.append(element('strong','History seeds'),
      element('span',number(h.confirmed)+' of '+number(h.decisions.length)+' confirmed in this run'),
      button('Review basis →',()=>roundBasis(run)));
    roundsPanel.append(review);
  }
  const activeButton=$('round-'+roundFilter);
  if (activeButton) list.scrollLeft=Math.max(0,activeButton.offsetLeft-list.offsetLeft-6);
}
function roundRows(model) {
  roundControls(model);
  $('hint').textContent='A round records eligibility. Open a device to check its source rows, prior serial or reason for waiting.';
  const selected=roundFilter?model.rows.filter(r=>r.group===roundFilter):model.rows;
  const columns=[col('Device','device',r=>stack(button(r.device,()=>roundDetail(r)),r.host)),
    col('Decision','reason',roundFlag),col('Round','round'),col('Collection','outcome',r=>badge(r.outcome))];
  if (model.history) columns.push(col('Identity','status',roundState),col('Prior serial',r=>r.check?.serial));
  columns.push(col('Parsed',r=>r.parsed+' / '+r.requested));
  if (model.rows.some(r=>r.evidence.length)) columns.push(
    col('From device',r=>[...new Set(r.evidence.map(t=>t.device))]),
    col('Evidence',r=>[...new Set(r.evidence.map(t=>human(t.via)))]));
  if (model.blocked) columns.push(col('Conflicts','conflicts'));
  columns.push(col('Address','host'),col('Transaction','basis',r=>roundHuman(r.basis)));
  return rowSet(columns,selected,{
    filters:[['','All decisions'],...[...new Set(selected.map(r=>r.reason))].sort().map(k=>[k,roundHuman(k)])],
    filter:r=>r.reason,search:r=>[r.device,r.host,r.reason,r.check?.serial,r.status,r.eligible_via,r.evidence,r.blocked,
      roundHuman(r.reason),r.status?roundHuman(r.status):null,r.basis,r.outcome]});
}
navigation=function() {
  const old=pages.indexOf(roundsPage);
  if (old!==-1) pages.splice(old,1);
  if (run.rounds) pages.splice(pages.findIndex(p=>p.key==='inventory')+1,0,roundsPage);
  roundsNav();
};
countFor=function(key) {
  return key==='rounds'?roundModels[active]?.rows.length:roundsCount(key);
};
standardView=function(key) {
  return key==='rounds'&&run.rounds?roundRows(roundModels[active]):roundsView(key);
};
metrics=function() {
  if (view.key!=='rounds'||!run.rounds) return roundsMetrics();
  const m=roundModels[active],sizes=new Map(m.groups);
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('First round',number(m.first),'Configured and reviewed','devices','blue');
  metric('From evidence',number(m.triggered),'Later rounds','linked','teal');
  metric('No round',number(sizes.get('waiting')||0),'Check missing observations','gaps','amber');
  metric('Conflicts',number(m.blocked),'Excluded identity reports','check','violet');
};
select=function(key) {
  if (key==='rounds'&&!run.rounds) key='inventory';
  roundsPanel.hidden=key!=='rounds';
  if (roundsPanel.hidden) roundsPanel.replaceChildren();
  roundsSelect(key);
  if (run.rounds&&view.key==='inventory') $('extra').append(button('Review discovery →',()=>{
    roundFilter='';select('rounds');
  }));
};
changeRun=function(index) {roundFilter='';roundsChange(index);};
changeRun(active);
if (run.rounds&&(location.hash==='#discovery'||(!location.hash&&run.history_seeds&&runs.length===1))) select('rounds');
