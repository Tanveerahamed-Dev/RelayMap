// Display acquisition age independently of whether individual tables parsed.
for (const [key,value] of [
  ['selected','Selected'],['continued','From recovery'],['retained','Retained'],
  ['retained_evidence','Includes older evidence'],['mixed_baseline','Earlier evidence in baseline'],
  ['not_refreshed','Not refreshed']
]) terms.set(key,value);
const timePage={section:'Collection',key:'freshness',name:'Evidence age',symbol:'details',
  title:'Evidence by collection time',heading:'Device transactions',placeholder:'Find device, status or snapshot ID'};
descriptions.freshness='These times refer to local acquisition or import. A file import cannot establish when the originating device was observed.';
const normalTimeRun=changeRun,normalTimeView=standardView,normalTimeCount=countFor;
const normalTimeMetrics=metrics,normalTimeDetails=compareDetail,normalTimeDevice=deviceLink,normalTimeSelect=select;
const ageNotice=element('section',null,'ageNotice');
ageNotice.id='ageNotice';
$('metrics').before(ageNotice);
const ageIndexes=runs.map(data=>new Map((data.freshness||[]).map(row=>[row.device,row])));
function badgeTime(row) {
  return tag(human(row.basis),row.basis==='selected'?'quiet':'warn');
}
function freshnessDetails(row,index=active) {
  const source=runs[index];
  showModal(row.device+' · Evidence age',human(row.basis),false);
  const panel=$('detail');
  panel.append(keyValues([
    ['Address',row.host],['Transaction in snapshot',row.snapshot],['Earlier snapshot SHA-256',row.source_sha256],
    ['Started',iso(row.started)],['Finished',iso(row.finished)],['Input',origins.get(source.original_source||source.source)],
    ['Responses recorded',row.evidence],['Parsed datasets',row.parsed],['Requested datasets',row.requested],
    ['Immediate parent',source.refresh.parent_id],['Parent SHA-256',source.refresh.parent_sha256],
    ['Parent finished',iso(source.refresh.parent_finished)]
  ]));
  const trace=source.discovery.find(t=>t.device===row.device);
  if (row.basis==='retained') {
    panel.append(note('Earlier transaction','This device was not selected. It received no new request in this refresh.','notice'));
  } else if (row.basis==='continued') {
    panel.append(note('From recovery','The completed transaction was retained when the interrupted refresh continued.','notice'));
  } else if (trace) {
    panel.append(note('Selection',human(trace.reason)+(trace.round?' · Round '+trace.round:'')+
      (trace.evidence.some(r=>r.basis==='retained')?' · Uses an explicitly allowed earlier observation.':''),'info'));
  }
  panel.append(button('Inspect evidence →',()=>inspect(row.device,'@session',null,index)));
}
function timeBanner() {
  ageNotice.replaceChildren();
  ageNotice.hidden=!run.refresh;
  if (!run.refresh) return;
  const info=run.refresh;
  const retained=run.freshness.filter(r=>r.basis==='retained').length;
  const recovered=run.freshness.filter(r=>r.basis==='continued').length;
  const line=element('div');
  line.append(element('strong','Selective refresh'),
    element('span',number(info.selected.length)+' selected · '+number(retained)+' retained'+
      (recovered?' · '+number(recovered)+' from recovery':'')));
  ageNotice.append(line,button('Evidence age →',()=>select('freshness')),
    element('p','Parent '+info.parent_id.slice(0,12)+' · '+iso(info.parent_finished)+' · '+
      (info.allow_retained_discovery?'Earlier discovery evidence permitted.':'Discovery uses selected transactions only.')+
      (retained?' Retained devices have no new observations.':'')));
}
deviceLink=function(name,key,row){
  const link=normalTimeDevice(name,key,row);
  const age=ageIndexes[active].get(name);
  if (!age || age.basis==='selected'||!(link instanceof Element)) return link;
  link.classList.add('olderDevice');
  link.title=human(age.basis)+' · '+iso(age.started);
  link.setAttribute('aria-label',name+' · '+human(age.basis));
  return link;
};
standardView=function(key){
  if (key==='freshness'&&run.freshness) return rowSet([
    deviceCol,col('Basis','basis',badgeTime),col('Processed','started',r=>iso(r.started)),
    stageCol,col('Parsed',r=>r.parsed+'/'+r.requested,r=>meter(r.parsed,r.requested)),
    col('Responses','evidence'),col('Snapshot','snapshot',r=>mono(r.snapshot.slice(0,12))),
    action('History',r=>button('Details →',()=>freshnessDetails(r)))
  ],run.freshness,{filters:makeFilters(run.freshness.map(r=>r.basis),'All transactions'),filter:r=>r.basis,
                  search:r=>[r.device,r.host,r.status,r.basis,r.snapshot,r.started,r.source_sha256]});
  const table=normalTimeView(key);
  if (!run.freshness||!table) return table;
  const ageOf=r=>ageIndexes[active].get(r.device?.name||r.device||r.name||r.source);
  const basis=col('Basis',r=>ageOf(r)?.basis,r=>ageOf(r)?badgeTime(ageOf(r)):'—');
  if (table.custom && ['search','tables'].includes(key)) {
    const prior=table.custom;
    table.custom=(...args)=>{
      const result=prior(...args);
      result.columns.splice(1,0,basis);
      return result;
    };
  }
  if (!table.columns) return table;
  if (['gaps','neighbors','interfaces','addresses','components','peers','routing','checks'].includes(key))
    table.columns.splice(1,0,basis);
  if (key==='inventory'||key==='connections') {
    table.columns.splice(1,0,basis);
    if (key==='connections') {
      table.items=table.items.map(r=>r.basis==='retained'?{...r,attempted:null,depth:null,sent:null,
        uncertain:null,elapsed_ms:null,login_ms:null}:r);
      for (let i=0;i<table.columns.length;i++) {
        if (table.columns[i].name==='Attempted') table.columns[i]=col('Attempted',r=>
          r.retained?'Prior evidence':r.attempted==null?'Unknown':r.attempted?'Yes':'No');
      }
    }
  }
  if (key==='changes') table.items.sort((a,b)=>Number(a.kind==='not_refreshed')-Number(b.kind==='not_refreshed'));
  return table;
};
compareDetail=function(row) {
  if (row.kind!=='not_refreshed') return normalTimeDetails(row);
  showModal('Not refreshed',row.device+' · '+human(row.dataset),false);
  const age=ageIndexes[1].get(row.device);
  $('detail').append(note('No new comparison','The after table was retained from a prior run. Its values cannot establish stability or a change.','notice'),
    keyValues([['Source snapshot',age.snapshot],['Prior transaction',iso(age.started)],['Response SHA-256',row.after_sha256]]),
    button('View retained table →',()=>inspect(row.device,row.dataset,null,1)));
};
metrics=function(){
  if (!run.freshness || !['inventory','freshness'].includes(view.key)) return normalTimeMetrics();
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  const current=run.freshness.filter(r=>r.basis==='selected');
  const prior=run.freshness.filter(r=>r.basis!=='selected');
  const parsed=current.reduce((n,r)=>n+r.parsed,0);
  const asked=current.reduce((n,r)=>n+r.requested,0);
  metric('Selected now',number(current.length),number(run.freshness.length)+' devices in snapshot','devices','teal','freshness');
  metric('Earlier transactions',number(prior.length),'No new request','details','amber','freshness');
  metric('Parsed now',number(parsed)+' / '+number(asked),'Current datasets only','table','blue','freshness');
  metric('Current gaps',number(asked-parsed),'Selected transactions','gaps','violet','gaps');
};
countFor=function(key) {
  if (key==='freshness') return run.freshness?.filter(r=>r.basis!=='selected').length;
  return normalTimeCount(key);
};
select=function(key) {
  normalTimeSelect(key);
  if (run.freshness?.some(r=>r.basis!=='selected')) $('summary').replaceChildren(tag('Mixed collection times','warn'));
};
changeRun=function(index){
  const previous=view?.key;
  normalTimeRun(index);
  const pos=pages.findIndex(p=>p.key==='freshness');
  if (pos>=0) pages.splice(pos,1);
  if (run.freshness) pages.splice(1,0,timePage);
  timeBanner();
  navigation();
  select(previous==='freshness'&&run.freshness?'freshness':(pages.some(p=>p.key===view?.key)?view.key:'inventory'));
};
function showReceiptAge() {
  const panel=$('detail');
  if (!dialog.open || panel.querySelector('#ageProof') || $('datasets').hidden) return;
  const name=$('modalTitle').textContent;
  const index=runs.length===2?($('identity').textContent.startsWith('Before')?0:1):active;
  const row=ageIndexes[index].get(name);
  if (!row) return;
  const source=runs[index];
  const origin=source.discovery.find(d=>d.device===name);
  const prior=origin?.evidence.some(e=>e.basis==='retained');
  const evidence=element('div',null,'ageProof');
  evidence.id='ageProof';
  evidence.append(badgeTime(row),element('span',iso(row.started)+' · '+row.snapshot.slice(0,12)),
                  button('History →',()=>freshnessDetails(row,index)));
  if (prior) evidence.append(element('span','Earlier discovery evidence used','priorWarning'));
  panel.prepend(evidence);
}
new MutationObserver(showReceiptAge).observe($('detail'),{childList:true});
changeRun(active);
