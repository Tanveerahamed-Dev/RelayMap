// Reviewed slot reservations, including time spent on local device processing.
const limitsPage={section:'Collection',key:'schedule',name:'Session limits',symbol:'slots',title:'Session limits',
  heading:'Device transactions',placeholder:'Search device, site or account'};
art.slots='M4 3v18M4 6h8v3H4 M11 12h10v3H11 M7 18h8v3H7';
const plainViewForSlots=standardView,plainSelectForSlots=select,plainChangeForSlots=changeRun;
const plainMetricsForSlots=metrics;
const slotTools=element('section',null,'slotTools');
slotTools.id='slotTools';
$('metrics').after(slotTools);
let showGroups=false;
const slotText=n=>n==null?'—':n<1000?n+' µs':n<1000000?(n/1000).toFixed(1)+' ms':(n/1000000).toFixed(2)+' s';
function slotTag(state) {
  return tag(state==='processed'?'Processed':state?human(state):'Unverified',
    state==='retained'||!state?'warn':'quiet');
}
function slotTime(r) {
  if (r.start_us==null) return '—';
  const range=Math.max(1,run.schedule.duration_us);
  const scale=t=>216*t/range;
  const graph=svg('svg',{viewBox:'0 0 220 22',class:'slotChart',width:220,height:22,role:'img',
    'aria-label':human(r.status)+' · Reserved '+slotText(r.start_us)+' to '+slotText(r.finish_us)});
  graph.append(svg('rect',{x:2,y:5,width:216,height:12,rx:4,fill:'#edf2f6'}));
  for (const x of [56,110,164]) graph.append(svg('path',{d:'M'+x+' 4v14',stroke:'#c4d5df'}));
  graph.append(svg('rect',{x:Math.min(216,2+scale(r.start_us)),y:5,width:Math.max(2,scale(r.held_us)),height:12,
      rx:3,fill:r.status==='complete'?'#117e73':'#ae671c'}));
  return graph;
}
function slotGroup(kind,name) {
  return (run.schedule.groups||[]).find(g=>g.kind===kind&&g.name===name);
}
function slotUsage(peak,limit) {
  return peak==null?'—':number(peak)+(limit?' / '+number(limit):'');
}
function slotDetail(r) {
  const summary=run.schedule;
  showModal(r.device,'Session limits · '+(r.state?human(r.state):'Unverified'),false);
  const host=$('detail');
  const session=run.connections.devices.find(s=>s.device===r.device);
  const site=slotGroup('site',r.site);
  if (r.start_us!=null) {
    const concurrent=summary.devices.filter(item=>item.device!==r.device&&item.admission<r.release&&item.release>r.admission);
    host.append(keyValues([
      ['Site',r.site],['Account',r.account],['Transaction',human(r.status)],['Discovery round',r.round],['Start event',r.admission],
      ['Finish event',r.release],['Reserved from',slotText(r.start_us)],['Released at',slotText(r.finish_us)],
      ['Slot held',slotText(r.held_us)],['Device work',elapsed(session.elapsed_ms)],
      ['Overall at start',slotUsage(r.active_at_start,summary.workers)],
      ['Site at start',slotUsage(r.site_at_start,site?.limit)],
      ['Account at start',slotUsage(r.account_at_start,summary.limits.per_account)]
    ]));
    host.append(note('What this measures','One reservation covers queued worker time, device work and the journal write. Overlapping reservations do not establish simultaneous logins.','info'));
    if (concurrent.length) localTable(host,'Overlapping reservations',[
      col('Device','device',o=>deviceLink(o.device,'@session')),col('Site','site'),col('Account','account'),
      col('From',o=>o.start_us,o=>slotText(o.start_us)),col('Until',o=>o.finish_us,o=>slotText(o.finish_us))
    ],concurrent,'No other reservations');
  } else {
    const msg=r.state==='retained'?'An earlier transaction supplied this device. It used no slot in this run.':
      r.state==='not_observed'?'No eligible discovery evidence. This device used no slot.':
      'This was a recovery. Its original reservation order is unverified.';
    host.append(note('No current reservation',msg,'notice'));
  }
  host.append(button('Inspect session evidence →',()=>inspect(r.device,'@session'),'outline'));
}
function slotSwitch(mode,focus=false,group=null) {
  showGroups=mode;
  select('schedule');
  if (group) {
    $('filter').value=group.kind+'/'+group.name;
    showRows();
  }
  if (focus) slotTools.querySelector('[aria-pressed="true"]')?.focus({preventScroll:true});
}
function slotTables(data) {
  const verified=data.state==='verified';
  const groups=data.groups||[];
  const groupMode=showGroups&&verified;
  const chooser=element('div',null,'slotChoice');
  chooser.setAttribute('role','group');
  chooser.setAttribute('aria-label','Limit views');
  for (const [text,mode] of [['Device timeline',false],['Sites and accounts',true]]) {
    const tab=button(text,()=>slotSwitch(mode,true),'slotTab');
    tab.setAttribute('aria-pressed',String(groupMode===mode));
    tab.disabled=!verified&&mode;
    chooser.append(tab);
  }
  slotTools.append(chooser,element('span',verified?'Scheduler elapsed time · '+slotText(data.duration_us):
    'Requested limits only','slotClock'));
  $('tableTitle').textContent=groupMode?'Peak use by group':verified?'Device transactions':'Planned assignments';
  const local=['toolkit','files'].includes(run.source);
  $('hint').textContent=!verified?data.scope:groupMode?
    'Select a group to inspect its devices. An empty limit has no additional group ceiling.':
    (local?'File replay. No network sessions. ':'')+'Bars include local processing. The last count shows occupied slots when each transaction started.';
  if (groupMode) {
    return rowSet([
      col('Group','name',r=>button(r.name,()=>slotSwitch(false,false,r))),
      col('Kind','kind',r=>human(r.kind)),col('Peak','peak'),col('Limit','limit'),
      col('Peak use',r=>r.limit?r.peak/r.limit:null,r=>r.limit?meter(r.peak,r.limit):'No group cap'),
      col('Listed','listed'),col('Processed','processed'),col('Retained','retained'),col('Unobserved','not_observed')
    ],groups,{filters:makeFilters(groups.map(g=>g.kind),'All groups'),filter:g=>g.kind});
  }
  const items=[...data.devices].sort((a,b)=>(a.admission??Infinity)-(b.admission??Infinity));
  const base=[col('Device','device',r=>button(r.device,()=>slotDetail(r))),col('Site','site'),col('Account','account')];
  if (!verified) return rowSet([...base,
    col('Site limit',r=>data.limits.sites?.find(s=>s.name===r.site)?.limit),
    col('Account limit',()=>data.limits.per_account)],items);
  const cols=[base[0],col('Work','state',r=>r.state==='processed'&&r.status!=='complete'?
    stack(slotTag(r.state),human(r.status)):slotTag(r.state)),base[1],base[2],col('Round','round'),
    col('Start','start_us',r=>r.start_us==null?'—':slotText(r.start_us)),
    action('Reservation',slotTime),col('Held','held_us',r=>slotText(r.held_us)),
    col('At start','active_at_start'),action('Evidence',r=>button('Details →',()=>slotDetail(r)))];
  const filters=makeFilters(items.map(r=>r.state),'All devices');
  for (const g of groups) filters.push([g.kind+'/'+g.name,human(g.kind)+' · '+g.name]);
  return {filters,custom:(query,filter)=>{
    const [key,value]=filter.split('/');
    return rowSet(cols,items.filter(r=>
      (!filter||(value?r[key]===value:r.state===filter))&&stringMatch([r.device,r.site,r.account,r.state,r.status],query)));
  }};
}
standardView=function(key){
  if (key==='schedule'&&run.schedule) return slotTables(run.schedule);
  return plainViewForSlots(key);
};
metrics=function(){
  if (view.key!=='schedule'||!run.schedule) return plainMetricsForSlots();
  const data=run.schedule;
  const verified=data.state==='verified';
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  metric('Peak slots',slotUsage(data.peak,data.workers),verified?'Overall worker limit':'Limit '+data.workers+' · peak unknown','slots','teal');
  metric('Processed',number(data.processed),number(data.devices.length)+' listed devices','devices','blue');
  metric('Sites',number(data.limits.sites?.length||0),'With individual limits','network','violet');
  metric('Per account',number(data.limits.per_account),data.limits.per_account?'Across all sites':'No additional cap','layers','amber');
};
select=function(key) {
  if (key==='schedule'&&!run.schedule) key='inventory';
  slotTools.replaceChildren();
  slotTools.hidden=key!=='schedule';
  plainSelectForSlots(key);
  if (run.schedule&&['connections','inventory'].includes(view.key)) {
    $('extra').append(button('Session limits →',()=>slotSwitch(false),'link'));
  }
};
changeRun=function(index) {
  const pos=pages.indexOf(limitsPage);
  if (pos>=0) pages.splice(pos,1);
  if (runs[index].schedule) pages.splice(pages.findIndex(p=>p.key==='connections')+1,0,limitsPage);
  plainChangeForSlots(index);
};
const originalSlotExport=exportRows;
exportRows=function() {
  if (view.key!=='schedule'||showGroups||!exported||run.schedule.state!=='verified') return originalSlotExport();
  const previous=exported;
  exported={items:previous.items,columns:[
    col('Device','device'),col('Work','state'),col('Site','site'),col('Account','account'),col('Round','round'),
    col('Transaction status',r=>r.state==='processed'?r.status:null),
    col('Admission event','admission'),col('Release event','release'),col('Start (us)','start_us'),
    col('Finish (us)','finish_us'),col('Held (us)','held_us'),col('Overall at start','active_at_start'),
    col('Site at start','site_at_start'),col('Account at start','account_at_start')
  ]};
  try {originalSlotExport();} finally {exported=previous;}
};
$('export').removeEventListener('click',originalSlotExport);
$('export').addEventListener('click',exportRows);
changeRun(active);
