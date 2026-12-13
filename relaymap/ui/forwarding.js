// Cisco forwarding views use only the selected device. No network operations.
const ffPage={section:'Collection',key:'forwarding',name:'Forwarding',symbol:'ffRoute',
  title:'Forwarding evidence',heading:'Captured forwarding tables',placeholder:'Filter device, scope, table or reason'};
const ffBase={standardView,navigation,select,metrics,countFor};
art.ffRoute='M2 12h12 M10 8l4 4-4 4 M6 12l6-8h9 M18 1l3 3-3 3 M6 12l6 8h9 M18 17l3 3-3 3';
const ffPane=element('section',null,'ffPane');
ffPane.hidden=true;ffPane.id='ffPane';
ffPane.setAttribute('aria-label','Forwarding evidence');
$('metrics').after(ffPane);
const ffText={
  fib:'Forwarding table',cef_detail:'Detailed CEF',forwarding_adjacency:'Forwarding adjacencies',
  same_observations:'Paths agree',different_prefixes:'Different prefixes',different_next_hops:'Different next hops',
  interface_unknown:'Interface missing',different_interfaces:'Interfaces differ',different_actions:'Actions differ',
  unresolved_route:'Unresolved routing context',insufficient_evidence:'Insufficient evidence',unknown:'Unknown',
  no_matching_prefix:'No match in captured rows',scope_unavailable:'Required scope unavailable',candidate_limit:'Too many candidate paths',
  adjacency_unavailable:'Adjacency data unavailable',adjacency_candidate_limit:'Too many adjacency matches',
  marked_prefix:'Asterisk in source',routing_context_unverified:'Routing instance unverified',null_interface:'Null interface',
  earlier_or_recovered:'Earlier or recovered data',adjacency_needs_review:'Review adjacent records',
  observed:'Matching records',different_rewrites:'Rewrites differ',duplicate_slot:'Repeated slot',unobserved:'No matching row',
  via:'Via',no_route:'No route',other_context:'Other context',incomplete_output:'Incomplete display'
};
const ffLabel=value=>ffText[value]||human(value);
const ffIsFib=key=>key==='fib'||key==='cef_detail';
const ffGet=(d,key)=>d.results.find(t=>t.dataset===key);
const ffSlot=(bits,index)=>bits.length>0&&Boolean(bits.charCodeAt(index>>>3)&(1<<(index%8)));
const ffLimit=256;
let ffActive,ffChoice,ffQuery='',ffResult=null;
function ffPath(n,hop,iface,star) {
  const token=hop||null, value=(token||'').toLowerCase();
  const action=['receive','attached','drop','no route','multicast'].includes(value)?value.replaceAll(' ','_'):token?'via':'unknown';
  return {row:n,action,token,interface:iface||null,marked:star};
}
function ffWinner(device,dataset,address,rib) {
  const table=ffGet(device,dataset);
  const result={state:'unavailable',scope:null,candidates:0,paths:[],prefix:null};
  if(table?.status!=='ok')return result;
  const wanted=device.platform==='cisco_ios'?'':'default';
  result.scope=rib?wanted||'unlabelled':table.forwarding_proof.scope;
  const marks=atob(table.forwarding_proof?.starred||'');
  let best=-1, scope=false;
  table.rows.forEach((r,i)=>{
    if(rib&&r.vrf!==wanted)return;
    scope=true;
    const length=Number(r.prefix_length), base=rib?r.network:r.ip_address;
    if(length<best)return;
    const span=2**(32-length), network=ipv4(base);
    if(network===null||address<network||address>=network+span)return;
    if(length>best){best=length;result.paths=[];result.candidates=0;result.prefix=base+'/'+length;}
    if(rib){
      if(++result.candidates>ffLimit)return;
      const path=ffPath(i+1,r.nexthop_ip,r.nexthop_if,false);
      path.protocol=r.protocol;
      const ios=device.platform==='cisco_ios';
      if(r.protocol===(ios?'C':'direct'))path.action='attached';
      else if(r.protocol===(ios?'L':'local'))path.action='receive';
      else if(r.nexthop_vrf||r.tunnelid||r.segid||r.encap)path.action='other_context';
      else if(!r.nexthop_ip||ipv4(r.nexthop_ip)===null)path.action='unknown';
      result.paths.push(path);
    }else{
      r.nexthop.forEach((hop,n)=>{
        if(++result.candidates<=ffLimit)result.paths.push(ffPath(i+1,hop,r.interface[n],ffSlot(marks,i)));
      });
    }
  });
  result.state=!scope?'scope_unavailable':result.candidates>ffLimit?'candidate_limit':best<0?'no_matching_prefix':'matched';
  if(!scope)result.scope=null;
  if(result.state!=='matched')result.paths=[];
  return result;
}
function ffCompare(a,b){
  if(a.state!=='matched'||b.state!=='matched')return 'insufficient_evidence';
  if(a.prefix!==b.prefix)return 'different_prefixes';
  if(a.paths.some(p=>['other_context','unknown'].includes(p.action)))return 'unresolved_route';
  const all=[...a.paths,...b.paths];
  const signature=(paths,ports)=>JSON.stringify(paths.map(p=>JSON.stringify(
    [p.action,p.action==='via'?p.token:null,ports?p.interface:null])).sort());
  if(signature(a.paths,false)!==signature(b.paths,false))return all.every(p=>p.action==='via')?'different_next_hops':'different_actions';
  if(all.some(p=>!p.interface))return 'interface_unknown';
  return signature(a.paths,true)===signature(b.paths,true)?'same_observations':'different_interfaces';
}
function ffAdjacency(device,fib) {
  const table=ffGet(device,'forwarding_adjacency');
  if(!table)return {state:'not_selected',observations:[]};
  if(table.status!=='ok')return {state:'unavailable',observations:[]};
  const key=(h,i)=>JSON.stringify([h,i]), lookup=new Map();
  for(const p of fib.paths)if(p.action==='via'&&p.interface)
    lookup.set(key(p.token,p.interface),{hop:p.token,interface:p.interface,rows:[]});
  if(!lookup.size)return {state:'no_joinable_pair',observations:[]};
  let count=0;
  for(let i=0;i<table.rows.length;++i){
    const r=table.rows[i],target=lookup.get(key(r.nexthop,r.interface));
    if(!target)continue;
    if(++count>ffLimit)return {state:'candidate_limit',observations:[]};
    target.rows.push({row:i+1,rewrite:r.rewrite,slot:r.slot||null});
  }
  let state='observed';
  const observations=[...lookup.values()].sort((a,b)=>a.hop<b.hop?-1:a.hop>b.hop?1:a.interface<b.interface?-1:a.interface>b.interface?1:0);
  for(const group of observations){
    const rows=group.rows;
    group.state=!rows.length?'unobserved':new Set(rows.map(r=>r.slot)).size!==rows.length?'duplicate_slot':
      new Set(rows.map(r=>r.rewrite.toLowerCase())).size!==1?'different_rewrites':'observed';
    if(group.state!=='observed')state='needs_review';
  }
  return {state,observations};
}
function ffDecision(device,key,address) {
  const target=ipv4(address);
  const routing=ffWinner(device,'routes',target,true),forwarding=ffWinner(device,key,target,false);
  const comparison=ffCompare(routing,forwarding),adjacency=ffAdjacency(device,forwarding);
  const review=[];
  const scope=run.forwarding.coverage.find(r=>r.device===device.name&&r.dataset===key);
  if(scope.basis!=='current')review.push('earlier_or_recovered');
  if(comparison!=='same_observations')review.push(comparison);
  if(forwarding.paths.some(p=>p.marked))review.push('marked_prefix');
  if(forwarding.paths.some(p=>p.interface==='Null0'))review.push('null_interface');
  if([routing.scope,forwarding.scope].includes('unlabelled'))review.push('routing_context_unverified');
  if(!['not_selected','observed','no_joinable_pair'].includes(adjacency.state))review.push('adjacency_'+adjacency.state);
  const evidence=(selection,decision)=>{
    const t=ffGet(device,selection);
    const meta=t?{status:t.status,error:t.error,rows:t.status==='ok'?t.rows.length:null,sha256:t.sha256,captured:t.captured,delivery:t.delivery}:
      {status:'not_selected',error:null,rows:null,sha256:null};
    return {...meta,...decision};
  };
  return {snapshot:run.id,device:device.name,address,basis:scope.basis,table:key,comparison,review,
    routing:evidence('routes',routing),forwarding:evidence(key,forwarding),
    adjacency:evidence('forwarding_adjacency',{...adjacency,scope:'unlabelled'}),
    scope:'Comparison of captured fields only. Delivery, current forwarding and hardware programming are unknown.'};
}

function ffCard(device,side,dataset,record,kind) {
  const box=element('article',null,'ffCard '+kind);
  const source=ffGet(device,dataset);
  const title=element('div',null,'ffHead');
  title.append(element('h3',side),element('span',record.scope?human(record.scope):'Scope unknown','muted'));
  box.append(title);
  if(source)box.append(button(source.command,()=>inspect(device.name,dataset),'ffCmd'));
  if(record.state!=='matched') {
    box.append(note(ffLabel(source?.error||(!source?'not_selected':record.state)),
      'No accepted best prefix is available for this lookup.','notice'));
    return box;
  }
  box.append(element('div',record.prefix,'ffPrefix'));
  const list=element('div',null,'ffPaths');
  for (const row of record.paths){
    const item=button('',()=>inspect(device.name,dataset,row.row),'ffPath');
    item.dataset.row=row.row;
    const via=row.action==='via'?row.token:ffLabel(row.action);
    item.append(stack(mono(via),row.interface||'Interface unknown'));
    if(row.marked)item.append(tag('Marked *','warn'));
    if(row.protocol)item.append(element('small',row.protocol));
    item.append(element('strong','Row '+number(row.row)+' →'));
    list.append(item);
  }
  box.append(list);
  return box;
}
function ffDisplay(panel,device,choice,address) {
  panel.replaceChildren();
  ffResult=ffDecision(device,choice,address);
  const result=ffResult;
  const head=element('div',null,'ffStatus');
  head.append(tag(ffLabel(result.comparison),result.review.length?'warn':'good'));
  const remarks=result.review.filter(r=>r!==result.comparison);
  head.append(element('span',remarks.length?remarks.map(ffLabel).join(' · '):'Selected fields only. Delivery is unknown.'));
  const save=button('Save lookup JSON',()=>saveBlob('RelayMap-lookup-'+run.id.slice(0,10)+'.json',
    [JSON.stringify(result,null,2)+'\n'],'application/json'),'outline compact');
  save.id='ffSave';head.append(save);
  const cards=element('div',null,'ffCards');
  cards.append(ffCard(device,'Routing · RIB','routes',result.routing,'rib'),
    ffCard(device,'Forwarding · FIB',choice,result.forwarding,'fib'));
  panel.append(head,cards);
  const groups=result.adjacency.observations;
  if(groups.length) {
    const box=element('section',null,'ffAdj');
    box.append(element('h3','Forwarding adjacencies'),
      element('p','Exact next hop and interface. Module observations are separate. The display has no routing-instance label.','muted'));
    for(const group of groups){
      const line=element('div',null,'ffGroup');
      line.append(stack(mono(group.hop),group.interface),tag(ffLabel(group.state),group.state==='observed'?'quiet':'warn'));
      const positions=element('div',null,'ffMatches');
      for(const row of group.rows) {
        const hit=button((row.slot?'Slot '+row.slot:'No slot label')+' · '+row.rewrite+' →',
          ()=>inspect(device.name,'forwarding_adjacency',row.row),'ffMac');
        hit.dataset.row=row.row;positions.append(hit);
      }
      line.append(positions);box.append(line);
    }
    panel.append(box);
  }
  panel.append(element('p','A saved observation cannot establish current forwarding, hardware installation or packet delivery.','ffLimit'));
}
function ffForm() {
  ffPane.replaceChildren();
  const sources=run.forwarding.coverage.filter(t=>ffIsFib(t.dataset));
  const names=[...new Set(sources.map(v=>v.device))];
  if(!names.length){
    ffPane.append(note('Only adjacency evidence selected','The table below contains the captured evidence. No route lookup is available.','info'));
    return;
  }
  if(!names.includes(ffActive))ffActive=names[0];
  const box=element('section',null,'ffBox');
  const form=element('form',null,'ffForm');
  const device=picker(names.map(v=>[v,v]),ffActive,'ffDevice');
  const dataset=picker([],null,'ffTable');
  const address=element('input');
  address.id='ffAddress';address.autocomplete='off';address.spellcheck=false;
  address.value=ffQuery;address.type='text';address.placeholder='IPv4 destination';
  const apply=element('button','Compare','ffApply');
  apply.type='submit';apply.id='ffCompare';
  const panel=element('div',null,'ffBody');
  panel.id='ffResult';panel.setAttribute('aria-live','polite');
  const quick=element('div',null,'ffQuick');
  function blank(){
    ffResult=null;
    panel.replaceChildren(element('p','Compare the longest matching entries without sending any traffic. Only the ordinary routing table is eligible.','ffIntro'));
  }
  function compare(){
    ffQuery=address.value.trim();
    if(!dataset.value || ipv4(ffQuery)===null){
      ffResult=null;
      panel.replaceChildren(note('Check the selection',!dataset.value?'Choose one forwarding table.':'Enter one IPv4 address without a mask.','notice'));
      return;
    }
    ffDisplay(panel,byName.get(ffActive),dataset.value,ffQuery);
  }
  function refresh(){
    ffChoice=dataset.value;
    quick.replaceChildren();
    const item=ffGet(byName.get(ffActive),ffChoice);
    if(item?.status==='ok'){
      const options=[];
      for(const r of item.rows){
        if(Number(r.prefix_length)===0)continue;
        const target=r.ip_address;
        if(!options.includes(target))options.push(target);
        if(options.length===4)break;
      }
      if(options.length)quick.append(element('span','From this table'));
      for(const target of options)quick.append(button(target,()=>{address.value=target;compare();},'ffPick'));
    }
    if(address.value.trim() && ffChoice)compare();else blank();
  }
  function choose(){
    ffActive=device.value;
    const candidates=sources.filter(r=>r.device===ffActive);
    const options=candidates.map(t=>{
      const original=ffGet(byName.get(ffActive),t.dataset);
      return new Option(original.command+(original.status==='ok'?'':' · unavailable'),t.dataset);
    });
    if(options.length>1)options.unshift(new Option('Choose a table',''));
    dataset.replaceChildren(...options);
    if(ffChoice&&candidates.some(c=>c.dataset===ffChoice))dataset.value=ffChoice;
    refresh();
  }
  device.onchange=()=>{ffChoice='';choose();};
  dataset.onchange=refresh;
  address.oninput=()=>{ffQuery=address.value;blank();};
  form.onsubmit=e=>{e.preventDefault();compare();};
  form.append(field('Device',device),field('Forwarding table',dataset),field('Destination IPv4',address),apply);
  box.append(form,quick,panel);ffPane.append(box);
  choose();
}
function ffInspectMarkers(container,result,items) {
  container.replaceChildren();
  if(!result.forwarding_proof)return;
  const proof=result.forwarding_proof;
  if(proof.declared!=null)container.append(note('Printed count',number(proof.declared)+' advertised · '+number(proof.prefix_lines)+' prefix lines captured',
    proof.declared===proof.prefix_lines?'info':'notice'));
  const bits=atob(proof.starred||'');
  if(!bits.length)return;
  const subset=new Set(items);
  const positions=[];
  result.rows.forEach((r,i)=>{if(subset.has(r)&&ffSlot(bits,i))positions.push(i+1);});
  if(positions.length)container.append(note('Source asterisk','Present on row '+positions.slice(0,10).join(', ')+(positions.length>10?' and '+number(positions.length-10)+' more':'')+'. Its meaning on this platform is unverified.','notice'));
}
function ffChange(panel,r){
  const meta=r.forwarding_markers;
  if(!meta)return;
  panel.append(note('Asterisk placement changed','Earlier only · '+number(meta.before.count)+'   /   Later only · '+number(meta.after.count)+'. Compare the actual display. No role is inferred.','notice'));
  for(const [dir,label,index] of [['before','Before',0],['after','After',1]]){
    const section=element('div',null,'ffQuick');
    for(const row of meta[dir].sample)
      section.append(button(label+' · '+row.prefix+' →',()=>inspect(index?r.device:r.previous_name,r.dataset,row.row,index),'ffPick'));
    if(section.children.length)panel.append(section);
  }
}

navigation=function(){
  const old=pages.indexOf(ffPage);
  if(old!==-1)pages.splice(old,1);
  if(run.forwarding)pages.splice(pages.findIndex(p=>p.key==='gaps'),0,ffPage);
  if(!run.forwarding){ffActive='';ffChoice='';ffQuery='';ffResult=null;}
  ffBase.navigation();
};
metrics=function(){
  if(!run.forwarding||view.key!=='forwarding')return ffBase.metrics();
  const m=run.forwarding;
  const rows=m.coverage.filter(r=>ffIsFib(r.dataset)&&r.status==='ok');
  const adjs=m.coverage.filter(r=>r.dataset==='forwarding_adjacency'&&r.status==='ok');
  const total=records=>records.length?number(records.reduce((a,b)=>a+b.rows,0)):'—';
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Devices',number(new Set(m.coverage.map(r=>r.device)).size),'Selected Cisco profiles','devices','blue');
  metric('Prefix rows',total(rows),'Across accepted tables','ffRoute','teal');
  metric('Adjacency rows',total(adjs),'Across recorded slots','linked','violet');
  metric('Accepted tables',number(m.accepted)+' / '+number(m.requested),number(m.requested-m.accepted)+' unavailable','gaps','amber');
};
standardView=function(key){
  if(!run.forwarding||key!=='forwarding')return ffBase.standardView(key);
  ffForm();
  $('hint').textContent='Open a table to inspect the source. A missing total cannot establish that a display is complete.';
  const rows=run.forwarding.coverage;
  return rowSet([
    col('Device','device',r=>button(r.device,()=>inspect(r.device,r.dataset))),
    col('Selection','dataset',r=>button(ffLabel(r.dataset),()=>inspect(r.device,r.dataset))),
    col('State','status',r=>badge(r.status)),col('Scope','scope'),
    col('Printed total','declared'),col('Prefix lines','prefix_lines'),col('Accepted','rows'),
    col('Marked rows','starred_rows'),col('Slot headings','slots'),
    col('Reason','error',r=>r.error?ffLabel(r.error):'—'),col('Evidence time','basis',r=>human(r.basis))
  ],rows,{filter:r=>r.status,filters:makeFilters(rows.map(r=>r.status),'All outcomes'),
    search:r=>[...Object.values(r),ffLabel(r.dataset),ffLabel(r.error)]});
};
countFor=function(key){return key==='forwarding'?run.forwarding?.requested:ffBase.countFor(key);};
select=function(key){
  if(key==='forwarding'&&!run.forwarding)key='inventory';
  ffPane.hidden=key!=='forwarding';
  if(ffPane.hidden)ffPane.replaceChildren();
  $('export').lastChild.textContent=key==='forwarding'?'Export coverage CSV':'Export CSV';
  ffBase.select(key);
  if(run.forwarding&&view.key==='inventory')$('extra').append(button('Forwarding →',()=>select('forwarding')));
  if(run.forwarding&&view.key==='forwarding'&&run.forwarding.incomplete)
    $('summary').replaceChildren(tag('Partial coverage','warn'));
};
changeRun(active);
if(run.forwarding&&(location.hash==='#forwarding'||devices.every(d=>d.results.some(t=>ffIsFib(t.dataset)))))select('forwarding');
