// Use the same shortest supported chain and deterministic tie break as switching.path.
const vlanPage={section:'Analysis',key:'switching',name:'VLAN paths',symbol:'layers',
  title:'VLAN paths',heading:'Link evidence',placeholder:'Search device, port, root or reason'};
const vlanTabs=[['links','Links'],['ports','Ports'],['roots','STP roots'],['coverage','Coverage']];
const vlanBaseView=standardView,vlanBaseMetrics=metrics,vlanBaseSelect=select,vlanBaseChange=changeRun;
const vlanZone=element('section',null,'vlanZone');
vlanZone.id='vlanControls';
vlanZone.setAttribute('aria-label','VLAN inspection');
$('metrics').after(vlanZone);
let vlanChoice='',vlanFrom='',vlanTo='',vlanTable='links';
let vlanPriorSummary=null;
descriptions.switching='The chain uses only reciprocal links with consistent forwarding evidence. A path in this snapshot does not establish live reachability.';
const vlanLabels=new Map([
  ['supported','Supported'],['unknown','Unknown'],['earlier','Earlier'],['conflict','Conflict'],['blocked','Blocked'],
  ['stp_blocked','STP blocked'],['stp_roots','STP root summary'],['stp','STP port states'],
  ['tree_header_unconfirmed','STP section unconfirmed'],['tree_header_disagreement','STP root differs from summary'],
  ['root_port_unconfirmed','Root port unconfirmed'],['root_port_disagreement','Different root ports'],
  ['root_disagreement','Different roots'],['role_disagreement','Inconsistent STP roles'],
  ['cost_disagreement','Inconsistent path costs'],['cost_unconfirmed','Path costs unconfirmed'],
  ['native_mismatch','Different native VLANs'],['not_allowed','VLAN outside allowed list'],
  ['no_vlans_allowed','Empty allowed list'],['forbidden_vlan','VLAN forbidden'],['mode_conflict','Port modes disagree'],
  ['per_port_stp_unavailable','No per-port STP binding'],['access_mismatch','Different access VLANs'],
  ['vlan_status_unknown','VLAN state unknown'],['different_access_vlan','Different access VLAN'],
  ['earlier_transaction','Retained or recovered evidence'],['missing_stp','Missing STP state'],
  ['missing_stp_roots','Missing STP root'],['missing_vlans','Missing VLAN record'],
  ['missing_switchports','Missing switchport record'],['missing_ports','Missing port status'],
  ['ambiguous_stp','Multiple STP entries'],['ambiguous_stp_roots','Multiple STP roots'],
  ['switchports','Switchports'],['not_requested','Not selected'],['one_sided','One-sided observation'],
  ['operational_mode_unconfirmed','Operational mode unconfirmed'],['not_sent','Not sent']
]);
const vlanText=k=>vlanLabels.get(k)||human(k);
function vlanBadge(value) {
  return tag(vlanText(value),({supported:'good',conflict:'bad',blocked:'warn',earlier:'quiet',unknown:'quiet'})[value]);
}
function networkChain(edges,from,to) {
  const graph=new Map();
  const add=(a,b,i)=>{
    if (!graph.has(a)) graph.set(a,[]);
    graph.get(a).push([b,i]);
  };
  edges.forEach((edge,i)=>{
    if (edge.assessment!=='supported') return;
    add(edge.source,edge.target,i+1); add(edge.target,edge.source,i+1);
  });
  const seen=new Map([[from,null]]),queue=[from];
  for (let i=0;i<queue.length&&!seen.has(to);i++) {
    const a=queue[i];
    const options=(graph.get(a)||[]).sort(([x,m],[y,n])=>x===y?m-n:x<y?-1:1);
    for (const [b,n] of options) if (!seen.has(b)) {
      seen.set(b,[a,n]);queue.push(b);
    }
  }
  const result={source:from,target:to,status:'insufficient_evidence',devices:[],links:[]};
  if (to===null) return {last:queue.length>1?queue[queue.length-1]:null};
  if (!to||to===from||!seen.has(to)) return result;
  result.status='supported_chain';
  for (let key=to;key!==from;) {
    result.devices.push(key);
    const [prev,index]=seen.get(key);result.links.push(index);key=prev;
  }
  result.devices.push(from);
  result.devices.reverse();result.links.reverse();
  return result;
}
function vlanSources(host,refs) {
  const area=element('div',null,'vlanSources');
  for (const ref of refs) {
    const item=element('div');
    item.append(proof(ref,ref.device+' · '+vlanText(ref.dataset)+(ref.row?' · row '+number(ref.row):'')),
      element('code',ref.sha256||'No hash','hash'));
    area.append(item);
  }
  host.append(area);
}
function vlanPortBody(host,item) {
  const title=element('h3',item.device+' · '+item.port);
  title.append(vlanBadge(item.assessment));
  host.append(title);
  if (item.reasons.length) host.append(element('p',item.reasons.map(vlanText).join(' · '),'vlanWhy'));
  const fields=[['Observed labels',item.labels],['Link state',item.link],['Mode',item.mode],
    ['Administrative mode',item.admin_mode],['VLAN membership',vlanText(item.membership)],
    ['Access VLAN',item.access],['Voice VLAN',item.voice],['Native VLAN',item.native],
    ['Allowed list',item.allowed],['Egress rule',item.egress],['VLAN state',item.vlan_state],
    ['STP state',item.stp],['STP role',item.role],['Port cost',item.port_cost],
    ['Root ID',item.root_id],['Root priority',item.root_priority],['Root port',item.root_port],
    ['Root cost',item.root_cost]];
  if (item.header) {
    fields.push(['STP header',item.header.priority+' · '+item.header.address],
      ['Original lines',number(item.header.line)+' and '+number(item.header.address_line)]);
  }
  host.append(keyValues(fields));
  vlanSources(host,item.evidence);
}
function vlanShowPort(data,item) {
  showModal('Port evidence','VLAN '+data.vlan,false);
  vlanPortBody($('detail'),item);
}
function vlanShowEdge(data,edge) {
  showModal('Link evidence','VLAN '+data.vlan+' · '+edge.source+' ↔ '+(edge.target||edge.reported||'Unresolved'),false);
  const area=$('detail');
  const heading=element('div',null,'vlanOutcome');
  heading.append(vlanBadge(edge.assessment),element('strong',edge.both_ends?'Both ends observed':'One end observed'));
  area.append(heading,element('p',edge.reasons.length?edge.reasons.map(vlanText).join(' · '):
    'Both ports have matching VLAN and spanning-tree evidence. No packet test was run.','vlanWhy'));
  vlanSources(area,edge.evidence);
  for (const [name,key] of [[edge.source,edge.local_port],[edge.target,edge.remote_port]]) {
    const port=data.ports.find(p=>p.device===name&&p.port===key);
    if (port) vlanPortBody(area,port);
    else area.append(note(name||edge.reported||'Unresolved neighbor','No unambiguous local port record for this endpoint.','notice'));
  }
}
function vlanCurrent() {
  const data=run.switching;
  return data?.pages.find(p=>p.vlan===vlanChoice)||data?.pages[0];
}
function switchSelection(focusId) {
  const y=window.scrollY;
  select('switching');
  if (focusId) {
    $(focusId)?.focus({preventScroll:true});
    window.scrollTo(0,y);
  }
}
function vlanSelectors(data) {
  const bar=element('div',null,'vlanSelector');
  const ids=run.switching.pages.map(p=>[p.vlan,'VLAN '+p.vlan]);
  const names=devices.map(d=>[d.name,d.name]);
  if (!byName.has(vlanFrom)) vlanFrom=devices[0]?.name||'';
  if (!byName.has(vlanTo)||vlanFrom===vlanTo) {
    // With no target preference, start at the last reachable device in the BFS.
    const all=networkChain(data.links,vlanFrom,null);
    vlanTo=all.last||names.find(([id])=>id!==vlanFrom)?.[0]||'';
  }
  const id=picker(ids,data.vlan,'vlanSelect'),origin=picker(names,vlanFrom,'vlanStart');
  const dest=picker(names.filter(([name])=>name!==vlanFrom),vlanTo,'vlanEnd');
  id.onchange=()=>{vlanChoice=id.value;switchSelection(id.id);};
  origin.onchange=()=>{if (origin.value===vlanTo) vlanTo=vlanFrom;vlanFrom=origin.value;switchSelection(origin.id);};
  dest.onchange=()=>{vlanTo=dest.value;switchSelection(dest.id);};
  const swap=button('↔',()=>{[vlanFrom,vlanTo]=[vlanTo,vlanFrom];switchSelection('vlanSwap');},'vlanSwap');
  swap.id='vlanSwap';swap.setAttribute('aria-label','Swap endpoints');swap.disabled=dest.disabled=!vlanTo;
  bar.append(field('VLAN',id),field('From',origin),swap,field('To',dest));
  return bar;
}
function vlanDraw(data,trace) {
  const block=element('div',null,'vlanRoute');
  block.setAttribute('role','status');block.id='vlanTrace';
  if (!trace.devices.length) {
    block.append(icon('gaps',21),stack('Insufficient evidence',
      vlanTo?'Review the links and per-port observations below. No outage can be inferred.':'Choose a run with two different inventory devices.'));
    return block;
  }
  const count=trace.links.length;
  block.append(tag(number(count)+(count===1?' link':' links'),'good'));
  trace.devices.forEach((device,i)=>{
    const control=button(device,()=>inspect(device),'vlanNode');
    control.prepend(icon('devices',18));block.append(control);
    if (i===count) return;
    const edge=data.links[trace.links[i]-1];
    const ports=[edge.local_port,edge.remote_port];
    if (edge.source!==device) ports.reverse();
    const step=button(ports.join(' → '),()=>vlanShowEdge(data,edge),'vlanStep');
    step.title='Open evidence for link '+number(i+1);block.append(step);
  });
  return block;
}
function vlanEvidence() {
  const evidence=run.switching, data=vlanCurrent();
  vlanZone.replaceChildren();
  let chain=null;
  if (data) {
    vlanChoice=data.vlan;
    const box=element('div',null,'vlanBox');
    box.append(vlanSelectors(data));
    chain=networkChain(data.links,vlanFrom,vlanTo);
    box.append(vlanDraw(data,chain));
    vlanZone.append(box);
  } else vlanTable='coverage';
  if (!data||evidence.omitted) {
    const message=evidence.omitted?
      number(evidence.omitted)+' of '+number(evidence.known)+' observed VLAN IDs omitted from this preview.':
      'No VLAN ID was confirmed from the selected columns.';
    vlanZone.append(note('Preview limits',message+' Use the local switching command to inspect a single VLAN ID.','notice'));
  }
  const tabs=element('div',null,'vlanTabs');
  for (const [key,title] of vlanTabs) {
    const count=key==='coverage'?evidence.coverage.length:data?.[key].length;
    const tab=button(title+' · '+number(count),()=>{vlanTable=key;switchSelection('vlanTab-'+key);},'vlanTab');
    tab.id='vlanTab-'+key;tab.disabled=!data&&key!=='coverage';
    tab.setAttribute('aria-pressed',String(key===vlanTable));
    if (key===vlanTable) $('tableTitle').textContent=key==='coverage'?'Collection coverage':title+' · VLAN '+data.vlan;
    tabs.append(tab);
  }
  vlanZone.append(tabs);
  if (vlanTable==='coverage') {
    $('hint').textContent='Selected and missing inputs across the supported profiles. Counts refer to all rows in each response.';
    return rowSet([
      col('Device','device',r=>deviceLink(r.device,r.dataset)),col('Table','dataset',r=>vlanText(r.dataset)),
      stageCol,col('Rows','count'),col('Time','captured',r=>stack(iso(r.captured),r.earlier?'Earlier transaction':null)),
      col('Error','error',r=>r.error?human(r.error):'—'),hashCol
    ],evidence.coverage,{filters:makeFilters(evidence.coverage.map(r=>r.status),'All statuses'),filter:r=>r.status});
  }
  const idCol=col('VLAN',()=>data.vlan);
  if (vlanTable==='roots') {
    $('hint').textContent='Each row comes from the per-VLAN root summary. Check the port records for comparisons to STP section headings.';
    return rowSet([idCol,deviceCol,col('Root ID','root_id',r=>mono(r.root_id)),
      col('Priority','priority'),col('Cost','root_cost'),col('Root port','root_port'),
      col('Earlier','earlier',r=>r.earlier?'Yes':'No'),hashCol,inspectCol],data.roots);
  }
  const resultCol=col('Assessment','assessment',r=>vlanBadge(r.assessment));
  const why=col('Reasons','reasons',r=>r.reasons.length?
    stack(vlanText(r.reasons[0]),r.reasons.length>1?'+'+number(r.reasons.length-1)+' more':null):'—');
  const originHashes=col('Response hashes',r=>r.evidence.map(ref=>ref.sha256),r=>{
    const msg=mono(number(r.evidence.length)+' refs');
    msg.title=r.evidence.map(ref=>ref.sha256).join('\n');return msg;
  });
  const rows=data[vlanTable], modes={filters:makeFilters(rows.map(r=>r.assessment),'All assessments')
    .map(([k,t])=>[k,k?vlanText(k):t]),filter:r=>r.assessment};
  if (vlanTable==='ports') {
    $('hint').textContent='A port assessment covers this VLAN at one endpoint. Open the port to compare the original labels, root values and source rows.';
    return rowSet([idCol,col('Device','device'),col('Port','port',r=>button(r.port,()=>vlanShowPort(data,r))),
      resultCol,why,col('Link','link'),col('Mode','mode'),col('Membership','membership',r=>vlanText(r.membership)),
      col('Native','native'),col('Access','access'),col('Allowed list','allowed'),col('Egress','egress'),
      col('Role','role'),col('STP','stp'),col('Root','root_id'),originHashes
    ],rows,{...modes,search:r=>[r.device,r.port,r.labels,r.link,r.mode,r.membership,r.stp,r.role,r.root_id,
      r.reasons,r.reasons.map(vlanText),r.allowed,r.native,r.access,r.assessment,r.evidence]});
  }
  const steps=new Map(chain.links.map((n,i)=>[rows[n-1],i+1]));
  return rowSet([idCol,col('Step',r=>steps.get(r)||null,r=>steps.has(r)?tag(number(steps.get(r)),'good'):'—'),
    col('Endpoint A','source',r=>button(r.source,()=>vlanShowEdge(data,r))),
    col('Port A','local_port'),col('Endpoint B','target',r=>r.target||stack('Unresolved',r.reported)),
    col('Port B','remote_port'),resultCol,why,
    action('Evidence',r=>button('Inspect →',()=>vlanShowEdge(data,r))),col('Protocols','protocols'),
    col('Both ends','both_ends',r=>r.both_ends?'Yes':'No'),originHashes,col('Reported neighbor','reported')
  ],rows,{...modes,search:r=>[r.source,r.target,r.local_port,r.remote_port,r.reported,r.assessment,r.protocols,
    r.reasons,r.reasons.map(vlanText),r.evidence]});
}
standardView=function(key) {
  if (key==='switching'&&run.switching) return vlanEvidence();
  return vlanBaseView(key);
};
metrics=function() {
  if (view.key!=='switching'||!run.switching) return vlanBaseMetrics();
  const data=vlanCurrent();
  $('metrics').hidden=!data;$('metrics').replaceChildren();
  if (!data) return;
  const total=data.links.length,c=data.counts;
  metric('Observed links',number(total),number(data.ports.length)+' ports for VLAN '+data.vlan,'network','blue');
  metric('Supported',number(c.supported||0),'Both ends agree','check','teal');
  metric('Blocked',number(c.blocked||0),'STP, membership or state','ports','amber');
  metric('Review',number((c.conflict||0)+(c.unknown||0)+(c.earlier||0)),
    number(c.conflict||0)+' conflicting · '+number(c.earlier||0)+' earlier','gaps','violet');
};
select=function(key) {
  if (vlanPriorSummary&&$('summary').querySelector('.vlanStatus')) $('summary').replaceChildren(vlanPriorSummary);
  vlanPriorSummary=null;
  if (key==='switching'&&!run.switching) key='inventory';
  vlanZone.hidden=key!=='switching';
  if (vlanZone.hidden) vlanZone.replaceChildren();
  vlanBaseSelect(key);
  if (view.key==='switching'&&$('summary').textContent==='Complete coverage') {
    vlanPriorSummary=$('summary').firstElementChild;
    const mark=tag('Requested data parsed','quiet');
    mark.classList.add('vlanStatus');
    $('summary').replaceChildren(mark);
  }
  if (run.switching&&view.key==='inventory') $('extra').append(button('Explore VLAN paths →',()=>select('switching')));
};
changeRun=function(index) {
  const old=pages.indexOf(vlanPage);
  if (old!==-1) pages.splice(old,1);
  if (runs[index].switching) pages.splice(pages.findIndex(p=>p.key==='path')+1,0,vlanPage);
  vlanBaseChange(index);
};
changeRun(active);
if (location.hash==='#switching'&&run.switching) select('switching');
