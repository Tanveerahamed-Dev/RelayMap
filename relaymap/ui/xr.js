// IOS XR projections use coordinates on the already verified device record.
const xrBase={navigation,standardView,metrics,countFor,select};
const xrPage={section:'Network',key:'xr',name:'IOS XR',symbol:'xrGraph',title:'IOS XR',
  heading:'Discovery evidence',placeholder:'Search address, name, VRF or decision'};
art.xrGraph='M3 4h7v6H3z M14 14h7v6h-7z M10 7h7v4m-3-3 3 3 3-3 M14 17H7v-4m-3 3 3-3 3 3';
platformNames.set('cisco_xr','Cisco IOS XR');
const xrPane=element('section',null,'xrPane');
xrPane.id='xrPane';xrPane.setAttribute('aria-label','IOS XR inspection');
$('metrics').after(xrPane);
const xrTabs=[
  ['encounters','Discovery','Each candidate is already part of the inventory. Inspect the source behind each recorded trigger or held observation.'],
  ['routes','Routes','An FRR backup remains visible here. Destination lookup excludes it after selecting the longest matching prefix.'],
  ['neighbors','Peers','BGP lists are checked against individual source lines. OSPF interface matches require exact labels, VRFs and process IDs.'],
  ['groups','BGP groups','Each row is one reported VRF. An empty group leaves configured membership unknown.'],
  ['coverage','Coverage','Only the selected XR tables and their VRF inventory are shown. Skipped requests have no accepted row count.']
];
for(const [k,v] of [
 ['recorded_trigger','Recorded trigger'],['different_selection','Outside selection'],
 ['not_recorded_trigger','No recorded trigger'],['backup_path','Backup next hop'],['backup','FRR backup'],
 ['unscoped_record','Scope unknown'],['no_prefix_count','No prefix count'],['neighbor_not_full','Neighbor not full'],
 ['backup_only','Only backup paths at this prefix'],['ospf_vrf_neighbors','OSPF peers by VRF'],
 ['ospf_vrf_interfaces','OSPF interfaces by VRF'],['bgp_vrf_summary','BGP summary by VRF'],
 ['ordinary','Ordinary path'],['same_interface','Exact match'],['no_exact_interface','Unmatched label'],
 ['ambiguous_interface','Multiple matches'],['interface_descriptions','Interface descriptions'],
 ['unsupported_cross_vrf','Unsupported cross-VRF next hop'],['ipv4_details','IPv4 details']
]) terms.set(k,v);
let xrTab='encounters',xrFocus='',xrDevice='',xrAddress='',xrId='';
const xrSource=(entry,title='Source row')=>button(title+' →',()=>inspect(entry.device,entry.dataset,entry.row));
const xrOutcome=key=>tag(human(key),['recorded_trigger','same_interface','connected','ordinary','local'].includes(key)?'good':
  ['different_selection','unlabeled','not_recorded_trigger'].includes(key)?'quiet':'warn');
const xrScope=entry=>entry.vrf_row?button(entry.vrf+' →',()=>inspect(entry.device,'vrfs',entry.vrf_row)):mono(entry.vrf||'Unlabeled');
function xrRoleChanges(panel,comparison) {
  const show=entries=>entries.length?entries.slice(0,16).join(', ')+(entries.length>16?' …':''):'None';
  panel.append(note('FRR evidence changed',
    'The sets of marked backup routes differ. Row additions and removals count native fields only.','notice'),
    keyValues([['Earlier backup rows',show(comparison.before_backup_rows)],
               ['Later backup rows',show(comparison.after_backup_rows)]]));
}
function xrBackupMessage(panel,result) {
  const ids=result.backup_rows;
  const last=ids.length>14?' …':'';
  panel.append(note('Fast reroute backups · '+number(ids.length),
    'Original row positions '+ids.slice(0,14).join(', ')+last+'. These are marked (!) in the response and excluded from ordinary next-hop selection.','notice'));
}
function xrChoose(key) {
  const position=window.scrollY;
  xrTab=key;
  select('xr');
  $('xr-'+key)?.focus({preventScroll:true});
  window.scrollTo(0,position);
}
function xrShow(item) {
  const source=byName.get(item.device),record=source.results.find(r=>r.dataset===item.dataset);
  showModal(item.target||item.peer||item.vrf||item.prefix||item.device,item.device+' · '+human(item.dataset),false);
  const body=$('detail');
  const proof=element('div',null,'xrActions');
  if(item.target) {
    const target=run.discovery.find(d=>d.device===item.target);
    body.append(xrOutcome(item.reason),keyValues([['Listed address',item.address],
      ['Configured sources',item.approved],['Observation',item.selector],['VRF',item.vrf],
      ['First round',item.round],['Device decision',human(target?.reason)]]));
    const notes={
      backup_path:'The source line is marked as a fast reroute backup. It cannot start another collection.',
      different_selection:'This observation is outside the evidence sources approved for this target.',
      no_prefix_count:'The BGP summary reports text in the state or prefix field. No numeric prefix count supports a scoped trigger.',
      recorded_trigger:'The collector retained this exact source row as part of the earliest qualifying round.',
      not_recorded_trigger:'No matching receipt was retained among the earliest triggers. Other evidence or the record limit may apply.'
    };
    body.append(note('Decision basis',notes[item.reason]||human(item.reason),'info'));
    proof.append(button('Target session →',()=>inspect(item.target,'@session')));
  }
  if (item.prefix) body.append(xrOutcome(item.role),keyValues([['Destination prefix',item.prefix],
    ['Routing instance',item.vrf],['Protocol',item.protocol],['Next hop',item.next_hop],['Interface',item.interface]]));
  if (item.peer) body.append(keyValues([['Neighbor',item.peer],['Protocol',item.protocol],['Routing instance',item.vrf],
    ['Process',item.process],['State',item.state],['Prefixes',item.prefixes],
    ['Port',item.interface],['Interface check',item.association?human(item.association):null]]));
  if (item.observed_peers!=null) {
    body.append(keyValues([['VRF',item.vrf],['Route distinguisher',item.rd],['Local AS',item.local_as],['Peer rows',item.observed_peers]]));
    if(!item.observed_peers) body.append(note('No peer rows','This group contains no reported neighbors. Configured membership is unknown.','notice'));
  }
  body.append(element('h3','Original evidence'),keyValues([['Device',item.device],['Table',item.dataset],
    ['Transaction',human(item.transaction)],['Source row',item.row],['Position in peer list',item.peer_position],
    ['Recorded',iso(record.captured)],['Request',record.command]]));
  if (item.vrf_row) proof.append(button('VRF row '+item.vrf_row+' →',()=>inspect(item.device,'vrfs',item.vrf_row)));
  if (item.interface_evidence) proof.append(xrSource(item.interface_evidence,'Matching OSPF interface'));
  proof.append(xrSource(item,'Inspect source'));
  body.append(proof,element('code',item.sha256||'No stored response','hash'));
  if (item.vrf_sha256) body.append(element('h3','VRF inventory SHA-256'),element('code',item.vrf_sha256,'hash'));
}
function xrDecisions(data) {
  const groups=new Map();
  for(const row of data.encounters) {
    if (!groups.has(row.target)) groups.set(row.target,[]);
    groups.get(row.target).push(row);
  }
  if(!groups.size) {
    xrPane.append(note('No conditional address matches','Select Routes, Peers or Coverage to inspect captured data.','info'));
    return;
  }
  const order=[...groups.keys()].sort((a,b)=>Number(groups.get(a)[0].round!=null)-Number(groups.get(b)[0].round!=null)||a.localeCompare(b));
  if(!groups.has(xrFocus)) xrFocus=order[0];
  const values=groups.get(xrFocus),lead=values[0];
  const panel=element('div',null,'xrBoard');
  const head=element('div',null,'xrHeader');
  const title=element('div');
  title.append(element('h3','Why this device'),element('p','Follow a candidate from the source table to the device decision.'));
  const pick=picker(order.map(name=>[name,name+' · '+groups.get(name)[0].address]),xrFocus,'xrTarget');
  pick.setAttribute('aria-label','Candidate device');
  pick.onchange=()=>{xrFocus=pick.value;xrChoose('encounters');};
  head.append(title,pick);panel.append(head);
  const chart=element('div',null,'xrDecisions');
  const output=element('div',null,'xrResult');
  output.dataset.accepted=String(lead.round!=null);
  output.append(icon('devices',23),button(xrFocus,()=>inspect(xrFocus,'@session')),mono(lead.address),
    tag(lead.round!=null?'Round '+lead.round:'Not scheduled',lead.round!=null?'good':'warn'));
  const rules=element('div',null,'xrRules');
  for (const row of values.slice(0,6)) {
    const item=button('',()=>xrShow(row),'xrChoice');
    item.dataset.reason=row.reason;
    const k=row.dataset==='bgp_vrf_summary'?'BGP':row.dataset.startsWith('ospf')?'OSPF':'Route';
    const what=element('span',null,'xrType');
    what.append(icon(k==='Route'?'path':'peers',17),element('strong',k));
    item.append(what,stack(row.device,row.vrf?'VRF '+row.vrf:'Unlabeled'),xrOutcome(row.reason),icon('arrow',16));
    rules.append(item);
  }
  chart.append(rules,output);
  panel.append(chart);
  if (values.length>6) panel.append(element('p','Showing six of '+number(values.length)+' observations. Search below to see more.'));
  xrPane.append(panel);
}

function xrRoutePanel(data) {
  const all=data.coverage.filter(t=>t.dataset==='routes'||t.dataset.startsWith('routes.'));
  const names=[...new Set(all.map(t=>t.device))];
  if (!names.length) return;
  if (!names.includes(xrDevice)) xrDevice=names[0];
  const board=element('div',null,'xrBoard');
  const header=element('div',null,'xrHeader');
  const intro=element('div');
  intro.append(element('h3','Compare a destination across VRFs'),
    element('p','Each table is evaluated separately. A route cannot prove forwarding.'));
  const form=element('form',null,'xrLookup');
  const choice=picker(names.map(n=>[n,n]),xrDevice,'xrOrigin');
  choice.setAttribute('aria-label','Starting device');
  const destination=element('input');
  destination.id='xrDestination';destination.placeholder='IPv4 destination';destination.required=true;
  destination.setAttribute('aria-label','IPv4 destination');destination.value=xrAddress;
  const submit=element('button','Compare','xrCompare');submit.type='submit';
  form.append(choice,destination,submit);
  header.append(intro,form);board.append(header);
  const cards=element('div',null,'xrScopes');cards.id='xrScopes';cards.setAttribute('aria-live','polite');
  board.append(cards);
  const trace=(scope,address)=>{
    select('path');
    $('custom').querySelectorAll('.segmentBtn')[1].click();
    $('pathStart').value=xrDevice;
    $('pathStart').dispatchEvent(new Event('change'));
    $('pathIP').value=address;
    $('pathVrf').value=scope||'@unnamed';
    $('pathVrf').dispatchEvent(new Event('input'));
    $('pathIP').form.requestSubmit();
  };
  function draw() {
    cards.replaceChildren();
    const addr=xrAddress?ipv4(xrAddress):null;
    if (xrAddress&&addr==null) {
      cards.append(note('Check the destination','Enter one complete IPv4 address.','notice'));return;
    }
    for (const r of all.filter(v=>v.device===xrDevice)) {
      const result=byName.get(xrDevice).results.find(t=>t.dataset===r.dataset);
      const name=result.routing_scope?.name||'';
      const card=element('section',null,'xrScope');
      const title=element('div',null,'xrHeader');
      title.append(element('strong',name||'Unlabeled'),r.status==='ok'?tag(number(r.count)+' rows','quiet'):badge(r.status));
      card.append(title);
      const backups=new Set(result.backup_rows||[]);
      if (r.status!=='ok') {
        card.dataset.kind='held';
        card.append(element('b',human(r.reason)),xrSource(r,'Check request'));
      } else if (addr==null) {
        card.append(element('p',number(backups.size)+' marked backups'),xrSource(r,'Open routes'));
      } else {
        let best=-1, selected=[];
        for (const row of result.route_index||[]) {
          const [,net,mask,scope]=row;
          if ((scope||'')!==name||mask<best||addr<net||addr>=net+2**(32-mask)) continue;
          if (mask>best) {best=mask;selected=[];}
          selected.push(row);
        }
        const ordinary=selected.filter(row=>!backups.has(row[0]));
        const omitted=selected.length-ordinary.length;
        if (!ordinary.length) {
          card.dataset.kind='held';
          card.append(element('b',omitted?'Only backup paths':'No matching prefix'));
        } else {
          card.append(element('small',addressText(ordinary[0][1])+'/'+best+' · '+ordinary.length+(ordinary.length===1?' candidate':' candidates')));
          for (const [pos,,,,via,,,terminal] of ordinary.slice(0,4))
            card.append(button(terminal?human(terminal):label(via),()=>inspect(xrDevice,r.dataset,pos),'xrVia'));
          if (ordinary.length>4) card.append(element('small','Additional paths · '+(ordinary.length-4)));
          card.append(button('Trace this VRF →',()=>trace(name,xrAddress)));
        }
        if (omitted) card.append(element('span',number(omitted)+' backup excluded','xrHeld'));
      }
      cards.append(card);
    }
  }
  choice.onchange=()=>{xrDevice=choice.value;draw();};
  destination.oninput=()=>{xrAddress='';draw();};
  form.onsubmit=ev=>{ev.preventDefault();xrAddress=destination.value.trim();draw();};
  xrPane.append(board);
  draw();
}

function xrTable() {
  const model=run.xr,counts=model.counts;
  xrPane.replaceChildren();
  const tabs=element('div',null,'xrTabs');
  for(const [id,caption,hint] of xrTabs) {
    const entry=button(caption+' · '+number(counts[id]),()=>xrChoose(id),'xrTab');
    entry.id='xr-'+id;entry.setAttribute('aria-pressed',String(xrTab===id));
    tabs.append(entry);
    if(xrTab===id){$('tableTitle').textContent=caption;$('hint').textContent=hint;}
  }
  xrPane.append(tabs);
  if(model.limited.includes(xrTab)) xrPane.append(note('Limited preview',
    'Showing '+number(model[xrTab].length)+' of '+number(counts[xrTab])+' entries. Use xr evidence for the full result.','notice'));
  if(run.source==='recovery'||model.coverage.some(r=>r.transaction!=='selected'))
    xrPane.append(note('Earlier evidence','Some or all source records come from earlier transactions. Check each time basis before interpreting a change.','notice'));
  const rows=model[xrTab];
  const source=col('Source','device',r=>xrSource(r,r.device));
  const vrf=col('VRF','vrf',xrScope);
  const proof=action('Evidence',r=>button('Inspect →',()=>xrShow(r)));
  const basis=col('Transaction','transaction',r=>human(r.transaction));
  const filters=(key,title)=>({filters:makeFilters(rows.map(r=>r[key]),title),filter:r=>r[key]});
  if(xrTab==='encounters'){
    xrDecisions(model);
    return rowSet([
      col('Target','target',r=>button(r.target,()=>{xrFocus=r.target;xrChoose('encounters');})),
      col('Address','address',r=>mono(r.address)),col('Outcome','reason',r=>xrOutcome(r.reason)),
      col('Source choice','selector'),col('Approved','approved'),source,col('Row','row'),proof,basis,hashCol
    ],rows,{...filters('reason','All decisions'),empty:'No matching observations',
      detail:'Only addresses for conditional devices already in this inventory can appear.'});
  }
  if(xrTab==='routes'){
    xrRoutePanel(model);
    return rowSet([
      source,vrf,col('Prefix','prefix',r=>button(r.prefix,()=>xrShow(r))),
      col('Role','role',r=>xrOutcome(r.role)),col('Protocol','protocol'),col('Next hop','next_hop'),
      col('Port','interface'),col('Row','row'),basis,hashCol
    ],rows,{...filters('role','All route roles'),empty:'No selected route rows',
      detail:'A missing or withheld table has no accepted route records. Check Coverage.'});
  }
  if (xrTab==='neighbors')return rowSet([
    source,vrf,col('Protocol','protocol'),col('Peer','peer',r=>button(r.peer,()=>xrShow(r))),
    col('State','state'),col('Prefixes','prefixes'),col('Remote AS','remote_as'),col('Process','process'),
    col('Port','interface'),col('Port check','association',r=>r.association?xrOutcome(r.association):'—'),
    col('Row','row'),col('List position','peer_position'),basis,hashCol
  ],rows,{...filters('protocol','All protocols'),empty:'No BGP or OSPF peers in this selection'});
  if (xrTab==='groups')return rowSet([
    source,vrf,col('Route distinguisher','rd'),col('Local AS','local_as'),
    col('VRF state','state'),col('Observed peers','observed_peers'),col('Inventory','vrf_status',r=>human(r.vrf_status)),
    proof,basis,hashCol
  ],rows,{...filters('vrf_status','All group states'),empty:'No VRF summaries',detail:'Select the XR BGP summary to see individual groups.'});
  return rowSet([
    source,col('Dataset','dataset',r=>human(r.dataset)),stageCol,col('Rows','count'),col('Delivery','delivery',r=>human(r.delivery)),
    col('Reason','reason',r=>r.reason?human(r.reason):'—'),col('Planned request','command',r=>mono(r.command)),basis,hashCol
  ],rows,filters('status','All outcomes'));
}
navigation=function() {
  const prior=pages.indexOf(xrPage);
  if(prior!==-1) pages.splice(prior,1);
  if(run.xr){
    if(xrId!==run.id) {
      xrId=run.id;xrFocus='';xrDevice='';xrAddress='';
      xrTab=xrTabs.find(([key])=>run.xr.counts[key]>0)?.[0]||'coverage';
    }
    pages.splice(pages.findIndex(p=>p.key==='interfaces'),0,xrPage);
  }
  xrBase.navigation();
};
countFor=function(key){
  return key==='xr'?run.xr?.gaps:xrBase.countFor(key);
};
standardView=function(key){
  return key==='xr'&&run.xr?xrTable():xrBase.standardView(key);
};
metrics=function(){
  if(view.key!=='xr'||!run.xr) return xrBase.metrics();
  const area=$('metrics'),m=run.xr;
  area.replaceChildren();area.hidden=false;
  metric('XR tables',number(m.counts.coverage-m.gaps)+' / '+number(m.counts.coverage),number(m.gaps)+' coverage gaps','layers','blue');
  metric('Route rows',number(m.counts.routes),number(m.outcomes.backup||0)+' marked backups','path','teal');
  metric('Peer rows',number(m.counts.neighbors),number(m.counts.groups)+' BGP groups','peers','violet');
  metric('Recorded triggers',number(m.outcomes.recorded_trigger||0),number(m.counts.encounters)+' address observations','xrGraph','amber');
};
select=function(key){
  if(!run.xr&&key==='xr') key='inventory';
  xrPane.hidden=key!=='xr';
  if (xrPane.hidden) xrPane.replaceChildren();
  xrBase.select(key);
  if(run.xr&&view.key==='inventory') $('extra').append(button('Inspect IOS XR →',()=>select('xr')));
};
changeRun(active);
if(location.hash==='#ios-xr'&&run.xr) select('xr');
