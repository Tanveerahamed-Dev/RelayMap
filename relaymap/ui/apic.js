// ACI object browser. Keep controller reports separate from direct device sessions.
const aciBase={navigation,standardView,metrics,countFor,select,snapshotInfo};
const aciPage={section:'Collection',key:'apic',name:'ACI fabric',symbol:'aciMesh',
  title:'ACI fabric',heading:'Fabric evidence',placeholder:'Search object, path, IP or MAC address'};
art.aciMesh='M4 4h5v4H4z M15 4h5v4h-5z M4 16h5v4H4z M15 16h5v4h-5z M6.5 8v8 M17.5 8v8 M6.5 8l11 8 M17.5 8l-11 8';
platformNames.set('cisco_apic','Cisco APIC');
origins.set('apic_https','APIC HTTPS');
origins.set('apic_files','APIC class files');
origins.set('apic_export','APIC export');
for (const [key,text] of [
  ['apic','Cisco APIC'],['systems','System details'],['membership','Membership'],
  ['controller_source_changed','Controller source changed'],['controller_selection_changed','Selected classes changed'],
  ['no_observation','No path reported'],['not_selected','Outside selection'],['ambiguous_path','Conflicting evidence'],['unavailable','Response unavailable'],['matches_configuration','Matches binding'],
  ['observed_only','Reported only'],['multiple_observed','Several paths'],
  ['missing_endpoint_path','No endpoint path record'],['endpoint_policy_unknown','Group policy unavailable'],
  ['path_binding_unknown','No matching binding verified'],['count_mismatch','Response count differs'],
  ['invalid_count','Response count unsupported'],['unsupported_envelope','Unexpected response shape'],
  ['unbound_controller_object','Unconfirmed object owner'],['unexpected_class','Unexpected class'],
  ['unresolved_system_name','Peer name unresolved'],['missing_system','Missing system details']
]) terms.set(key,text);
const aciHidden=new Set(['connections','topology','neighbors','interfaces','components','peers','endpoint','path']);
const aciPane=element('section',null,'aciPane');
aciPane.id='aciPane';
aciPane.hidden=true;
aciPane.setAttribute('aria-label','ACI evidence');
$('metrics').after(aciPane);
let aciTab='endpoints',aciGroups,aciNodes;
const aciSource=s=>s.original_source||s.source;
const aciState=(value,good)=>tag(human(value),good?'good':'warn');
const aciId=row=>row.fields.dn||row.fields.rn;
const aciGroup=id=>aciGroups.get(id);
const aciNodeName=id=>aciNodes.get(id)?.name||id;
const aciRows=refs=>refs.map(n=>run.apic.objects[n-1]);
const aciReceiptName=(s,n)=>(aciSource(s)==='apic_https'?'Request ':aciSource(s)==='apic_export'?'Export ':'File ')+n;
function aciFileCheck(panel,heading,expected,limit,fieldId) {
  panel.append(element('h3',heading),element('code',expected,'hash'));
  const control=element('input');
  control.type='file';
  control.accept='.json';
  control.id=fieldId;
  control.setAttribute('aria-label','Check '+heading);
  const message=element('p','Choose a local file to check these bytes. The browser only computes a digest.','muted');
  message.setAttribute('role','status');
  const wrap=element('div',null,'aciPicker');
  wrap.append(control,message);
  panel.append(wrap);
  let revision=0;
  control.onchange=async()=>{
    const id=++revision, file=control.files[0];
    if (!file||file.size>limit) {message.textContent='Select a file within the recorded limit.';return;}
    try {
      const hash=await crypto.subtle.digest('SHA-256',await file.arrayBuffer());
      const hex=[...new Uint8Array(hash)].map(v=>v.toString(16).padStart(2,'0')).join('');
      if(id===revision) message.textContent=hex===expected?'SHA-256 verified':'Digest mismatch';
    } catch {
      if(id===revision) message.textContent='Browser verification unavailable. Use the local evidence commands.';
    }
  };
}
function aciReceipt(n,index=active,back=null) {
  const source=runs[index], event=source.apic.receipts[n-1], live=aciSource(source)==='apic_https';
  if(!event)return;
  showModal(aciReceiptName(source,n),origins.get(aciSource(source))+' · '+(event.class||'Local export'),false);
  const panel=$('detail');
  if(back)panel.append(button('← Object evidence',back));
  panel.append(keyValues([
    ['Controller',source.scope?.controller],['Port',source.scope?.port],
    [live?'GET path':'Reference path',event.path],['HTTP status',event.http_status],
    ['Recorded',iso(event.captured)],['Elapsed',elapsed(event.elapsed_ms)],
    ['Objects',number(event.objects)],['Stored bytes',number(event.stored_bytes)],
    ['Error',event.error?human(event.error):null]
  ]));
  if(event.error) {
    panel.append(note('No accepted response','This source stopped at this step. Later steps were withheld.','notice'));
    return;
  }
  panel.append(note('Two digests','The first covers the original bytes. Only the selected properties and positions were retained.','info'));
  aciFileCheck(panel,'Input SHA-256',event.input_sha256,12*1024*1024,'aciInput');
  aciFileCheck(panel,'Projection SHA-256 · projections/'+n+'.json',event.projection_sha256,event.stored_bytes,'aciProjection');
}
function aciObject(n,index=active,back=null) {
  const source=runs[index], item=source.apic.objects[n-1];
  if(!item)return;
  const pos=item.position.join(' / ');
  showModal(item.kind+'  ·  #'+n,aciReceiptName(source,item.request)+' · Position '+pos,false);
  const panel=$('detail');
  if(back)panel.append(button('← Return to evidence',back));
  panel.append(element('h3','Selected attributes'),keyValues(Object.entries(item.fields)));
  const path='imdata['+(item.position[0]-1)+']'+item.position.slice(1).map(i=>' › children['+(i-1)+']').join('');
  panel.append(element('h3','Array location · zero based'),element('code',path,'hash'));
  if(item.position.length>1) {
    const parent=item.position.slice(0,-1).join('/');
    const owner=source.apic.objects.find(v=>v.request===item.request&&v.position.join('/')===parent);
    if(owner)panel.append(button('Parent · '+owner.kind+' #'+owner.number,()=>aciObject(owner.number,index,()=>aciObject(n,index,back))));
  }
  const receipt=source.apic.receipts[item.request-1];
  panel.append(element('h3','Input SHA-256'),element('code',receipt.input_sha256,'hash'),
    button('Check '+aciReceiptName(source,item.request).toLowerCase()+' →',()=>aciReceipt(item.request,index,()=>aciObject(n,index,back))));
}
function aciRefs(panel,numbers,index=active,back=null){
  const source=runs[index];
  const records=[...new Set(numbers)].map(n=>source.apic.objects[n-1]).filter(Boolean);
  const box=element('div',null,'aciProof');
  const bar=element('div');
  panel.append(element('h3','Source objects · '+number(records.length)),box,bar);
  grid(box,bar,[
    col('Object','number',r=>button('#'+r.number,()=>aciObject(r.number,index,back))),
    col('Class','kind'),col('Location',r=>r.position.join(' / ')),
    col('Recorded identifier',aciId),
    col('Receipt','request',r=>button(aciReceiptName(source,r.request),()=>aciReceipt(r.request,index,back)))
  ],records,{size:14});
}
function aciTrace(holder,result,items,index){
  holder.replaceChildren();
  if(!result.source_rows?.length||!items.length)return;
  const selected=new Set(items);
  const refs=result.source_rows.filter((_,i)=>selected.has(result.rows[i]));
  const n=result.request;
  holder.append(button(aciReceiptName(runs[index],n)+' · Check input and projection →',()=>aciReceipt(n,index)));
  if(refs.length===1)holder.append(button('Object #'+refs[0].object+' →',()=>aciObject(refs[0].object,index)));
  else if(refs.length)holder.append(button(number(refs.length)+' source objects →',()=>{
    showModal('Node evidence',human(result.dataset),false);
    aciRefs($('detail'),refs.map(ref=>ref.object),index);
  }));
}
function aciProof(title,subtitle,record,entries) {
  showModal(title,subtitle,false);
  const panel=$('detail');
  panel.append(keyValues(entries));
  aciRefs(panel,record.evidence,active,()=>aciProof(title,subtitle,record,entries));
}
function aciIssue(item) {
  const refs=item.evidence;
  const origin=run.apic.objects[refs[0]-1];
  aciProof(human(item.reason),'Review item',item,[
    ['Source class',origin?.kind],['Recorded identifier',origin?aciId(origin):null],
    ['Assessment','Incomplete evidence. Check the original selection and records.']
  ]);
}
function aciEndpoint(row) {
  const group=aciGroup(row.group);
  showModal(row.mac,row.addresses.length?row.addresses.join(' · '):'No matching IP record',false);
  const panel=$('detail');
  const boxes=element('section',null,'aciRelation');
  const slot=(heading,value,caption)=>{
    const part=element('div');
    part.append(element('span',heading),element('strong',value),element('small',caption));
    boxes.append(part);
  };
  slot('Endpoint',row.encap||'Unknown','Observed encapsulation');
  slot('Group',group?.label||'Unknown',group?[group.tenant,group.application].join(' / '):'Policy unavailable');
  slot('Path',human(row.assessment),row.path?'Endpoint report':'No single report');
  panel.append(boxes,keyValues([['Endpoint ID',row.endpoint],['Group ID',row.group],
    ['Bridge domain',group?.bridge],['Context',group?.context],['Reported path',row.path]]));
  if (group) panel.append(button('Inspect group configuration →',()=>aciGroupDetail(group)));
  const matched=row.assessment==='matches_configuration';
  panel.append(note(matched?'Matching records':'Path unconfirmed',matched?
    'The endpoint, configured binding, encapsulation and explicit pair agree. Current traffic and forwarding are unknown.':
    'Group configuration alone cannot locate an endpoint. Check the reported objects before drawing conclusions.',matched?'info':'notice'));
  aciRefs(panel,row.evidence,active,()=>aciEndpoint(row));
}
function aciGroupDetail(g) {
  aciProof(g.label,'Endpoint group · '+g.tenant+' / '+g.application,g,[
    ['Group ID',g.group],['Bridge domain',g.bridge],['Context',g.context],
    ['Configured path records',g.bindings],['Consumes',g.consumes],['Provides',g.provides]
  ]);
}
function aciContract(c){
  aciProof(c.contract,'Contract references only',c,[['Tenant',c.tenant],['Scope',c.scope],
    ['Consumed by',c.consumed_by],['Provided by',c.provided_by],['Referenced filters',c.filters],
    ['Traffic outcome','Unknown. These references do not establish enforcement.']]);
}
function aciSwitch(key,query='') {
  const scroll=window.scrollY;
  aciTab=key;
  select('apic');
  if(query){$('query').value=query;showRows();}
  $('aci-'+key)?.focus({preventScroll:true});
  window.scrollTo(0,scroll);
}

function aciKnown(kind) {
  const m=run.apic;
  if(!kind)return true;
  return m.coverage.some(row=>row.class===kind&&row.objects!=null);
}
function aciPaneBody() {
  const m=run.apic, rows=m[aciTab], buttons=element('div',null,'aciTabs');
  buttons.setAttribute('role','group');
  buttons.setAttribute('aria-label','ACI tables');
  const options=[
    ['endpoints','Endpoints','Select a MAC address to compare the reported path with the group configuration.'],
    ['coverage','Coverage','A dash means unknown. Zero requires a complete, empty class response. Check the step and receipt to see what was read.'],
    ['groups','Groups','Group names are scoped to both tenant and application. Configured paths do not locate endpoints.'],
    ['contracts','Contracts','Tenant-local contract references from the export. Policy enforcement and traffic delivery are unknown.'],
    ['filters','Filters','Selected export entries. Protocols and port tokens are displayed exactly as received.'],
    ['neighbors','LLDP','Directional reports only. A remote port description is not confirmation from the peer.'],
    ['objects','Objects','Inspect selected properties and original positions. Object numbers are local to this snapshot.'],
    ['review','Review','Unresolved associations and missing evidence. Inspect the recorded objects before taking action.'],
    ['receipts','Receipts','Open a receipt to compare original bytes or the saved projection against its SHA-256 digest.']
  ];
  aciPane.replaceChildren();
  const observed={endpoints:'fvCEp',groups:'fvAEPg',contracts:'vzBrCP',filters:'vzEntry',neighbors:'lldpAdjEp'};
  for (const [key,name,hint] of options) {
    const tab=button(name,()=>aciSwitch(key),'aciTab');
    const known=aciKnown(observed[key]);
    tab.append(element('span',known?number(m[key].length):'—'));
    if(!known)tab.title='No accepted source for this table';
    tab.id='aci-'+key;
    tab.setAttribute('aria-pressed',String(aciTab===key));
    buttons.append(tab);
    if (aciTab===key) {
      $('tableTitle').textContent=key==='neighbors'?'LLDP reports':key==='groups'?'Endpoint groups':name;
      $('hint').textContent=hint;
    }
  }
  aciPane.append(buttons);
  if(m.halt)aciPane.append(note('Collection stopped',human(m.halt)+'. Check the last receipt and the original selection.','notice'));
  if(m.omitted)aciPane.append(note('Outside selection',number(m.omitted)+' unsupported object subtrees were excluded.','notice'));
  if(m.sample)$('extra').append(tag('Synthetic export','quiet'));
  if(!aciKnown(observed[aciTab]))$('extra').append(tag('No source confirmed','warn'));
  if(aciSource(run)!=='apic_export'&&['endpoints','groups','contracts','filters'].includes(aciTab))
    aciPane.append(note('Class responses','A tenant list has no nested policy here. Use a supported local export to examine group configuration.','info'));
  const empty={empty:'No matching records',detail:'Check the input scope, receipt status and filters. Unselected data is unknown.'};
  const proofCol=action('Evidence',r=>button(number(r.evidence.length)+' objects →',()=>{
    showModal('Selected evidence','Recorded properties only',false); aciRefs($('detail'),r.evidence);
  }));
  const get=(entry,key)=>entry.entry[key];
  switch(aciTab) {
    case 'endpoints':return rowSet([
      col('Endpoint MAC','mac',r=>button(r.mac,()=>aciEndpoint(r))),
      col('IP addresses','addresses',r=>r.addresses.length?mono(r.addresses):'No IP record'),
      col('Path evidence','assessment',r=>aciButtonTag(r)),
      col('Group',r=>aciGroup(r.group)?.label,r=>{
        const g=aciGroup(r.group);
        return g?stack(button(g.label,()=>aciGroupDetail(g)),g.tenant+' / '+g.application):'Unknown';
      }),
      col('Encapsulation','encap'),
      col('Reported path','path',r=>r.path?element('span',r.path,'aciID'):'—'),
      col('Group ID','group',r=>element('span',r.group,'aciID')),proofCol
    ],rows,{...empty,filter:r=>r.assessment,filters:makeFilters(rows.map(r=>r.assessment),'All paths'),
      search:r=>[r.mac,r.addresses,r.encap,r.path,r.group,human(r.assessment),aciGroup(r.group)?.bridge,aciGroup(r.group)?.context]});
    case 'coverage':return rowSet([
      col('Class','class'),col('State','state',r=>tag(human(r.state),r.state==='observed'?'good':['rejected','not_reached'].includes(r.state)?'warn':'quiet')),
      col('Objects','objects',r=>number(r.objects)),col('Parent','parent'),col('Step','step'),
      col('Receipt','receipt',r=>r.receipt?button(aciReceiptName(run,r.receipt),()=>aciReceipt(r.receipt)):'—'),
      col('Reason','reason',r=>r.reason?human(r.reason):'—')
    ],rows,{...empty,filters:makeFilters(rows.map(r=>r.state),'All states'),filter:r=>r.state});
    case 'groups':return rowSet([
      col('Group','label',r=>button(r.label,()=>aciGroupDetail(r))),col('Tenant','tenant'),col('Application','application'),
      col('Bridge domain','bridge'),col('Context','context'),col('Configured paths','bindings'),
      col('Consumes','consumes'),col('Provides','provides'),col('Group ID','group'),proofCol
    ],rows,{...empty,filters:makeFilters(rows.map(r=>r.tenant),'All tenants'),filter:r=>r.tenant});
    case 'contracts':return rowSet([
      col('Contract','contract',r=>button(r.contract,()=>aciContract(r))),col('Scope','scope'),col('Filters','filters'),
      col('Consumers','consumed_by'),col('Providers','provided_by'),col('Tenant ID','tenant'),proofCol
    ],rows,empty);
    case 'filters':return rowSet([
      col('Filter','filter'),...['name','etherType','prot','dFromPort','dToPort'].map(k=>col(k,r=>get(r,k))),
      col('Tenant ID','tenant'),proofCol
    ],rows,empty);
    case 'neighbors':return rowSet([
      col('Reporting node',r=>aciNodeName(r.node),r=>button(aciNodeName(r.node),()=>inspect(r.node,'devices',1))),
      col('Local interface','interface'),col('Reported name','reported'),col('Port description','description'),
      col('Name match','peer',r=>r.peer?button(aciNodeName(r.peer),()=>inspect(r.peer,'devices',1)):tag('Unresolved','warn')),
      col('Node ID','node'),proofCol
    ],rows,{...empty,filters:[['','All reports'],['matched','Matched name'],['unresolved','Unresolved']],filter:r=>r.peer?'matched':'unresolved'});
    case 'objects':return rowSet([
      col('No.','number',r=>button('#'+r.number,()=>aciObject(r.number))),col('Class','kind'),
      col('Identifier',aciId,r=>element('span',aciId(r),'aciID')),col('Position',r=>r.position.join(' / ')),
      col('Receipt','request',r=>button(aciReceiptName(run,r.request),()=>aciReceipt(r.request))),
      col('Selected attributes','fields',r=>element('span',JSON.stringify(r.fields),'aciText'))
    ],rows,{...empty,filters:[['','All classes'],...Object.keys(m.counts).sort().map(k=>[k,k])],filter:r=>r.kind});
    case 'review':return rowSet([
      col('Finding','reason',r=>button(human(r.reason),()=>aciIssue(r))),
      col('Class',r=>m.objects[r.evidence[0]-1]?.kind),
      col('Source identifier',r=>aciId(m.objects[r.evidence[0]-1]),r=>element('span',aciId(m.objects[r.evidence[0]-1]),'aciID')),
      col('Objects','evidence',r=>button(r.evidence.map(n=>'#'+n).join(', '),()=>aciIssue(r)))
    ],rows,{...empty,filters:makeFilters(rows.map(r=>r.reason),'All findings'),filter:r=>r.reason,
      search:r=>[r.reason,human(r.reason),...aciRows(r.evidence).map(x=>x.fields)]});
    case 'receipts':return rowSet([
      col('Step','ordinal',r=>button(aciReceiptName(run,r.ordinal),()=>aciReceipt(r.ordinal))),
      col('Class',r=>r.class||'Local export'),col('Result',r=>r.error||'Accepted',r=>aciState(r.error||'Accepted',!r.error)),
      col('Objects','objects'),col('Time','elapsed_ms',r=>elapsed(r.elapsed_ms)),col('HTTP','http_status'),
      col(aciSource(run)==='apic_https'?'GET path':'Reference path','path'),
      col('Input SHA-256','input_sha256',r=>mono(r.input_sha256?r.input_sha256.slice(0,12)+'…':'—')),
      col('Projection SHA-256','projection_sha256',r=>mono(r.projection_sha256?r.projection_sha256.slice(0,12)+'…':'—'))
    ],rows,empty);
  }
}
function aciButtonTag(row) {
  const b=button('',()=>aciEndpoint(row),'link aciTag');
  b.append(aciState(row.assessment,row.assessment==='matches_configuration'));
  b.setAttribute('aria-label',human(row.assessment)+' · '+row.mac);
  return b;
}
navigation=function() {
  const prior=pages.indexOf(aciPage);
  if(prior!==-1)pages.splice(prior,1);
  if(run.apic) {
    const m=run.apic;
    aciTab=m.halt?'receipts':m.endpoints.length?'endpoints':m.neighbors.length?'neighbors':'objects';
    aciNodes=new Map(m.nodes.map(r=>[r.node,r]));
    aciGroups=new Map(m.groups.map(g=>[g.group,g]));
    pages.splice(1,0,aciPage);
  }
  aciBase.navigation();
  if(run.apic)for(const b of $('views').querySelectorAll('button[data-view]'))if(aciHidden.has(b.dataset.view))b.hidden=true;
};
standardView=function(key) {
  if(!run.apic)return aciBase.standardView(key);
  if(key==='apic')return aciPaneBody();
  if(key==='inventory') {
    const m=run.apic;
    $('tableTitle').textContent='Fabric nodes';
    $('hint').textContent='Reported management addresses are observations. RelayMap did not attempt device logins.';
    return rowSet([
      col('Node','name',r=>button(r.name,()=>inspect(r.node,'devices',1))),
      col('Role','role',r=>tag(human(r.role),'quiet')),col('Pod','pod'),col('Management IP','management'),
      col('Model','model'),col('Software','version'),col('Serial','serial'),col('Node ID','node'),
      action('Evidence',r=>button('Inspect →',()=>aciProof(r.name,'Node identity',r,[['Node identifier',r.node],['Role',r.role],['Pod',r.pod]])))
    ],m.nodes,{filters:makeFilters(m.nodes.map(r=>r.role),'All roles'),filter:r=>r.role,
       empty:'No accepted nodes',detail:'Open ACI fabric to inspect the recorded receipts.'});
  }
  if(key==='addresses') {
    $('tableTitle').textContent='System addresses';
    $('hint').textContent='Open ACI fabric for endpoints. Only system addresses with an unambiguous node owner appear here.';
    return rowSet([col('Node',r=>aciNodeName(r.device),r=>button(aciNodeName(r.device),()=>inspect(r.device,r.dataset,r.row))),
      col('Address','address'),col('Source field','field'),col('Family',r=>'IPv'+r.family),col('Node ID','device'),inspectCol],
      run.facts.addresses);
  }
  if(key==='tables'||key==='search')$('hint').textContent='Node tables only. Use ACI fabric → Objects to search all selected properties.';
  if(key==='gaps')$('hint').textContent='Node table gaps. Open ACI fabric for receipt failures and unmatched records.';
  if(key==='changes')$('hint').textContent+=' · Node tables only. Group, policy and endpoint changes are outside this comparison.';
  return aciBase.standardView(key);
};
metrics=function() {
  if (!run.apic||!['inventory','apic'].includes(view.key))return aciBase.metrics();
  const m=run.apic;
  $('metrics').replaceChildren();
  $('metrics').hidden=false;
  metric('Fabric nodes',aciKnown('fabricNode')?number(m.nodes.length):'—',
    aciKnown('lldpAdjEp')?number(m.neighbors.length)+' LLDP reports':'No LLDP evidence','devices','blue','inventory');
  metric('Endpoints',aciKnown('fvCEp')?number(m.endpoints.length):'—',
    aciKnown('fvAEPg')?number(m.groups.length)+' groups in evidence':'Group policy unavailable','target','violet');
  const canMatch=m.endpoints.length&&aciKnown('fvRsCEpToPathEp')&&aciKnown('fvRsPathAtt')&&aciKnown('fabricNodePEp');
  metric('Matching paths',canMatch?number(m.endpoints.filter(e=>e.assessment==='matches_configuration').length)+' / '+number(m.endpoints.length):'—',
    canMatch?'Binding and pair agree':'Insufficient evidence','aciMesh','teal');
  metric('Review items',number(m.review.length),number(m.objects.length)+' selected objects','gaps','amber');
};
countFor=function(key) {
  return key==='apic'?run.apic?.review.length:aciBase.countFor(key);
};
select=function(key) {
  if(run.apic&&aciHidden.has(key))key='apic';
  if(key==='apic'&&!run.apic)key='inventory';
  aciPane.hidden=key!=='apic';
  if(aciPane.hidden)aciPane.replaceChildren();
  aciBase.select(key);
  if(!run.apic)return;
  const m=run.apic;
  if(view.key!=='apic')$('extra').append(button('ACI fabric →',()=>select('apic')));
  $('summary').replaceChildren(m.halt?tag('Collection stopped','warn'):run.source==='recovery'?tag('Recovered evidence','warn'):
    m.incomplete?tag('Review needed','warn'):tag('Selected scope parsed','good'));
};
snapshotInfo=function() {
  if(!run.apic)return aciBase.snapshotInfo();
  const m=run.apic;
  showModal('APIC evidence',origins.get(aciSource(run)),false);
  const scope=run.scope;
  $('detail').append(keyValues([['Snapshot',run.id],['Source',m.sample?'Cisco DevNet synthetic sample':origins.get(aciSource(run))],
    ['Controller',scope?.controller],['Port',scope?.port],['Selected classes',scope?.classes],['Receipts',number(m.receipts.length)],
    ['Objects',number(m.objects.length)],['Omitted subtrees',number(m.omitted)],['Review',number(m.review.length)],
    ['Halt',m.halt],['Recovered from',run.recovered_from]]),
    element('h3','Plan SHA-256'),element('code',run.plan_sha256,'hash'),
    element('h3','Final receipt SHA-256'),element('code',m.receipt_sha256,'hash'),
    note('Collection scope','A populated class is evidence from the selected input. Physical reachability, traffic and policy enforcement are unknown.','info'));
};
changeRun(active);
if(run.apic)select('apic');
