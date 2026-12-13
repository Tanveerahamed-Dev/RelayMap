// Evidence links always refer to a verified, one-based parsed row.
const ipaPage={section:'Collection',key:'ipAddressReview',name:'IPv4 interfaces',symbol:'ipaPort',
 title:'IPv4 interface evidence',heading:'Interface observations',placeholder:'Find a port, IPv4 address, VRF or ACL label'};
art.ipaPort='M3 4h18v10H3z M7 8h2 M12 8h2 M17 8h1 M12 14v6 M4 20h16 M4 18v4 M20 18v4';
const ipaBase={navigation,select,standardView,metrics,countFor};
const ipaLabels={
 additional_display_notes:'Additional source lines outside parser columns',
 agrees:'VRF agrees',conflict:'Conflict',unconfirmed:'Unconfirmed',ambiguous:'Ambiguous',earlier:'Earlier',
 different_vrfs:'Different VRFs',different_primary_addresses:'Different primary addresses',
 different_protocol_states:'Different protocol states',unassigned_with_address:'Address reported and unassigned',
 state_not_comparable:'Protocol states not comparable',tunnel_label_only:'Only a tunnel VRF was reported',
 interface_vrf_unreported:'Interface VRF unreported',membership_row_missing:'No exact membership row',
 ip_row_missing:'No exact IP row',ambiguous_interface:'Multiple rows with the same name',
 earlier_evidence:'Retained or recovered evidence',primary_unconfirmed:'Primary address unconfirmed',
 address_scope_unknown:'Address or subnet unconfirmed',ip_interfaces:'IP display',vrf_interfaces:'VRF membership',
 numbered:'Numbered',negotiated:'Negotiated',disabled:'IP processing disabled',unnumbered:'Unnumbered',
 unreported:'Unreported',interface:'Interface',tunnel:'Tunnel',common:'Common',not_set:'Not set',listed:'Listed'
};
const ipaText=k=>ipaLabels[k]||human(k);
const ipaState=row=>tag(ipaText(row.state),row.state==='agrees'?'good':row.state==='conflict'?'bad':'warn');
const ipaFlags=row=>row.reasons.map(ipaText).join(' · ');
const ipaRefs=row=>row.evidence.map(r=>r.dataset+' #'+r.row).join(' · ');
const ipaBody=element('section',null,'ipaBody');ipaBody.id='ipaBody';ipaBody.setAttribute('aria-label','IP and VRF evidence');
$('metrics').after(ipaBody);
let ipaNotice=null,ipaPrevious=[],ipaOwner=null,ipaGroup='rows',ipaChoice=0;

function ipContextChange(parent,row){
  parent.append(note('IP context changed',number(row.address_context_changes)+' interface labels or address modes changed. Review '+row.context_examples.join(', ')+'.','notice'));
}
function ipContextMessage(parent,result,focus){
  const info=result.ipv4_context;
  const labels=focus?info[focus-1]:null;
  if(labels?.display_notes?.length){
    const spans=labels.display_notes.map(item=>item.first===item.last?String(item.first):item.first+'–'+item.last);
    parent.append(note('Additional display notes','Lines '+spans.join(', ')+' within this interface section are stored in the original capture outside the native parser columns. Inspect the original bytes for feature or forwarding limitations.','notice'));
  }else if(!labels&&info.some(v=>v.display_notes?.length)){
    parent.append(note('Additional display notes','The stored response contains documented display notes outside parser columns. Inspect the original bytes before drawing conclusions.','notice'));
  }
  if(labels){
    parent.append(note('Source context · row '+focus,ipaText(labels.address_mode)+' · VRF label · '+ipaText(labels.scope_label)+
      (labels.scope_label==='tunnel'?'. The parsed VRF value is a tunnel label. Interface membership remains unconfirmed.':'.'),
      labels.scope_label==='tunnel'?'notice':'info'));
  }else if(info.some(r=>r.scope_label==='tunnel')){
    parent.append(note('Tunnel label present','The native VRF column can contain a tunnel label. Check IPv4 interfaces before interpreting membership.','notice'));
  }
}

function ipaAcl(row,k){
  const value=row[k],kind=row.labels[k];
  if(value)return (kind==='common'?'Common · ':'')+value;
  return kind?ipaText(kind):'Unreported';
}

function ipaModal(row){
  const index=active;
  showModal(row.interface,row.device+' · '+row.platform+' · '+ipaText(row.state),false);
  const panel=$('detail');
  if(row.reasons.length)panel.append(note('Review',ipaFlags(row),'notice'));
  panel.append(element('h3','IP display'),keyValues([
    ['Address mode',row.mode?ipaText(row.mode):null],['Reported addresses',row.addresses],
    ['Interface VRF',row.interface_vrf],['Tunnel VRF',row.tunnel_vrf],['Link',row.link],
    ['Protocol',row.protocol],['IP MTU',row.mtu],['Helper addresses',row.helper_addresses.length?row.helper_addresses:ipaText(row.labels.helper_label||'unreported')],
    ['Inbound ACL label',ipaAcl(row,'inbound_acl')],['Outgoing ACL label',ipaAcl(row,'outgoing_acl')]
  ]),element('h3','Separate membership table'),keyValues([
    ['VRF',row.membership_vrf],['Address',row.membership_address],['Protocol',row.membership_protocol]
  ]));
  panel.append(note('Evidence boundary','ACL labels do not describe rules or prove a forwarding decision. A tunnel label cannot establish the VRF of an interface. Matching names are local to one device.','info'));
  panel.append(element('h3','Original rows'));
  for(const ref of row.evidence){
    const b=button('',()=>inspect(ref.device,ref.dataset,ref.row,index),'ipaProof');
    b.dataset.key=ref.dataset;
    b.append(element('strong',ipaText(ref.dataset)+' · row '+ref.row+' →'),element('code',ref.sha256));panel.append(b);
  }
  if(row.more_references)panel.append(note('Additional rows',number(row.more_references)+' more references. Open the full native table.','notice'));
}
function ipaFocus(data){
  const section=element('div',null,'ipaFocus');
  const row=data.rows[ipaChoice];
  const top=element('div',null,'ipaLine');
  const options=data.rows.map((v,i)=>[String(i),v.device+' · '+v.interface]);
  const choose=picker(options,String(ipaChoice),'ipaPick');
  choose.setAttribute('aria-label','Choose a reported interface');
  choose.onchange=()=>{ipaChoice=Number(choose.value);section.replaceWith(ipaFocus(data));$('ipaPick').focus({preventScroll:true})};
  top.append(element('h3','Compare interface sources'),choose,ipaState(row));
  const cards=element('div',null,'ipaCards');
  function card(title,body,secondary,table){
    const cell=element('div',null,'ipaCell');
    cell.append(element('small',title),element('strong',body||'Unreported'),element('span',secondary));
    const refs=row.evidence.filter(r=>r.dataset===table);
    if(refs.length===1){
      const ref=refs[0];
      cell.append(button('Row '+ref.row+' →',()=>inspect(ref.device,table,ref.row)));
    }
    cards.append(cell);
  }
  const ipLabel=row.addresses.length?row.addresses.join(' · '):row.mode?ipaText(row.mode):'No IP row';
  const display=row.tunnel_vrf?'Tunnel VRF · '+row.tunnel_vrf:'Interface VRF · '+(row.interface_vrf||'Unreported');
  card('IP display',ipLabel,display,'ip_interfaces');
  card('VRF membership',row.membership_vrf,row.membership_address||'No separate address reported','vrf_interfaces');
  card('IP helpers',row.helper_addresses.join(' · ')||ipaText(row.labels.helper_label||'unreported'),
       row.mtu?'IP MTU · '+row.mtu:'IP MTU unreported');
  card('ACL labels','In · '+ipaAcl(row,'inbound_acl'),'Out · '+ipaAcl(row,'outgoing_acl'));
  const foot=element('div',null,'ipaFoot');foot.dataset.state=row.state;
  foot.append(element('span',ipaFlags(row)||'The two displayed VRF labels agree. Other interface observations may be incomplete.'),
      button('Inspect evidence →',()=>ipaModal(row)));
  section.append(top,cards,foot);
  return section;
}
function ipaTables(data){
  const pane=ipaBody;pane.replaceChildren();
  if(ipaOwner!==run.id){
    ipaOwner=run.id;ipaGroup=data.rows.length?'rows':'coverage';
    ipaChoice=Math.max(0,data.rows.findIndex(v=>v.state==='conflict'));
  }
  if(data.limited)pane.append(note('Comparison withheld','The source tables exceed '+number(data.limit)+' rows. Review the original tables.','notice'));
  if(ipaGroup==='rows'&&data.rows.length)pane.append(ipaFocus(data));
  const nav=element('div',null,'ipaTabs');
  for(const [key,title] of [['rows','Interfaces'],['coverage','Source tables']]){
    const control=button(title+' · '+number(data[key].length),()=>{ipaGroup=key;select('ipAddressReview');ipaBody.querySelector('[aria-pressed=true]').focus({preventScroll:true})},'ipaTab');
    control.dataset.group=key;control.setAttribute('aria-pressed',String(key===ipaGroup));control.disabled=!data[key].length;nav.append(control);
  }
  pane.append(nav);
  if(ipaGroup==='coverage'){
    $('tableTitle').textContent='IP and VRF coverage';
    return rowSet([col('Device','device'),col('Dataset','dataset',r=>button(ipaText(r.dataset),()=>inspect(r.device,r.dataset))),
        col('Status','status',r=>badge(r.status)),col('Rows','rows'),col('Error','error'),col('Earlier','earlier'),hashCol],
        data.coverage,{filters:makeFilters(data.coverage.map(r=>r.status),'All outcomes'),filter:r=>r.status,search:r=>Object.values(r)});
  }
  const columns=[col('Device','device'),col('Interface','interface',r=>button(r.interface,()=>{
      ipaChoice=data.rows.indexOf(r);ipaBody.querySelector('.ipaFocus').replaceWith(ipaFocus(data));ipaBody.scrollIntoView({block:'nearest'});
    })),col('Result','state',ipaState),action('Evidence',r=>button('Inspect →',()=>ipaModal(r))),
    col('IPv4','addresses'),col('Interface VRF','interface_vrf'),col('Membership VRF','membership_vrf'),
    col('Tunnel VRF','tunnel_vrf'),col('Membership IP','membership_address'),col('Link','link'),col('Protocol','protocol'),
    col('Membership protocol','membership_protocol'),col('IP MTU','mtu'),col('IP helpers','helper_addresses'),
    col('Inbound ACL',r=>ipaAcl(r,'inbound_acl')),col('Outgoing ACL',r=>ipaAcl(r,'outgoing_acl')),
    col('Address mode','mode'),col('Reason',ipaFlags),col('Sources',ipaRefs)];
  return rowSet(columns,data.rows,{filter:r=>r.state,filters:[['','All results'],...[...new Set(data.rows.map(r=>r.state))].map(k=>[k,ipaText(k)])],
    search:r=>[r.device,r.interface,r.platform,r.state,ipaFlags(r),r.mode,r.membership_vrf,r.interface_vrf,r.tunnel_vrf,r.membership_address,
      r.inbound_acl,r.outgoing_acl,r.protocol,r.membership_protocol,...r.helper_addresses,...r.addresses,...r.evidence.map(x=>x.sha256)]});
}
navigation=function(){
  const idx=pages.indexOf(ipaPage);if(idx!==-1)pages.splice(idx,1);
  if(run.ipv4)pages.splice(pages.findIndex(p=>p.key==='gaps'),0,ipaPage);
  ipaBase.navigation();
};
metrics=function(){
  if(!run.ipv4||view.key!=='ipAddressReview')return ipaBase.metrics();
  const data=run.ipv4,counts=data.counts,show=k=>data.limited?'—':number(counts[k]);
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Interface names',show('interfaces'),'Within each device','ipaPort','blue');
  metric('IPv4 observations',show('observed_addresses'),'Primary and secondary','table','teal');
  metric('VRF agreements',show('agrees'),show('unconfirmed')+' unconfirmed','details','violet');
  metric('Conflicts',show('conflicts'),number(counts.unavailable)+' unavailable tables','gaps','amber');
};
standardView=function(key){
  if(key!=='ipAddressReview'||!run.ipv4)return ipaBase.standardView(key);
  $('hint').textContent='Exact names on one device. Only reported VRFs are visible. A file cannot prove the command sent or completeness of the response.';
  return ipaTables(run.ipv4);
};
countFor=function(key){return key==='ipAddressReview'?run.ipv4?.counts.conflicts:ipaBase.countFor(key)};
select=function(key){
  if(key==='ipAddressReview'&&!run.ipv4)key='inventory';
  ipaBody.hidden=key!=='ipAddressReview';if(ipaBody.hidden)ipaBody.replaceChildren();
  if(ipaNotice?.parentNode===$('summary'))$('summary').replaceChildren(...ipaPrevious);
  ipaNotice=null;ipaPrevious=[];
  ipaBase.select(key);
  if(run.ipv4&&view.key==='inventory')$('extra').append(button('IPv4 interfaces →',()=>select('ipAddressReview')));
  if(run.ipv4&&view.key==='ipAddressReview'&&run.ipv4.review){
    ipaPrevious=Array.from($('summary').childNodes);
    ipaNotice=tag('Review interface evidence','warn');
    $('summary').replaceChildren(ipaNotice);
  }
};
changeRun(active);
if(run.ipv4&&(location.hash==='#ipv4'||(!location.hash&&devices.every(d=>d.results.every(r=>['ip_interfaces','vrf_interfaces'].includes(r.dataset))))))select('ipAddressReview');
