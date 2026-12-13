// A member belongs only to the observed chassis. Never merge by number across devices.
const jcPage={section:'Collection',key:'chassis',name:'Chassis',symbol:'jcTree',title:'Junos chassis',
  heading:'Member observations',placeholder:'Search a member, model, interface or result'};
art.jcTree='M7 2h10v5H7z M2 17h8v5H2z M14 17h8v5h-8z M12 7v5 M6 17v-5h12v5';
const jcBase={navigation,metrics,select,standardView,countFor};
const jcPane=element('section',null,'jcPane');
jcPane.id='jcPane';
jcPane.hidden=true;
jcPane.setAttribute('aria-label','Chassis observations');
$('metrics').after(jcPane);
const jcTitles={members:'Members',ports:'Ports',pairs:'Port pairs',observers:'Topology',versions:'Versions',review:'Review',coverage:'Coverage'};
const jcNames={
 vc_members:'Chassis members',vc_ports:'All-member ports',vc_topology:'Device topology',
 member_versions:'Numbered versions',peer_port_not_up:'Peer port is not up',reverse_mismatch:'Reverse report differs',
 ambiguous_remote_port:'Multiple remote records',ambiguous_local_port:'Multiple local records',
 competing_neighbor:'Several claims on a port',member_pair_missing:'Membership differs',
 topology_pair_missing:'Topology differs',consistent_views:'Observers agree',single_view:'One observer',
 views_disagree:'Observers disagree',unresolved_device:'Unresolved member and device IDs',
 not_up:'Not up',reciprocal:'Two-way report',same_fpc_model:'FPC and model agree',separate_node:'Cluster node',
 version_only:'Version only',serial_unconfirmed:'Serial unknown',unresolved_fpc:'FPC unmatched',
 slot_range:'Slot range',current:'This run',retained:'Earlier capture',recovery:'Recovered'
};
const jcText=key=>jcNames[key]||human(key);
const jcState=key=>tag(jcText(key),['identified','ok','consistent_views','reciprocal','same_fpc_model'].includes(key)?
  'good':['single_view','version_only','separate_node','not_up'].includes(key)?'quiet':'warn');
let jcOwner, jcTab, jcRows, jcDevices;
const jcLabel=item=>item.subject||item.section||(item.left!=null?'Pair '+item.left+' ↔ '+item.right:
   item.interface&&!Array.isArray(item.interface)?'FPC '+item.fpc+' / '+item.interface:
   item.unit!=null?'Member '+item.member+' / device '+item.unit:'Member '+item.member_id);
function jcDetails(r) {
  const index=active;
  showModal(jcLabel(r),r.device+'  ·  '+jcText(r.basis),false);
  const pane=$('detail');
  if(r.reason||r.state)pane.append(jcState(r.reason||r.state));
  if(r.left!=null)pane.append(note('Paired observations',
    'Two Up rows point to each other and the member lists agree.'+
    (r.topology_checked?' The selected topology rows also agree.':' No topology check was selected.')+
    ' Actual traffic and physical cabling remain unverified.','info'));
  const omit=['device','state','subject','reason','proof','additional','basis'];
  const pairs=Object.entries(r).filter(([key])=>!omit.includes(key));
  if(pairs.length)pane.append(keyValues(pairs.map(([k,v])=>[human(k),v])));
  pane.append(element('h3','Source rows'));
  const refs=element('div',null,'jcRefs');
  for(const ref of r.proof){
    const result=byName.get(ref.device).results.find(x=>x.dataset===ref.dataset);
    const b=button('',()=>inspect(ref.device,ref.dataset,ref.row,index),'jcRef');
    b.dataset.source=ref.dataset;
    b.dataset.row=ref.row;
    b.append(element('strong',jcText(ref.dataset)+' · Row '+ref.row+' →'),
      element('code',result.sha256));
    refs.append(b);
  }
  pane.append(refs);
  if(r.additional)pane.append(element('p',number(r.additional)+' additional rows in the original tables.','muted'));
}
function jcChoose(tab,owner=jcOwner) {
  const prior=window.scrollY;
  jcTab=tab;
  jcOwner=owner;
  select('chassis');
  $('jc-'+jcTab)?.focus({preventScroll:true});
  window.scrollTo(0,prior);
}
function jcMap(data){
  const nodes=data.members;
  if(!nodes.length||nodes.length>10||data.pairs.length>30)return null;
  const layout=element('div',null,'jcMap');
  const board=svg('svg',{viewBox:'0 0 620 236',role:'group','aria-label':'Reciprocal member port observations'});
  const positions=new Map();
  const sorted=[...nodes].sort((x,y)=>Number(x.member_id)-Number(y.member_id));
  const n=sorted.length;
  const point=i=>{
    if(n<3)return [310+(i-(n-1)/2)*260,107];
    if(n===3)return [[94,153],[310,54],[526,153]][i];
    const angle=(2*Math.PI*i/n)-Math.PI/2;
    return [310+255*Math.cos(angle),108+76*Math.sin(angle)];
  };
  sorted.forEach((r,i)=>positions.set(r.member_id,point(i)));
  const control=(title,record,cls)=>{
    const g=svg('g',{role:'button',tabindex:'0','aria-label':title,class:cls});
    const t=svg('title',{}); t.textContent=title; g.append(t);
    g.addEventListener('click',()=>jcDetails(record));
    g.addEventListener('keydown',e=>{
      if(e.key==='Enter'||e.key===' '){e.preventDefault();jcDetails(record);}
    });
    return g;
  };
  const grouped=new Map();
  for (const pair of data.pairs) {
    const key=[pair.left,pair.right].sort().join('/');
    if(!grouped.has(key))grouped.set(key,[]);
    grouped.get(key).push(pair);
  }
  for (const group of grouped.values())group.forEach((row,i)=>{
    const [x1,y1]=positions.get(row.left), [x2,y2]=positions.get(row.right);
    const bend=(i-(group.length-1)/2)*Math.min(32,90/group.length);
    const length=Math.hypot(x2-x1,y2-y1);
    const cx=(x1+x2)/2-bend*(y2-y1)/length,cy=(y1+y2)/2+bend*(x2-x1)/length;
    const d='M'+x1+' '+y1+' Q'+cx+' '+cy+' '+x2+' '+y2;
    const g=control('Member '+row.left+' '+row.left_port+' to member '+row.right+' '+row.right_port,row,'jcWire');
    g.append(svg('path',{d,class:'jcHit'}),svg('path',{d,class:'jcStroke'}));
    board.append(g);
  });
  for (const row of sorted) {
    const [x,y]=positions.get(row.member_id);
    const g=control('Member '+row.member_id+' · '+row.role,row,'jcNode');
    g.setAttribute('transform','translate('+x+' '+y+')');
    g.append(svg('circle',{r:n>6?19:25,class:row.state==='identified'?'jcMatch':'jcWarn'}));
    const digit=svg('text',{x:0,y:6,'text-anchor':'middle',class:'jcNumber'});
    digit.textContent=row.member_id;g.append(digit);
    if(n<=6){
      const label=svg('text',{x:0,y:46,'text-anchor':'middle',class:'jcCaption'});
      label.textContent=row.role;g.append(label);
    }
    board.append(g);
  }
  layout.append(board);
  return layout;
}
function jcPick(name,requested) {
  jcOwner=name;
  const local={};
  for (const key of Object.keys(jcTitles))local[key]=run.chassis[key].filter(r=>r.device===jcOwner);
  jcRows=local;
  jcTab=requested||['pairs','members','ports','versions','observers','coverage'].find(k=>local[k].length);
}
function jcBody(){
  jcPane.replaceChildren();
  const data=jcRows, heading=element('div',null,'jcTop');
  const menu=picker(jcDevices.map(name=>[name,name]),jcOwner,'jcOwner');
  menu.setAttribute('aria-label','Observed Junos device');
  menu.onchange=()=>jcChoose(null,menu.value);
  heading.append(field('Device',menu));
  const buttons=element('div',null,'jcTabs');
  const known={members:['vc_members'],ports:['vc_ports'],pairs:['vc_ports','vc_members'],observers:['vc_topology'],versions:['member_versions']};
  const present=k=>data.coverage.some(r=>r.selection===k&&r.state==='ok');
  for(const [key,title] of Object.entries(jcTitles)){
    const b=button(title,()=>jcChoose(key),'jcTab');
    const reported=!known[key]||known[key].every(present);
    b.append(element('span',reported?number(data[key].length):'—'));
    if(!reported)b.title='Outside the accepted tables for '+jcOwner;
    b.id='jc-'+key;b.setAttribute('aria-pressed',String(key===jcTab));buttons.append(b);
  }
  heading.append(buttons);jcPane.append(heading);
  const basis=data.coverage[0].basis;
  if(known[jcTab]?.some(k=>!present(k)))jcPane.append(note('Table unavailable','Check Coverage for the selected device. Unrequested or missing records stay unknown.','info'));
  if (basis!=='current')jcPane.append(note(jcText(basis),'These rows describe the selected earlier or recovered transaction. No fresh member status is asserted.','notice'));
  const map=jcMap(data);
  if(map){
    const visual=element('div',null,'jcVisual');
    const sidebar=element('div',null,'jcNotes');
    const family=data.members[0];
    sidebar.append(element('span',family.fabric_id?'FABRIC ID':'VIRTUAL CHASSIS ID','jcEyebrow'),
      element('h3',family.fabric_id||family.chassis_id),element('p','Select a member or line to inspect its sources. Lines require two agreeing port reports. A missing line leaves the connection unknown.'));
    if(data.review.length) {
      const item=data.review[0];
      const b=button('',()=>jcDetails(item),'jcAttention');
      b.append(element('strong',jcText(item.reason)),element('span',item.subject+'  →'));
      sidebar.append(b);
    }
    visual.append(map,sidebar);jcPane.append(visual);
  }
  const info={
    members:'Member labels, roles and interfaces use the original display. The asterisk identifies the reporting member.',
    ports:'Directional port reports. Short and fully qualified interface names remain distinct.',
    pairs:'Each pair is counted once. Current cabling, traffic and forwarding are unknown.',
    observers:'Records from separate observer blocks keep member ID and device ID distinct.',
    versions:'Each numbered section has its own release record. A cluster node is independent of an FPC.',
    review:'These are evidence conflicts or unresolved relationships. They do not establish a physical fault.',
    coverage:'Zero usable rows can mean a missing input or a refused display. Select a table to see its capture details.'
  };
  $('tableTitle').textContent=jcTitles[jcTab]+' · '+jcOwner;
  $('hint').textContent=info[jcTab];
  const title=(text,row)=>button(text,()=>jcDetails(row));
  const open=action('Evidence',r=>title(number(r.proof.length+r.additional)+(r.proof.length+r.additional===1?' row →':' rows →'),r));
  const state=col('Assessment','state',r=>jcState(r.state));
  const columns={
    members:[col('Member','member_id',r=>title(r.member_id,r)),col('FPC','fpc'),col('Role','role'),col('Status','status'),col('Model','model'),col('Serial','serial_no'),col('Neighbors','neighbor_id'),col('Interfaces','interface'),state,open],
    ports:[col('Local port','interface',r=>title(r.interface,r)),col('FPC','fpc'),col('Status','status',r=>tag(r.status,r.status==='Up'?'good':'quiet')),state,col('Type','type'),col('Trunk','trunk_id'),col('Mbps','speed_mbps'),col('Peer ID','neighbor_id'),col('Peer interface','neighbor_interface'),open],
    pairs:[col('Member A','left',r=>title('Member '+r.left,r)),col('Interface A','left_port'),col('Member B','right',r=>title('Member '+r.right,r)),col('Interface B','right_port'),col('Mbps','speed_mbps'),col('Topology','topology_checked',r=>r.topology_checked?'Agrees':'Not selected'),open],
    observers:[col('Member ID','member',r=>title(r.member,r)),col('Device ID','unit'),col('System ID','system_id'),col('Observers','views'),col('Neighbors per view','neighbor_reports'),state,open],
    versions:[col('Section','section',r=>title(r.section,r)),col('Reported name','hostname'),col('Model','model'),col('Junos','junos_version'),col('Member','member'),state,open],
    review:[col('Finding','reason',r=>title(jcText(r.reason),r)),col('Subject','subject'),open],
    coverage:[col('Selection','selection',r=>button(jcText(r.selection),()=>inspect(r.device,r.selection))),col('Rows','rows'),state,col('Reason','error',r=>r.error?human(r.error):'—')]
  }[jcTab];
  const items=data[jcTab];
  return rowSet([...columns,col('Evidence time','basis',r=>jcText(r.basis)),col('Device','device')],items,{
    filter:r=>r.state||r.reason,filters:[['','All outcomes'],...[...new Set(items.map(r=>r.state||r.reason).filter(Boolean))].map(s=>[s,jcText(s)])],
    search:r=>[...Object.values(r),jcText(r.state||r.reason)],empty:'No matching observations',
    detail:'Review Coverage for this device or select another Junos input.'
  });
}
navigation=function(){
  const prior=pages.indexOf(jcPage);
  if(prior!==-1)pages.splice(prior,1);
  if(run.chassis){
    jcDevices=[...new Set(run.chassis.coverage.map(r=>r.device))];
    jcPick(jcDevices[0],null);
    pages.splice(pages.findIndex(p=>p.key==='gaps'),0,jcPage);
  }
  jcBase.navigation();
};
metrics=function(){
  if(!run.chassis||view.key!=='chassis')return jcBase.metrics();
  const d=jcRows;
  const selected=k=>d.coverage.some(r=>r.selection===k&&r.state==='ok');
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Members',selected('vc_members')?number(d.members.length):'—','Within selected device','devices','blue');
  metric('Port pairs',selected('vc_members')&&selected('vc_ports')?number(d.pairs.length):'—',
    number(d.ports.length)+' port rows','jcTree','teal');
  metric('Version sections',selected('member_versions')?number(d.versions.length):'—','Numbered sections only','table','violet');
  metric('Review',number(d.review.length),number(d.coverage.filter(r=>r.state!=='ok').length)+' missing tables','gaps','amber');
};
standardView=function(key){
  if (key==='chassis'&&run.chassis)return jcBody();
  return jcBase.standardView(key);
};
countFor=function(key){return key==='chassis'?run.chassis?.counts.review:jcBase.countFor(key);};
select=function(key){
  if(key==='chassis'&&!run.chassis)key='inventory';
  jcPane.hidden=key!=='chassis';
  if(jcPane.hidden)jcPane.replaceChildren();
  else jcPick(jcOwner,jcTab);
  jcBase.select(key);
  if(run.chassis&&view.key==='inventory')$('extra').append(button('Chassis →',()=>select('chassis')));
  if(run.chassis&&view.key==='chassis'&&run.chassis.review_needed)$('summary').replaceChildren(tag('Review needed','warn'));
};
changeRun(active);
if(run.chassis&&(location.hash==='#chassis'||devices.every(d=>jcDevices.includes(d.name))))select('chassis');
