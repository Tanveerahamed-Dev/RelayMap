// Generic neighbor entries cannot establish which discovery protocol supplied them.
const rosPage={section:'Network',key:'routeros',name:'RouterOS',symbol:'rosMap',
  title:'MikroTik RouterOS',heading:'Bridge candidates',placeholder:'Search by address, port, device or label'};
art.rosMap='M3 3h18v6H3z M3 15h18v6H3z M7 9v6 M17 9v6 M6 6h2 M6 18h2 M12 6h6 M12 18h6';
platformNames.set('mikrotik_routeros','MikroTik RouterOS');
for (const [id,name] of [
  ['ip_neighbors','RouterOS neighbors'],['IP_NEIGHBORS','RouterOS neighbors'],['routeros_neighbor','RouterOS neighbor address'],
  ['ip_interfaces','IP assignments'],['route_entries','RouterOS routes'],['one_candidate','One candidate'],
  ['no_remote_host','No remote host'],['missing_bridge_table','Missing bridge hosts'],['several_hosts','Multiple candidates'],
  ['unconfirmed_arp','Unconfirmed ARP'],['local_or_invalid_bridge_host','Local or invalid bridge host']
]) terms.set(id,name);
const rosNav=navigation,rosSelect=select,rosCount=countFor,rosMetrics=metrics,rosChange=changeRun,rosView=standardView;
const rosPanel=element('section',null,'rosPanel');
rosPanel.id='rosPanel';rosPanel.setAttribute('aria-label','RouterOS observations');
$('metrics').after(rosPanel);
const rosTabs=[
  ['bridge_candidates','Bridge candidates','Equal MAC addresses are leads for review. A bridge entry alone cannot prove attachment or a shared VLAN.'],
  ['routes','Route lookup','Select a device and the recorded table and mark. A longest active match describes the captured routes only.'],
  ['devices','Devices','Device labels, coverage and evidence time for the selected RouterOS systems.']
];
let rosTab='bridge_candidates',rosName='',rosContext='',rosQuery='';
function rosIndividual(r) {
  const mac=r.mac_address;
  return Boolean(mac&&mac!=='00:00:00:00:00:00'&&!(parseInt(mac.slice(0,2),16)&1));
}
function rosArp(r) {
  return rosIndividual(r)&&!/[XIPH]/.test(r.flags||'')&&((r.flags||'').includes('C')||['reachable','stale'].includes(r.status));
}
function rosHost(r) {
  return rosIndividual(r)&&!r.invalid&&!r.disabled&&!r.local;
}
function rosScope(r) {
  const items=[];
  if (r.routing_table) items.push('Table '+r.routing_table);
  if (r.routing_mark) items.push('Mark '+r.routing_mark);
  return items.join(' · ')||'No table or mark recorded';
}
function rosSwitch(key) {
  const y=window.scrollY;rosTab=key;select('routeros');
  $('ros-'+key).focus({preventScroll:true});window.scrollTo(0,y);
}
function rosDetails(item) {
  showModal(item.ip+' · '+item.device,human(item.status),false);
  const body=$('detail');
  body.append(keyValues([['ARP interface',item.l3_interface],['MAC address',item.mac],
    ['Transaction',human(item.transaction)],['Bridge candidates',item.total]]),
    proof(item,'ARP row '+number(item.row)),element('h3','ARP response SHA-256'),element('code',item.sha256,'hash'));
  if (item.hosts.length) localTable(body,'Remote bridge observations',[
    col('Bridge','bridge'),col('Interface','interface'),col('On interface','on_interface'),
    col('VLAN','vlan_id'),col('Row','row'),action('Source',r=>proof(r,'Inspect host'))
  ],item.hosts);
  if (item.total>item.hosts.length)
    body.append(note('More observations','Review the full bridge table to see all candidates.','notice'));
  body.append(note('Observation only','Local, invalid and disabled bridge rows do not establish a remote attachment. The ARP and bridge interfaces may differ.','info'));
}
function rosDisposition(r) {
  return !r.active?'Inactive':r.blackhole?'Blackhole':'Active';
}
function rosRouteInfo(r) {
  showModal(r.prefix+' · '+r.device,rosScope(r),false);
  $('detail').append(keyValues([['Route state',rosDisposition(r)],['Flags',r.flags],['Gateway',r.gateway],
    ['Immediate gateway',r.immediate_gw],['VRF interface',r.vrf_interface],['Distance',r.distance],
    ['Context starts at row',r.context_row],['Transaction',human(r.transaction)]]),
    proof(r,'Route row '+number(r.row)),element('h3','Route response SHA-256'),element('code',r.sha256,'hash'),
    note('Captured route only','Table and mark labels are kept separate. A routing rule, policy or recursive resolution can change actual forwarding.','info'));
}
function rosRoutes(records) {
  const names=[...new Set(records.map(r=>r.device))];
  if (!names.includes(rosName)) rosName=names[0]||'';
  const devices=picker(names.map(name=>[name,name]),rosName,'rosDevice');
  devices.onchange=()=>{rosName=devices.value;rosContext='';rosQuery='';rosSwitch('routes');};
  const rows=records.filter(r=>r.device===rosName);
  const groups=rows.filter(r=>r.row===r.context_row);
  if (groups.length===1) rosContext=String(groups[0].row);
  const choices=groups.map(r=>[String(r.row),rosScope(r)+' · row '+number(r.row)]);
  if (groups.length!==1) choices.unshift(['','Select table and mark']);
  const scope=picker(choices,rosContext,'rosContext');
  scope.onchange=()=>{rosContext=scope.value;rosQuery='';rosSwitch('routes');};
  const query=element('input');
  query.id='rosDestination';query.value=rosQuery;query.placeholder='IPv4 address';query.autocomplete='off';
  const apply=button('Find prefix',()=>{rosQuery=query.value.trim();rosSwitch('routes');},'outline');
  query.onkeydown=e=>{if (e.key==='Enter') {e.preventDefault();apply.click();}};
  const strip=element('div',null,'rosRouteTools');
  strip.append(field('Device',devices),field('Context',scope),field('Destination',query),apply,
    button('Clear',()=>{rosQuery='';rosSwitch('routes');},'rosClear'));
  rosPanel.append(strip);
  const shown=rosContext?rows.filter(r=>String(r.context_row)===rosContext):rows;
  if (!rosQuery) {
    if (groups.length>1&&!rosContext)
      rosPanel.append(note('Separate routing contexts','All rows are displayed. Choose a table and mark before looking up a destination.','info'));
    return shown;
  }
  const value=ipv4(rosQuery);
  if (value==null||!rosContext) {
    rosPanel.append(note('Lookup needs a destination and context',value==null?'Use an IPv4 address without a mask.':'Choose one of the captured contexts.','notice'));
    return [];
  }
  let best=-1,results=[];
  for (const row of shown) {
    if (!row.active||value<row.network||value>=row.network+2**(32-row.length)) continue;
    if (row.length>best) {best=row.length;results=[];}
    if (row.length===best) results.push(row);
  }
  const label=results.length?number(results.length)+' longest active '+(results.length===1?'match':'matches')+' for '+rosQuery:
    'No captured active match for '+rosQuery;
  rosPanel.append(note(label,results.length?rosScope(results[0])+' · '+results[0].prefix+' · Forwarding is unverified.':
    'The selected table does not establish a matching active prefix.','rosResult'));
  return results;
}

function rosRender(data) {
  rosPanel.replaceChildren();
  const strip=element('div',null,'rosTabs');
  for (const [key,name,description] of rosTabs) {
    const tab=button(name+' · '+number(data[key].length),()=>rosSwitch(key),'rosTab');
    tab.setAttribute('aria-pressed',String(rosTab===key));tab.id='ros-'+key;strip.append(tab);
    if (key===rosTab) {$('hint').textContent=description;$('tableTitle').textContent=name;}
  }
  strip.append(button('See discovery →',()=>select('rounds'),'rosJump'));rosPanel.append(strip);
  if (data.limited.length) rosPanel.append(note('Some large tables are omitted from this view',
    'Use the full technology tables or the RouterOS evidence command. Each omitted table is withheld as a whole.','notice'));
  const basis=col('Transaction','transaction',r=>human(r.transaction));
  if (rosTab==='devices') return rowSet([
    col('Device','device',r=>deviceLink(r.device,'@session')),col('Login IP','host'),
    col('Collection','outcome',r=>badge(r.outcome)),col('Parsed',r=>Object.keys(r.rows).length+' / '+r.requested),
    col('Neighbor rows',r=>r.rows.ip_neighbors),col('ARP rows',r=>r.rows.arp),
    col('Bridge rows',r=>r.rows.mac),col('Route rows',r=>r.rows.route_entries),basis,
    col('Missing',r=>r.gaps.map(g=>g.dataset+' · '+human(g.error)))
  ],data.devices);
  if (rosTab==='routes') {
    const records=rosRoutes(data.routes);
    return rowSet([col('Prefix','prefix',r=>button(r.prefix,()=>rosRouteInfo(r))),
      col('State',rosDisposition,r=>tag(rosDisposition(r),!r.active?'quiet':r.blackhole?'warn':'good')),
      col('Table','routing_table'),col('Mark','routing_mark'),col('Gateway','gateway'),col('Distance','distance'),
      col('Row','row'),col('Device','device'),basis,inspectCol
    ],records,{empty:'No matching route rows',detail:'Check the address, routing labels and collection outcome.'});
  }
  return rowSet([
    col('IP address','ip',r=>button(r.ip,()=>rosDetails(r))),col('MAC address','mac',r=>mono(r.mac)),
    col('Finding','status',r=>tag(human(r.status),r.status==='one_candidate'?'quiet':'warn')),
    col('ARP interface','l3_interface'),col('Bridge',r=>r.hosts.map(h=>h.bridge)),
    col('Interface',r=>r.hosts.map(h=>h.interface)),col('VLAN',r=>r.hosts.map(h=>h.vlan_id)),
    col('Device','device'),basis,action('Evidence',r=>button('Review →',()=>rosDetails(r)))
  ],data.bridge_candidates,{filters:makeFilters(data.bridge_candidates.map(r=>r.status),'All findings'),
    filter:r=>r.status,empty:'No matching ARP records',detail:'Check RouterOS ARP coverage and the selected filters.'});
}
navigation=function(){
  const pos=pages.indexOf(rosPage);
  if (pos!==-1) pages.splice(pos,1);
  if (run.routeros) pages.splice(pages.findIndex(p=>p.key==='interfaces'),0,rosPage);
  rosNav();
};
countFor=function(k){return k==='routeros'?run.routeros?.devices.length:rosCount(k);};
standardView=function(k){return k==='routeros'&&run.routeros?rosRender(run.routeros):rosView(k);};
metrics=function(){
  if (view.key!=='routeros'||!run.routeros) return rosMetrics();
  const d=run.routeros,c=d.counts;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Devices',number(d.devices.filter(r=>!r.gaps.length).length)+' / '+number(d.devices.length),'Selected tables parsed','devices','teal');
  metric('Neighbors',number(c.ip_neighbors||0),'Reported observations','neighbors','blue','neighbors');
  metric('Bridge hosts',number(c.mac||0),number(c.arp||0)+' ARP observations','rosMap','violet');
  metric('IPv4 routes',number(c.route_entries||0),'Includes marked routes','path','amber');
};
select=function(key){
  if (key==='routeros'&&!run.routeros) key='inventory';
  rosPanel.hidden=key!=='routeros';
  if (rosPanel.hidden) rosPanel.replaceChildren();
  rosSelect(key);
  if (run.routeros&&view.key==='inventory') $('extra').append(button('Review RouterOS →',()=>select('routeros')));
};
changeRun=function(index){
  const d=runs[index].routeros;
  rosName='';rosContext='';rosQuery='';
  rosTab=d?.bridge_candidates.length?'bridge_candidates':d?.routes.length?'routes':'devices';
  rosChange(index);
};
changeRun(active);
if (run.routeros&&location.hash==='#routeros') select('routeros');
