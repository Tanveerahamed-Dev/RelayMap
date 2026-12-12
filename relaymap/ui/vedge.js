// Independent SD-WAN evidence. Show each reported row and only local, exact correlations.
const wanPage={section:'Network',key:'vedge',name:'SD-WAN',symbol:'wanLink',
  title:'SD-WAN evidence',heading:'OMP peers',placeholder:'Search system IP, site, state or VPN'};
art.wanLink='M3 4h6v6H3z M15 4h6v6h-6z M9 16h6v6H9z M6 10v3h12v-3M12 13v3';
platformNames.set('cisco_viptela','Cisco Viptela');
const originalWanView=standardView,originalWanChange=changeRun,originalWanSelect=select,
  originalWanMetrics=metrics,originalWanCount=countFor;
const wanPanel=element('section',null,'wanPanel');
wanPanel.id='wanPanel';wanPanel.setAttribute('aria-label','SD-WAN observations');
$('metrics').after(wanPanel);
const wanTabs=[
  ['omp_peers','OMP peers','Compare the peer address, type, site and domain within one device. A peer may have more than one control transport.'],
  ['control_connections','Control connections','Local and remote color belong to different displays. The collector keeps their direction and leaves missing values unknown.'],
  ['interfaces','VPN interfaces','The address, interface and state belong to the displayed VPN. These records do not identify a next hop in a separate VRF.'],
  ['arp','ARP by VPN','Only the same device, VPN and interface label can identify an interface record. An address may appear in more than one VPN.'],
  ['coverage','Coverage','These receipts cover the four Viptela tables. The request time and SHA-256 refer to the original evidence.'],
  ['review','Review','Contradictions and gaps need investigation. A missing counterpart does not establish a failed session.']
];
for(const [key,title] of [
  ['control_connections','Control connections'],['omp_peers','OMP peers'],
  ['identity_conflict','Peer identity conflict'],['multiple_peer_records','Multiple peer rows'],
  ['duplicate_control','Repeated control row'],['no_matching_control','No control match'],
  ['no_control_table','Control table missing'],['no_peer_table','Peer table missing'],
  ['unreported_system_ip','No system IP'],['parallel_records','Parallel control rows'],
  ['matched','Matched'],['control_only','Control only'],['interface_record','Interface record'],
  ['no_matching_interface','No interface match'],['no_interface_table','Interface table missing'],
  ['multiple_interfaces','Multiple interfaces'],['state_unconfirmed','State unconfirmed'],
  ['earlier_transaction','Earlier transaction']
]) terms.set(key,title);
for(const snapshot of runs) for (const d of snapshot.discovery||[]) for (const mode of d.eligible_via||[]) {
  if (mode.startsWith('arp_vpn.')) terms.set(mode,'vEdge ARP · VPN '+mode.slice(8));
}
let wanKey='omp_peers',wanDevice='',wanVpn='';
const wanHealthy=new Set(['matched','parallel_records','control_only','interface_record']);
const wanVpnKeys=new Set(['interfaces','arp']);
const wanPeerCount=r=>[r.native.routes_received,r.native.routes_installed,r.native.routes_sent].join(' / ');
const wanColor=d=>d['LOCAL COLOR']!=null?'Local · '+d['LOCAL COLOR']:d.remote_color!=null?'Remote · '+d.remote_color:'Unreported';
function wanRelation(r) {
  if (r.earlier) return tag('Earlier','warn');
  if (['control_connections','omp_peers'].includes(r.dataset)&&r.native.state!=='up')
    return tag('State unconfirmed','warn');
  const tone=r.relation==='identity_conflict'?'bad':!wanHealthy.has(r.relation)?'warn':
    r.relation==='control_only'?'quiet':'good';
  return tag(human(r.relation),tone);
}
function wanOpen(record) {
  const data=record.native;
  showModal(human(record.dataset)+' · '+record.device,'Row '+record.row+' · '+(record.earlier?'Earlier transaction':'This run'),false);
  const host=$('detail');
  const bar=element('div',null,'wanActions');
  bar.append(wanRelation(record),proof(record,'Inspect original row'));
  host.append(bar,element('code',record.sha256,'hash'));
  if (record.related_count) {
    const label=wanHealthy.has(record.relation)?'Related observations':'Rows needing review';
    host.append(element('h3',label+' · '+number(record.related_count)));
    for (const other of record.related) {
      const result=byName.get(other.device)?.results.find(x=>x.dataset===other.dataset);
      const raw=result?.rows[other.row-1];
      let text=human(other.dataset)+' · row '+number(other.row);
      if (raw&&other.dataset==='control_connections') text+=' · '+wanColor(raw);
      if (raw&&other.dataset==='interfaces') text+=' · VPN '+raw.vpn+' · '+raw.interface;
      const block=element('div',null,'wanRef');
      block.append(proof(other,text),element('code',other.sha256,'hash'));
      host.append(block);
    }
    if (record.related_count>record.related.length)
      host.append(element('p','First '+number(record.related.length)+' references shown. Use Technology tables for the complete capture.','muted'));
  } else if (!wanHealthy.has(record.relation)) {
    host.append(note(human(record.relation),'The corresponding record could not be established from this capture.','notice'));
  }
  if (record.other_vpns?.length) host.append(note('Same address, separate VPNs',
    'Also observed in VPN '+record.other_vpns.join(', ')+'. Each observation keeps its own address and port evidence.','info'));
  host.append(element('h3','Original fields'),keyValues(Object.entries(data)));
}
function wanHighlight(peer) {
  const box=element('div',null,'wanHighlight');
  box.id='controlDetail';
  const d=peer.native;
  const owner=element('div',null,'wanOwner');
  owner.append(icon('wanLink',22),stack(button(peer.device,()=>wanOpen(peer)),'Reporting device'));
  box.append(owner);
  const meta=element('div',null,'wanPeer');
  meta.append(button(d.peer,()=>wanOpen(peer)),element('span','Site '+d.site_id+' · domain '+d.domain_id+' · '+d.type,'sub'));
  box.append(meta);
  const refs=element('div',null,'wanColors');
  for (const ref of peer.related.slice(0,4)) {
    const result=byName.get(ref.device).results.find(x=>x.dataset===ref.dataset);
    const raw=result.rows[ref.row-1];
    refs.append(proof(ref,raw?wanColor(raw):human(ref.dataset)));
  }
  if (peer.related_count>4) refs.append(button('+'+number(peer.related_count-4),()=>wanOpen(peer)));
  if (!peer.related_count) refs.append(wanRelation(peer));
  box.append(refs,stack(mono(wanPeerCount(peer)),'Received / installed / sent'));
  return box;
}
function wanPick(focus) {
  const y=window.scrollY;
  select('vedge');
  $(focus)?.focus({preventScroll:true});window.scrollTo(0,y);
}
function wanBar(data) {
  wanPanel.replaceChildren();
  if (data.limited) {
    wanKey='coverage';
    wanPanel.append(note('Large capture',number(data.limited)+' source rows. Use Technology tables or the local vedge command for per-device records. The relationship preview is omitted.','notice'));
  }
  const tabs=element('div',null,'wanTabs');
  for (const [key,text,hint] of wanTabs) {
    if (data.limited&&key!=='coverage') continue;
    const tab=button(text+' · '+number(data[key].length),()=>{wanKey=key;wanPick('wan-'+key);},'wanTab');
    tab.id='wan-'+key;
    tab.setAttribute('aria-pressed',String(wanKey===key));
    tabs.append(tab);
    if (wanKey===key) {
      $('tableTitle').textContent=text;
      $('hint').textContent=hint;
    }
  }
  const tools=element('div',null,'wanTools');
  if (!data.devices.includes(wanDevice)) wanDevice='';
  const choice=picker([['','All devices'],...data.devices.map(n=>[n,n])],wanDevice,'wanDevice');
  choice.onchange=()=>{wanDevice=choice.value;wanVpn='';wanPick(choice.id);};
  tools.append(field('Device',choice));
  if (wanVpnKeys.has(wanKey)) {
    const numbers=[...new Set([...data.arp,...data.interfaces].filter(item=>!wanDevice||item.device===wanDevice)
      .map(item=>item.native.vpn))].sort((a,b)=>Number(a)-Number(b));
    if (!numbers.includes(wanVpn)) wanVpn='';
    const vpn=picker([['','All VPNs'],...numbers.map(n=>[n,'VPN '+n])],wanVpn,'wanVpn');
    vpn.onchange=()=>{wanVpn=vpn.value;wanPick(vpn.id);};
    tools.append(field('VPN',vpn));
  }
  tabs.append(tools);
  wanPanel.append(tabs);
  const records=data[wanKey].filter(item=>(!wanDevice||item.device===wanDevice)&&
    (!wanVpnKeys.has(wanKey)||!wanVpn||item.native.vpn===wanVpn));
  if (wanKey==='omp_peers') {
    const example=records.find(r=>r.relation==='parallel_records'&&!r.earlier);
    if (example) wanPanel.append(wanHighlight(example));
  }
  return records;
}
function wanTable(data) {
  const rows=wanBar(data);
  const title=col('Device','device',r=>button(r.device,()=>wanOpen(r)));
  const native=(text,key,display)=>col(text,r=>r.native[key],display);
  const inspectAction=action('Evidence',r=>button('Inspect →',()=>wanOpen(r)));
  const related=col('Relation','relation',wanRelation);
  const earlier=col('Earlier','earlier',r=>r.earlier?'Yes':'No');
  const relationFilter={filter:r=>r.relation,filters:makeFilters(rows.map(r=>r.relation),'All relations'),
    search:r=>[r.device,r.dataset,r.relation,human(r.relation),r.native,r.other_vpns,r.sha256]};
  if (wanKey==='coverage') return rowSet([
    col('Device','device',r=>deviceLink(r.device,r.dataset)),col('Table','dataset',r=>human(r.dataset)),
    stageCol,col('Rows','count'),col('Captured','captured',r=>iso(r.captured)),earlier,
    col('Error','error',r=>r.error?human(r.error):'—'),hashCol
  ],rows,{filters:makeFilters(rows.map(r=>r.status),'All outcomes'),filter:r=>r.status});
  if (wanKey==='review') return rowSet([
    deviceCol,col('Table','dataset',r=>human(r.dataset)),col('Reason','reason',r=>tag(human(r.reason),'warn')),
    col('Record','row'),earlier,hashCol,inspectCol
  ],rows,{filters:makeFilters(rows.map(r=>r.reason),'All reasons'),filter:r=>r.reason});
  if (wanKey==='omp_peers') return rowSet([
    title,native('Peer','peer',r=>button(r.native.peer,()=>wanOpen(r))),native('Type','type'),
    native('Site','site_id'),native('Domain','domain_id'),native('State','state'),
    col('Control rows','related_count'),related,inspectAction,native('Overlay','overlay_id'),
    native('Received','routes_received'),native('Installed','routes_installed'),native('Sent','routes_sent'),
    native('Uptime','uptime'),earlier,hashCol
  ],rows,relationFilter);
  if (wanKey==='control_connections') return rowSet([
    title,native('System IP','system_ip',r=>mono(r.native.system_ip)),native('Type','type'),
    native('Protocol','protocol'),native('Local color','LOCAL COLOR'),native('Remote color','remote_color'),
    native('State','state'),related,inspectAction,native('Site','site_id'),native('Domain','domain_id'),
    native('Organization','organization'),native('Group','CONTROLLER GROUP ID'),native('Proxy','PROXY'),
    native('Private IP','private_ip'),native('Private port','private_port'),native('Public IP','public_ip'),
    native('Public port','public_port'),earlier,hashCol
  ],rows,relationFilter);
  if (wanKey==='interfaces') return rowSet([
    title,native('VPN','vpn'),native('Interface','interface'),native('Address','ip_address'),
    native('Admin','admin_status'),native('Operational','oper_status'),native('Type','port_type'),
    col('ARP rows','related_count'),inspectAction,native('Tracker','tracker_status'),
    native('MTU','mtu'),native('MAC','mac_address'),native('RX packets','rx_packets'),
    native('TX packets','tx_packets'),earlier,hashCol
  ],rows,relationFilter);
  return rowSet([
    title,native('VPN','vpn'),native('IP address','ip_address',r=>button(r.native.ip_address,()=>wanOpen(r))),
    native('Interface','name'),native('MAC','mac_address',r=>mono(r.native.mac_address)),
    native('State','state'),related,col('Other VPNs','other_vpns'),inspectAction,
    native('Idle','idle_timer'),native('Uptime','uptime'),earlier,hashCol
  ],rows,relationFilter);
}
standardView=function(key) {
  if (key==='vedge'&&run.vedge) return wanTable(run.vedge);
  const result=originalWanView(key);
  if (run.vedge&&['addresses','interfaces'].includes(key)&&result?.columns)
    result.columns.splice(2,0,col('VPN','vpn'));
  return result;
};
metrics=function() {
  if (view.key!=='vedge'||!run.vedge) return originalWanMetrics();
  const data=run.vedge;
  $('metrics').hidden=Boolean(data.limited);$('metrics').replaceChildren();
  if (data.limited) return;
  metric('Reporting devices',number(data.devices.length),'Viptela profiles','devices','blue');
  metric('OMP peer rows',number(data.omp_peers.length),number(data.control_connections.length)+' control rows','wanLink','teal');
  metric('VPN interfaces',number(data.interfaces.length),number(data.arp.length)+' ARP records','ports','violet');
  metric('Review items',number(data.review.length),'Gaps and contradictions','gaps','amber');
};
countFor=function(key) {
  return key==='vedge'?run.vedge?.devices.length:originalWanCount(key);
};
select=function(key) {
  if (key==='vedge'&&!run.vedge) key='inventory';
  wanPanel.hidden=key!=='vedge';
  if (wanPanel.hidden) wanPanel.replaceChildren();
  originalWanSelect(key);
  if (run.vedge&&view.key==='inventory') $('extra').append(button('Review SD-WAN →',()=>select('vedge')));
};
changeRun=function(index) {
  const old=pages.indexOf(wanPage);
  if (old!==-1) pages.splice(old,1);
  if (runs[index].vedge) pages.splice(pages.findIndex(p=>p.key==='peers')+1,0,wanPage);
  if (active!==index) {wanDevice='';wanVpn='';wanKey='omp_peers';}
  originalWanChange(index);
};
changeRun(active);
if (location.hash==='#vedge'&&run.vedge) select('vedge');
