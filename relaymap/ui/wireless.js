// AireOS controller evidence. All joins are supplied by the verified Python projection.
art.wireless='M2 8a15 15 0 0 1 20 0 M5 12a10.5 10.5 0 0 1 14 0 M8.5 15.5a5.4 5.4 0 0 1 7 0 M12 19h.1';
for (const [key,name] of [
  ['access_points','Access points'],['ap_images','AP images'],['wlans','WLANs'],['ap_mac','Repeated AP MAC'],
  ['ap_without_image','AP without an image match'],['image_without_ap','Image without an AP match'],
  ['wlan_interface','WLAN interface unresolved'],['port_error_counters','Port counters'],
  ['identity_conflict','Controller conflict'],['ip_and_mac','IP and MAC'],['same_mac_other_ip','Same MAC, other IP'],
  ['ethernet_mac','Ethernet MAC'],['not_requested','Not requested']
]) terms.set(key,name);
const wifiPage={section:'Network', key:'wireless', name:'Wireless', symbol:'wireless', title:'Wireless inventory',
  heading:'Access points',placeholder:'Search wireless records'};
const wifiSections=[
  ['access_points','Access points','Open an AP to inspect its image and wired observations. A missing match stays unknown.'],
  ['wlans','WLANs','An exact controller interface name can provide a VLAN. These rows cannot establish which AP advertises an SSID.'],
  ['controllers','Controllers','Open a controller to check its captured tables. Blank values are unknown.'],
  ['ports','Ports','Cumulative counters are observations at collection time. A nonzero value alone cannot establish a current fault.'],
  ['wired','Wired evidence','Exact AP Ethernet MAC matches. The same MAC can appear on multiple links. Physical attachment remains unknown.'],
  ['images','Images','Image records include AP names without a matching AP summary row.'],
  ['review','Review','These candidates need interpretation. Follow the row links to check each observation.']
];
const wifiBar=element('div',null,'wifiBar');
wifiBar.id='wifiBar';
wifiBar.setAttribute('role','group');
wifiBar.setAttribute('aria-label','Wireless tables');
const wifiLaunch=element('section',null,'wifiLaunch');
wifiLaunch.id='wifiLaunch';
$('metrics').after(wifiLaunch,wifiBar);
let wifiTable='access_points';
function wifiShow(key,query='') {
  wifiTable=key;
  select('wireless');
  if (query) {
    $('query').value=query;
    showRows();
  }
}
function wifiRow(r,text) { return r ? linkEvidence(r.evidence,text) : '—'; }
function wifiDevice(r) { return deviceLink(r.evidence.device,r.evidence.dataset,r.evidence.row); }
function wifiBasis(ref) {
  const result=byName.get(ref.device)?.results.find(r=>r.dataset===ref.dataset);
  const basis=run.freshness?.find(item=>item.device===ref.device)?.basis;
  return (basis?human(basis)+' · ':'')+iso(result?.captured);
}
function wifiProof(rows) {
  const group=element('div',null,'wifiProof');
  for (const [ref,caption] of rows) {
    if (!ref) continue;
    group.append(stack(linkEvidence(ref,caption+' · row '+ref.row+' →'),wifiBasis(ref)));
  }
  return group;
}
function wifiController(c) {
  showModal(c.device,'Controller coverage · '+label(c.system?.product_version),false);
  const host=$('detail');
  if (c.associations_withheld)
    host.append(note('Associations withheld','The system and inventory addresses conflict or could not be read.','notice'));
  host.append(keyValues([
    ['Product',c.inventory?.pid],['Serial',c.inventory?.sn],['Reported name',c.system?.system_name],
    ['Reported address',c.system?.ip_address],['System MAC',c.system?.mac_address],['Inventory MAC',c.inventory?.bia],
    ['AP maximum',c.system?.maximum_aps],['Reported WLANs',c.system?.number_wlans],
    ['Reported active clients',c.system?.number_active_clients],['Redundancy',c.redundancy?.redundancy_mode],
    ['Local state',c.redundancy?.local_state],['Peer state',c.redundancy?.peer_state]
  ]));
  host.append(wifiProof([[c.system?.evidence,'System'],[c.inventory?.evidence,'Inventory'],[c.redundancy?.evidence,'Redundancy']]));
  const rows=Object.entries(c.coverage).map(([key,value])=>({key,value}));
  localTable(host,'Projection sources',[col('Dataset','key',r=>human(r.key)),col('Coverage','value',r=>badge(r.value)),
    action('Source',r=>r.value==='not_requested'?'—':button('Inspect →',()=>inspect(c.device,r.key)))],rows,'No tables');
}
function wifiAP(ap) {
  showModal(ap.ap_name,ap.evidence.device+' · '+label(ap.ap_model),false);
  const host=$('detail'), image=ap.image;
  host.append(keyValues([
    ['Ethernet MAC',ap.mac_address],['IP address',ap.ip_address],['Location',ap.location],['Country',ap.country],
    ['Slots',ap.slot],['Clients reported',ap.clients],['Image association',human(ap.image_match)],
    ['Primary image',image?.primary_image],['Backup image',image?.backup_image],
    ['Predownload status',image?.predownload_status],['Predownload version',image?.predownload_version]
  ]),wifiProof([[ap.evidence,'AP summary'],[image?.evidence,'Image']]));
  const related=run.wireless.wired.filter(r=>r.ap_evidence.device===ap.evidence.device&&r.ap_evidence.row===ap.evidence.row);
  const text=ap.wired_matches==null?'Check the wired table coverage, controller identity and repeated AP addresses.':
    'Matched '+number(ap.wired_matches)+' observations by Ethernet MAC. This cannot identify an attachment port.';
  host.append(note('Wired observations',text,'info'));
  if (ap.wired_matches>related.length)
    host.append(note('Display limit','Use Endpoint lookup with this Ethernet MAC to inspect the full set.','notice'));
  if (related.length) localTable(host,'Matching records',wifiWiredColumns(false),related,'No observations');
}
function wifiWiredColumns(includeAP) {
  const base=[
    col('Device',r=>r.evidence.device,wifiDevice),col('Source',r=>r.evidence.dataset,r=>human(r.evidence.dataset)),
    col('Port or interface','ports'),col('VLAN','vlan'),col('IP address','ip_address'),
    col('Match','relation',r=>human(r.relation)),col('VRF','vrf'),col('Bridge domain','bridge_domain'),
    col('Collected',r=>wifiBasis(r.evidence)),action('Source row',r=>wifiRow(r,'Inspect →'))
  ];
  if (includeAP) base.unshift(col('Access point','ap_name',r=>linkEvidence(r.ap_evidence,r.ap_name)),
    col('Controller',r=>r.ap_evidence.device,r=>deviceLink(r.ap_evidence.device)),col('Ethernet MAC','mac_address'));
  return base;
}
function wifiState(reason) {
  return tag(human(reason),['unmatched','ambiguous','identity_conflict','unavailable'].includes(reason)?'warn':'quiet');
}
function wifiResult(key) {
  const data=run.wireless, rows=data[key];
  const ref=col('Controller',r=>r.evidence.device,wifiDevice);
  const match=(field)=>({filters:makeFilters(rows.map(r=>r[field]),'All associations'),filter:r=>r[field]});
  const options={empty:'No matching observations',detail:'Check the controller coverage and any filters.'};
  const table=(cols,extra={})=>rowSet(cols,rows,{...options,...extra});
  switch(key) {
  case 'access_points':return table([
    col('Access point','ap_name',r=>stack(button(r.ap_name,()=>wifiAP(r)),r.ap_model)),
    col('IP address','ip_address',r=>mono(r.ip_address)),col('Location','location'),col('Clients','clients'),
    col('Primary image',r=>r.image?.primary_image,r=>r.image?wifiRow(r.image,r.image.primary_image):wifiState(r.image_match)),
    col('Wired','wired_matches',r=>r.wired_matches?button(number(r.wired_matches)+(r.wired_matches===1?' row':' rows'),()=>wifiAP(r)):label(r.wired_matches)),
    ref,col('Ethernet MAC','mac_address',r=>mono(r.mac_address)),action('Evidence',r=>wifiRow(r,'AP row →'))
  ],{...match('image_match'),search:r=>[r.evidence.device,r.ap_name,r.ap_model,r.ip_address,r.mac_address,r.location,
    r.country,r.clients,r.image?.primary_image,r.image_match]});
  case 'wlans':return table([
    col('SSID','ssid'),col('ID','wlanid'),col('Profile','profile'),col('State','status',r=>tag(r.status,'quiet')),
    col('Interface','interface',r=>r.logical?wifiRow(r.logical,r.interface):stack(r.interface,human(r.logical_match))),
    col('VLAN',r=>r.logical?.vlan_id),col('Interface IP',r=>r.logical?.ip_address),ref,
    action('Evidence',r=>wifiRow(r,'WLAN row →'))
  ],match('logical_match'));
  case 'controllers':return table([
    col('Controller','device',r=>stack(button(r.device,()=>wifiController(r)),r.inventory?.pid)),
    col('Version',r=>r.system?.product_version),col('APs','observed_aps'),col('WLANs','observed_wlans'),
    col('Active clients',r=>r.system?.number_active_clients),
    col('Local state',r=>r.redundancy?.local_state),col('Peer state',r=>r.redundancy?.peer_state),
    col('Associations',r=>r.associations_withheld?'Withheld':'Per row',r=>r.associations_withheld?tag('Withheld','warn'):'Per row'),
    action('Coverage',r=>button('Details →',()=>wifiController(r)))
  ]);
  case 'ports':return table([
    ref,col('Port','port'),col('Admin','admin_mode'),col('Link','link_status'),col('Physical','physical_status'),
    col('Errors in',r=>r.statistics?.errors_in),col('Errors out',r=>r.statistics?.errors_out),
    col('Collisions',r=>r.statistics?.collisions),
    col('Statistics','statistics_match',r=>r.statistics?wifiRow(r.statistics,'Counters →'):wifiState(r.statistics_match)),
    action('Evidence',r=>wifiRow(r,'Port →'))
  ],match('statistics_match'));
  case 'wired':return table(wifiWiredColumns(true),{
    filters:makeFilters(rows.map(r=>r.relation),'All matches'),filter:r=>r.relation});
  case 'images':return table([
    col('AP name','ap_name'),col('Primary','primary_image'),col('Backup','backup_image'),
    col('Predownload','predownload_status'),col('Version','predownload_version'),ref,
    action('Evidence',r=>wifiRow(r,'Image row →'))
  ]);
  case 'review':return table([
    col('Subject','subject'),col('Check','check',r=>human(r.check)),col('Details','detail'),
    col('Controllers','devices'),action('Evidence',r=>noteButtons(r.evidence.slice(0,4).map(item=>
      linkEvidence(item,human(item.dataset)+' · '+item.row))))
  ],{filters:makeFilters(rows.map(r=>r.check),'All checks'),filter:r=>r.check,
      empty:'No matching review candidates',detail:'Missing and unrequested data remain unknown.'});
  }
}
const normalWiView=standardView,normalWiRun=changeRun,normalWiSelect=select,normalWiCount=countFor;
const normalWiMetrics=metrics;
countFor=function(key) {
  return key==='wireless'?run.wireless?.access_points.length:normalWiCount(key);
};
function wifiCount(model,table,dataset) {
  const usable=model.controllers.some(c=>c.coverage[dataset]==='ok');
  return usable?number(model[table].length):'—';
}
metrics=function(){
  if (view.key!=='wireless'||!run.wireless) return normalWiMetrics();
  const data=run.wireless;
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  metric('Access points',wifiCount(data,'access_points','access_points'),
    number(data.access_points.filter(r=>r.image).length)+' with image evidence','wireless','teal');
  metric('WLANs',wifiCount(data,'wlans','wlans'),number(data.wlans.filter(r=>r.logical).length)+' interface matches','layers','blue');
  metric('Wired evidence',data.wired_summary.tables_examined?number(data.wired_summary.matches):'—',
    number(data.wired_summary.tables_examined)+' tables examined','ports','violet');
  metric('Review',number(data.review.length),'Wireless observations','check','amber');
};
standardView=function(key) {
  if (key!=='wireless'||!run.wireless) return normalWiView(key);
  const data=run.wireless;
  const [id,title,description]=wifiSections.find(([k])=>k===wifiTable);
  $('tableTitle').textContent=title;
  const limit=data.wired_summary;
  const warning=limit.truncated&&id==='wired'?' Showing the first '+number(limit.display_limit)+' matches. Use Endpoint lookup to inspect one address.':'';
  $('hint').textContent=description+warning;
  wifiBar.replaceChildren();
  for (const [k,text] of wifiSections) {
    const tab=button(text,()=>{
      wifiShow(k);
      wifiBar.querySelector('[aria-pressed="true"]').focus({preventScroll:true});
    },'wifiSection');
    tab.dataset.wifi=k;
    tab.setAttribute('aria-pressed',String(k===id));
    wifiBar.append(tab);
  }
  return wifiResult(id);
};
select=function(key) {
  if (key==='wireless'&&!run.wireless) key='inventory';
  normalWiSelect(key);
  const data=run.wireless;
  if (data && $('summary').textContent==='Complete coverage')
    $('summary').replaceChildren(tag('All requests parsed','good'));
  if (view.key==='wireless'&&matchMedia('(max-width:760px)').matches) {
    const item=$('views').querySelector('[aria-pressed="true"]');
    if (item) $('views').scrollLeft+=item.getBoundingClientRect().left-$('views').getBoundingClientRect().left-8;
  }
  wifiLaunch.hidden=!data||view.key!=='inventory';
  wifiBar.hidden=view.key!=='wireless';
  wifiLaunch.replaceChildren();
  if (!wifiLaunch.hidden) {
    const text=element('div',null,'wifiSummary');
    text.append(icon('wireless',22),stack('Wireless inventory',
      number(data.controllers.length)+' controller records · '+wifiCount(data,'access_points','access_points')+
      ' APs · '+wifiCount(data,'wlans','wlans')+' WLANs'));
    wifiLaunch.append(text,button('Explore wireless →',()=>wifiShow('access_points'),'outline'));
  }
};
changeRun=function(index) {
  const previous=pages.indexOf(wifiPage);
  if (previous!==-1) pages.splice(previous,1);
  if (runs[index].wireless) pages.splice(pages.findIndex(p=>p.key==='topology')+1,0,wifiPage);
  normalWiRun(index);
};
changeRun(active);
if (location.hash==='#wireless'&&run.wireless) select('wireless');
