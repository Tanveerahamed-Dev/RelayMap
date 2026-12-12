// Shared, offline-only UI. Values are inserted as text, never interpreted as markup.
const $ = id => document.getElementById(id);
const payload = JSON.parse($('snapshot').textContent);
const runs = payload.runs;
let active = runs.length - 1;
let run, devices, byName, links, view, sort, exported;
const dialog = $('inspector');
const number = value => value==null ? '—' : Number(value).toLocaleString('en-US');
const label = value => value == null || value === '' ? '—' :
  Array.isArray(value) ? value.map(label).join(', ') || '—' :
  typeof value === 'object' ? JSON.stringify(value) : String(value);
const platformNames = new Map([
  ['cisco_ios','Cisco IOS / XE'],['cisco_nxos','Cisco NX-OS'],['arista_eos','Arista EOS'],
  ['juniper_junos','Juniper Junos'],['cisco_xr','Cisco IOS XR'],['cisco_asa','Cisco ASA'],
  ['huawei_vrp','Huawei VRP'],['fortinet','FortiGate'],['paloalto_panos','PAN-OS'],
  ['aruba_aoscx','Aruba AOS-CX'],['auto','Unidentified']
]);
const origins = new Map([['ssh','SSH collection'],['files','File replay'],['toolkit','Cisco toolkit'],
  ['network','Live collection'],['recovery','Recovered journal']]);
const terms = new Map([
  ['management_ip','Management IP'],['exact_name','Exact name'],['unresolved','Unresolved'],
  ['ambiguous','Ambiguous'],['conflict','Conflicting IDs'],['self_reference','Self reference'],
  ['address_conflict','Address conflict'],['bgp','BGP'],['ospf','OSPF'],['lldp','LLDP'],
  ['cdp','CDP'],['arp','ARP'],['mac','MAC table'],['vrfs','VRFs'],['nve_peers','NVE peers'],
  ['nxapi','NX-API'],['eapi','eAPI'],['ssh','SSH'],['ports','Ports'],['stp','STP'],['vpc','vPC'],
  ['lldp_summary','LLDP summary'],['dhcp_bindings','DHCP bindings'],['vlans','VLANs'],['poe','PoE'],
  ['identity_review','Identity review'],['admin_up_link_down','Admin up, link down'],
  ['multiple_arp_macs','Multiple ARP addresses'],['bgp_transitional_state','Check BGP state'],
  ['login_address_elsewhere','Login IP on another device'],['shared_serial','Repeated serial'],
  ['shared_address','Repeated interface IP'],['neighbor_review','Check neighbor evidence'],
  ['not_observed','Outside observed neighbors'],['known_hosts','Host key lookup'],
  ['not_contacted','No connection attempt'],['unconfirmed','Unconfirmed'],
  ['api_access_denied','API access denied'],['parsed','Parsed'],['ok','OK'],
  ['not_sent','Not sent'],['timers_only','Timers only'],['rows_changed','Rows changed'],
  ['no_captured_match','No matching captured route'],['next_hop_unobserved','Next hop not observed']
]);
function human(value) {
  if (terms.has(value)) return terms.get(value);
  const s = label(value).replace(/_/g,' ');
  return s.slice(0,1).toUpperCase() + s.slice(1);
}
function iso(value) {
  const time = new Date(value);
  return !value || Number.isNaN(time.valueOf()) ? '—' : time.toISOString().slice(0,19).replace('T',' ') + ' UTC';
}
function elapsed(ms) {
  if (ms == null || !Number.isFinite(ms)) return '—';
  if (ms < 1000) return ms + ' ms';
  return ms < 60000 ? (ms/1000).toFixed(1)+' s' : Math.floor(ms/60000)+' m '+Math.round((ms/1000)%60)+' s';
}
function element(tag, text, cls) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = String(text);
  return node;
}
function button(text, action, cls='link') {
  const b = element('button',text,cls);
  b.type = 'button';
  b.addEventListener('click', action);
  return b;
}
function stack(first, second) {
  const group = element('div',null,'stack');
  group.append(first instanceof Node ? first : label(first));
  if (second != null && second !== '') group.append(element('span',label(second),'sub'));
  return group;
}
function svg(tag, attrs) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, String(value));
  return node;
}
const art = {
  devices:'M3 4h18v6H3z M3 14h18v6H3z M6 7h.5 M6 17h.5 M12 7h6 M12 17h6',
  linked:'M6 16l4-4m4-4 4-4 M9 7l4-4a5 5 0 0 1 7 7l-4 4 M15 17l-4 4a5 5 0 0 1-7-7l4-4',
  gaps:'M10 4a2.2 2.2 0 0 1 4 0l8 14q1 3-2 3H4q-3 0-2-3z M12 9v5 M12 17v.2',
  network:'M9 2h6v5H9z M2 17h7v5H2z M15 17h7v5h-7z M12 7v5 M5.5 17v-5h13v5',
  neighbors:'M2 5h5v5H2z M17 14h5v5h-5z M7 7.5h5q2 0 2 2v5q0 2 3 2 M9 19H3m3-3-3 3 3 3 M15 5h6m-3-3 3 3-3 3',
  ports:'M3 4h18v12h-5v4H8v-4H3z M7 7v4 M10 7v4 M14 7v4 M17 7v4',
  address:'M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2 M6 9h2m3 0h7 M6 14h2m3 0h7',
  parts:'M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3 M9 19v3m6-3v3 M2 9h3m-3 6h3 M19 9h3m-3 6h3',
  peers:'M3 13h4l3-8 4 14 3-6h4 M2 5V3h3 M22 19v2h-3',
  table:'M3 4h18v16H3z M3 9h18 M3 14h18 M10 9v11',
  path:'M6 8a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M18 22a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M9 5h7a3.5 3.5 0 0 1 0 7H8a3.5 3.5 0 0 0 0 7h7',
  target:'M4 12a8 8 0 1 0 16 0 8 8 0 1 0-16 0 M12 1v4m0 14v4 M1 12h4m14 0h4 M12 12h.1',
  check:'M12 2L3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6z M8 12l3 3 5-6',
  changes:'M3 7h17l-4-4m4 4-4 4 M21 17H4l4 4m-4-4 4-4',
  search:'M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0 M15 15l6 6',
  download:'M12 3v12m-5-5 5 5 5-5 M4 16v5h16v-5',
  details:'M4 3h16v18H4z M8 8h8 M8 12h8 M8 16h5',
  layers:'M12 3l10 5-10 5L2 8z M2 12l10 5 10-5 M2 16l10 5 10-5',
  arrow:'M5 12h14m-6-6 6 6-6 6',
  close:'M6 6l12 12 M18 6L6 18',
  clock:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0 M12 6v6l4 2',
  globe:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0 M2 12h20 M12 2q9 10 0 20-9-10 0-20'
};
function icon(key, size=18) {
  const node = svg('svg',{width:size,height:size,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',
    'stroke-width':1.65,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':true});
  node.append(svg('path',{d:art[key] || art.table}));
  return node;
}
function tag(text, color='quiet') {
  const node = element('span',null,'badge ' + color);
  node.append(element('span',null,'dot'), label(text));
  return node;
}
function badge(status) {
  const good = ['ok','pass','complete','parsed','completed','coverage_gained','reciprocal_chain'];
  const caution = ['partial','rows_changed','unknown','one_sided','review','unresolved','identification','uncertain'];
  const bad = ['failed','fail','command_rejected','coverage_lost','disconnected','parse_gap','conflict','address_conflict'];
  return tag(human(status), good.includes(status) ? 'good' :
    bad.includes(status) ? 'bad' : caution.includes(status) ? 'warn' : 'quiet');
}
const mono = value => element('span',label(value),'mono');
function deviceLink(name, key, row) {
  return byName.has(name) ? button(name, () => inspect(name,key,row)) : label(name);
}
function proof(record, text='Inspect') {
  const control = button(text, () => inspect(record.device,record.dataset,record.row));
  control.append(icon('arrow',14));
  return control;
}
function field(title, input) {
  const wrapper = element('label',null,'field');
  wrapper.append(element('span',title),input);
  return wrapper;
}
function picker(pairs, selected, id) {
  const select = element('select');
  if (id) select.id = id;
  select.append(...pairs.map(([k,v]) => new Option(v,k)));
  if (selected != null) select.value = selected;
  return select;
}
function note(title, message, cls='empty') {
  const wrap = element('div',null,cls);
  wrap.append(element('strong',title),element('p',message));
  return wrap;
}
let toastTimer;
function toast(message) {
  clearTimeout(toastTimer);
  $('toast').textContent = message;
  $('toast').hidden = false;
  toastTimer = setTimeout(() => { $('toast').hidden = true; },4000);
}
function saveBlob(name, content, type) {
  const url = URL.createObjectURL(new Blob(content,{type}));
  const link = element('a');
  link.download = name;
  link.href = url;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url),1500);
}
function csvCell(value) {
  let text = value == null ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value);
  text = text.replace(/[\u0000-\u001f]/g,' ');
  // Device values are untrusted. Prevent spreadsheet formula execution.
  if (/^\s*[=+\-@＝＋－＠]/u.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g,'""') + '"';
}
function exportRows() {
  if (!exported || !exported.items.length) return;
  const {columns,items} = exported;
  const included = columns.filter(col => col.get);
  const data = ['\ufeff',included.map(col=>csvCell(col.name)).join(',')+'\r\n'];
  for (let start=0;start<items.length;start+=500) {
    const page = items.slice(start,start+500);
    data.push(page.map(item=>included.map(col=>csvCell(col.get(item))).join(',')).join('\r\n')+'\r\n');
  }
  saveBlob('RelayMap-'+view.key+'-'+run.id.slice(0,10)+'.csv',data,'text/csv;charset=utf-8');
  toast(number(items.length)+' rows exported. Treat this file as network evidence.');
}
function showModal(title, description, tabs) {
  $('modalTitle').textContent = title;
  $('identity').textContent = description;
  $('datasets').replaceChildren();
  $('datasets').hidden = !tabs;
  $('modalContents').classList.toggle('noTabs',!tabs);
  $('detail').replaceChildren();
  $('detail').scrollTop = 0;
  if (!dialog.open) dialog.showModal();
}
function keyValues(entries) {
  const dl = element('dl',null,'facts');
  for (const [key,value] of entries) dl.append(element('dt',key),element('dd',label(value)));
  return dl;
}
function snapshotInfo() {
  showModal('Snapshot details',origins.get(run.source) || 'Local snapshot',false);
  const network = run.connections;
  $('detail').append(keyValues([
    ['Snapshot ID',run.id],['Start',iso(run.started)],['Finish',iso(run.finished)],
    ['Source',origins.get(run.source)],['Listed devices',network.listed],
    ['Contacted addresses',network.attempted],['Accepted logins or API results',network.authenticated],
    ['Incomplete evidence',network.incomplete ? 'Yes' : 'No'],
    ['Recovered from',run.recovered_from]
  ]), note('Local evidence','Use replay with a separately retained SHA-256 to verify custody. Coverage describes the selected tables. A successful parse cannot establish device health.','info'));
}
