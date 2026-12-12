// Columns supply both a stable data value for sorting / export and an optional view.
function col(name, key, cell) {
  const get = typeof key === 'string' ? item => item[key] : key;
  return {name,get,cell};
}
function action(name, cell) { return col(name, null, cell); }
const inspectCol = action('Evidence',row => proof(row));
const deviceCol = col('Device','device',r=>deviceLink(r.device,r.dataset,r.row));
const stageCol = col('Status','status',r=>badge(r.status));
const hashCol = col('SHA-256','sha256',r => {
  if (!r.sha256) return '—';
  const h = mono(r.sha256.slice(0,12)+'…');
  h.title = r.sha256;
  return h;
});
function columnsOf(rows) {
  const keys = new Set();
  for (const row of rows) for (const key of Object.keys(row)) keys.add(key);
  return Array.from(keys);
}
const sorter = new Intl.Collator('en',{numeric:true,sensitivity:'base'});
function grid(holder, pager, columns, original, opts={}) {
  holder.replaceChildren();
  pager.replaceChildren();
  let items = original;
  const main = holder === $('table');
  if (main) {
    $('count').textContent = number(items.length)+' '+(items.length === 1 ? 'result' : 'results');
    $('export').hidden = false;
    $('export').disabled = !items.length;
    exported = {columns,items};
  }
  if (!items.length) {
    holder.append(note(opts.empty || 'No matching records',opts.detail ||
      'Try another filter or check the collection gaps. Missing evidence cannot establish absence.'));
    if (opts.reset) holder.append(opts.reset);
    return;
  }
  const size = opts.size || 40;
  let page = 0;
  const wrap = element('div',null,'scroll');
  wrap.tabIndex = 0;
  const table = element('table');
  if (main) table.dataset.view=view.key;
  const header = table.createTHead().insertRow();
  const body = table.createTBody();
  const bar = element('div',null,'pages');
  const previous = button('Previous',()=>{page--; draw();},'outline compact');
  const next = button('Next',()=>{page++;draw();},'outline compact');
  const range = element('span');
  range.setAttribute('role','status');
  let localSort = main ? sort : null;
  function headings() {
    header.replaceChildren();
    columns.forEach((c,i) => {
      const th = element('th');
      th.scope = 'col';
      if (c.get && Array.isArray(original) && original.length>1) {
        const control = button(c.name, () => {
          if (localSort && localSort.index === i && localSort.dir === -1) localSort=null;
          else localSort = {index:i,dir:localSort && localSort.index === i ? -1 : 1};
          if (main) sort=localSort;
          order();page=0;headings();draw();
        },'sorter');
        if (localSort && localSort.index === i) {
          th.setAttribute('aria-sort',localSort.dir === 1 ? 'ascending' : 'descending');
          control.append(localSort.dir === 1 ? ' ↑' : ' ↓');
        }
        th.append(control);
      } else th.append(c.name);
      header.append(th);
    });
  }
  function order() {
    items = original;
    if (localSort && Array.isArray(original)) {
      const read = columns[localSort.index]?.get;
      if (read) items = [...original].sort((a,b) => localSort.dir*sorter.compare(label(read(a)),label(read(b))));
    }
    if (main) exported.items=items;
  }
  function draw() {
    const start = page*size, end = Math.min(start+size,items.length);
    const fragment = document.createDocumentFragment();
    for (const record of items.slice(start,end)) {
      const row = element('tr');
      for (const c of columns) {
        const value = c.cell ? c.cell(record) : c.get(record);
        const cell=row.insertCell();
        if (value instanceof Node) cell.append(value);
        else cell.textContent=label(value);
      }
      fragment.append(row);
    }
    body.replaceChildren(fragment);
    previous.disabled = !page;
    next.disabled = end===items.length;
    range.textContent = number(start+1)+'–'+number(end)+' of '+number(items.length);
    wrap.scrollTop=0;
  }
  order();headings();
  wrap.append(table);
  holder.append(wrap);
  if (items.length>size) {
    bar.append(range, previous, next);
    pager.append(bar);
  }
  draw();
}
function meter(ok, total) {
  const wrap = element('div',null,'meter');
  const progress=element('progress');
  progress.max=total || 1;
  progress.value=ok;
  progress.setAttribute('aria-label',ok+' of '+total+' parsed');
  wrap.append(progress,element('span',ok+' / '+total));
  return wrap;
}
function deviceCell(d) {
  const box=element('div',null,'deviceCell');
  const glyph=element('span',null,'tile');
  glyph.append(icon('devices',18));
  const text=stack(deviceLink(d.name),d.serial.length ? label(d.serial) : null);
  text.append(element('span',d.host,'mobileHost mono'));
  box.append(glyph,text);
  return box;
}
function deviceRows() {
  const neighbors=new Map();
  for (const link of links) neighbors.set(link.source,(neighbors.get(link.source)||0)+1);
  return devices.map((d,i) => {
    const ok = d.results.filter(r=>r.status==='ok');
    return {...d,profile:platformNames.get(d.platform)||d.platform,
      software:run.facts.devices[i].software,model:run.facts.devices[i].models,serial:run.facts.devices[i].serials,
      ok:ok.length,total:d.results.length,rows:ok.reduce((a,r)=>a+r.rows.length,0),
      neighbors:ok.some(r=>['lldp','cdp'].includes(r.dataset)) ? neighbors.get(d.name)||0 : null};
  });
}
function makeFilters(raw, first='All') {
  return [['',first], ...[...new Set(raw.filter(Boolean))].sort().map(k=>[k,human(k)])];
}
function stringMatch(values, q) {
  return !q || values.some(v=>label(v).toLowerCase().includes(q.toLowerCase()));
}
function rowSet(columns, items, extra={}) {
  return {columns,items,...extra};
}
function rawRows(q, table) {
  const items=[];
  const cols=new Set();
  const match=valueMatcher(q);
  for (const device of devices) {
    const result = device.results.find(r=>r.dataset===table);
    if (!result || result.status!=='ok') continue;
    for (const k of result.columns||[]) cols.add(k);
    result.rows.forEach((row,i)=>{
      if (!q || stringMatch([device.name,device.host],q) || Object.values(row).some(match)) {
        for (const k of Object.keys(row)) cols.add(k);
        items.push({device:device.name,dataset:table,row:i+1,data:row,sha256:result.sha256});
      }
    });
  }
  return rowSet([deviceCol,inspectCol,...Array.from(cols,k=>col(k,r=>r.data[k])),hashCol],items);
}
function fieldsText(item) {
  return item.fields.map(([k,v])=>k+' = '+label(v)).join('   ·   ');
}
function searchRows(q, key) {
  return rowSet([
    col('Device',x=>x.device.name,x=>deviceLink(x.device.name)),
    col('Dataset',x=>x.device.results[x.index].dataset),
    col('Row',x=>x.position+1),
    col('Matching fields',fieldsText,x=>element('div',fieldsText(x),'excerpt')),
    action('Evidence',x=>button('Inspect row →',()=>inspect(x.device.name,x.device.results[x.index].dataset,x.position+1)))
  ], fleetRows(devices,q,key));
}
function standardView(key) {
  const facts = run.facts;
  const cv = run.connections;
  const all = [];
  const gaps = [];
  const collected = [];
  for (const d of devices) for (const r of d.results) {
    all.push(r.dataset);
    if (r.status==='ok') collected.push(r.dataset);
    else gaps.push({device:d.name,...r});
  }
  switch (key) {
  case 'inventory':return rowSet([
    col('Device','name',deviceCell),col('Login IP','host',r=>mono(r.host)),
    col('Platform','profile',d=>stack(d.profile,label(d.software))),
    stageCol, col('Parsed',r=>r.ok+'/'+r.total,r=>meter(r.ok,r.total)),
    col('Rows','rows',r=>number(r.rows)),col('Neighbors','neighbors'),
    action('Evidence',d=>button('Inspect →',()=>inspect(d.name)))
  ],deviceRows(),{filters:makeFilters(['complete','partial','failed'],'All statuses'),filter:r=>r.status,
    search:r=>[r.name,r.host,r.platform,r.profile,r.software,r.model,r.serial,r.status]});
  case 'connections':return rowSet([
    deviceCol,col('Address','host',r=>mono(r.host)),col('Port','port'),col('Mode','mode',r=>human(r.mode)),
    col('Stage','outcome',r=>stack(badge(r.outcome),r.error || '')),
    col('Attempted',r=>r.attempted==null ? 'Unknown' : r.attempted ? 'Yes' : 'No'),
    col('Round',r=>r.depth==null ? null : r.depth+1),col('Login time','login_ms',r=>elapsed(r.login_ms)),
    col('Sent','sent'),col('Uncertain','uncertain'),col('Parsed','parsed'),col('Time','elapsed_ms',r=>elapsed(r.elapsed_ms)),
    action('Session',r=>button('View session →',()=>inspect(r.device,'@session')))
  ],cv.devices,{filters:makeFilters(cv.devices.map(r=>r.outcome),'All outcomes'),filter:r=>r.outcome});
  case 'gaps':return rowSet([
    deviceCol,col('Dataset','dataset',r=>stack(human(r.dataset),r.command)),stageCol,
    col('Delivery','delivery',r=>human(r.delivery)),col('Reason','error',r=>stack(human(r.error),r.error)),
    col('Time','elapsed_ms',r=>elapsed(r.elapsed_ms)),inspectCol
  ],gaps,{filters:makeFilters(['failed','skipped'],'All gaps'),filter:r=>r.status,
      empty:gaps.length ? 'No matching gaps':'No reported gaps',
      detail:'Coverage refers only to requested datasets. Review individual responses for completeness.'});
  case 'neighbors':return rowSet([
    col('Source','source',r=>deviceLink(r.source,r.protocol.toLowerCase(),r.row)),
    col('Local port','local_port',r=>stack(mono(r.local_port),r.local_port_source==='detail'?'':human(r.local_port_source))),
    col('Protocol','protocol'),col('Neighbor','neighbor',r=>stack(label(r.neighbor),r.address)),
    col('Remote port','remote_port',r=>mono(r.remote_port)),col('Inventory match','target',r=>r.target
        ? stack(deviceLink(r.target),human(r.match)) : tag(human(r.match),'warn')),
    action('Evidence',r=>button(r.support?'View both →':'Inspect →',()=>inspect(r.source,r.protocol.toLowerCase(),r.row)))
  ],links,{filters:[['','All observations'],['matched','Matched'],['unmatched','Unmatched']],
    filter:r=>r.target?'matched':'unmatched',search:r=>[r.source,r.local_port,r.protocol,r.neighbor,r.address,r.remote_port,r.target,r.match]});
  case 'interfaces':return rowSet([
    deviceCol,col('Interface','name',r=>mono(r.name)),col('Admin','admin'),
    col('Link','link'),col('Protocol','protocol'),col('Routing instance','vrf'),
    col('MTU','mtu'),col('Address',r=>r.addresses.map(a=>a.address)),col('Source','dataset'),inspectCol
  ],facts.interfaces,{filters:makeFilters(facts.interfaces.map(r=>r.dataset),'All source tables'),filter:r=>r.dataset});
  case 'addresses':return rowSet([
    deviceCol,col('Interface','interface',r=>mono(r.interface)),
    col('IP address','address',r=>mono(r.address)),col('Prefix','prefix_length'),col('Family',r=>'IPv'+r.family),
    col('Routing instance','vrf'),col('Source','dataset'),inspectCol
  ],facts.addresses,{filters:makeFilters(facts.addresses.map(r=>'IPv'+r.family),'All families'),filter:r=>'IPv'+r.family});
  case 'components':return rowSet([
    deviceCol,col('Component','label'),col('Part','part'),col('Serial numbers','serials',r=>mono(r.serials)),
    col('Source','dataset'),col('Row','row'),inspectCol
  ],facts.components,{filters:makeFilters(facts.components.map(r=>r.dataset),'All source tables'),filter:r=>r.dataset});
  case 'peers':return rowSet([
    deviceCol,col('Protocol','protocol'),col('Peer','peer',r=>mono(r.peer)),col('Remote AS','remote_as'),
    col('State','state'),col('Received','prefixes'),col('Neighbor ID','neighbor_id'),col('Interface','interface'),
    col('Routing instance','vrf'),inspectCol
  ],facts.peers,{filters:makeFilters(facts.peers.map(r=>r.protocol),'All protocols'),filter:r=>r.protocol});
  case 'tables':return {custom:rawRows,filters:[...new Set(all)].sort().map(k=>[k,human(k)])};
  case 'search':return {custom:searchRows,filters:makeFilters(collected,'All datasets')};
  case 'review':return reviewTable();
  case 'checks':return checksTable();
  case 'changes':return comparisonTable();
  default:return null;
  }
}
function inspect(name, key, numberOfRow, runIndex=active) {
  const source=runs[runIndex];
  const i=source.devices.findIndex(d=>d.name===name);
  if (i<0) return;
  const device=source.devices[i];
  const asset=source.facts.devices[i];
  const session=source.connections.devices[i];
  const status=platformNames.get(device.platform) || device.platform;
  const period=runs.length===2?(runIndex===0?'Before':'After'):null;
  showModal(name,[period,device.host,status,human(device.status)].filter(Boolean).join('   ·   '),true);
  const tabs=$('datasets');
  const panel=$('detail');
  function choose(chosen, focusRow) {
    panel.replaceChildren();
    panel.scrollTop=0;
    Array.from(tabs.children).forEach(tab=>tab.setAttribute('aria-pressed',tab.dataset.key===chosen));
    const result=device.results.find(r=>r.dataset===chosen);
    if (!result) {
      const identity=element('h3','Device identity');
      panel.append(identity,keyValues([
        ['Login address',device.host],['Declared profile',device.declared_platform||device.platform],
        ['Effective profile',device.platform],['Reported names',asset.reported_names],
        ['Model',asset.models],['Software',asset.software],['Device serials',asset.serials]
      ]),element('h3','Session evidence'),keyValues([
        ['Source',human(session.mode)],['Outcome',human(session.outcome)],['Reason',human(session.error)],
        ['Attempted',session.attempted==null?'Unknown':session.attempted?'Yes':'No'],
        ['Login or verified API result',session.authenticated==null?'Unknown':session.authenticated?'Yes':'No'],
        ['Total duration',elapsed(session.elapsed_ms)],['Commands sent',session.sent],
        ['Delivery uncertain',session.uncertain],['Session setup',session.setup?.command],
        ['Setup SHA-256',session.setup?.sha256]
      ]));
      if (asset.evidence.length) {
        const group=element('div',null,'actions');
        for (const ref of asset.evidence) group.append(button('View '+human(ref.dataset),()=>choose(ref.dataset,ref.row)));
        panel.append(group);
      }
      return;
    }
    const title=element('div',null,'detailTitle');
    title.append(element('h3',result.dataset),badge(result.status));
    panel.append(title,element('code',label(result.command),'command'));
    const meta=element('div',null,'inlineFacts');
    meta.append(element('span',human(result.delivery)),element('span',iso(result.captured)),
                element('span',elapsed(result.elapsed_ms)),element('span',human(result.phase)));
    panel.append(meta,element('code','SHA-256   '+(result.sha256||'Unavailable'),'hash'));
    if (result.api) panel.append(element('code','Response envelope   '+result.api.response_sha256,'hash'),
                                  element('code','Request body   '+result.api.request_sha256,'hash'));
    if (result.status!=='ok') {
      panel.append(note(human(result.error),label(result.error)+' · No verified row set is available.','notice'));
      return;
    }
    if (result.dataset==='lldp') {
      const supporting=source.links.filter(r=>r.source===device.name && r.support && (!focusRow||r.row===focusRow));
      if (supporting.length) panel.append(button('Inspect local-port summary evidence →',
        ()=>choose(supporting[0].support.dataset,supporting[0].support.row)));
    }
    const fields=[...new Set([...(result.columns||[]),...columnsOf(result.rows)])];
    const list=element('div'), bar=element('div'), tools=element('div',null,'detailTools');
    const count=element('span',null,'muted');
    const filter=element('input');
    filter.type='search';
    filter.placeholder='Search parsed values';
    filter.setAttribute('aria-label',filter.placeholder);
    function display() {
      const match=valueMatcher(filter.value);
      const items = focusRow ? result.rows.slice(focusRow-1,focusRow)
        : result.rows.filter(r=>!filter.value||Object.values(r).some(match));
      count.textContent=focusRow ? 'Row '+focusRow+' of '+result.rows.length : number(items.length)+' of '+number(result.rows.length)+' rows';
      grid(list,bar,fields.map(k=>col(k,k)),items);
    }
    filter.oninput=display;
    if (!focusRow) tools.append(filter);
    else {
      tools.append(button('Show all rows',()=>choose(chosen)));
      const narrow=element('input');
      narrow.type='search';
      narrow.placeholder='Search all rows';
      narrow.setAttribute('aria-label',narrow.placeholder);
      narrow.oninput=()=>{focusRow=0;filter.value=narrow.value;display();};
      tools.append(narrow);
    }
    tools.append(count);
    panel.append(tools,list,bar);
    display();
  }
  function addTab(text, selectedKey, state) {
    const control=button(text,()=>choose(selectedKey),'tab');
    control.dataset.key=selectedKey;
    if (state) control.append(element('i',null,'signal '+(state==='ok'?'on':'off')));
    tabs.append(control);
  }
  addTab('Session','@session');
  for (const r of device.results) addTab(human(r.dataset),r.dataset,r.status);
  const gap=device.results.find(r=>r.status!=='ok');
  choose(key || gap?.dataset || '@session',numberOfRow);
  tabs.querySelector('[aria-pressed="true"]')?.scrollIntoView({block:'nearest',inline:'nearest'});
}
