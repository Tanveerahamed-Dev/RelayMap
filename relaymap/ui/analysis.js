// Read-only evidence checks, before/after comparison, endpoint and path lookups.
function linkEvidence(ref, text) {
  if (!ref) return '—';
  return button(text || human(ref.dataset)+' →',()=>inspect(ref.device,ref.dataset,ref.row));
}
function noteButtons(items) {
  const group=element('div',null,'actions');
  group.append(...items);
  return group;
}
function reviewTable() {
  const issues=run.assurance.review;
  const evaluated=run.assurance.evaluated;
  return rowSet([
    col('Check','check',r=>human(r.check)),
    col('Devices','devices',r=>noteButtons(r.devices.map(n=>deviceLink(n)))),
    col('Subject','subject',r=>mono(r.subject)),col('Detail','detail',r=>human(r.detail)),
    action('Evidence',r=>{
      const items=r.evidence.slice(0,3).map(ref=>linkEvidence(ref,human(ref.dataset)+' · '+(ref.row||'table')));
      return items.length ? noteButtons(items) : button('Inspect identities',()=>inspect(r.devices[0],'@session'));
    })
  ],issues,{filters:makeFilters(issues.map(r=>r.check),'All checks'),filter:r=>r.check,
      empty:issues.length ? 'No matching candidates':'No review candidates in captured data',
      detail:number(evaluated.interface_rows)+' interface rows, '+number(evaluated.peer_rows)+' peer rows and '+
        number(evaluated.neighbor_pairs)+' port pairs were available. Unrequested tables and gaps remain unknown.'});
}
function checksTable() {
  const result=run.checks;
  const rules=new Map((result?.checks||[]).map(r=>[r.name,r]));
  const items=result?.evaluations||[];
  return rowSet([
    col('Condition','name',r=>{
      const rule=rules.get(r.name);
      return stack(r.name,rule.column+' '+human(rule.test).toLowerCase()+' '+label(rule.expect));
    }),deviceCol,col('Table','dataset'),col('Outcome','state',r=>badge(r.state)),
    col('Pass',r=>r.counts?.pass||0),col('Fail',r=>r.counts?.fail||0),
    col('Unknown',r=>r.counts?.unknown||(r.state==='unknown'?'No result':0)),
    col('Reason','reason',r=>r.reason?human(r.reason):'—'),
    action('Evidence',r=>byName.has(r.device) ? linkEvidence({...r,row:r.samples?.[0]?.row},'Inspect →') : '—')
  ],items,{filters:makeFilters(['pass','fail','unknown'],'All evaluations'),filter:r=>r.state,
    empty:result?'No matching evaluations':'No operator rules attached',
    detail:result?'Try another filter.':'Use the local check command with a rules file to add expected states. Missing evidence is never a pass.'});
}
function compareDetail(r) {
  showModal(human(r.dataset)+' changes',r.previous_name+' → '+r.device+' · '+human(r.kind),false);
  const body=$('detail');
  const inspectBoth=element('div',null,'actions');
  inspectBoth.append(button('View before',()=>inspect(r.previous_name,r.dataset,null,0),'outline'),
                     button('View after',()=>inspect(r.device,r.dataset,null,1),'outline'));
  body.append(inspectBoth);
  for (const [key,title,group,total] of [['before','Before · removed rows',r.old_sample,r.removed],
                                        ['after','After · added rows',r.new_sample,r.added]]) {
    const head=element('h3',title);
    body.append(head,element('code',r[key+'_sha256']||human(r[key]),'hash'));
    if (!group) {
      body.append(note('No comparable rows', 'Coverage changed or was missing. This cannot establish a physical removal.','info'));
    } else if (group.length) {
      body.append(element('p',number(group.length)+' of '+number(total)+' rows shown.','muted'));
      const t=element('div'),p=element('div');
      body.append(t,p);
      grid(t,p,columnsOf(group).map(k=>col(k,k)),group);
    } else body.append(element('p','No rows on this side of the difference.','muted'));
  }
}
function comparisonTable() {
  const delta=payload.changes;
  const items=(delta?.datasets||[]).map(x=>({...x}));
  const severity = new Map([['coverage_lost',0],['rows_changed',1],['coverage_gained',2],
    ['unknown',3],['timers_only',4],['unchanged',5]]);
  items.sort((a,b)=>severity.get(a.kind)-severity.get(b.kind));
  for (const item of delta?.inventory||[]) items.unshift({
    device:item.after?.name||item.before?.name,host:item.after?.host||item.before?.host,
    dataset:'Inventory',kind:item.kind,scope:item,before:item.before?.name,after:item.after?.name
  });
  function scopeDetail(item) {
    showModal(human(item.kind),'Inventory scope',false);
    for (const when of ['before','after']) {
      const binding=item.scope[when];
      $('detail').append(element('h3',human(when)),binding
        ? keyValues(Object.entries(binding).map(([k,v])=>[human(k),v]))
        : element('p','Outside this inventory.'));
      if (binding) $('detail').append(button('View '+when+' device →',()=>inspect(binding.name,'@session',null,when==='before'?0:1)));
    }
  }
  return rowSet([
    col('Device','device',r=>stack(r.device,r.host)),col('Dataset','dataset',r=>human(r.dataset)),
    col('Change','kind',r=>badge(r.kind)),col('Before','before',r=>r.scope?label(r.before):human(r.before)),
    col('After','after',r=>r.scope?label(r.after):human(r.after)),col('Removed','removed'),col('Added','added'),
    action('Evidence',r=>button('Compare →',()=>r.scope?scopeDetail(r):compareDetail(r)))
  ],items,{filters:makeFilters(items.map(r=>r.kind),'All differences and stable rows'),filter:r=>r.kind,
    empty:delta?'No matching changes':'No baseline attached',
    detail:delta?'Adjust the search or filter.':'Use Compare snapshots in the launcher to verify and open two captures together.'});
}
function ipv4(value) {
  const parts=String(value).split('.');
  if (parts.length!==4 || parts.some(v=>!/^(0|[1-9][0-9]{0,2})$/.test(v)||Number(v)>255)) return null;
  return parts.reduce((n,part)=>n*256+Number(part),0);
}
function addressText(n) {
  return [24,16,8,0].map(bits=>(n>>>bits)&255).join('.');
}
function mac(value) {
  const s=String(value||'').trim().toLowerCase();
  if (!/^(?:[a-f0-9]{12}|(?:[a-f0-9]{4}[.-]){2}[a-f0-9]{4}|(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2})$/.test(s)) return null;
  return s.replace(/[:.-]/g,'').match(/../g).join(':');
}
function localTable(host, title, cols, rows, emptyMessage) {
  const group=element('section',null,'localTable');
  const body=element('div'),pages=element('div');
  group.append(element('h3',title+' · '+number(rows.length)),body,pages);
  grid(body,pages,cols,rows,{size:15,empty:emptyMessage,detail:'Review coverage before interpreting an absence.'});
  host.append(group);
}
function endpointSearch() {
  const form=element('form',null,'toolForm');
  const entry=element('input');
  entry.id='endpointQuery';
  entry.placeholder='IPv4 address or MAC';
  entry.required=true;
  entry.autocomplete='off';
  const submit=element('button','Find observations','primary');
  form.append(field('Endpoint address',entry),submit);
  $('custom').append(form);
  $('table').append(note('Follow an address through the captured tables',
    'Search an exact IPv4 or MAC address. Each ARP or MAC row remains tied to its device, scope and source table.'));
  form.onsubmit=e=>{
    e.preventDefault();
    const q=entry.value.trim(),ip=ipv4(q),address=mac(q);
    const holder=$('table');
    holder.replaceChildren();
    if (ip==null&&!address) {
      holder.append(note('Enter an IPv4 or 48-bit MAC address','Use a complete address, without a prefix.','notice'));
      return;
    }
    const arp=[], learned=[], gaps=[], candidates=new Set(address?[address]:[]);
    for (const kind of ['arp','mac']) for (const d of devices) {
      const result=d.results.find(r=>r.dataset===kind);
      if (result?.status!=='ok') {
        gaps.push({device:d.name,dataset:kind,reason:result?.error||'not_requested'});
        continue;
      }
      result.rows.forEach((r,i)=>{
        const hardware=mac(r.mac_address||r.destination_address);
        const base={device:d.name,dataset:kind,row:i+1,hardware};
        if (kind==='arp' && (address?hardware===address:r.ip_address===q)) {
          if (hardware) candidates.add(hardware);
          else gaps.push({...base,reason:'unresolved_arp'});
          arp.push({...base,ip:r.ip_address,vrf:r.vrf||r.vpn_instance,port:r.interface||r.port_id});
        }
        if (kind==='mac' && hardware && candidates.has(hardware)) {
          const ports=r.destination_port||r.ports||r.logical_interface||r.interface||r.port;
          learned.push({...base,ports,vlan:r.vlan_id,domain:r.bridge_domain_id,kind:r.type||r.mac_flag});
          if (!ports || !ports.length) gaps.push({...base,reason:'unreported_port'});
        }
      });
    }
    $('count').textContent=number(arp.length+learned.length)+' observations';
    holder.append(note(gaps.length?'Partial endpoint evidence':'Search complete',
      number(gaps.length)+' gaps. The same MAC in different tables does not prove a shared VLAN, physical attachment or forwarding.','info'));
    localTable(holder,'ARP',[deviceCol,col('IP address','ip'),col('MAC','hardware'),col('Interface','port'),
      col('Routing instance','vrf'),inspectCol],arp,'No matching ARP rows');
    localTable(holder,'MAC table',[deviceCol,col('MAC','hardware'),col('Ports','ports'),col('VLAN','vlan'),
      col('Bridge domain','domain'),col('Type','kind'),inspectCol],learned,'No matching MAC rows');
    if (gaps.length) localTable(holder,'Coverage gaps',[deviceCol,col('Table','dataset'),
      col('Reason','reason',r=>human(r.reason))],gaps,'No gaps');
  };
}
function adjacencyChain(start,end,allow) {
  const previous=new Map([[start,null]]), queue=[start];
  const graph=new Map(devices.map(d=>[d.name,[]]));
  for (const pair of run.circuits) {
    if (!pair.target||!pair.local_port||!pair.remote_port||(!pair.both_ends&&!allow)) continue;
    if (pair.observations.some(i=>links[i-1].local_port_source==='disagreement')) continue;
    graph.get(pair.source).push(pair);
    graph.get(pair.target).push(pair);
  }
  for (let i=0;i<queue.length&&!previous.has(end);i++) {
    const name=queue[i];
    const options=graph.get(name).map(pair=>adjacent(name,pair)).sort((a,b)=>
      Number(b.pair.both_ends)-Number(a.pair.both_ends)||sorter.compare(a.peer,b.peer));
    for (const item of options) if (!previous.has(item.peer)) {
      previous.set(item.peer,{...item,name});
      queue.push(item.peer);
    }
  }
  if (!previous.has(end)) return null;
  const chain=[];
  let current=end;
  while (current!==start) {
    const step=previous.get(current);
    chain.unshift(step);
    current=step.name;
  }
  return chain;
}
function routeBranches(start, destination, scope) {
  const addresses=new Map();
  for (const record of run.facts.addresses) {
    if (!addresses.has(record.address)) addresses.set(record.address,[]);
    addresses.get(record.address).push(record);
  }
  const queue=[{name:start,scope,steps:[]}],finished=[];
  let cutoff=false;
  while (queue.length) {
    const {name,scope,steps}=queue.shift();
    const stop=reason=>finished.push({name,steps,reason});
    if (steps.length>=16) {stop('hop_limit');continue;}
    if (steps.some(s=>s.device===name)) {stop('repeated_device');continue;}
    const table=byName.get(name).results.find(r=>r.dataset==='routes'||r.dataset==='route_detail');
    if (!table||table.status!=='ok') {stop(table?.error || 'not_requested');continue;}
    const rows=table.route_index||[];
    const choices=[...new Set(rows.map(r=>r[3]))];
    if (scope==null&&choices.length>1) {stop('Select VRF · '+choices.map(label).join(' / '));continue;}
    const vrf=scope==null?choices[0]:scope;
    if (!choices.includes(vrf)) {stop(choices.length?'vrf_not_captured':'no_captured_match');continue;}
    let best=-1, winners=[];
    for (const r of rows) {
      if (r[3]!==vrf||r[2]<best||destination<r[1]||destination>=r[1]+2**(32-r[2])) continue;
      if (r[2]>best) {best=r[2];winners=[];}
      winners.push(r);
    }
    if (!winners.length) {stop('no_captured_match');continue;}
    entries: for (const [position,network,mask,instance,hops,ports,nextVrf,terminal] of winners) {
      const list=terminal||!hops||!hops.length?[null]:Array.isArray(hops)?hops:[hops];
      for (const via of list) {
        if (queue.length+finished.length>=256) {cutoff=true;break entries;}
        let reason=terminal;
        const n=ipv4(via);
        if (nextVrf&&nextVrf!==instance) reason='cross_vrf_unresolved';
        else if (!reason&&n==null) reason='no_ip_next_hop';
        else if (!reason&&(n===0||n>>>28===14)) reason='no_unicast_next_hop';
        const matches=reason?[]:addresses.get(via)||[];
        if (!reason) {
          const owners=new Set(matches.map(r=>JSON.stringify([r.device,r.interface,r.vrf])));
          if (!matches.length) reason='next_hop_unobserved';
          else if (owners.size!==1) reason='ambiguous_owner';
          else if (!matches[0].interface) reason='unknown_interface';
          else if ((instance||null)!==matches[0].vrf) reason='scope_unconfirmed';
        }
        const step={device:name,dataset:table.dataset,row:position,prefix:addressText(network)+'/'+mask,via,ports,instance,matches};
        const next=[...steps,step];
        if (reason) finished.push({name,steps:next,reason});
        else queue.push({name:matches[0].device,scope:matches[0].vrf,steps:next});
      }
    }
  }
  return {finished,cutoff};
}
function pathSearch() {
  const wrap=$('custom'),holder=$('table');
  const modes=element('div',null,'toggle');
  const lan=button('Neighbor path',()=>switchMode(false),'segmentBtn');
  const ip=button('Route lookup',()=>switchMode(true),'segmentBtn');
  modes.append(lan,ip);
  const options=devices.map(d=>[d.name,d.name]);
  const source=picker(options,devices[0]?.name,'pathStart');
  const target=picker(options,devices[1]?.name,'pathEnd');
  const allow=element('input');
  allow.type='checkbox';
  allow.id='includeSingle';
  const destination=element('input');
  destination.placeholder='IPv4 address';
  destination.id='pathIP';
  destination.required=true;
  const vrf=element('input');
  vrf.id='pathVrf';
  vrf.placeholder='Auto if unique';
  const form=element('form',null,'toolForm');
  wrap.append(modes,form);
  let routing=false;
  function switchMode(mode) {
    routing=mode;
    lan.setAttribute('aria-pressed',String(!mode));
    ip.setAttribute('aria-pressed',String(mode));
    const search=element('button',mode?'Trace routes':'Find path','primary');
    form.replaceChildren(field('From device',source));
    if (mode) form.append(field('Destination',destination),field('Routing instance',vrf));
    else {
      const agree=element('label',null,'allow');
      agree.append(allow, 'Include one-sided reports');
      form.append(field('To device',target),agree);
    }
    form.append(search);
    $('count').textContent='';
    holder.replaceChildren(note(mode?'Inspect longest-prefix candidates':'Trace observed port pairs',
      mode?'Follows reported next hops only when a captured interface provides a unique candidate. Policies, filtering and actual delivery are unknown.':
      'Use reciprocal LLDP and CDP observations by default. A chain of neighbors does not establish packet delivery.'));
  }
  form.onsubmit=e=>{
    e.preventDefault();
    holder.replaceChildren();
    if (!routing) {
      const chain=adjacencyChain(source.value,target.value,allow.checked);
      if (!chain || !chain.length) {
        $('count').textContent='';
        holder.append(note(chain?'Same device':'No observed chain',chain?'Choose two different devices.':
          'Review the missing observations. Missing evidence does not prove that these devices are disconnected.'));
        return;
      }
        $('count').textContent=number(chain.length)+(chain.length===1?' hop':' hops');
      const stage=element('div',null,'routeStage');
      for (const [index,step] of chain.entries()) {
        const item=element('div',null,'hop');
        const flow=element('div',null,'hopFlow');
        flow.append(element('span',index+1,'stepNumber'),deviceLink(step.name),mono(step.local),icon('arrow'),
                    mono(step.remote),deviceLink(step.peer),tag(step.pair.both_ends?'Both ends':'One end',step.pair.both_ends?'good':'warn'));
        item.append(flow,noteButtons(step.pair.observations.map(n=>{
          const l=links[n-1];
          return button(l.source+' · '+l.protocol+' →',()=>inspect(l.source,l.protocol.toLowerCase(),l.row));
        })));
        stage.append(item);
      }
      holder.append(stage);
      return;
    }
    const value=ipv4(destination.value.trim());
    if (value==null) {
      $('count').textContent='';
      holder.append(note('Invalid IPv4 address','Enter a dotted IPv4 destination without a prefix.','notice'));
      return;
    }
    const {finished,cutoff}=routeBranches(source.value,value,vrf.value.trim()||null);
    $('count').textContent=number(finished.length)+(finished.length===1?' candidate':' candidates');
    if (cutoff) holder.append(note('Partial result','The 256-candidate display limit was reached.','notice'));
    for (const [index,route] of finished.entries()) {
      const section=element('div',null,'routeStage');
      section.append(element('h3','Candidate '+(index+1)+' · '+human(route.reason)+' · '+route.name));
      for (const [i,step] of route.steps.entries()) {
        const item=element('div',null,'hop');
        const flow=element('div',null,'hopFlow');
        flow.append(element('span',i+1,'stepNumber'),deviceLink(step.device),mono(step.prefix),
          element('span',step.via?'via '+step.via:'No next-hop IP'),mono(step.ports),element('span','VRF '+label(step.instance)));
        item.append(flow,noteButtons([linkEvidence(step,'Routing row →'),
          ...step.matches.slice(0,4).map(m=>linkEvidence(m,m.device+' · '+label(m.interface)+' →'))]));
        section.append(item);
      }
      holder.append(section);
    }
    holder.append(note('Scope of this lookup','Static RIB candidates only. Interface ownership is an inference. VRFs, ACLs, NAT, policy and packet delivery are not verified.','info'));
  };
  switchMode(false);
}
