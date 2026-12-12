// Activated only for runs that contain explicit named IPv4 routing table selections.
for (const [key,value] of [
  ['routing','Routing tables'],['dependency','Prerequisite'],['dependency_gap','Prerequisite missing'],
  ['vrf_not_observed','VRF not observed'],['vrf_state_unconfirmed','VRF state unclear'],
  ['vrf_ambiguous','Ambiguous VRF'],['vrf_spelling_mismatch','VRF spelling conflict'],
  ['vrf_inventory_unavailable','VRF inventory unavailable'],['routing_scope_mismatch','Wrong routing scope'],
  ['overlapping_route_tables','Multiple captures for the same VRF'],['vrf_not_captured','VRF not captured']
]) terms.set(key,value);
for (const item of runs) {
  for (const d of item.devices) for (const r of d.results) {
    if (r.routing_scope) terms.set(r.dataset,'Routes · '+r.routing_scope.name);
  }
  for (const trace of item.discovery||[]) for (const key of trace.eligible_via) {
    if (key.startsWith('route_next_hop.')) terms.set(key,'Next hop in '+key.slice('route_next_hop.'.length));
  }
}

// Keep the routing evidence separate. Never mix longest-prefix candidates between requests.
function scopedOwners(table,scope,addresses) {
  if (!table.routing_scope || addresses.some(entry=>!entry.vrf)) return addresses;
  const same=addresses.filter(entry=>entry.vrf===scope);
  if (same.length && same.length<addresses.length) {
    same.otherScopes=addresses.filter(entry=>entry.vrf!==scope);
  }
  return same.length?same:addresses;
}
function otherOwnerLinks(matches) {
  const other=matches.otherScopes||[];
  if (!other.length) return [];
  return [element('span','Other VRFs excluded · '+number(other.length),'muted'),
    ...other.slice(0,4).map(m=>linkEvidence(m,m.device+' · '+m.vrf+' →'))];
}
function scopedTable(device,requested) {
  const base=device.results.find(r=>r.dataset==='routes'||r.dataset==='route_detail');
  const named=device.results.filter(r=>r.routing_scope);
  if (!named.length) return base;
  const byScope=new Map(named.map(r=>[r.routing_scope.name,r]));
  const observed=new Set((base?.route_index||[]).map(r=>r[3]));
  if (base && base.status!=='ok') observed.add('');
  const selected=[...new Set([...byScope.keys(),...observed])];
  if (requested==null && selected.length>1) {
    return {status:'skipped',error:'Select VRF · '+selected.map(k=>k||'@unnamed').sort().join(' / ')};
  }
  const scope=requested??selected[0];
  if (byScope.has(scope)&&observed.has(scope)) return {status:'skipped',error:'overlapping_route_tables'};
  if (byScope.has(scope)) return byScope.get(scope);
  return observed.has(scope)?base:{status:'skipped',error:'vrf_not_captured'};
}
function routeSummary(snapshot) {
  const rows=[];
  for (const device of snapshot.devices) {
    for (const r of device.results) {
      const gate=r.routing_scope;
      if (!gate && !['routes','route_detail'].includes(r.dataset)) continue;
      const observed=gate?[gate.name]:[...new Set((r.route_index||[]).map(item=>item[3]||'@unnamed'))];
      rows.push({device:device.name,dataset:r.dataset,status:r.status,command:r.command,
        requested:gate?.name,observed:observed.join(', '),reason:r.error,gate,
        delivery:r.delivery,rows:r.status==='ok'?r.rows.length:null,sha256:r.sha256});
    }
  }
  return rows;
}
const routeView={section:'Network',key:'routing',name:'Routing tables',symbol:'path',
  title:'IPv4 routing tables',heading:'Scope and response evidence',placeholder:'Search device, VRF or outcome'};
descriptions.routing='Choose an inventory row to check the prerequisite. Skipped requests have no route count. @unnamed means no VRF label was observed.';
const normalScopeView=standardView;
const normalScopeCount=countFor;
const normalScopeChange=changeRun;
const normalScopeMetrics=metrics;
function scopeAction(row) {
  const gate=row.gate;
  if (!gate) return '—';
  if (gate.row) return button('VRFs · Row '+gate.row+' →',()=>inspect(row.device,'vrfs',gate.row));
  return button('Review VRFs →',()=>inspect(row.device,'vrfs'));
}
function lookupFromScope(row) {
  if (!row.requested||row.status!=='ok') return mono(row.observed);
  const link=button(row.requested+' →',()=>{
    select('path');
    $('custom').querySelectorAll('.segmentBtn')[1].click();
    $('pathStart').value=row.device;
    $('pathStart').dispatchEvent(new Event('change'));
    $('pathVrf').value=row.requested;
    $('pathVrf').dispatchEvent(new Event('input'));
    $('pathIP').focus();
  });
  link.title='Trace a destination from '+row.device+' in '+row.requested;
  return link;
}
function updateRoutingControls() {
  const input=$('pathVrf'), source=$('pathStart');
  const old=$('scopeOptions');
  if (!input || !source) { old?.remove(); return; }
  if (old) return;
  const bar=element('div',null,'actions');
  bar.id='scopeOptions';
  $('custom').append(bar);
  function refresh() {
    bar.replaceChildren();
    const d=byName.get(source.value);
    if (!d) return;
    const named=d.results.filter(r=>r.routing_scope);
    if (!named.length) return;
    bar.append(element('span','Selected scopes','muted'));
    const scopes=new Map(named.map(r=>[r.routing_scope.name,r.status]));
    const base=d.results.find(r=>r.dataset==='routes');
    if (base) {
      if (base.status!=='ok') scopes.set('@unnamed',base.status);
      else for (const row of base.route_index||[]) scopes.set(row[3]||'@unnamed',base.status);
    }
    for (const [value,state] of scopes) {
      const control=button(value+(state==='ok'?'':' · '+human(state)),()=>{
        input.value=value;
        input.dispatchEvent(new Event('input'));
        if ($('pathIP').value.trim()) input.form.requestSubmit();
        else $('pathIP').focus();
      },'scopeChoice');
      control.dataset.scope=value;
      bar.append(control);
    }
    activeChoice();
  }
  function activeChoice() {
    for (const control of bar.querySelectorAll('button')) {
      control.setAttribute('aria-pressed',String(control.dataset.scope===input.value.trim()));
    }
  }
  const resetTrace=()=>{
    if (!$('table').querySelector('.routeStage')) return;
    $('count').textContent='';
    $('table').replaceChildren(note('Selection changed','Trace routes to inspect this selection.'));
  };
  if (source._scopeChange) source.removeEventListener('change',source._scopeChange);
  if (input._scopeChange) input.removeEventListener('input',input._scopeChange);
  source._scopeChange=()=>{input.value='';resetTrace();refresh();};
  input._scopeChange=()=>{resetTrace();activeChoice();};
  source.addEventListener('change',source._scopeChange);
  input.addEventListener('input',input._scopeChange);
  $('pathIP').oninput=resetTrace;
  refresh();
}
new MutationObserver(updateRoutingControls).observe($('custom'),{childList:true,subtree:true});
standardView=function(key) {
  if (key!=='routing') return normalScopeView(key);
  const rows=routeSummary(run);
  return rowSet([deviceCol,col('VRF',r=>r.observed,lookupFromScope),
    stageCol,col('Routes','rows',r=>number(r.rows)),col('Delivery','delivery',r=>human(r.delivery)),
    col('Outcome','reason',r=>r.reason?human(r.reason):'Parsed'),
    action('Prerequisite',scopeAction),col('Request','command',r=>mono(r.command)),
    action('Evidence',r=>button('Inspect →',()=>inspect(r.device,r.dataset))),hashCol
  ],rows,{filters:makeFilters(rows.map(r=>r.status),'All outcomes'),filter:r=>r.status,
          search:r=>[r.device,r.observed,r.status,r.delivery,r.command,r.reason]});
};
countFor=function(key) {
  return key==='routing'?routeSummary(run).length:normalScopeCount(key);
};
metrics=function(){
  if (view.key!=='routing') return normalScopeMetrics();
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  const rows=routeSummary(run);
  const names=rows.filter(r=>r.gate);
  const skipped=rows.filter(r=>r.status==='skipped');
  const ok=rows.filter(r=>r.status==='ok');
  metric('Named requests',number(names.length),number(new Set(names.map(r=>r.device)).size)+' devices','devices','teal');
  metric('Usable tables',number(ok.length)+' / '+number(rows.length),'Verified response rows','table','blue');
  metric('Parsed routes',number(ok.reduce((n,r)=>n+r.rows,0)),'Across separate tables','path','violet');
  metric('Skipped',number(skipped.length),number(rows.length-ok.length-skipped.length)+' rejected or failed','gaps','amber','gaps');
};
changeRun=function(index) {
  const previous=view?.key;
  normalScopeChange(index);
  const pos=pages.findIndex(p=>p.key==='routing');
  if (pos>=0) pages.splice(pos,1);
  const enabled=devices.some(d=>d.results.some(r=>r.routing_scope));
  if (enabled) pages.splice(pages.findIndex(p=>p.key==='tables'),0,routeView);
  navigation();
  select(previous==='routing'&&enabled?'routing':(pages.some(p=>p.key===view?.key)?view.key:'inventory'));
};
function routingEvidence() {
  const detail=$('detail');
  if (!dialog.open || detail.querySelector('#routingEvidence') || !detail.querySelector('.detailTitle')) return;
  const key=$('datasets').querySelector('[aria-pressed="true"]')?.dataset.key;
  if (!key?.startsWith('routes.')) return;
  const index=runs.length===2?($('identity').textContent.startsWith('Before')?0:1):active;
  const name=$('modalTitle').textContent;
  const record=runs[index].devices.find(d=>d.name===name)?.results.find(r=>r.dataset===key);
  if (!record?.routing_scope) return;
  const gate=record.routing_scope;
  const section=element('section',null,'info');
  section.id='routingEvidence';
  section.append(element('strong','Requested VRF · '+gate.name),
                 element('p',gate.reason?human(gate.reason):'Unique VRF match · '+gate.field+' · row '+gate.row),
                 button('Check VRF inventory →',()=>inspect(name,'vrfs',gate.row,index)));
  detail.querySelector('.inlineFacts').after(section);
}
new MutationObserver(routingEvidence).observe($('detail'),{childList:true});
changeRun(active);
