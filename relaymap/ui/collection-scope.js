// Read-only scope review. Policy evaluation happens during collector verification.
const filtersPage={section:'Collection',key:'filters',name:'Collection scope',symbol:'selectionScope',
  title:'Collection scope',heading:'Device decisions',placeholder:'Search IP, device, rule or dataset'};
art.selectionScope='M3 4h18l-7 8v6l-4 2v-8z';
const originalFilterView=standardView,originalFilterMetrics=metrics,originalFilterSelect=select,
  originalFilterChange=changeRun,originalFilterCount=countFor,originalFilterComparison=compareDetail;
const scopePanel=element('section',null,'scopePanel');
scopePanel.id='scopeControls';scopePanel.setAttribute('aria-label','Collection scope tables');
$('metrics').after(scopePanel);
const filterTabs=[['devices','Device decisions'],['tasks','Omitted selections'],['rules','Filter rules']];
let decisionTable='devices';
descriptions.filters='Applied before credential selection. All possible profile branches count toward planned selections. Actual requests can be fewer.';
for (const [k,t] of [
  ['outside_include','Outside included addresses'],['excluded_address','Excluded address'],
  ['omitted_device','Device rule'],['excluded_device','Whole device excluded'],['omitted','Omitted by rule'],
  ['requires_identification','Version check removed'],['no_remaining_tasks','No remaining tasks'],
  ['requires_vrfs','VRF list omitted'],['requires_vlans','VLAN list omitted'],
  ['task_excluded','Task excluded'],['task_reselected','Task selected again'],
  ['device_excluded','Device excluded'],['device_reselected','Device selected again'],
  ['collection_filters_changed','Collection filters changed']
]) terms.set(k,t);
function filterFlag(state) {
  return tag(human(state),state==='excluded'?'warn':state==='reduced'?'quiet':'good');
}
function filterExplanation(item) {
  if (item.reasons.length) return item.reasons.map(human).join(' · ');
  if (item.omitted.length) return number(item.omitted.length)+' removed';
  return 'Original selection';
}
function scopeRuleList(data) {
  const policy=data.filters,records=[];
  for (const [key,name] of [['include','Include addresses'],['exclude','Exclude addresses']]) {
    if (!policy[key]) continue;
    const id=key==='exclude'?'excluded_address':'outside_include';
    records.push({name,kind:'Address',conditions:policy[key],action:key==='include'?'Only listed addresses':'Exclude matches',
      matches:data.entries.filter(r=>r.reasons.includes(id)).length});
  }
  for (const rule of policy.rules||[]) {
    const selectors=['devices','platforms','accounts','networks'].filter(k=>rule[k])
      .map(key=>human(key)+' · '+label(rule[key]));
    records.push({name:rule.name,kind:'Task rule',conditions:selectors.length?selectors:['All devices'],
      action:rule.omit_device?'Exclude whole device':label(rule.omit),matches:data.rule_matches[rule.name]});
  }
  return records;
}
function scopeRules(data) {
  showModal('Saved filters','Original inventory and approved task selections are preserved in this local record.',false);
  const area=$('detail');
  const selectors=scopeRuleList(data);
  area.append(element('h3','Scope SHA-256'),element('code',data.sha256,'hash'));
  if (data.unmatched_rules.length) area.append(note('No matching devices',data.unmatched_rules.join(' · '),'notice'));
  area.append(element('h3','Address boundaries'),keyValues([['Include',data.filters.include||'All original addresses'],
    ['Exclude',data.filters.exclude||'None']]));
  for (const r of selectors.filter(r=>r.kind==='Task rule')) {
    area.append(element('h3',r.name),keyValues([['Matches',r.matches],['Conditions',r.conditions],['Omit',r.action]]));
  }
}
function scopeDevice(item,source=active,focus=null) {
  const selected=runs[source].collection_scope;
  showModal(item.device+' · Collection scope',item.host+' · '+(platformNames.get(item.platform)||item.platform),false);
  const pane=$('detail'),wrap=element('div',null,'scopeDecision');
  wrap.append(filterFlag(item.state),element('strong',filterExplanation(item)));
  pane.append(wrap,keyValues([['Seed',item.seed?'Yes':'No'],['Account label',item.account],
    ['Rule matches',item.matched],['Original selections',item.before],['Kept selections',item.after],
    ['Recorded requests',item.requested],['Parsed',item.parsed],['Collection outcome',human(item.outcome)]]));
  const tools=element('div',null,'scopeDecision');
  tools.append(button('Review filters →',()=>scopeRules(selected)));
  if (item.state!=='excluded') tools.append(button('Device receipts →',()=>inspect(item.device,'@session',null,source)));
  pane.append(tools);
  if (item.state==='excluded') pane.append(note('Excluded before collection',
    'No device session or file import was scheduled for this inventory entry. Other devices can still mention this neighbor.','info'));
  if (item.omitted.length) {
    const records=focus?item.omitted.filter(x=>x.dataset===focus):item.omitted;
    localTable(pane,'Omitted selections',[
      col('Dataset','dataset',r=>human(r.dataset)),col('Reason','reason',r=>human(r.reason)),
      col('Rules','rules'),col('Command',r=>Object.entries(r.commands).map(([p,c])=>p+' · '+c))
    ],records,'No selection to show');
  }
  pane.append(element('h3','Scope SHA-256'),element('code',selected.sha256,'hash'));
}
function scopeChoices(data) {
  scopePanel.replaceChildren();
  const strip=element('div',null,'scopeTabs');
  for (const [key,caption] of filterTabs) {
    const total=key==='devices'?data.entries.length:key==='tasks'?data.removed_selections:scopeRuleList(data).length;
    const tab=button(caption+' · '+number(total),()=>{
      const y=window.scrollY;decisionTable=key;select('filters');$('scope-'+key).focus({preventScroll:true});window.scrollTo(0,y);
    },'scopeTab');
    tab.id='scope-'+key;
    tab.setAttribute('aria-pressed',String(decisionTable===key));
    strip.append(tab);
    if (key===decisionTable) $('tableTitle').textContent=caption;
  }
  const summary=button('Review filters',()=>scopeRules(data),'scopeReview');
  summary.append(mono(data.sha256.slice(0,12)+'…'));
  strip.append(summary);scopePanel.append(strip);
  if (data.unmatched_rules.length)
    scopePanel.append(note('No matching devices',data.unmatched_rules.join(' · '),'notice'));
}
function scopeTable(data) {
  scopeChoices(data);
  if (decisionTable==='rules') {
    $('hint').textContent='Device counts include overlaps. Include and exclude rows count addresses left outside the filter. Rule rows count matching devices.';
    const rows=scopeRuleList(data);
    return rowSet([col('Rule','name',r=>button(r.name,()=>scopeRules(data))),col('Type','kind'),
      col('Conditions','conditions'),col('Effect','action'),col('Devices','matches')],rows);
  }
  if (decisionTable==='tasks') {
    $('hint').textContent='Original dataset selections omitted before collection. Each branch is shown separately. No command on this list was requested for the named selection.';
    const rows=data.entries.flatMap(origin=>origin.omitted.map(r=>({...r,origin})));
    return rowSet([
      col('Device',r=>r.origin.device,r=>button(r.origin.device,()=>scopeDevice(r.origin,active,r.dataset))),
      col('Assignment','profile'),col('Dataset','dataset',r=>human(r.dataset)),
      col('Reason','reason',r=>human(r.reason)),col('Rules','rules'),
      col('Command',r=>Object.values(r.commands).join(' · ')),col('Address',r=>r.origin.host)
    ],rows,{filters:makeFilters(rows.map(r=>r.reason),'All reasons'),filter:r=>r.reason,
      empty:'No selections omitted',detail:'Review the matching devices and rules.'});
  }
  const rows=data.entries;
  return rowSet([
    col('Device','device',r=>button(r.device,()=>scopeDevice(r))),col('Address','host'),
    col('Profile','platform',r=>platformNames.get(r.platform)||r.platform),
    col('Selection','state',r=>filterFlag(r.state)),col('Before','before'),col('After','after'),
    col('Decision',r=>filterExplanation(r)),col('Rules','matched'),
    col('Run','outcome',r=>r.state==='excluded'?'Outside run':badge(r.outcome)),
    action('Record',r=>button('Inspect →',()=>scopeDevice(r)))
  ],rows,{filters:makeFilters(rows.map(r=>r.state),'All decisions'),filter:r=>r.state,
    search:r=>[r.device,r.host,r.platform,r.account,r.state,r.matched,r.reasons,filterExplanation(r),r.omitted]});
}
standardView=function(key) {
  if (key==='filters'&&run.collection_scope) return scopeTable(run.collection_scope);
  return originalFilterView(key);
};
metrics=function() {
  if (view.key!=='filters'||!run.collection_scope) return originalFilterMetrics();
  const data=run.collection_scope;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('In scope',number(data.active_devices)+' / '+number(data.original_devices),'From the original inventory','devices','blue');
  metric('Excluded',number(data.excluded_devices),'No work scheduled','selectionScope','amber');
  metric('Reduced',number(data.reduced_devices),'Fewer selections','layers','violet');
  metric('Kept selections',number(data.active_selections)+' / '+number(data.original_selections),
    number(data.removed_selections)+' removed','check','teal');
};
compareDetail=function(row) {
  if (['task_excluded','task_reselected'].includes(row.kind)) {
    const page=row.kind==='task_excluded'?1:0;
    const item=runs[page].collection_scope?.entries.find(d=>d.host===row.host);
    if (item) return scopeDevice(item,page,row.dataset);
  }
  originalFilterComparison(row);
};
countFor=function(key) {
  return key==='filters'?run.collection_scope?.original_devices:originalFilterCount(key);
};
select=function(key) {
  if (key==='filters'&&!run.collection_scope) key='inventory';
  scopePanel.hidden=key!=='filters';
  if (scopePanel.hidden) scopePanel.replaceChildren();
  originalFilterSelect(key);
  if (run.collection_scope) {
    if ($('summary').textContent==='Complete coverage') $('summary').replaceChildren(tag('Selected data parsed','quiet'));
    if (view.key==='inventory') $('extra').append(button('Review scope →',()=>select('filters')));
  }
};
changeRun=function(index) {
  const prior=pages.indexOf(filtersPage);
  if (prior!==-1) pages.splice(prior,1);
  if (runs[index].collection_scope) pages.splice(pages.findIndex(p=>p.key==='inventory')+1,0,filtersPage);
  originalFilterChange(index);
};
changeRun(active);
if (location.hash==='#collection-scope'&&run.collection_scope) select('filters');
