// Operator-selected route counts. Counts use different units on each platform.
const capPage={section:'Collection',key:'routeLimits',name:'Route limits',symbol:'routeGauge',
 title:'Route limits',heading:'Routing table decisions',placeholder:'Search device, VRF, request or reason'};
art.routeGauge='M4 18a9 9 0 1 1 16 0M12 14l5-5M6 14H4m4-5L7 7m5 0V5m6 9h2M9 19h6';
const capBase={select,standardView,navigation,metrics,countFor};
const capPane=element('section',null,'capPane');
capPane.id='capPane';capPane.setAttribute('aria-label','Review route count evidence');
$('metrics').after(capPane);
const capTerms=new Map([
 ['accepted','Read'],['withheld','Withheld'],['unavailable','Unavailable'],['not_reached','Not reached'],
 ['summary_scope_unconfirmed','Summary scope unconfirmed'],['invalid_route_summary','Unrecognized counts'],
 ['summary_count_mismatch','Inconsistent counts'],['summary_transient_routes','Deleted routes reported'],
 ['summary_unavailable','No verified summary'],['bgp_count_unknown','Missing BGP count'],
 ['bgp_route_limit','Above BGP limit'],['total_route_limit','Above total limit'],
 ['networks_and_subnets','Networks + subnets'],['best_and_backup_paths','Best + backup paths'],
 ['routes_and_backups','Routes + backups'],['route_limits_changed','Route limits changed'],
 ['vrf_not_observed','VRF not observed'],['selected','This run'],['route_summary','Route summary']
]);
for(const [key,value] of capTerms) if(!terms.has(key)) terms.set(key,value);
const capLabel=value=>capTerms.get(value)||human(value);
const capStatus=row=>tag(capLabel(row.decision),row.decision==='accepted'?'good':row.decision==='withheld'?'warn':'quiet');
const capTable=r=>r.scope||'Unqualified';
const capUnit=row=>capLabel(row.unit);
const capLimit=(r,key)=>r.limits[key]??null;
const capName=r=>r.device+'  ·  '+capTable(r);
const capStyle=r=>r.decision==='accepted'?'pass':r.reason==='bgp_route_limit'||r.reason==='total_route_limit'?'over':'unknown';
const capWhy=r=>r.reason?capLabel(r.reason):'Within limits';
let capIndex=0,capOwner='';
function capCount(row,key) {
  const value=row[key],limit=capLimit(row,key);
  const cell=element('div',null,'capCell');
  cell.append(mono(number(value)));
  if(limit!=null&&value!=null&&value>limit) cell.append(element('span',' ↑'));
  return cell;
}
function capDetail(row,index=active) {
  showModal(capName(row),row.target+' · '+capWhy(row),false);
  const body=$('detail');
  const actions=element('div',null,'capActions');
  actions.append(button('Inspect summary →',()=>inspect(row.device,row.summary,null,index)));
  if(row.vrf_proof) actions.append(button('VRF inventory →',()=>inspect(row.device,'vrfs',row.vrf_proof.row,index)));
  actions.append(button('Inspect table request →',()=>inspect(row.device,row.target,null,index)));
  body.append(capStatus(row),keyValues([['Profile',platformNames.get(row.platform)||row.platform],
    ['Unit',capUnit(row)],['Recorded total',number(row.total)],['Maximum total',row.limits.total==null?'Not set':number(row.limits.total)],
    ['BGP count',number(row.bgp)],['Maximum BGP',row.limits.bgp==null?'Not set':number(row.limits.bgp)],
    ['Basis',capLabel(row.transaction)],['VRF inventory row',row.vrf_proof?.row],
    ['Summary result',human(row.summary_status)],['Summary reason',row.summary_error?capLabel(row.summary_error):null],
    ['Summary read',iso(row.summary_captured)],['Summary request',row.summary_command],
    ['Route request',row.command],['Delivery',human(row.delivery)],
    ['Read time',iso(row.captured)],['Parsed rows',number(row.rows)]]),actions);
  if(row.summary_sha256) body.append(element('h3','Summary SHA-256'),element('code',row.summary_sha256,'hash'));
  if(row.sha256) body.append(element('h3','Route SHA-256'),element('code',row.sha256,'hash'));
  if(row.decision==='withheld') body.append(note('Withheld','There is no route response for this decision. No retry or substitute command was selected.','notice'));
  if(row.transaction!=='selected') body.append(note('Earlier evidence','The request belongs to another transaction. Do not count it as a new read.','notice'));
}
function capSummaryCard(r,key) {
  const title=key==='total'?'Total':'BGP';
  const value=r[key],limit=r.limits[key];
  const cell=element('div',null,'capMeasurement');
  const head=element('div',null,'capFlex');
  head.append(element('strong',title),element('span',value==null?'Unknown':number(value),'capNumber'));
  const line=element('progress');
  line.setAttribute('aria-label',title+' count relative to limit');
  line.max=limit||1;
  line.value=limit==null||value==null?0:Math.min(value,line.max);
  const status=limit==null?'No limit selected':value==null?'Evidence required':
    value>limit?number(value-limit)+' above limit':value===limit?'At limit':'Within limit';
  cell.dataset.kind=limit==null?'disabled':value==null?'unknown':value>limit?'over':'pass';
  cell.append(head,line,element('small',status+(limit==null?'':' · '+number(limit))));
  return cell;
}
function capDraw(rows) {
  capPane.replaceChildren();
  if(capOwner!==run.id||!rows[capIndex]) {
    capIndex=Math.max(0,rows.findIndex(r=>capStyle(r)==='over'));
    capOwner=run.id;
  }
  const current=rows[capIndex];
  if(!current) return;
  const area=element('div',null,'capBoard');
  const header=element('div',null,'capFlex');
  const intro=element('div');
  intro.append(element('h3','Read decision'),element('p','A count at the limit qualifies. A missing count stays unknown.'));
  const options=picker(rows.map((r,i)=>[String(i),capName(r)]),String(capIndex),'capPick');
  options.setAttribute('aria-label','Review a routing table');
  options.onchange=()=>{capIndex=Number(options.value);capDraw(rows);$('capPick').focus({preventScroll:true});};
  header.append(intro,options);
  const flow=element('div',null,'capFlow');
  const measured=element('div',null,'capMeasures');
  measured.append(capSummaryCard(current,'total'),capSummaryCard(current,'bgp'));
  const result=element('div',null,'capDecision');
  result.dataset.kind=capStyle(current);
  result.append(capStatus(current),element('strong',capWhy(current)),button('Open evidence →',()=>capDetail(current)));
  flow.append(measured,result);
  const trail=element('div',null,'capTrail');
  const chip=element('span',capUnit(current),'capUnit');
  const state=value=>value==='not_sent'?'Not sent':value==='offline'?'Local file':human(value);
  const request=(literal,key,delivery)=>{
    const box=element('span',null,'capEntry');
    box.append(element('small',state(delivery)),button(literal,()=>inspect(current.device,key),'capCommand'));
    return box;
  };
  trail.append(chip,request(current.summary_command,current.summary,current.summary_delivery));
  trail.append(icon('arrow',16),request(current.command,current.target,current.delivery));
  if(current.transaction!=='selected') trail.append(tag(capLabel(current.transaction),'warn'));
  area.append(header,flow,trail);
  capPane.append(area);
}
navigation=function(){
  const index=pages.indexOf(capPage);
  if(index!==-1)pages.splice(index,1);
  if(run.route_limits)pages.splice(pages.findIndex(p=>p.key==='gaps'),0,capPage);
  capBase.navigation();
};
metrics=function() {
  if(!run.route_limits||view.key!=='routeLimits') return capBase.metrics();
  const data=run.route_limits;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Limited tables',number(data.selected),number(data.earlier)+' from earlier work','routeGauge','blue');
  metric('Accepted',number(data.accepted),'Route rows parsed','table','teal');
  metric('Withheld',number(data.withheld),'No full table read','gaps','amber');
  metric('Other gaps',number(data.unavailable+data.not_reached),number(data.not_reached)+' not reached','details','violet');
};
standardView=function(key) {
  if(key!=='routeLimits'||!run.route_limits) return capBase.standardView(key);
  const data=run.route_limits,records=data.tables.map((r,n)=>({...r,n}));
  capDraw(records);
  $('hint').textContent='Select a table to see its limits. Observed counters do not predict response bytes or guarantee a complete routing table.';
  return rowSet([
    col('Device','device',r=>button(r.device,()=>inspect(r.device,'@session'))),
    col('Table',capTable,r=>button(capTable(r),()=>{capIndex=r.n;capDraw(records);$('capPick').focus({preventScroll:true});})),
    col('Decision','decision',capStatus),col('Reason',capWhy),
    col('Total','total',r=>capCount(r,'total')),col('Total limit',r=>capLimit(r,'total'),r=>number(capLimit(r,'total'))),
    col('BGP','bgp',r=>capCount(r,'bgp')),col('BGP limit',r=>capLimit(r,'bgp'),r=>number(capLimit(r,'bgp'))),
    col('Unit',capUnit),col('Rows','rows'),action('Evidence',r=>button('Inspect →',()=>capDetail(r))),
    col('Basis','transaction',r=>capLabel(r.transaction)),col('Summary SHA-256','summary_sha256',r=>r.summary_sha256?mono(r.summary_sha256.slice(0,12)+'…'):'—')
  ],records,{filters:[['','All decisions'],...[...new Set(records.map(r=>r.decision))].map(k=>[k,capLabel(k)])],
    filter:r=>r.decision,search:r=>[r.device,r.command,r.summary_command,r.target,r.scope,capTable(r),capWhy(r),
     r.reason,r.decision,capUnit(r),r.summary_sha256,r.transaction]});
};
countFor=function(key){return key==='routeLimits'?run.route_limits?.withheld:capBase.countFor(key);};
select=function(key){
  if(key==='routeLimits'&&!run.route_limits) key='inventory';
  capPane.hidden=key!=='routeLimits';
  if (capPane.hidden) capPane.replaceChildren();
  capBase.select(key);
  if (run.route_limits&&view.key==='inventory')$('extra').append(button('Route limits →',()=>select('routeLimits')));
};
changeRun(active);
if(location.hash==='#route-limits'&&run.route_limits) select('routeLimits');
