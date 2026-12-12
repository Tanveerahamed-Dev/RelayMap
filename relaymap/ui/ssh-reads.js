// Measurements from a single SSH reader. There is no login or command dispatch here.
const readsPage={section:'Collection',key:'sshReads',name:'SSH responses',symbol:'readPulse',
  title:'SSH responses',heading:'Response timing',placeholder:'Search devices, commands or outcomes'};
art.readPulse='M2 12h5l3-8 4 16 3-8h5 M2 4h3 M19 20h3';
const readsNav=navigation,readsMetrics=metrics,readsSelect=select,readsView=standardView,readsCount=countFor;
const readsPanel=element('section',null,'readsPanel');
readsPanel.id='readsPanel';readsPanel.setAttribute('aria-label','SSH response limits');
$('metrics').after(readsPanel);
for(const [key,name] of [
  ['ssh_idle_timeout','Idle timeout'],['time_limit','Total timeout'],['quiet_boundary','Quiet prompt'],
  ['after_candidate','Output resumed'],['missing_measurement','No measurement'],
  ['earlier_read','Earlier transaction'],['incomplete_read','Incomplete response']
]) terms.set(key,name);
function readState(row) {
  if (row.basis!=='selected') return 'earlier_read';
  if (row.delivery==='not_sent') return 'not_sent';
  if (row.error==='ssh_idle_timeout') return 'ssh_idle_timeout';
  if (row.error==='timeout') return 'time_limit';
  if (!row.sha256) return 'incomplete_read';
  if (!row.read) return 'missing_measurement';
  return row.read.resumed?'after_candidate':'quiet_boundary';
}
function readBadge(r) {
  const key=readState(r);
  const mode=key==='quiet_boundary'?'good':['earlier_read','not_sent'].includes(key)?'quiet':
    ['time_limit','ssh_idle_timeout','incomplete_read'].includes(key)?'bad':'warn';
  return tag(human(key),mode);
}
function readPolicy(p){
  return [['Total per response',number(p.total_ms)+' ms'],['Maximum silence',p.idle_ms==null?'Total deadline only':number(p.idle_ms)+' ms'],
    ['Quiet after prompt',number(p.quiet_ms)+' ms']];
}
function readDetail(r) {
  showModal(r.device+' · '+human(r.dataset),r.command||'No command dispatched',false);
  const host=$('detail'),m=r.read,strip=element('div',null,'readsLinks');
  strip.append(readBadge(r),button('Collection evidence →',()=>inspect(r.device,r.dataset)));
  host.append(strip,keyValues([['Transaction',human(r.basis)],['Delivery',human(r.delivery)],
    ['Result',human(r.status)],['Reason',r.error?human(r.error):null],['Acquisition',elapsed(r.elapsed_ms)],
    ['Body bytes',number(r.body_bytes)],['Buffered bytes',number(m?.received)],['Read calls with data',number(m?.chunks)],
    ['First data',microTime(m?.first_us)],['Longest gap',microTime(m?.longest_gap_us)],
    ['Resumed after a possible prompt',number(m?.resumed)]]));
  if (r.sha256) {
    host.append(element('h3','Complete body SHA-256'),element('code',r.sha256,'hash'));
    if (m?.resumed) host.append(note('The device sent more data',
      'The reader saw more non-whitespace output before the quiet interval elapsed. The earlier text stays in the captured body.','notice'));
  } else host.append(note('No complete response','No partial body was published for this request. Check delivery before interpreting a gap.','notice'));
  if (m) host.append(element('h3','Recorded response limits'),keyValues(readPolicy(m.limits)));
  host.append(note('What was measured','Buffered data can include an echo and prompt. The first read can be an echo. Gaps are between local reads and can include scheduling time. A prompt remains a heuristic.','info'));
}
function readsTable(data) {
  const rows=data.commands.map(r=>({...r,command:byName.get(r.device)?.results.find(d=>d.dataset===r.dataset)?.command}));
  readsPanel.replaceChildren();
  const limits=element('div',null,'readsLimits');
  for (const [key,value] of readPolicy(data.policy)) limits.append(stack(element('strong',value),key));
  readsPanel.append(limits);
  if (data.earlier_or_recovered) readsPanel.append(note('Earlier or recovered evidence',
    'The totals exclude '+number(data.earlier_or_recovered)+' earlier or recovered selections. Open the row for its original limits.','notice'));
  $('hint').textContent='First data may include the command echo. A quiet prompt is a possible boundary. Open a row to compare limits and response bytes.';
  return rowSet([
    col('Device','device',r=>button(r.device,()=>readDetail(r))),
    col('Selection','dataset',r=>button(human(r.dataset),()=>readDetail(r))),
    col('Read outcome',readState,readBadge),col('Result','status',r=>badge(r.status)),
    col('Elapsed (ms)','elapsed_ms',r=>number(r.elapsed_ms)),
    col('First data (µs)',r=>r.read?.first_us,r=>number(r.read?.first_us)),
    col('Max gap (µs)',r=>r.read?.longest_gap_us,r=>number(r.read?.longest_gap_us)),
    col('Chunks',r=>r.read?.chunks),col('Body bytes','body_bytes',r=>number(r.body_bytes)),
    col('Buffered bytes',r=>r.read?.received,r=>number(r.read?.received)),col('Resumptions',r=>r.read?.resumed),
    col('Delivery','delivery',r=>human(r.delivery)),col('Transaction','basis',r=>human(r.basis)),
    col('Command','command'),col('Reason','error'),inspectCol
  ],rows,{filters:makeFilters(rows.map(readState),'All outcomes'),filter:readState,
          search:r=>[r.device,r.command,r.dataset,r.status,r.basis,r.error,r.delivery,human(readState(r))]});
}
navigation=function(){
  const pos=pages.indexOf(readsPage);
  if(pos!==-1) pages.splice(pos,1);
  if(run.ssh_reads) pages.splice(pages.findIndex(p=>p.key==='connections')+1,0,readsPage);
  readsNav();
};
metrics=function(){
  if(view.key!=='sshReads'||!run.ssh_reads) return readsMetrics();
  const d=run.ssh_reads;
  $('metrics').hidden=false;$('metrics').replaceChildren();
  metric('Measured',number(d.measured),number(d.devices)+(d.devices===1?' SSH device':' SSH devices'),'readPulse','teal');
  metric('Output resumed',number(d.resumed_after_prompt),'After a possible prompt','linked','blue');
  metric('Longest gap',microTime(d.longest_gap_us),'Between buffered reads','details','violet');
  metric('Unavailable',number(d.unavailable),number(d.not_sent)+' never sent','gaps','amber');
};
countFor=function(key){return key==='sshReads'?run.ssh_reads?.measured:readsCount(key);};
standardView=function(key){return key==='sshReads'&&run.ssh_reads?readsTable(run.ssh_reads):readsView(key);};
select=function(key){
  if(key==='sshReads'&&!run.ssh_reads) key='inventory';
  readsPanel.hidden=key!=='sshReads';
  if(readsPanel.hidden)readsPanel.replaceChildren();
  readsSelect(key);
  if(run.ssh_reads&&['inventory','connections'].includes(view.key))
    $('extra').append(button('SSH responses →',()=>select('sshReads')));
};
changeRun(active);
if (run.ssh_reads&&location.hash==='#ssh-reads') select('sshReads');
