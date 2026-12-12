// Per-command elapsed time is separate from local interpretation and storage.
const beforeTimeTable=standardView,beforeTimeChoice=select,beforeTimeCards=metrics;
let timingRows=false;
const timingTools=element('section',null,'timingTools');
timingTools.id='timingTools';
$('metrics').after(timingTools);
function microTime(n) {
  return n==null?'—':n<1000?number(n)+' µs':n<1000000?(n/1000).toFixed(1)+' ms':(n/1000000).toFixed(2)+' s';
}
function timingChoice(label,selected) {
  const tab=button(label,()=>{
    timingRows=selected;
    select('connections');
    timingTools.querySelector('[aria-pressed="true"]')?.focus({preventScroll:true});
  },'timeTab');
  tab.setAttribute('aria-pressed',String(timingRows===selected));
  return tab;
}
function timeRows() {
  const rows=[];
  const kept=new Set(run.continuation?.retained||[]);
  const history=new Set(run.freshness?.filter(r=>r.basis==='retained').map(r=>r.device)||[]);
  for (const d of devices) {
    const basis=history.has(d.name)?'retained':kept.has(d.name)?'continued':run.source==='recovery'?'recovery':'current';
    for (const r of d.results) {
      const measurement=r.processing?'measured':r.sha256?'unmeasured':'no_complete_body';
      rows.push({device:d.name,dataset:r.dataset,status:r.status,reason:r.error,basis,
        elapsed_ms:r.elapsed_ms,delivery:r.delivery,measurement,...r.processing});
    }
  }
  const amount=(text,key)=>col(text,key,r=>number(r[key]));
  return rowSet([deviceCol,col('Dataset','dataset',r=>human(r.dataset)),
    col('Basis','basis',r=>tag(human(r.basis),['retained','continued'].includes(r.basis)?'warn':'quiet')),
    col('Status','status',r=>stack(badge(r.status),r.reason)),
    amount('Read (ms)','elapsed_ms'),amount('Body (B)','body_bytes'),amount('Save (µs)','capture_us'),
    amount('Parse (µs)','parse_us'),amount('Table (µs)','table_us'),
    amount('Envelope (B)','envelope_bytes'),col('Delivery','delivery',r=>human(r.delivery)),inspectCol
  ],rows,{
    filters:makeFilters(rows.map(r=>r.measurement),'All measurements'),filter:r=>r.measurement,
    search:r=>[r.device,r.dataset,r.status,r.reason,r.basis,r.delivery],
    empty:'No measurements match these filters',detail:'Check the selected dataset and the collection gaps.'
  });
}
standardView=function(key) {
  if (key==='connections'&&run.timings&&timingRows) {
    $('tableTitle').textContent='Command timings';
    $('hint').textContent='Read covers an exchange or file read. Local times use microseconds. Totals exclude earlier transactions and can overlap across devices.';
    return timeRows();
  }
  return beforeTimeTable(key);
};
metrics=function() {
  if (view.key!=='connections'||!run.timings||!timingRows) return beforeTimeCards();
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  const data=run.timings.current;
  metric('Responses timed',number(data.responses_measured)+' / '+number(data.requested),
    number(run.timings.earlier)+' earlier selections excluded','table','teal');
  metric('Read time',elapsed(data.acquisition_ms),number(data.acquisitions_timed)+' requests or reads','linked','blue');
  metric('Parsing',microTime(data.parse_us),'Total across responses','details','violet');
  metric('Evidence writes',microTime(data.capture_us),'Includes response hashing','layers','amber');
};
select=function(key) {
  if (key!=='connections'||!run.timings) timingRows=false;
  timingTools.replaceChildren();
  timingTools.hidden=key!=='connections'||!run.timings;
  beforeTimeChoice(key);
  if (!timingTools.hidden) {
    const group=element('div',null,'timeTabs');
    group.setAttribute('role','group');
    group.setAttribute('aria-label','Connection details');
    group.append(timingChoice('Sessions',false),timingChoice('Command timings',true));
    timingTools.append(group);
    if (timingRows) $('query').placeholder='Search device, dataset or status';
  }
};
function showTiming() {
  const host=$('detail');
  if (!dialog.open||host.querySelector('#processTime')||!host.querySelector('.inlineFacts')) return;
  const key=$('datasets').querySelector('[aria-pressed="true"]')?.dataset.key;
  const which=runs.length===2?($('identity').textContent.startsWith('Before')?0:1):active;
  const source=runs[which];
  const target=source.devices.find(d=>d.name===$('modalTitle').textContent);
  const measurement=target?.results.find(r=>r.dataset===key)?.processing;
  if (!measurement) return;
  const line=element('div',null,'inlineFacts processTime');
  line.id='processTime';
  for (const [name,value] of [
    ['Response',number(measurement.body_bytes)+' B'],['Save and hash',microTime(measurement.capture_us)],
    ['Parse',microTime(measurement.parse_us)],['Table',microTime(measurement.table_us)]
  ]) line.append(element('span',name+' · '+value));
  if (measurement.envelope_bytes) line.append(element('span','Envelope · '+number(measurement.envelope_bytes)+' B'));
  host.querySelector('.inlineFacts').after(line);
}
new MutationObserver(showTiming).observe($('detail'),{childList:true});
changeRun(active);
