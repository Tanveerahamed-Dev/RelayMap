// A recognition result never grants a branch that the inventory did not permit.
const decisionPage={section:'Collection',key:'identification',name:'Identification',symbol:'selection',
  title:'Profile identification',heading:'Profile decisions',placeholder:'Search device, profile or reason'};
art.selection='M5 5v10c0 2 1 4 4 4h6M5 12h5c4 0 5-3 5-6M2 4a3 3 0 1 1 6 0a3 3 0 1 1-6 0 M13 5l2 2 5-5M14 16l6 6M20 16l-6 6';
descriptions.identification='Inspect the version evidence, permitted profiles and follow-up order. A failed or conflicting match leaves the profile unconfirmed.';
const decisionBaseView=standardView,decisionBaseChange=changeRun,decisionBaseChoice=select;
const decisionBaseCards=metrics,decisionBaseCount=countFor;
const profileNames=id=>platformNames.get(id)||label(id);
const modeTitle=mode=>({auto:'Four profiles',branches:'Reviewed branches',confirm:'Confirmation'}[mode]||human(mode));
const usedAfterVersion=r=>r.followups.filter(item=>item.delivery!=='not_sent').length;
function decisionBadge(row) {
  const accepted=['selected','confirmed'].includes(row.state);
  return tag(human(row.state),accepted?'good':'warn');
}
function profileCard(row) {
  showModal('Identification · '+row.device,modeTitle(row.mode)+' · '+row.host,false);
  const area=$('detail');
  const info=element('div',null,'matchInfo');
  info.append(decisionBadge(row),element('strong',row.selected?profileNames(row.selected):'No active branch'),
    element('span',human(row.basis)+' · '+iso(row.captured),'muted'));
  area.append(info);
  if (!row.selected) {
    const why=row.reason?human(row.reason):row.state==='earlier_format'?'No earlier parser breakdown':'No complete version response';
    area.append(note(why,row.state==='earlier_format'?
      'This transaction predates per-profile decision records. Review its original response.':
      'No profile-specific commands were authorized by this result. A parser match alone is insufficient.','notice'));
  }
  const read=element('div',null,'matchProof');
  read.append(element('code',row.probe,'mono'),button('Version evidence →',()=>inspect(row.device,'version')));
  area.append(read,element('code',row.sha256||'No complete response','hash'));
  if (row.sections) {
    const proof=element('section',null,'sectionProof');
    proof.append(element('strong',human(row.sections.state)));
    for (const item of row.sections.headings)
      proof.append(element('span',profileNames(item.profile)+' · line '+number(item.line)));
    if (row.sections.more_headings) proof.append(element('span','Additional headings omitted'));
    if (row.sections.other_format_line)
      proof.append(element('span','Other format · line '+number(row.sections.other_format_line)));
    area.append(proof);
  }
  const candidates=Object.entries(row.outcomes||{}).map(([profile,outcome])=>({profile,outcome,
    allowed:Object.hasOwn(row.permitted,profile),selected:profile===row.selected,ops:row.permitted[profile]||[]}));
  candidates.sort((a,b)=>Number(b.selected)-Number(a.selected)||Number(b.outcome==='parsed')-Number(a.outcome==='parsed'));
  if (row.followups.length) {
    const title=row.selected?'Selected follow-ups':'Recorded skips';
    localTable(area,title,[col('Dataset','dataset',r=>human(r.dataset)),col('Command','command',r=>mono(r.command)),
      col('Delivery','delivery',r=>human(r.delivery)),col('Result','status',r=>stack(badge(r.status),r.error||'')),
      action('Evidence',r=>button('Inspect →',()=>inspect(row.device,r.dataset)))],row.followups,'No follow-ups');
  } else if (row.selected) area.append(note('Version only','No other datasets were selected for this profile.','info'));
  const permitted=element('div',null,'branchList');
  permitted.append(element('h3','Candidate checks · '+number(candidates.length)));
  for (const candidate of candidates) {
    const block=element('details');
    const caption=element('summary');
    const disposition=candidate.selected?'Selected':candidate.allowed?'Withheld':'Outside selection';
    caption.append(element('b',profileNames(candidate.profile)),element('span',human(candidate.outcome)),
      tag(disposition,candidate.selected?'good':candidate.outcome==='parsed'?'warn':'quiet'));
    block.append(caption);
    if (candidate.ops.length) {
      const list=element('ol');
      for (const op of candidate.ops) {
        const li=element('li');
        li.append(element('code',op.command,'mono'),element('span',human(op.dataset),'muted'));
        list.append(li);
      }
      block.append(list);
    } else block.append(element('p',candidate.allowed?'Version only':'No follow-up authorized','muted'));
    permitted.append(block);
  }
  if (candidates.length) area.append(permitted);
}
standardView=function(key) {
  if (key!=='identification'||!run.identification) return decisionBaseView(key);
  const records=[...run.identification].sort((a,b)=>Number(Boolean(a.selected))-Number(Boolean(b.selected)));
  return rowSet([
    col('Device','device',r=>stack(button(r.device,()=>profileCard(r)),r.host)),
    col('Review','mode',r=>modeTitle(r.mode)),col('Decision','state',r=>decisionBadge(r)),
    col('Active profile','selected',r=>r.selected?profileNames(r.selected):human(r.reason||'unknown')),
    col('Candidates',r=>Object.keys(r.permitted).length),
    col('Follow-ups',usedAfterVersion),col('Basis','basis',r=>human(r.basis)),
    action('Decision record',r=>button('Inspect →',()=>profileCard(r)))
  ],records,{filters:makeFilters(records.map(r=>r.state),'All decisions'),filter:r=>r.state,
    search:r=>[r.device,r.host,r.mode,r.reason,r.declared,r.selected,r.state,profileNames(r.selected),r.basis]});
};
metrics=function(){
  if (view.key!=='identification'||!run.identification) return decisionBaseCards();
  const records=run.identification;
  const selected=records.filter(r=>r.selected);
  const earlier=records.filter(r=>['retained','continued'].includes(r.basis)).length;
  $('metrics').hidden=false;
  $('metrics').replaceChildren();
  metric('Profile checks',number(records.length),number(earlier)+' earlier records','selection','blue');
  metric('Confirmed',number(selected.length),'Selected or confirmed','check','teal');
  metric('Unconfirmed',number(records.length-selected.length),'Review version evidence','gaps','amber');
  metric('Follow-ups',number(selected.reduce((sum,r)=>sum+usedAfterVersion(r),0)),
    'Includes file reads and attempts','table','violet');
};
countFor=function(key) {
  return key==='identification'?run.identification?.length:decisionBaseCount(key);
};
select=function(key) {
  if (key==='identification'&&!run.identification) key='inventory';
  decisionBaseChoice(key);
  if (run.identification&&view.key==='inventory') $('extra').append(button('Review profiles →',()=>select('identification')));
};
changeRun=function(index) {
  const prior=pages.indexOf(decisionPage);
  if (prior!==-1) pages.splice(prior,1);
  if (runs[index].identification) pages.splice(pages.findIndex(p=>p.key==='inventory')+1,0,decisionPage);
  decisionBaseChange(index);
};
changeRun(active);
if (location.hash==='#identification'&&run.identification) select('identification');
