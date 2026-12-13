(() => {
  const get=id=>document.getElementById(id);
  const data=JSON.parse(get('data').textContent);
  const previous=data.repeat;
  function add(parent,kind,text,css) {
    const item=document.createElement(kind);
    if(text!=null)item.textContent=text;
    if(css)item.className=css;
    parent.append(item);
    return item;
  }
  const names={partial:'Partial',review:'Review',complete:'Complete',not_started:'Not started',
    unsealed:'Unsealed',missing:'Missing',unreadable:'Inaccessible',unbound_snapshot:'Unbound',scope_mismatch:'Wrong scope',
    duplicate_snapshot:'Duplicate',verification_failed:'Invalid return'};
  const count=value=>value==null?'—':Number(value).toLocaleString('en-US');
  const ratio=row=>row.snapshot?count(row.parsed)+' / '+count(row.table_records):'No sealed return';
  document.title='Selected sources · RelayMap';
  document.querySelector('h1').textContent='Selected sources';
  const panel=document.createElement('section');
  panel.id='repeat';
  panel.className='panel';
  panel.setAttribute('aria-label','Comparison with the previous batch');
  get('metrics').after(panel);
  const head=add(panel,'div',null,'reHeader');
  const caption=add(head,'div');
  add(caption,'h2','Previous and current inputs');
  const omitted=previous.previous_jobs-data.jobs.length;
  add(caption,'p','Only selected jobs contribute to this inventory. '+(omitted?
    count(omitted)+(omitted===1?' previous source was':' previous sources were')+' left out.':'Every job in the previous selection was included.'));
  add(head,'span',count(data.jobs.length)+' of '+count(previous.previous_jobs)+' repeated','reCount');
  const wrap=add(panel,'div',null,'reList');
  const columns=add(wrap,'div',null,'reLine reHead');
  for(const title of ['Source','Earlier tables','Current tables','Table changes','Review rows'])
    add(columns,'span',title);
  for(const [index,current] of data.jobs.entries()){
    const old=previous.jobs[index];
    const row=add(wrap,'button',null,'reLine reSelect');
    row.type='button';row.dataset.position=current.position;
    row.setAttribute('aria-description','Inspect '+current.name+' in the selected jobs');
    const name=add(row,'span',null,'reName');
    add(name,'strong',current.name);
    add(name,'small','Original '+old.original_position+' · Previous '+old.previous_position+' → Current '+current.position);
    if(old.export_changed)add(name,'small','Local export changed','reChanged');
    for(const [entry,title] of [[old,'Earlier'],[current,'Current']]){
      const cell=add(row,'span',null,'reRatio');
      add(cell,'small',title,'reMobile');
      add(cell,'b',ratio(entry));
      add(cell,'small',names[entry.state]||'Unknown');
    }
    const delta=add(row,'span',null,'reDelta');
    const review=add(row,'span',null,'reFind');
    const paired=current.table_comparison;
    if(paired?.basis==='ordered_tables'){
      const totals=paired.counts;
      if(totals.new_gap)add(delta,'b',count(totals.new_gap)+(totals.new_gap===1?' new gap':' new gaps'),'loss');
      if(totals.now_accepted)add(delta,'b',count(totals.now_accepted)+' now accepted','gain');
      if(!totals.new_gap&&!totals.now_accepted)add(delta,'b','Same coverage');
      add(delta,'small',totals.still_unavailable?count(totals.still_unavailable)+' still unavailable':'All tables accepted');
      const changes=add(row,'span',null,'reFacts');
      for(const [group,caption] of [['new_gap','New gap'],['now_accepted','Now accepted'],['still_unavailable','Still unavailable']]){
        if(!totals[group])continue;
        const list=add(changes,'span',null,'reGroup '+group);
        add(list,'b',caption);
        for(const entry of paired.examples[group]){
          const reason=entry.current_error?' · '+entry.current_error.replaceAll('_',' '):'';
          add(list,'span','Device '+entry.device_position+' · '+entry.dataset+reason,'reFact');
        }
        const rest=totals[group]-paired.examples[group].length;
        if(rest)add(list,'span',count(rest)+' more in the source report');
      }
      if(!changes.childElementCount)changes.remove();
    }else{
      add(delta,'b','Counts only');
      const reason=paired?.basis==='limit'?'Comparison limit':paired?.basis==='changed'?'Table selection changed':
        !old.snapshot||!current.snapshot?'Return unavailable':'Controller inventory';
      add(delta,'small',reason);
    }
    add(review,'b',count(old.findings)+' → '+count(current.findings));
    add(review,'small','Review rows','reMobile');
    row.onclick=()=>{
      get('clear').click();
      const selected=get('jobs').querySelector('[data-pos="'+current.position+'"]');
      selected?.click();
      if(!matchMedia('(max-width:900px)').matches){selected?.focus({preventScroll:true});get('inspect').scrollIntoView({block:'nearest'});}
    };
  }
  const note=add(panel,'div',null,'reFoot');
  add(note,'span','Direct tables are paired only for matching targets, platforms and requests. Device numbers follow each source. Select a row to inspect the current report.');
  add(note,'span',(previous.recovered?'Recovered parent':'Earlier batch')+' · '+previous.batch.slice(0,10));
  const proof=get('proof').parentElement;
  add(proof,'h3','Earlier batch SHA-256');add(proof,'code',previous.result_sha256);
  add(proof,'h3','Earlier plan SHA-256');add(proof,'code',previous.plan_sha256);
  add(proof,'p','The earlier values come from the reviewed parent. Use batch verify with --parent to recheck the earlier folder. The comparison is between the immediate parent and this selection.');
})();
