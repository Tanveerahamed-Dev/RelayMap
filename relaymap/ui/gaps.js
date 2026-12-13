"use strict";
(() => {
  const get=id=>document.getElementById(id);
  const {plan,results,selection_sha256}=JSON.parse(get("data").textContent);
  const s=plan.summary, r=results?.summary;
  const num=value=>value==null?"—":Number(value).toLocaleString("en-US");
  const count=(n,noun)=>num(n)+" "+noun+(n===1?"":"s");
  const text=value=>String(value||"").replaceAll("_"," ");
  const role={gap:"Gap",support:"Prerequisite",held:"Held out"};
  const outcome={now_accepted:"Now accepted",still_unavailable:"Still missing",accepted_support:"Accepted",support_gaps:"Unavailable",held:"Held out"};
  const reasons={
    gap:"This table was unavailable in the original snapshot.",
    discovery:"A conditional device needs a new observation before collection.",
    platform_check:"Identification must complete before platform-dependent requests.",
    routing_scope:"Confirm the routing instance in a new list.",
    vlan_state:"Check the new VLAN list before requesting a per-VLAN tree.",
    route_limit:"Read the routing counters before the guarded table.",
    guarded_route:"The approved count limit still applies.",
    login_unconfirmed:"The earlier capture did not confirm authentication. Review access separately.",
    identity_unconfirmed:"The platform was not confirmed. Resolve identification before selecting this table.",
    no_fresh_path:"The previous result does not give an eligible chain from a current seed.",
    history_seed:"This device depended on a history selection. No previous start permission was carried over.",
    retained_result:"This earlier record was retained. Choose an original observation for a follow-up.",
    not_observed:"There is no verified observation leading to this device.",
    select_guarded_route:"Select the related guarded table to include the summary and its limit."
  };
  const states={ok:"Accepted",failed:"Failed",skipped:"Skipped"};
  const list=plan.tables.map((v,i)=>({...v,...results?.tables[i],index:i}));
  const selected=new Map(plan.targets.map(item=>[item.name,item]));
  const previous=new Map(plan.discovery.map(item=>[item.target,item.previous]));
  const actual=new Map((results?.discovery||[]).map(item=>[item.device,item]));
  const positions=new Map(), sample=new Map();
  for(const row of list){
    positions.set(row.name+"/"+row.dataset,row.index);
    if(!sample.has(row.name)||row.role==="gap")sample.set(row.name,row.index);
  }
  function add(parent,tag,value,cls){
    const child=document.createElement(tag);
    if(value!=null)child.textContent=value;
    if(cls)child.className=cls;
    parent.append(child);
    return child;
  }
  function metric(title,value,note,cls){
    const slot=add(get("metrics"),"div",null,"metric");
    add(slot,"span",title);add(slot,"b",value,cls);add(slot,"small",note);
  }
  function chip(parent,name,tone){return add(parent,"span",name,"tag "+(tone||""))}
  const issue=row=>["held","support_gaps","still_unavailable"].includes(row.outcome)||row.role==="held";
  const running=plan.job?.method==="live"||["ssh","network"].includes(plan.prior_source);
  get("origin").textContent="RelayMap  /  "+(results?(running?"Device results":"Local files"):(running?"Live job review":"Offline job review"));
  get("title").textContent=results?"Follow-up results":"Follow-up plan";
  document.title=get("title").textContent+" · RelayMap";
  get("summary").textContent=results?
    count(s.target_gaps,"selected gap")+" · "+count(s.prerequisites,"prerequisite")+" · "+count(s.planned_devices,"device")+" in the new capture":
    count(s.previous_devices,"device")+" in the original snapshot. This review made no connections.";
  get("right").textContent=results?"Follow-up":"Selection";
  if(results){
    metric("Newly accepted",num(r.now_accepted)+" / "+num(s.target_gaps),"Selected gaps only");
    metric("Prerequisites",num(r.accepted_support)+" / "+num(s.prerequisites),"Accepted in this capture",r.support_gaps?"warn":"");
  }else{
    metric("Selected gaps",num(s.target_gaps),count(s.previous_gaps,"gap")+" in the original capture");
    metric("Prerequisites",num(s.prerequisites),"Kept for checks or discovery");
  }
  metric("Tables selected",num(s.planned_tables)+" / "+num(s.previous_tables),"Follow-up / previous capture");
  metric("Held out",num(s.held),s.outside_selection?num(s.outside_selection)+" other gaps outside the filter":"Selected gaps without a job",s.held?"warn":"");
  const notices=[];
  if(!plan.job)notices.push(s.previous_gaps?"No follow-up job could be prepared from these observations.":"No missing tables in the earlier capture. No job was created.");
  else if(!results)notices.push("Review the exact targets and job SHA-256 before use. "+(running?"This selection requires separate live approval.":"This assignment can read local files only."));
  if(s.held)notices.push(count(s.held,"gap")+" held out of the assignment.");
  if(r?.still_unavailable)notices.push(count(r.still_unavailable,"gap")+" still unresolved.");
  if(r?.profile_changes)notices.push(count(r.profile_changes,"device")+" reported a different platform.");
  if(r?.support_gaps)notices.push(count(r.support_gaps,"prerequisite")+" unavailable.");
  if(s.outside_selection)notices.push(count(s.outside_selection,"gap")+" outside this selection.");
  if(notices.length){get("notice").hidden=false;get("notice").textContent=notices.join(" ")}
  const note=results?"The new snapshot stands on its own. A table can be accepted with zero rows.":"Only the operations reviewed for this job may run. Earlier observations are used for planning.";
  get("explain").textContent=note+" CSV includes all listed tables."+(running?"":" The files do not establish current device state.");

  function icon(parent){
    const ns="http://www.w3.org/2000/svg", svg=document.createElementNS(ns,"svg");
    svg.setAttribute("viewBox","0 0 28 24");svg.setAttribute("class","device");svg.setAttribute("aria-hidden","true");
    const lines=document.createElementNS(ns,"path");
    lines.setAttribute("stroke","currentColor");lines.setAttribute("stroke-width","1.6");lines.setAttribute("fill","none");
    lines.setAttribute("d","M3 3H25Q26 3 26 5V12Q26 14 24 14H4Q2 14 2 12V5Q2 3 3 3ZM6 8H8M10 8H12M14 8H16M20 8H22M14 14V20M5 20H23M5 18V22M23 18V22");
    svg.append(lines);parent.append(svg);
  }
  function node(parent,label,sub,cls){
    const slot=add(parent,"span",null,"node "+cls);icon(slot);
    const content=add(slot,"span");add(content,"strong",label);add(content,"small",sub);
  }
  function chain(){
    if(!plan.discovery.length)return;
    get("chain").hidden=false;
    get("policy").textContent=results?"The earlier source is on the left. Only new observations can start a conditional device.":"Earlier evidence helps select the request. Each conditional device must qualify again.";
    get("evidenceCount").textContent=count(plan.discovery.length,"conditional device");
    for(const {target,previous:prior} of plan.discovery){
      const fresh=actual.get(target), proof=fresh?.evidence[0];
      const item=add(get("paths"),"button",null,"path");
      item.type="button";
      node(item,prior.device,"Earlier row "+num(prior.row)+" · "+prior.dataset,"source");
      const connector=add(item,"span",null,"branch"+(results&&!proof?" unseen":""));
      add(connector,"span",prior.via);add(connector,"i");
      node(item,target,(fresh?.round?"Current round "+num(fresh.round):"Conditional target"),"target");
      const result=add(item,"span",null,"result");
      chip(result,proof?"New observation":results?"Not observed":"Check required",proof?"ok":results?"wait":"blue");
      add(result,"small",proof?proof.device+" · "+proof.dataset+" · row "+num(proof.row):
          results?"Device was not started":"Request "+prior.dataset+" again");
      item.onclick=()=>reveal(sample.get(target));
    }
  }
  const table=get("rows"), inspector=get("detail"), search=get("query"),filter=get("filter");
  let shown=[],page=0,highlighted=null;
  const size=75;
  const pageStart=()=>page*size;
  function label(entry){
    if(entry.outcome)return outcome[entry.outcome];
    return entry.role==="held"?"No job":selected.get(entry.name).seed?"Seed":"Conditional";
  }
  function pair(list,k,v){
    if(v==null)return;
    const row=add(list,"div",null,"pair");add(row,"dt",k);add(row,"dd",v);
  }
  function digest(parent,title,value){
    if(!value)return;
    const area=add(parent,"div");add(area,"h3",title);add(area,"code",value);
  }
  function focusOn(id){
    const slot=get(id);slot.focus({preventScroll:true});slot.scrollIntoView({block:"start"});
  }
  function show(entry,jump){
    inspector.replaceChildren();highlighted=entry?.index;
    for(const row of table.querySelectorAll("button"))row.setAttribute("aria-current",String(Number(row.dataset.i)===highlighted));
    if(!entry){
      add(inspector,"h2","No matching tables");
      add(inspector,"p",list.length?"Change the filter or reset to see all tables.":"The previous snapshot recorded no missing tables.");
      return;
    }
    add(inspector,"button","↑ Back to tables").id="back";
    get("back").onclick=()=>{
      const chosen=table.querySelector('[aria-current="true"]');
      chosen?.focus({preventScroll:true});chosen?.scrollIntoView({block:"center"});
    };
    const line=add(inspector,"div",null,"status");add(line,"span",role[entry.role],"kicker");
    chip(line,label(entry),issue(entry)?"wait":results?"ok":"blue");
    add(inspector,"h2",entry.name);
    add(inspector,"p",entry.profile+" · "+entry.dataset);
    const target=selected.get(entry.name);
    if(entry.role!=="held"&&entry.prior_command){
      add(inspector,"h3","Reviewed command");
      add(inspector,"code",entry.prior_command,"command");
    }
    add(inspector,"h3",entry.role==="held"?"Why it was held":"Why it was selected");
    for(const reason of entry.reasons)add(inspector,"p",reasons[reason]||text(reason));
    if(entry.role!=="held"&&target){
      const access=add(inspector,"dl");
      pair(access,running?"Target":"Inventory IP",target.host);
      pair(access,running?"Transport":"Inventory transport",target.transport+" · "+target.port);
      if(!running)pair(access,"Input",plan.prior_source==="toolkit"?"Toolkit files":"Response files");
      pair(access,"Job position",entry.position);
      const groups=plan.controls?.limits, group=plan.controls?.devices[entry.position-1];
      if(group?.site)pair(access,"Site",group.site);
      if(groups?.per_account)pair(access,"Per account",num(groups.per_account)+" at once");
      if(group?.site){
        const limit=groups.sites.find(site=>site.name===group.site);
        if(limit)pair(access,"At this site",num(limit.limit)+" at once");
      }
      if(running&&target.account)pair(access,"Account group",target.account);
      const vrf=target.requires_observed_vrf?.[entry.dataset], vlan=target.requires_active_vlan?.[entry.dataset];
      if(vrf)pair(access,"Required VRF",vrf);
      if(vlan)pair(access,"Active VLAN",vlan);
      const ceilings=target.route_limits?.[entry.dataset];
      if(ceilings)for(const [key,limit] of Object.entries(ceilings))pair(access,key.toUpperCase()+" ceiling",num(limit));
      if(target.require_vlan_layout&&(entry.dataset==="vlans"||target.platform==="cisco_nxos"&&entry.dataset==="switchports"))add(inspector,"p","The original VLAN display checks still apply.");
      if(target.session_setup){
        add(inspector,"h3","Session setup");add(inspector,"code",String(target.session_setup),"command");
      }
    }
    const history=previous.get(entry.name);
    if(entry.role!=="held"&&history){
      add(inspector,"h3","Previous discovery");
      add(inspector,"p",history.device+" · "+history.dataset+" · row "+num(history.row));
      const idx=positions.get(history.device+"/"+history.dataset);
      if(idx!==undefined)add(inspector,"button","Inspect prerequisite →","jump").onclick=()=>reveal(idx);
      digest(inspector,"Earlier observation SHA-256",history.sha256);
    }
    if(results&&entry.role!=="held"){
      if(entry.profile_changed)add(inspector,"p","The new response indicates another platform. The earlier table remains unresolved.","warn");
      const active=actual.get(entry.name),proof=active?.evidence[0];
      if(proof){
        add(inspector,"h3","Current discovery");
        add(inspector,"p",proof.device+" · "+proof.dataset+" · row "+num(proof.row));
        digest(inspector,"Current observation SHA-256",proof.sha256);
      }
    }
    add(inspector,"h3","Evidence");
    const fields=add(inspector,"dl");
    pair(fields,"Previous position",entry.original_position);
    pair(fields,"Previous result",states[entry.prior_status]);
    if(entry.prior_error)pair(fields,"Previously",text(entry.prior_error));
    if(results&&entry.role!=="held"){
      pair(fields,"Current platform",entry.current_profile);
      pair(fields,"Current result",states[entry.current_status]);
      if(entry.current_error)pair(fields,"Reason",text(entry.current_error));
      if(entry.delivery)pair(fields,"Delivery",text(entry.delivery));
      if(entry.rows!=null)pair(fields,"Parsed rows",num(entry.rows));
    }
    digest(inspector,"Previous response SHA-256",entry.prior_sha256);
    digest(inspector,"Current response SHA-256",entry.current_sha256);
    if(jump){
      if(matchMedia("(max-width:940px)").matches)focusOn("detail");
      else {table.querySelector('[aria-current="true"]')?.focus({preventScroll:true});inspector.scrollIntoView({block:"nearest"});}
    }
  }
  function draw(chosen=null){
    table.replaceChildren();table.scrollTop=0;
    const active=shown.slice(pageStart(),pageStart()+size);
    get("range").textContent=num(shown.length)+" of "+num(list.length);
    get("page").textContent="Page "+num(page+1)+" of "+num(Math.max(1,Math.ceil(shown.length/size)));
    get("prev").disabled=page===0;
    get("next").disabled=pageStart()+size>=shown.length;
    get("page").parentElement.hidden=shown.length<=size;
    for(const item of active){
      const row=add(table,"button",null,"grid");row.dataset.i=item.index;row.type="button";
      const name=add(row,"span");add(name,"b",item.name);add(name,"small",item.dataset,"dataset");
      const tag=add(row,"span");chip(tag,role[item.role],item.role==="support"?"blue":item.role==="held"?"wait":"");
      const old=add(row,"span");add(old,"small","Previous","mobile");
      add(old,"span",states[item.prior_status]);
      if(item.prior_error)add(old,"small",text(item.prior_error));
      const current=add(row,"span");
      add(current,"small",results?"Follow-up":"Selection","mobile");
      chip(current,label(item),issue(item)?"wait":results?"ok":"blue");
      if(item.profile_changed)add(current,"small","Profile changed");
      else if(item.current_error)add(current,"small",text(item.current_error));
      else if(item.rows!=null)add(current,"small",count(item.rows,"parsed row"));
      row.onclick=()=>show(item,true);
    }
    if(!active.length)add(table,"p",list.length?"No matching tables.":"No gaps were selected.","empty");
    show(chosen??active.find(issue)??active.find(item=>item.role==="gap")??active[0],Boolean(chosen));
  }
  function reveal(index){
    search.value="";filter.value="";shown=list;
    page=Math.floor(index/size);
    draw(list[index]);
  }
  function apply(){
    const term=search.value.trim().toLowerCase(), pick=filter.value;
    shown=list.filter(entry=>(!pick||(pick==="review"?issue(entry):entry.role===pick))&&
      [entry.name,entry.dataset,entry.profile,entry.prior_command,entry.prior_error,entry.current_error,
       role[entry.role],...entry.reasons,label(entry)].some(value=>value&&
         (value.toLowerCase().includes(term)||text(value).toLowerCase().includes(term))));
    page=0;draw();
  }
  if(results)add(filter,"option","Needs review").value="review";
  filter.onchange=search.oninput=apply;
  get("reset").onclick=()=>{filter.value="";search.value="";apply()};
  get("next").onclick=()=>{page++;draw()};
  get("prev").onclick=()=>{page--;draw()};
  get("showProof").onclick=()=>{
    get("proof").open=true;
    get("proof").querySelector("summary").focus({preventScroll:true});
    get("proof").scrollIntoView({block:"start"});
  };
  const job=plan.job;
  get("limits").textContent=job?
     "Assignment "+job.site+" · "+job.method+" · "+count(job.workers,"worker")+". "+
       (s.session_setup?count(s.session_setup,"session setup request")+(running?" possible. ":" configured for live use only. "):"")+
       (job.limits?"Original group limits apply to the selected devices. ":"")+
       (results?"Only the returned job contributes current evidence.":"Review followup.site.json separately before use."):
     "No job file was issued.";
  const hashes=get("hashes");
  digest(hashes,"Original snapshot SHA-256",plan.prior_sha256);
  digest(hashes,"Current snapshot SHA-256",results?.current_sha256);
  digest(hashes,"Selection SHA-256",selection_sha256);
  digest(hashes,"Job SHA-256",job?.sha256);
  chain();apply();
})();
