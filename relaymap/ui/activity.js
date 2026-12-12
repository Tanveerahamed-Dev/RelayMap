"use strict";
(() => {
  const el=id=>document.getElementById(id);
  const model=JSON.parse(el("data").textContent);
  const {recent,rows,totals,stages,providers}=model;
  const review=new Set(model.review), pending=new Set(model.pending);
  const good=new Set(["parsed","complete","receipt","setup_complete"]);
  const position=r=>!r.position?"Run "+r.run:r.provider==="devices"?"Device "+r.position:providers[r.provider];
  const label=s=>stages[s] || ({collecting:"In progress",idle:"Waiting"})[s] || s;
  const num=n=>n.toLocaleString("en-US");
  function time(n) {
    const sec=Math.floor(n/1000);
    const pad=(v,width=2)=>String(v).padStart(width,"0");
    return pad(Math.floor(sec/60))+":"+pad(sec%60)+"."+pad(n%1000,3);
  }
  function add(parent,tag,text,cls) {
    const element=document.createElement(tag);
    if(text!==null)element.textContent=text;
    if(cls)element.className=cls;
    parent.append(element);
    return element;
  }
  function button(parent,text,handler,cls) {
    const b=add(parent,"button",text,cls);
    b.type="button";
    b.addEventListener("click",handler);
    return b;
  }
  function tone(row) {
    if(review.has(row.stage) || row.delivery==="uncertain")return "issue";
    if(pending.has(row.stage))return "wait";
    if(good.has(row.stage))return "ok";
    return "";
  }
  function stat(name,value,cls) {
    const d=add(el("totals"),"div",null);
    add(d,"span",name);
    add(d,"b",value,cls);
  }
  el("version").textContent="RelayMap "+model.version+" · Local stage log";
  el("summary").textContent="Latest run "+model.run+" · "+providers[model.provider]+" · Totals at export";
  el("phase").textContent=model.degraded?"Display interrupted":label(model.phase);
  el("runClock").textContent=time(model.elapsed_ms);
  el("aboutButton").onclick=()=>el("about").showModal();
  el("close").onclick=()=>el("about").close();
  if(model.degraded || model.discarded || model.phase!=="sealed") {
    el("warning").hidden=false;
    el("warning").textContent=[
      model.degraded?"Activity updates stopped. Totals may be incomplete.":"",
      model.discarded?num(model.discarded)+" earlier updates omitted. Only the latest run has a complete positions view.":"",
      model.phase!=="sealed"?"The latest run had no observed seal at export. Delivery may remain uncertain.":""
    ].filter(Boolean).join(" ");
  }
  if(model.provider==="devices"){
    stat("Final records",num(totals.finished)+" / "+num(totals.total));
    stat("Previous",num(totals.previous));
    stat("Parsed",num(totals.accepted),"ok");
    stat("Failed steps",num(totals.failed),totals.failed?"issue":"");
    stat("Skipped steps",num(totals.skipped),totals.skipped?"issue":"");
  } else {
    stat("Receipts",num(totals.processed));
    stat("Stored replies",num(totals.stored));
    stat("Clean receipts",num(totals.accepted),"ok");
    stat("Receipt issues",num(totals.failed),totals.failed?"issue":"");
    stat("Pending",num(totals.pending),"wait");
  }
  stat("Uncertain",num(totals.uncertain),totals.uncertain?"issue":"");

  const options=el("run"), slider=el("cursor"), chart=el("plot");
  const runs=[...new Set(recent.map(r=>r.run))];
  add(options,"option","All runs").value="";
  for(const number of runs)add(options,"option","Run "+number).value=String(number);
  slider.max=recent.length-1;
  let selected=null,mode="history",page=0,visible=[],timelineIndex=0;
  const PAGE=60;
  const firstIssue=recent.findIndex(e=>tone(e)==="issue" && e.run===model.run);
  const defaultIndex=firstIssue<0?recent.length-1:firstIssue;
  function plot() {
    const width=chart.clientWidth, height=chart.clientHeight;
    const scale=Math.max(1,Math.min(devicePixelRatio||1,3));
    chart.width=Math.round(width*scale);
    chart.height=Math.round(height*scale);
    const ctx=chart.getContext("2d");
    ctx.scale(scale,scale);
    const len=recent.length, unit=width/len, gap=unit>5?2:0;
    const colors={"":"#bfced5",ok:"#218470",wait:"#4581b0",issue:"#c67328"};
    const levels={"":12,ok:19,wait:23,issue:27};
    for(const style of ["","ok","wait","issue"]) {
      ctx.fillStyle=colors[style];
      recent.forEach((r,i)=>{
        if(tone(r)!==style)return;
        const h=levels[style];
        ctx.fillRect(i*unit+gap/2,height-h-4,Math.max(1,unit-gap),h);
      });
    }
    if(timelineIndex>=0){
      const x=(timelineIndex+.5)*unit;
      ctx.fillStyle="#102e43";
      ctx.fillRect(Math.max(0,x-1),0,2,height);
      ctx.beginPath();ctx.arc(x,4,4,0,Math.PI*2);ctx.fill();
    }
  }
  function sync() {
    timelineIndex=selected?recent.findIndex(row=>row.sequence===selected.sequence && row.run===selected.run):-1;
    slider.value=String(Math.max(0,timelineIndex));
    el("eventCount").textContent=timelineIndex>=0?
      num(timelineIndex+1)+" of "+num(recent.length)+" saved updates":num(recent.length)+" saved updates";
    el("prevEvent").disabled=timelineIndex<=0;
    el("nextEvent").disabled=timelineIndex>=recent.length-1;
    el("issue").disabled=!recent.some(r=>tone(r)==="issue");
    plot();
  }
  function chooseMode(value) {
    mode=value;
    el("positions").setAttribute("aria-pressed",String(value==="positions"));
    el("history").setAttribute("aria-pressed",String(value==="history"));
    options.disabled=value==="positions";
    el("query").value="";
    el("category").value="";
    options.value=value==="positions"?String(model.run):"";
    visible=value==="positions"?rows:recent;
  }
  function go(index) {
    if(!Number.isInteger(index) || index<0 || index>=recent.length)return;
    chooseMode("history");
    selected=recent[index];
    page=Math.floor(index/PAGE);
    draw(true);
  }
  el("prevEvent").onclick=()=>go(timelineIndex-1);
  el("nextEvent").onclick=()=>go(timelineIndex+1);
  slider.oninput=()=>go(Number(slider.value));
  chart.onclick=e=>go(Math.min(recent.length-1,Math.floor(e.offsetX*recent.length/chart.clientWidth)));
  window.addEventListener("resize",plot);
  el("issue").onclick=()=>{
    for(let j=1;j<=recent.length;j++) {
      const k=(timelineIndex+j)%recent.length;
      if(tone(recent[k])==="issue"){go(k);break}
    }
  };
  el("history").onclick=()=>go(timelineIndex<0?defaultIndex:timelineIndex);
  el("positions").onclick=()=>{
    const old=selected;
    chooseMode("positions");
    const pos=rows.findIndex(r=>old && r.position===old.position && old.run===r.run);
    selected=rows[Math.max(pos,0)];
    page=Math.floor(Math.max(pos,0)/PAGE);
    draw(true);
  };
  function filter() {
    const q=el("query").value.trim().toLowerCase(),only=el("category").value;
    const chosen=options.value;
    visible=(mode==="positions"?rows:recent).filter(row=>{
      if(chosen && String(row.run)!==chosen)return false;
      if(only && tone(row)!==({review:"issue",pending:"wait",processed:"ok"})[only])return false;
      if(!q)return true;
      if(/^[0-9]+$/.test(q))return row.position===Number(q);
      return [position(row),row.platform,row.operation,row.transport,row.stage,label(row.stage),row.delivery]
        .filter(Boolean).join(" ").toLowerCase().includes(q);
    });
    page=0;
    selected=visible[0] || null;
    draw(false);
  }
  el("category").onchange=options.onchange=el("query").oninput=filter;
  el("reset").onclick=()=>go(defaultIndex);
  el("prevPage").onclick=()=>{page--;selected=visible[page*PAGE];draw(false)};
  el("nextPage").onclick=()=>{page++;selected=visible[page*PAGE];draw(false)};

  function hint(row) {
    if(row.delivery==="uncertain")return "Delivery is uncertain. Check the original checkpoint before deciding how to recover.";
    if(pending.has(row.stage))return "The collector reached the request stage. Delivery and response are still unconfirmed at this point.";
    const tips={
      begin:"The reviewed plan has entered collection. No response is established by this update.",
      queued:"This position became eligible for scheduling. It may still be waiting for a worker or a session slot.",
      unreached:"No eligible evidence activated this position. A skipped record follows.",
      starting:"The collector started local work for this position. A network connection has not been established by this stage.",
      opening:"The SSH session is opening. Authentication is not confirmed here.",
      processing:"Response material is available to the collector. Validation and parsing are still pending.",
      reading:"The collector is reading local input. No live request is involved.",
      parsed:"The parser accepted the response. The device journal and final snapshot are separate steps.",
      rejected:"The received text indicated a rejected command. Review the matching device result.",
      parse_failed:"The reply could not be accepted as the requested table. The original result identifies the reason.",
      step_failed:"A step failed. Check the original record for transport, input and response details.",
      withheld:"A prerequisite did not qualify. This step was withheld before any request or file read.",
      skipped:"The selection did not produce a usable response. Consult the device journal for the reason.",
      closing:"The collector is preparing the device record. A complete journal is not established yet.",
      complete:"All selections on this position completed and the device journal was committed.",
      partial:"At least one selection or receipt needs review. Check the original report for the full decision.",
      failed:"No selected table on this position was accepted. Inspect the original device and session results.",
      unobserved:"No allowed discovery evidence activated the device. It had no session.",
      retained:"This refresh reused earlier evidence. The collector did not open a new session for this device.",
      continued:"A prior committed transaction was copied from recovery. The collector did not repeat it.",
      receipt:"The controller receipt was saved. Later page or ownership checks may affect the snapshot.",
      receipt_issue:"A committed receipt or its follow-up check requires review. A stored response is not guaranteed.",
      sealed:"The collector wrote its snapshot seal. Check the original snapshot for failures and verify it using a trusted digest.",
      stopped:"The run stopped before sealing. Check the original folder before offline recovery.",
      interrupted:"The position had no observed final completion. Inspect the original folder for committed work.",
      aborted:"Collection ended without an observed seal. Inspect the original folder and application error.",
      not_started:"The monitor observed no new session here before the run ended.",
      session_issue:"The session did not reach a usable result. Check its connection record for the reason.",
      setup_failed:"The optional session setup failed. No dataset was read on this session."
    };
    return tips[row.stage] || "Inspect the original snapshot to confirm this position’s coverage.";
  }
  function inspect(row,focus) {
    selected=row;
    sync();
    const article=el("detail");
    article.replaceChildren();
    for(const b of el("rows").querySelectorAll("button")) {
      b.setAttribute("aria-current",String(Boolean(row) && b.dataset.key===String(row.run+"-"+row.position+"-"+row.sequence)));
    }
    if(!row){
      add(article,"h2","No matching records");
      add(article,"p","Reset the filters or select a point in the event chart.");
      return;
    }
    button(article,"↑ Back to list",()=>{
      const item=el("rows").querySelector("[aria-current=true]");
      if(item){item.focus({preventScroll:true});item.scrollIntoView({block:"center"})}
    },"back");
    const top=add(article,"div",null,"statusline");
    add(top,"span","Run "+row.run+" · Event "+num(row.sequence));
    add(top,"strong",label(row.stage),tone(row));
    add(article,"h2",position(row));
    add(article,"h3",row.operation || row.platform || providers[row.provider]);
    add(article,"p",hint(row));
    const grid=add(article,"dl",null);
    function pair(key,val) {
      const tr=add(grid,"div",null,"kv");
      add(tr,"dt",key);add(tr,"dd",val);
    }
    pair("Run time",time(row.elapsed_ms));
    if(row.transport)pair("Source",row.transport);
    if(row.depth!==null)pair("Round",row.depth+1);
    if(row.slot)pair(row.provider==="devices"?"Selection":"Request",row.slot);
    if(row.delivery || pending.has(row.stage))pair("Delivery",row.delivery?row.delivery.replaceAll("_"," "):"Unconfirmed");
    if(row.position && !["retained","continued"].includes(row.stage)) {
      pair("Processed",row.planned===null?num(row.processed):num(row.processed)+" of "+num(row.planned));
      pair("Stored · accepted",num(row.stored)+" · "+num(row.accepted));
      pair("Failed · skipped",num(row.failed)+" · "+num(row.skipped));
    }
    if(row.position) {
      const actions=add(article,"div",null,"pin");
      button(actions,"Show this position’s history",()=>{
        chooseMode("history");options.value=String(row.run);el("query").value=String(row.position);
        filter();
        if(matchMedia("(max-width:870px)").matches)el("tools").scrollIntoView();
      });
    }
    if(focus && matchMedia("(max-width:870px)").matches) {
      article.focus({preventScroll:true});
      article.scrollIntoView({block:"start"});
    }
  }
  function draw(follow) {
    const start=page*PAGE, entries=visible.slice(start,start+PAGE);
    const panel=el("rows");
    panel.replaceChildren();panel.scrollTop=0;
    el("found").textContent=visible.length?(start+1)+"–"+(start+entries.length)+" of "+num(visible.length):"No matches";
    el("prevPage").disabled=page===0;
    el("nextPage").disabled=start+PAGE>=visible.length;
    if(!entries.length)add(panel,"p","No stages match these filters.","empty");
    for(const row of entries) {
      const b=button(panel,null,()=>inspect(row,true),"grid record");
      b.dataset.key=row.run+"-"+row.position+"-"+row.sequence;
      const values=[row.run+" · "+time(row.elapsed_ms),position(row),row.operation || row.platform || "—",label(row.stage)];
      values.forEach((val,i)=>{
        const n=add(b,"span",val,i===3?"dot "+tone(row):"");
        n.title=val;
      });
    }
    inspect(selected,false);
    if(follow){
      const target=panel.querySelector("[aria-current=true]");
      if(target)panel.scrollTop=target.getBoundingClientRect().top-panel.getBoundingClientRect().top-panel.clientHeight*.35;
    }
  }
  go(defaultIndex);
})();
