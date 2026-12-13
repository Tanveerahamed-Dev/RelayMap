"use strict";
(() => {
const el=id=>document.getElementById(id);
const data=JSON.parse(el("data").textContent);
const sum=data.summary;
const jobs=data.jobs;
const num=n=>n===undefined||n===null?"—":n.toLocaleString("en-US");
const names={complete:"Complete",review:"Review",partial:"Partial",unreadable:"Inaccessible",unsealed:"Unsealed",
 missing:"Missing",scope_mismatch:"Wrong scope",verification_failed:"Invalid evidence",duplicate_snapshot:"Duplicate",
 unbound_snapshot:"Unbound",not_started:"Not started"};
const reasons={
 complete:"The source was replayed with no recorded collection gaps.",
 review:"The source completed with observations that need review.",
 partial:"Some results are unavailable or require review. Open the original report to check coverage.",
 missing:"No return folder was found for this source. No devices were counted.",
 unsealed:"A folder is present without a final seal. Inspect the original files before considering recovery.",
 unreadable:"The return folder could not be checked. No data from it was included.",
 not_started:"No source job started for this position.",
 verification_failed:"The source did not pass offline replay. No device rows are included.",
 scope_mismatch:"The source did not match its reviewed job. Its device rows were withheld.",
 duplicate_snapshot:"This snapshot was already included at another position.",
 unbound_snapshot:"The source did not match the receipt returned by its own worker."
};
function add(parent,tag,text,cls) {
 const child=document.createElement(tag);
 if(text!==null)child.textContent=text;
 if(cls)child.className=cls;
 parent.append(child);return child;
}
function meter(label,value,note) {
 const d=add(el("metrics"),"div",null,"metric");
 add(d,"span",label);add(d,"b",value);add(d,"small",note);
}
const clean=job=>job.state==="complete" && job.dispatch==="returned";
const color=job=>clean(job)?"good":job.report?"check":"bad";
const label=job=>data.labels[job.type] || job.type;
const status=job=>names[job.state] || "Unknown";
const times=new Map();
let max=0;
for(const event of data.dispatch?.events || []) {
 if(event.stage==="started")times.set(event.position,[event.elapsed_ms]);
 else if(times.has(event.position))times.get(event.position).push(event.elapsed_ms);
 max=Math.max(max,event.elapsed_ms);
}
const overlap=data.inventory?.summary.overlaps;
el("sub").textContent="RelayMap  /  "+(data.recovered?"Recovered sources":sum.live_jobs?"Reviewed network collection":"Local inputs");
el("note").textContent=num(sum.jobs)+" sources · "+num(sum.live_jobs)+" live · "+
 (data.recovered?"Dispatch order unavailable":"Peak "+sum.peak_sources+" of "+data.parallel+" parallel sources");
el("inventory").hidden=!data.inventory;
el("proof").textContent=data.plan_sha256;
el("version").textContent="RelayMap "+data.collector+" · Reviewed ceiling "+data.maximum_slots+" slots.";
el("timing").textContent=data.recovered?"Only sealed snapshots were replayed. No dispatch times have been reconstructed.":
 "Bars use one time scale from dispatch through the final worker return. Combined inventory processing is separate.";
if(sum.review){
 const msg=[];
 if(data.recovered)msg.push("Recovered view of the available sealed returns.");
 if(data.dispatch?.stopped)msg.push("Stop requested. Review the source results.");
 if(sum.reports!==sum.jobs)msg.push(num(sum.jobs-sum.reports)+" jobs excluded from inventory.");
 const partial=jobs.filter(j=>j.report&&j.state==="partial").length;
 if(partial)msg.push("Partial sources · "+num(partial)+".");
 if(sum.findings)msg.push("Review rows · "+num(sum.findings)+".");
 if(overlap)msg.push("Overlapping identifiers · "+num(overlap)+".");
 el("caution").hidden=false;el("caution").textContent=msg.join(" ") || "Review the individual source results.";
}
meter("Replayed reports",num(sum.reports)+" / "+num(sum.jobs),"Verified source snapshots");
meter("Device records",num(sum.devices),"A device can appear in several sources");
meter("Accepted tables",num(sum.parsed)+" / "+num(sum.table_records),"Across replayed sources");
meter("Controller receipts",num(sum.receipts),num(sum.stored_replies)+" stored replies or exports");
function interval(parent,job) {
 const track=times.get(job.position);
 if(!track || track.length!==2){add(parent,"small","Unrecorded");return}
 const [a,b]=track;
 const ns="http://www.w3.org/2000/svg";
 const svg=document.createElementNS(ns,"svg");
 svg.setAttribute("viewBox","0 0 200 10");svg.setAttribute("preserveAspectRatio","none");svg.setAttribute("aria-hidden","true");
 const rect=(x,d,width)=>{
   const r=document.createElementNS(ns,"rect");r.setAttribute("x",String(x));r.setAttribute("width",String(width));
   r.setAttribute("height","10");r.setAttribute("rx","4");r.setAttribute("fill",d);svg.append(r);
 };
 rect(0,"#e2eaed",200);
 rect(Math.min(198,200*a/(max||1)),{good:"#167c70",check:"#cd8634",bad:"#b44640"}[color(job)],Math.max(2,200*(b-a)/(max||1)));
 parent.append(svg);
 add(parent,"small",num(a)+"–"+num(b)+" ms");
}
function describe(job,focus) {
 const area=el("inspect");
 area.replaceChildren();
 if(!job){
  add(area,"h2","No matching jobs");add(area,"p","Change the filter or reset to show every job.");return;
 }
 for(const b of el("jobs").children)b.setAttribute("aria-current",String(b.dataset.pos===String(job.position)));
 add(area,"button","↑ Back to jobs","back").onclick=()=>{
  el("jobs").querySelector("[aria-current=true]")?.focus({preventScroll:true});el("jobs").scrollIntoView({block:"center"});
 };
 const top=add(area,"div",null,"statusline");
 add(top,"span","Source "+job.position,"kicker");
 add(top,"span",status(job),"tag "+color(job));
 add(area,"h2",job.name);
 add(area,"p",label(job)+" · "+(job.live?"Live selection":"Local files"));
 const facts=add(area,"dl",null);
 function kv(k,v){
  const row=add(facts,"div",null,"kv");add(row,"dt",k);add(row,"dd",v);
 }
 kv("Dispatch",job.dispatch.replaceAll("_"," "));
 if(job.report){
   kv("Device records",num(job.devices));kv("Accepted tables",num(job.parsed)+" / "+num(job.table_records));
   if(job.receipts){
    kv("Controller receipts",num(job.receipts));kv("Stored responses",num(job.stored_replies));
   }else if(job.attempts!==null){
    kv("Direct attempts",num(job.attempts));kv("Authenticated",num(job.authenticated));
   }
   kv("Review rows",num(job.findings));
   if(job.findings){
     const keys={evidence:"Evidence review",dashboard:"Dashboard",manager:"SD-WAN Manager",access:"Cisco access"};
     for(const [key,count] of Object.entries(job.finding_groups)){
       if(count)kv(keys[key],num(count));
     }
   }
   kv("Started (UTC)",new Date(job.started).toISOString().slice(11,23));
   kv("Finished (UTC)",new Date(job.finished).toISOString().slice(11,23));
 }
 add(area,"p",reasons[job.state]||"Review the source.");
 if(job.report){
   const open=add(area,"a","Open source report →","primary");
   open.href="inventory/reports/"+job.report+".html";
   add(area,"h3","Snapshot SHA-256");
   add(area,"code",job.snapshot_sha256);
 }
 if(focus && matchMedia("(max-width:900px)").matches) {
  area.focus({preventScroll:true});area.scrollIntoView({block:"start"});
 }
}
function draw() {
 const term=el("query").value.trim().toLowerCase(),pick=el("filter").value;
 const test={review:j=>!clean(j),clear:clean,eligible:j=>!!j.report,gap:j=>!j.report}[pick];
 const chosen=jobs.filter(j=>(!test||test(j))&&[j.name,label(j),j.type,j.mode,j.state].some(s=>s.toLowerCase().includes(term)));
 const list=el("jobs");
 list.replaceChildren();list.scrollTop=0;
 el("range").textContent=num(chosen.length)+" of "+num(jobs.length);
 for(const j of chosen){
   const button=add(list,"button",null,"grid");
   button.dataset.pos=String(j.position);button.onclick=()=>describe(j,true);
   const title=add(button,"span",null);
   add(title,"b",j.name);add(title,"small",label(j));
   interval(add(button,"span",null),j);
   const facts=add(button,"span",null);
   add(facts,"span",j.report?num(j.parsed)+" / "+num(j.table_records):"—");
   add(facts,"small",j.report?num(j.devices)+" records":"Excluded");
   add(button,"span",status(j),"tag "+color(j));
 }
 if(!chosen.length)add(list,"p","No sources match this filter.","empty");
 describe(chosen.find(j=>!j.report) || chosen.find(j=>!clean(j)) || chosen[0],false);
}
el("query").oninput=el("filter").onchange=draw;
el("clear").onclick=()=>{el("query").value="";el("filter").value="";draw()};
draw();
})();
