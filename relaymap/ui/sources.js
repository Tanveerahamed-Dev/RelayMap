"use strict";
(() => {
  const el = id => document.getElementById(id);
  const {overview: meta, catalog: db, plan} = JSON.parse(el("evidence").textContent);
  const ntc = "https://github.com/networktocode/ntc-templates/blob/" + db.ntc + "/";
  const library = ntc + "ntc_templates/templates/";
  const titles = {plan:"My plan", fixed:"CLI", native:"Native CLI", controller:"Controllers", selection:"Scoped requests", transport:"Session & HTTPS"};
  const labels = {
    cisco_ios:"Cisco IOS / IOS XE", cisco_nxos:"Cisco NX-OS", cisco_xr:"Cisco IOS XR",
    cisco_s300:"Cisco S300", cisco_asa:"Cisco ASA", cisco_viptela:"Cisco vEdge",
    cisco_wlc_ssh:"Cisco AireOS", arista_eos:"Arista EOS", juniper_junos:"Juniper Junos",
    aruba_aoscx:"Aruba AOS-CX", aruba_os:"ArubaOS", hp_comware:"HPE Comware", hp_procurve:"HP ProCurve",
    huawei_vrp:"Huawei VRP", mikrotik_routeros:"MikroTik RouterOS", fortinet:"Fortinet FortiGate",
    paloalto_panos:"Palo Alto PAN-OS", checkpoint_gaia:"Check Point Gaia", extreme_exos:"Extreme EXOS",
    alcatel_sros:"Nokia SR OS", alcatel_aos:"Alcatel AOS", brocade_fastiron:"Brocade FastIron",
    meraki_dashboard:"Meraki Dashboard", cisco_sdwan_manager:"Cisco SD-WAN Manager",
    cisco_catalyst_center:"Cisco Catalyst Center", cisco_apic:"Cisco APIC", auto:"Automatic profile"
  };
  const display = p => labels[p] || p;
  function add(parent, tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== null && text !== undefined) n.textContent = text;
    if (cls) n.className = cls;
    parent.append(n);
    return n;
  }
  function action(parent, text, run, cls) {
    const b = add(parent,"button",text,cls);
    b.type = "button";
    b.addEventListener("click",run);
    return b;
  }
  function link(parent, label, url, cls) {
    const a = add(parent,"a",label,cls);
    a.href=url;
    a.target="_blank";
    a.rel="noopener noreferrer";
    a.referrerPolicy="no-referrer";
    return a;
  }
  function block(parent, title) {
    const area=add(parent,"section",null,"block");
    add(area,"h3",title);
    return area;
  }
  const named = (section,r) => [section,r.profile,section==="selection"?r.dataset.replace(/\..*$/,".selector"):r.dataset].join("/");
  const source = new Map();
  const all = {};
  const planRows=[], scopedValues = new Set();
  const names=(f)=>Array.isArray(f)?f.join(" › "):f;
  const request=(section,r)=>r.command || r.example || (r.method?r.method+" "+r.path:"Export only");
  const exact=r=>Boolean(r.matrix && r.matrix.length);
  const refusals=r=>(r.fixtures || []).filter(f=>f.outcome==="refused");
  const terms=r=>[r.profile,display(r.profile),r.dataset,r.command,r.example,r.operation,r.sdk,r.scope,r.method,r.path,r.media,
    ...(r.fields||[]).map(names),...(r.query||[]), ...r.references.map(s=>s.label),
    ...(r.templates||[]).map(s=>s.name), ...(r.fixtures||[]).map(s=>s.input+" "+(s.reason||""))].join(" ").toLowerCase();
  for (const section of ["fixed","native","controller","selection","transport"]) {
    all[section]=db[section].map(r=>{
      const id=named(section,r);
      const row={id,section,r,profile:r.profile,key:r.dataset,request:request(section,r),search:terms(r),
        planSearch:section==="selection"?terms({...r,example:"",dataset:""}):terms(r)};
      source.set(id,row);
      return row;
    });
  }
  if (plan) {
    plan.groups.forEach((group,gi)=>{
      const make=(step,num,adapter=false)=>{
        const base=source.get(step.sources[0]);
        const profile=step.branch || group.platform;
        const saved=["manager_export","apic_export"].includes(group.adapter_kind);
        const projection=saved?{...base.r,method:null,path:null,query:[],fields:group.adapter_kind==="apic_export"?base.r.fields:base.r.fields.map(parts=>[parts.at(-1)])}:base.r;
        const row={id:"plan/"+gi+"/"+num,section:base.section,r:projection,profile,key:step.dataset,request:step.request,
          step,group,gi,num,adapter,saved,search:[profile,display(profile),step.dataset,step.request,group.via,
            group.source_position?"job "+group.source_position:"",group.adapter_kind,group.source_position?(group.live?"live":"files"):"",
            group.start,...step.conditions].join(" ").toLowerCase()};
        if(row.section==="selection" && step.dataset.includes(".")) {
          row.scope=step.dataset.slice(step.dataset.indexOf(".")+1).toLowerCase();
          scopedValues.add(row.scope);
        }
        planRows.push(row);
      };
      if(group.adapter) {
        const base=source.get(group.adapter);
        make({sources:[group.adapter],dataset:base.key,request:base.request,conditions:["Envelope for each selected command"]},0,true);
      }
      group.steps.forEach((step,j)=>make(step,j+1));
    });
    all.plan=planRows;
    el("subtitle").textContent=plan.type==="batch"?
      "Review the source number, method and selections. File jobs send no requests.":
      plan.type==="controller"?
      "Review selected GET patterns. No identifiers or authentication data are shown.":
      "Review possible requests by inventory row. Branches are alternatives. No commands were sent.";
  }
  function stat(n,label) {
    const div=add(el("stats"),"div");
    add(div,"b",n);
    div.append(label);
  }
  stat(meta.profiles,"CLI profiles");
  stat(meta.fixed,"NTC choices");
  stat(meta.exact,"NTC matrix matches");
  stat(meta.get,"Controller GETs");
  el("version").textContent="RelayMap "+meta.version+"  ·  Matrix 8.2.0  ·  NTC 9.1.0";
  for (const [text,digest] of [["Source index SHA-256",meta.index_sha256],["NTC revision",db.ntc],["Plan SHA-256",meta.plan_sha256]]) {
    if(!digest) continue;
    add(el("digests"),"h3",text);
    add(el("digests"),"code",digest);
  }
  el("explain").onclick=()=>el("about").showModal();
  el("close").onclick=()=>el("about").close();
  let mode=plan?"plan":"fixed", page=0, results=[], termsNow=[],exactScope=false;
  const perPage=65;
  const rules={
    fixed:[
      ["Exact matrix row",x=>exact(x.r)],["No exact row",x=>!exact(x.r)],["Has a refusal",x=>refusals(x.r).length],
      ["Index prefix only",x=>!x.r.index_full_match],
      ["Excerpt checked",x=>x.r.fixtures.some(f=>f.excerpt)],["Joined templates",x=>x.r.templates.length>1],
      ["Default selection",x=>x.r.default],["Opt-in",x=>!x.r.default]
    ],
    native:[["IOS health",x=>x.r.profile==="cisco_ios"],["Chassis tables",x=>x.r.profile==="juniper_junos"&&x.r.dataset!=="member_versions"],["Version sections",x=>x.r.dataset==="member_versions"]],
    controller:[["HTTPS GET",x=>x.r.method==="GET"],["Export only",x=>!x.r.method]],
    selection:[["VRF",x=>x.r.kind==="vrf"],["VLAN",x=>x.r.kind==="vlan"],["Route limits",x=>x.r.kind==="summary"]],
    transport:[["HTTPS POST",x=>x.r.method==="POST"],["SSH setup",x=>x.r.command]],
    plan:[["Has a condition",x=>x.step.conditions.length>0],["Profile branch",x=>x.step.branch],
          ["Scoped selection",x=>x.section==="selection"],["Session or API",x=>x.section==="transport"]]
  };
  const tabButtons={};
  for (const k of Object.keys(titles)) {
    if (!all[k]) continue;
    const tab=action(el("tabs"),titles[k],()=>switchTo(k));
    add(tab,"span",all[k].length);
    tabButtons[k]=tab;
  }
  function option(target,name,value) {
    add(target,"option",name).value=value;
  }
  function switchTo(kind) {
    mode=kind;
    for (const [key,button] of Object.entries(tabButtons)) button.setAttribute("aria-pressed",String(key===kind));
    const platforms=el("platform"), filter=el("filter");
    platforms.replaceChildren();
    filter.replaceChildren();
    const jobs=el("job");
    jobs.replaceChildren();
    jobs.hidden=kind!=="plan" || plan?.type!=="batch";
    if(!jobs.hidden){
      const unique=new Map(plan.groups.map(g=>[g.source_position,g]));
      option(jobs,"All sources","");
      for(const [number,job] of unique)option(jobs,"Job "+number+" · "+job.adapter_kind.replaceAll("_"," ")+(job.live?" · live":" · files"),String(number));
    }
    option(platforms,"All platforms","");
    const sorted=[...new Set(all[kind].map(i=>i.profile))].sort((a,b)=>display(a).localeCompare(display(b)));
    for(const p of sorted) option(platforms,display(p),p);
    option(filter,"All records","");
    rules[kind].forEach(([title],index)=>option(filter,title,String(index)));
    el("search").value="";
    apply();
  }
  function apply() {
    const p=el("platform").value,k=el("filter").value;
    termsNow=el("search").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    exactScope=mode==="plan" && termsNow.length===1 && scopedValues.has(termsNow[0]);
    results=all[mode].filter(row=>(!p || row.profile===p)
      && (!el("job").value || String(row.group?.source_position)===el("job").value)
      && (k==="" || rules[mode][Number(k)][1](row))
      && (exactScope ? row.scope===termsNow[0] :
          termsNow.every(t=>{
            if(t==="get"||t==="post")return row.r.method===t.toUpperCase();
            return row.search.includes(t) || (row.step && (row.saved?terms(row.r).includes(t):row.step.sources.some(id=>source.get(id).planSearch.includes(t))));
          })));
    page=0;
    drawPage();
  }
  const note=x=>{
    if(x.step)return (x.adapter?"Transport":x.step.branch?"Branch":x.step.conditions.length?"Review":"Selected")+" · "+x.key;
    if(x.section==="native")return x.r.profile==="cisco_ios"?"IOS reader":"Junos reader";
    if(x.section==="fixed")return exact(x.r)?"Matrix match":"No exact row";
    if(x.section==="transport")return x.r.method?"HTTPS POST":"SSH setup";
    if(x.section==="selection")return x.r.kind==="summary"?"Limit check":x.r.kind.toUpperCase();
    return x.r.method?"GET":"Export only";
  };
  function drawPage(target) {
    const list=el("results");
    list.replaceChildren();
    list.scrollTop=0;
    const start=page*perPage;
    const visible=results.slice(start,start+perPage);
    const count=results.length;
    const description=count>perPage?(start+1)+"–"+(start+visible.length)+" of "+count:count+" of "+all[mode].length;
    el("found").textContent=description+" records"+(exactScope?" · exact scope":"");
    if(!count) {
      add(list,"p","No matching records. Try a field name or clear the filters.","empty");
      el("detail").replaceChildren();
      add(el("detail"),"h2","No matching source");
      add(el("detail"),"p","Check the active tab and spelling. A missing entry does not prove a device lacks the feature.","notice");
      return;
    }
    for (const row of visible) {
      const button=action(list,null,()=>choose(row,true),"result");
      button.dataset.record=row.id;
      const top=add(button,"div",null,"rowtitle");
      add(top,"span",display(row.profile));
      add(top,"small",row.step?(row.group.source_position?"Job "+row.group.source_position:"Group "+(row.gi+1))+(row.adapter?"":" · "+row.num):row.key);
      add(button,"strong",row.request);
      const info=add(button,"div",null,"countrow");
      add(info,"span",note(row),row.section==="fixed"&&!row.step?(exact(row.r)?"pass":"red"):"");
      if(row.step) add(info,"span",row.group.source_position?(row.group.live?"Live":"Files"):row.group.via==="ssh"?"SSH":row.group.via);
      else if(row.r.fields) add(info,"span",row.r.fields.length+" fields");
    }
    if(count>perPage) {
      const pager=add(list,"div",null,"pager");
      action(pager,"← Previous",()=>{page--;drawPage();list.querySelector("button").focus()}).disabled=page===0;
      action(pager,"Next →",()=>{page++;drawPage();list.querySelector("button").focus()}).disabled=start+visible.length>=count;
    }
    choose(target||visible[0],false);
  }
  function choose(row,focus) {
    for (const b of el("results").querySelectorAll(".result")) b.setAttribute("aria-current",String(b.dataset.record===row.id));
    render(row);
    if(focus && matchMedia("(max-width:760px)").matches) {
      el("detail").focus({preventScroll:true});
      el("detail").scrollIntoView({block:"start"});
    }
  }
  el("search").oninput=apply;
  el("job").onchange=el("platform").onchange=el("filter").onchange=apply;
  el("clear").onclick=()=>{switchTo(mode);el("search").focus()};
  function showSource(id) {
    const row=source.get(id);
    switchTo(row.section);
    page=Math.floor(results.indexOf(row)/perPage);
    drawPage(row);
    const selected=el("results").querySelector("[aria-current=true]");
    selected.scrollIntoView({block:"nearest"});
    el("detail").focus({preventScroll:true});
    if(matchMedia("(max-width:760px)").matches)el("detail").scrollIntoView();
  }

  function matrix(parent,r) {
    const panel=block(parent,"IP Fabric 8.2.0 comparison");
    const grid=add(panel,"div",null,"matrix");
    for(const [name,f] of Object.entries(db.families)) {
      if(f.profile!==r.profile)continue;
      const box=add(grid,"div");
      link(box,name,f.url,"ext");
      const hit=r.matrix.find(h=>h.family===name);
      add(box,"span",hit?"Exact CLI · "+(hit.rows.length>1?"rows ":"row ")+hit.rows.join(", "):"No exact CLI row",hit?"pass":"red");
    }
    add(panel,"p",exact(r)?"Exact spelling in the listed family table. Row numbers exclude the header. Device and release support remain unverified.":
      "No identical CLI string in the corresponding family table. Review the separate command references before collection.");
  }
  function properties(parent,row) {
    const r=row.r;
    if(!r.fields)return;
    const isPost=r.method==="POST";
    const title=row.section==="controller"?(r.method?"Selected response properties":"Published export columns"):
      isPost?"Request properties":"Parser fields";
    const part=block(parent,title+" · "+r.fields.length);
    if(row.section==="fixed") {
      add(part,"p","Select a field to open its declaration in the pinned template. RelayMap uses lowercase keys for parsed columns.");
    } else if (row.section==="native") {
      add(part,"p",r.profile==="cisco_ios"?"The reader preserves the printed cells as text. The local assessment follows the markers and legend in this reply.":"RelayMap columns for the printed Junos fields. Lists preserve position. Review the reference before using an untested release.");
    } else if (isPost || row.section==="controller") {
      add(part,"p","Each segment is an exact property name. Separators show nesting. Array positions and variable keys are omitted.");
    } else if(r.parser) {
      action(part,"Open the reused parser fields for "+r.parser.join(" / "),()=>showSource(["fixed",...r.parser].join("/")),"textlink");
    } else {
      add(part,"p","Top-level parser keys only. See Cisco’s expected output for nested counters and units.");
    }
    const displayFields=(t,values,origin)=>{
      const list=add(part,"div",null,"fields");
      values.forEach((field,i)=>{
        const value=names(field);
        const text=Array.isArray(field)?field.join(" "):field;
        const match=!exactScope && termsNow.some(w=>text.toLowerCase().includes(w));
        let node;
        if(t) {
          const decl=t.declarations[i];
          node=link(list,value,library+t.name+"#L"+decl.line);
          node.title=decl.name+" · "+t.name+" · line "+decl.line;
        } else if(origin) {
          node=link(list,value,origin.url);
          node.title=origin.label;
        } else node=add(list,"span",value);
        if(match)node.classList.add("match");
      });
    };
    if(r.templates) {
      for(const t of r.templates) {
        const labels=add(part,"div",null,"labels");
        link(labels,t.name,library+t.name,"ext");
        displayFields(t,t.fields);
      }
      if(r.extra_fields.length) {
        add(part,"p","Alternate Cisco display headings retained verbatim","labels");
        displayFields(null,r.extra_fields,r.references.at(-1));
      }
      if(r.templates.length>1) add(part,"p","Repeated join columns are counted once in the combined table.","labels");
    } else displayFields(null,r.fields);
  }
  function fixtures(parent,r) {
    const section=block(parent,"Sample checks · "+r.fixtures.length);
    const labels={exact:"Full YAML match",wrapped:"Wrapped VLAN restored",restored:"Displayed interface restored",refused:"Full input refused"};
    const counts=add(section,"div",null,"tags");
    for (const [kind,title] of Object.entries(labels)) {
      const total=r.fixtures.filter(f=>f.outcome===kind).length;
      if(total)add(counts,"span",total+" · "+title,kind==="refused"?"chip red":"chip pass");
    }
    const sorted=[...r.fixtures].sort((a,b)=>Number(b.outcome==="refused")-Number(a.outcome==="refused"));
    for (const f of sorted) {
      const box=add(section,"div",null,"line");
      const name=f.input.split("/").at(-1);
      const title=add(box,"div",null,"split");
      link(title,name,ntc+f.input,"ext");
      add(title,"span",f.reason || labels[f.outcome]+" · "+f.rows+(f.rows===1?" row":" rows"),f.reason?"red":"muted");
      const references=add(box,"div",null,"links");
      link(references,"Expected YAML",ntc+f.input.slice(0,-4)+".yml");
      if(f.excerpt)link(references,"Separate one-row check · lines "+f.excerpt.join("–"),ntc+f.input+"#L"+f.excerpt[0]+"-L"+f.excerpt[1]);
      const more=add(box,"details");
      add(more,"summary","Input and YAML hashes");
      add(more,"code","Raw SHA-256  "+f.raw_sha256);
      add(more,"code","YAML SHA-256  "+f.yaml_sha256);
    }
  }
  function references(parent,row) {
    const r=row.r;
    const list=block(parent,row.section==="controller"?"Contract and response sources":row.section==="transport"?"Published transport references":"Command sources");
    const refs=add(list,"div",null,"refs");
    for(const s of r.references) link(refs,s.label.replaceAll("\x60",""),s.url);
    if(r.index_line)link(refs,"NTC index · line "+r.index_line,library+"index#L"+r.index_line);
    if(r.index_full_match===false)add(list,"div","The NTC index matches a prefix only. Check the separate command reference for the full spelling. RelayMap pins the parser file directly.","notice warn");
    if(r.compact_fields)add(list,"div","The compact Cisco display supplies only "+r.compact_fields.join(", ")+". A missing IP stays unknown.","notice");
    if(row.section==="fixed") {
      const more=add(list,"details");
      add(more,"summary","Template and matrix hashes");
      for(const t of r.templates)add(more,"code",t.name+"  "+t.sha256);
      for(const [name,f] of Object.entries(db.families)){
        if(f.profile===r.profile)add(more,"code",name+" · "+f.rows+" matrix rows  "+f.table_sha256);
      }
      add(more,"p","SHA-256 of the command and transport columns in table order. See the verifier for encoding.");
    }
  }
  function scopeInfo(parent,row) {
    const g=row.group, s=row.step;
    const box=add(parent,"div",null,"notice");
    const groupText=(g.source_position?"Job "+g.source_position+(g.live?" · live selection":" · local files"):(plan.type==="controller"?"Controller scope":"Group "+(row.gi+1)+" · "+g.rows.length+(g.rows.length===1?" device":" devices")))+
      " · "+g.start;
    add(box,"strong",groupText);
    if(g.source_position&&!g.live&&!row.saved)add(box,"p","File import only. The operation identifies the expected input. No connection is planned.");
    if(plan.type==="site")add(box,"p","Site job method · "+plan.method+". These are plan references, not a record of network traffic.");
    if(g.rows.length) {
      if(g.rows.length<=10)add(box,"p",(g.rows.length===1?"Inventory row ":"Inventory rows ")+g.rows.join(", "));
      else {
        const list=add(box,"details");
        add(list,"summary","Show inventory row numbers");
        add(list,"p",g.rows.join(", "));
      }
    }
    if(s.conditions.length)add(box,"p",s.conditions.join(" · "));
    if(s.branch)add(box,"p","Only this profile’s branch runs after identification. Other branches remain unselected.");
    if(g.adapter&&!row.adapter)action(box,"Inspect "+source.get(g.adapter).request,()=>showSource(g.adapter),"textlink");
    if(s.sources.length>1){
      add(box,"p","One identification request. Select a candidate to see the distinct field and parser evidence.");
      const choices=add(box,"div",null,"links");
      for(const id of s.sources)action(choices,display(source.get(id).profile),()=>showSource(id),"textlink");
    }
    if(row.section==="selection"){
      add(box,"p","The request above uses the plan value. The catalog’s worked example may have a different argument.");
    }
  }
  function describe(parent,row) {
    const r=row.r;
    if(row.section==="native") {
      if(r.profile==="cisco_ios") {
        add(parent,"div","An optional fixed command for an explicitly selected IOS or IOS XE device. The reader checks the complete supported layout. It does not determine connectivity or device health.","notice");
      } else {
        add(parent,"div",r.dataset==="member_versions"?"Read the existing version command once and parse each numbered FPC or node separately. This cannot replace a platform check.":"A fixed Junos command for an explicitly selected device. No names or addresses from this table authorize another session.","notice");
      }
    } else if(row.section==="controller") {
      if(r.profile==="cisco_apic" && (row.saved||!r.method)){
        add(parent,"div",row.saved?"Local APIC export. No controller request is planned.":"Nested export properties only. The tenant list GET does not select these children.","notice");
        return;
      }
      if(row.saved){
        add(parent,"div","This job reads one locally selected Manager export. The fields are possible properties of the exported table. No controller request is planned.","notice");
        return;
      }
      if(!r.method) {
        add(parent,"div","Saved DevNet exports only. No live history path is enabled. The public examples disagree on the path.","notice warn");
        return;
      }
      const info=add(parent,"div",null,"notice");
      add(info,"strong",r.profile==="meraki_dashboard"?"Meraki Dashboard 1.77.0":r.profile==="cisco_catalyst_center"?"Catalyst Center 2.3.7.9":r.profile==="cisco_apic"?"Cisco APIC":"Cisco SD-WAN Manager");
      add(info,"p","Bodyless GET. The path is shown without query values. Live access and response availability are unverified.");
      if(r.operation)add(info,"p","Operation ID · "+r.operation);
      if(r.sdk)add(info,"p","SDK method · "+r.sdk);
      if(r.query.length)add(info,"p","Query keys · "+r.query.join("  ·  "));
      if(r.scope)add(info,"p","Published read scope · "+r.scope);
    } else if(row.section==="transport") {
      const copy=r.method?"One reviewed CLI request per HTTPS POST. Media type "+r.media+". No body or credentials are included in this report.":
        "Optional SSH session setup. Requires an explicit profile and an operational prompt. Check the linked reference for side effects before use.";
      add(parent,"div",copy,"notice");
    } else if(row.section==="selection" && !row.step) {
      const message=r.kind==="vrf"?"A reviewed name and a matching VRF observation are required.":
        r.kind==="vlan"?"A reviewed VLAN ID and an active matching inventory row are required.":
        "Inspect the summary before reading the guarded table. Counter units are platform-specific.";
      const lead=r.example.includes("BLUE") || r.kind==="vlan"?"Worked example only. ":"";
      add(parent,"div",lead+message,"notice");
    }
  }
  function render(row) {
    const view=el("detail"),r=row.r;
    view.replaceChildren();
    action(view,"↑ Back to results",()=>{
      el("results").querySelector("[aria-current=true]").focus({preventScroll:true});
      document.querySelector(".controls").scrollIntoView();
    },"back");
    const heading=add(view,"div",null,"heading");
    add(heading,"div",display(row.profile)+"  /  "+(row.step?"Plan · "+titles[row.section]:titles[row.section]),"kicker");
    const warn=row.section==="fixed"&&!exact(r)&&!row.step || row.section==="controller"&&!r.method;
    add(heading,"span",row.step?(row.adapter?"Adapter":(row.saved?"Table ":"Step ")+row.num):note(row),"chip "+(warn?"red":"pass"));
    add(view,"h2",row.request,"head");
    const sub=add(view,"div",null,"subtitle");
    add(sub,"code",row.profile+" / "+row.key);
    if(!row.step && ["fixed","native"].includes(row.section))add(sub,"span",r.default?"Included by default":"Optional selection");
    if(r.fixtures && !(row.step && row.step.sources.length>1)) {
      const n=refusals(r).length;
      action(sub,"Sample checks ("+r.fixtures.length+")"+(n?" · "+n+" refused":""),()=>{
        const box=view.querySelector("section:last-of-type");
        box.tabIndex=-1;
        box.focus({preventScroll:true});
        box.scrollIntoView({block:"start"});
      },"textlink");
    }
    if(row.step) {
      add(sub,"span",row.group.via==="ssh"?"SSH":row.group.via);
      scopeInfo(view,row);
      if(row.step.sources.length>1) {view.scrollTop=0;return}
    }
    describe(view,row);
    references(view,row);
    if(["fixed","native"].includes(row.section))matrix(view,r);
    properties(view,row);
    if(r.fixtures) fixtures(view,r);
    view.scrollTop=0;
  }
  const sample=db.fixtures;
  const total=db.fixed.reduce((n,value)=>n+value.fixtures.length,0);
  el("caseCounts").textContent=total+" public inputs · "+sample.exact+" exact YAML matches · "+
    sample.wrapped+" wrapped tables · "+sample.restored+" restored interface · "+sample.refused+" full inputs refused. "+
    sample.excerpts+" short excerpts were checked separately.";
  switchTo(mode);
  const initial=location.hash.slice(1);
  if(source.has(initial))showSource(initial);
})();
