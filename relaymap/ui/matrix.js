"use strict";
(() => {
  const get=id=>document.getElementById(id);
  const data=JSON.parse(get("matrixData").textContent);
  const totals=data.summary;
  const num=n=>Number(n).toLocaleString("en-US");
  const percent=(a,b)=>b?(a*100/b).toFixed(1)+"%":"—";
  const add=(parent,tag,value,cls)=>{
    const node=document.createElement(tag);
    if(value!=null)node.textContent=value;
    if(cls)node.className=cls;
    parent.append(node);
    return node;
  };
  const metric=(name,value,description)=>{
    const el=add(get("totals"),"div",null,"metric");
    add(el,"span",name);add(el,"strong",value);add(el,"small",description);
  };
  const tag=(node,cls,label)=>{
    const item=add(node,"span");add(item,"i",null,cls);add(item,"span",label);
  };
  const status={match:"Exact match",other:"No exact match",notation:"Bracketed form",api:"API only"};
  get("sourceLabel").textContent=data.reference;
  metric("Exact CLI text",num(totals.exact_texts)+" / "+num(totals.distinct_cli),percent(totals.exact_texts,totals.distinct_cli)+" across "+num(totals.families)+" family pages");
  metric("No exact match",num(totals.without_exact_text),num(totals.marked_texts)+" distinct texts use brackets");
  metric("Matched row positions",num(totals.matching_rows)+" / "+num(totals.cli_rows),"Counts repeated table rows");
  metric("RelayMap commands",num(totals.matched_profile_commands)+" / "+num(totals.profile_commands),"Matched in an associated family");
  get("why").textContent=num(totals.published_rows)+" published rows include "+num(totals.cli_rows)+" CLI rows, of which "+
    num(totals.dual_rows)+" also have an API label. Another "+num(totals.api_only_rows)+" are API only. Removing "+
    num(totals.repeated_rows)+" repeated CLI rows within families leaves "+num(totals.distinct_cli)+
    " distinct family and text pairs. The "+num(totals.choices)+" local choices include two Junos readers for the same command.";
  get("index").textContent=data.index_sha256;
  get("method").onclick=()=>{
    get("methodology").open=true;
    get("methodology").querySelector("summary").focus({preventScroll:true});
    get("methodology").scrollIntoView({block:"start"});
  };
  const query=get("search"),sort=get("order"),familyList=get("families"),review=get("review");
  const ratio=f=>f.counts.exact_texts/f.counts.distinct_cli;
  const first=location.hash.slice(1);
  let selected=data.families.find(f=>f.family===first)?.family||"cisco@ios-xe";

  function meter(parent,fraction){
    const space="http://www.w3.org/2000/svg";
    const svg=document.createElementNS(space,"svg");
    svg.setAttribute("aria-hidden","true");svg.setAttribute("viewBox","0 0 100 6");
    svg.setAttribute("preserveAspectRatio","none");
    const bar=document.createElementNS(space,"rect");
    bar.setAttribute("width",String(fraction*100));bar.setAttribute("height","6");
    bar.setAttribute("fill","#168578");svg.append(bar);parent.append(svg);
  }

  function explain(f,jump){
    selected=f.family;
    for(const btn of familyList.querySelectorAll("button"))btn.setAttribute("aria-current",String(btn.dataset.family===selected));
    review.replaceChildren();
    add(review,"button","↑ Back to families","familyBack").onclick=()=>{
      const active=familyList.querySelector("[aria-current=true]");
      active?.focus({preventScroll:true});active?.scrollIntoView({block:"center"});
    };
    const head=add(review,"div",null,"line");
    const caption=add(head,"div");
    add(caption,"div",f.profile,"kicker");
    add(caption,"h2",f.family);
    const external=add(head,"a","Published family page ↗");
    external.href=f.url;external.target="_blank";external.rel="noopener noreferrer";external.referrerPolicy="no-referrer";
    const facts=add(review,"div",null,"facts"),c=f.counts;
    for(const [value,label] of [
      [num(c.exact_texts)+" / "+num(c.distinct_cli),"Matched CLI texts"],
      [num(c.without_exact_text),"No exact match"],
      [num(c.repeated_rows),"Repeats collapsed"],
      [num(c.api_only_rows),"API-only rows"]
    ]){
      const field=add(facts,"div");add(field,"b",value);add(field,"small",label);
    }
    const panel=add(review,"div",null,"lookup");
    const intro=add(panel,"div");add(intro,"h3","Published row positions");
    add(intro,"small","Select a row to inspect every occurrence of its text.");
    const form=add(panel,"div",null,"line");
    const target=add(form,"label","Row");target.htmlFor="row";
    const position=add(form,"input");position.type="number";position.min="1";position.max=String(c.published_rows);
    position.id="row";position.autocomplete="off";
    const go=add(form,"button","Find");
    const ruling=add(review,"div");ruling.id="ruling";ruling.setAttribute("aria-live","polite");
    const legend=add(review,"div",null,"legend");
    for(const kind of ["match","other","notation","api"])tag(legend,kind,status[kind]);
    const grid=add(review,"div",null,"rows");grid.id="map";
    const groups=new Map();
    for(const group of f.groups)for(const row of group.rows)groups.set(row,group);
    const dual=new Set(f.dual);
    const classify=g=>!g?"api":g.bindings.length?"match":g.angle||g.square?"notation":"other";
    const firstHit=f.groups.find(g=>g.bindings.length)?.rows[0]||f.groups[0]?.rows[0]||1;
    const buttons=[];
    function inspect(n,manual){
      ruling.replaceChildren();
      for(const [i,btn] of buttons.entries())btn.setAttribute("aria-current",String(i+1===n));
      if(!Number.isInteger(n)||n<1||n>c.published_rows){
        add(ruling,"p","Enter a row number from 1 to "+num(c.published_rows)+".");return;
      }
      position.value=String(n);
      const group=groups.get(n),kind=classify(group);
      add(ruling,"h3","Row "+n+" · "+status[kind]+(dual.has(n)?" · CLI and API":""));
      if(!group){
        add(ruling,"p","This row has only an API label. No CLI comparison was made.");
      }else{
        if(group.bindings.length){
          add(ruling,"code",group.bindings[0].command,"cmd");
          for(const binding of group.bindings){
            const link=add(ruling,"a","Inspect "+binding.dataset+" →");
            link.href="report.html#"+binding.id;
          }
        }else{
          add(ruling,"p",kind==="notation"?"Angle or square brackets occur in the published text. RelayMap did not expand it.":
              "The fixed catalog has no exact CLI text for this family. No request is inferred.");
        }
        add(ruling,"p","Same text at "+(group.rows.length>1?"rows ":"row ")+group.rows.join(", ")+".");
        const proof=add(ruling,"details");
        add(proof,"summary","Text SHA-256");add(proof,"code",group.sha256);
      }
      if(manual&&matchMedia("(max-width:780px)").matches)ruling.scrollIntoView({block:"nearest"});
    }
    for(let i=1;i<=c.published_rows;i++){
      const kind=classify(groups.get(i));
      const b=add(grid,"button",i,kind);b.setAttribute("aria-label","Row "+i+" · "+status[kind]);
      b.onclick=()=>inspect(i,true);buttons.push(b);
    }
    go.onclick=()=>inspect(Number(position.value),true);
    position.onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();go.click()}};
    add(review,"p",num(c.matching_rows)+" of "+num(c.cli_rows)+" CLI rows match before grouping. "+
        num(c.dual_rows)+" CLI rows also have an API label. A match describes text only. Device behavior remains unverified.","short bottom");
    inspect(firstHit,false);
    if(jump&&matchMedia("(max-width:780px)").matches){
      review.focus({preventScroll:true});review.scrollIntoView({block:"start"});
    }
  }
  function draw(){
    const term=query.value.trim().toLowerCase();
    const list=data.families.filter(f=>[f.family,f.profile].some(text=>text.toLowerCase().includes(term)));
    const ranking={rows:f=>f.counts.distinct_cli,gaps:f=>f.counts.without_exact_text,count:f=>f.counts.exact_texts,ratio,name:()=>0};
    const score=ranking[sort.value];
    list.sort((a,b)=>score(b)-score(a)||a.family.localeCompare(b.family,"en"));
    familyList.replaceChildren();
    get("found").textContent=list.length+" of "+data.families.length;
    for(const item of list){
      const b=add(familyList,"button");b.type="button";b.dataset.family=item.family;
      const heading=add(b,"span",null,"line");
      add(heading,"span",item.family);add(heading,"small",num(item.counts.exact_texts)+" / "+num(item.counts.distinct_cli));
      meter(b,ratio(item));
      b.onclick=()=>explain(item,true);
    }
    if(list.length)explain(list.find(f=>f.family===selected)||list[0],false);
    else{
      review.replaceChildren();add(review,"h2","No matching family");
      add(review,"p","Search a published family or RelayMap profile in this set. Use Reset to restore all entries.");
    }
  }
  query.oninput=sort.onchange=draw;
  get("reset").onclick=()=>{query.value="";sort.value="rows";selected="cisco@ios-xe";draw();query.focus()};
  draw();
})();
