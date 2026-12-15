"use strict";
const $=id=>document.getElementById(id);
const model=JSON.parse($('archive').textContent), pair=model.comparison, inputs=model.sources;
const latest=inputs.at(-1), earlier=pair?inputs[0]:null;
const ns='http://www.w3.org/2000/svg';
const fmt=n=>n==null?'—':Number(n).toLocaleString('en-US');
const compact=v=>v?v.slice(0,10):'—';
const words=v=>(v||'unreported').replace(/_/g,' ').replace(/^./,s=>s.toUpperCase());
const display=d=>d.label;
const devices=(data,id)=>data.devices[id-1];
const fields={arp:'ARP',mac:'MAC table',vlans:'VLANs',routes:'Routes',ports:'L2 interfaces',addresses:'L3 interfaces',neighbors:'Neighbors'};
const views={overview:'Overview',devices:'Devices',events:'Requests',links:'Topology',changes:'Changes',coverage:'Coverage'};
const icons={
 overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 devices:'M3 3h18v7H3zM3 14h18v7H3zM6 6h2M6 17h2',
 events:'M4 6l6 6-6 6M13 18h7',
 links:'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
 changes:'M4 7h16l-4-4M20 17H4l4 4',
 coverage:'M4 4v16h16M8 16v-5m5 5V5m5 11V8',
 withheld:'M12 3L2 20h20zM12 9v4m0 3v.4',
 parsed:'M3 12l6 6L21 5',
};
const reasons={
 default_gateway_only:'The display reports a default gateway and an empty redirect cache. It does not contain route rows. No next hop is inferred.',
 reported_error:'The session recorded an error. Its text has not been treated as a successful reply.',
 command_rejected:'The saved output includes a recognized device diagnostic.',
 empty_output:'No usable response text was present. A blank response does not prove a table is empty.',
 pager:'A paging marker was present. The full table is uncertain.',
 incomplete_output:'The reader could not confirm every required record or value.',
 unrecognized_output:'The reply did not match a supported complete layout.',
 unsupported_control:'The response still contains a terminal control sequence the reader cannot safely interpret.',
 prompt_mismatch:'The final prompt did not match the recorded prompt.',
 echo_mismatch:'The first line was not an exact echo of the recorded request.',
 unconfirmed_boundary:'The older text log did not end this command at another matching prompt.',
 multiple_attempts:'There were multiple observations for the same request. No first or last reply is selected.',
 rows_differ:'Parsed row values or multiplicity changed. Timers or other volatile fields can change between snapshots.',
 no_longer_readable:'The later response could not be accepted. This is an evidence gap, not a confirmed removal.',
 now_readable:'The later observation can be parsed. The earlier evidence was incomplete.',
 api_record:'The device was collected via API. Processed table counts are retained. The CLI reader does not infer an API request.',
 task_conflict:'The device record and task disagree. Their linked session is withheld.',
 source_unverified:'The device identifiers match but at least one source cannot be compared. Requests and links are not counted as missing.',
 unknown_family:'No reviewed profile matches this exact software family.',
 no_readers:'No observed request matches an enabled reader.',
 invalid_log:'The log could not be validated as one unambiguous source.',
};
const stateLabel=s=>({api_record:'API record',same_rows:'Same rows',rows_differ:'Rows differ',later_only:'Later only',earlier_only:'Earlier only',recorded:'Recorded form',exact:'Exact',observed_alias:'Saved abbreviation',source_variant:'Saved variant',scoped_recording:'Named VRF',peer_recording:'BGP advertisement',recorded_table:'Offline only',filtered:'Filtered base',same_keys:'Same keys',unconfirmed_interface_vrf:'VRF uncertain',interface_layout_unconfirmed:'Layout uncertain'}[s]||words(s));
let selected=latest, view='overview';
function el(tag,value,style){
 const n=document.createElement(tag);
 if(value!=null)n.textContent=String(value);
 if(style)n.className=style;
 return n;
}
function svg(tag,attrs){
 const n=document.createElementNS(ns,tag);
 for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));
 return n;
}
function icon(key){
 const n=svg('svg',{viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':1.8,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':true});
 n.append(svg('path',{d:icons[key]}));return n;
}
function button(title,fn,style='link'){
 const b=el('button',title,style);
 b.type='button';b.addEventListener('click',fn);return b;
}
function badge(value,style){
 const color=style||(['parsed','tracked','paired','same_rows','same_keys','shared','now_readable'].includes(value)?'good':
  ['exact','api_record','earlier','current','order_only','present'].includes(value)?'blue':
  ['recorded','observed_alias','source_variant','scoped_recording','peer_recording','recorded_table','filtered','legacy','unknown','multiple_attempts','different','rows_differ','context_changed','later_only'].includes(value)?'warn':
  ['task_conflict','no_longer_readable','invalid_log','reported_error','ambiguous_command_identity','earlier_only'].includes(value)?'bad':'');
 return el('span',stateLabel(value),'chip '+color);
}
function panel(title,description,action){
 const p=el('section',null,'box');
 const top=el('div',null,'between');
 top.append(el('h2',title));
 if(action)top.append(action);
 p.append(top);if(description)p.append(el('p',description));return p;
}
function properties(rows){
 const list=el('dl',null,'kv');
 for(const [key,value] of rows){
  const dd=el('dd');
  dd.append(value instanceof Node?value:String(value??'—'));
  list.append(el('dt',key),dd);
 }
 return list;
}
function proof(key,value){
 const p=el('div',key,'proof');p.append(el('code',value||'No digest'));return p;
}
function dialog(title,category){
 const box=$('detail'), body=$('detailBody');
 $('category').textContent=category;$('detailTitle').textContent=title;
 body.replaceChildren();box.scrollTop=0;
 if(!box.open)box.showModal();
 $('close').focus({preventScroll:true});
 return body;
}
function positionLink(source,d,r){
 const link=el('a',r?'Open this event in a new tab ↗':'Open this device in a new tab ↗');
 link.href='#at/'+source.role+'/'+d.id+'/'+(r?r.event:0)+'/'+source.source.sha256;
 link.target='_blank';link.rel='noopener noreferrer';link.dataset.position=r?'event':'device';
 return link;
}
function positionFromLink(){
 const match=/^#at\/(current|earlier)\/([1-9][0-9]{0,3})\/(0|[1-9][0-9]{0,5})\/([a-f0-9]{64})$/.exec(location.hash);
 if(!match)return false;
 const source=inputs.find(row=>row.role===match[1]&&row.source.sha256===match[4]);
 const d=source&&devices(source,Number(match[2]));
 if(!d||d.id!==Number(match[2]))return false;
 const number=Number(match[3]);
 if(!number){go('devices',{query:'#'+d.id},source);devicePanel(d,source);return true;}
 const r=d.events.find(v=>v.event===number);
 if(!r)return false;
 go('events',{device:d.id},source);eventPanel(d,r,source);return true;
}
function openDevice(d,role=selected){
 return button(display(d),()=>devicePanel(d,role));
}
function go(key,filters={},role=selected){
 if($('detail').open)$('detail').close();
 selected=role;view=key;draw(filters);
 window.scrollTo(0,0);
}
function sheet(headers,records,cell,open){
 const holder=el('div',null,'sheet'), table=el('table'),head=el('thead'), body=el('tbody'),tr=el('tr');
 for(const label of headers)tr.append(el('th',label));
 head.append(tr);
 for(const item of records){
  const line=el('tr');
  for(const value of cell(item)){
   const td=el('td');
   if(value instanceof Node)td.append(value);else td.textContent=value??'—';
   line.append(td);
  }
  if(open){
   line.dataset.row='1';
   line.onclick=e=>{if(!e.target.closest('button,a'))open(item)};
  }
  body.append(line);
 }
 table.append(head,body);holder.append(table);
 return records.length?holder:el('div','No records in this selection.','empty');
}
function listing(p,headers,items,cell,open,index,groups,settings={}){
 const line=el('div',null,'tools'),search=el('input');
 search.type='search';search.value=settings.query||'';search.placeholder='Search this view';search.id=(settings.prefix||'')+'search';
 search.setAttribute('aria-label','Search this view');line.append(search);
 const checks=[];
 for(const [key,label,choices,test] of groups){
  const s=el('select');s.setAttribute('aria-label',label);s.id=(settings.prefix||'')+'filter-'+key;
  s.append(new Option(label,''));
  for(const [k,v] of choices)s.append(new Option(v,k));
  if(settings[key]!=null)s.value=String(settings[key]);
  line.append(s);checks.push([s,test]);
 }
 const clear=button('Reset',()=>{search.value='';for(const [s] of checks)s.value='';update()},'tool');
 line.append(clear);const amount=el('span',null,'meta');amount.setAttribute('role','status');
 line.append(amount);
 const result=el('div'),paging=el('div',null,'paging');
 p.append(line,result,paging);
 let page=0;
 const capacity=18;
 const indexed=items.map(v=>[v,index(v).join(' ').toLowerCase()]);
 function update(keep=false){
  if(!keep)page=0;
  const terms=search.value.trim().toLowerCase().split(/\s+/);
  const found=indexed.filter(([v,content])=>terms.every(w=>content.includes(w))&&checks.every(([s,f])=>!s.value||f(v,s.value))).map(row=>row[0]);
  const offset=page*capacity;
  amount.textContent=fmt(found.length)+' of '+fmt(items.length);
  result.replaceChildren(sheet(headers,found.slice(offset,offset+capacity),cell,open));
  paging.replaceChildren();
  if(found.length>capacity){
   const prev=button('Previous',()=>{page--;update(true)}),next=button('Next',()=>{page++;update(true)});
   prev.disabled=page===0;next.disabled=offset+capacity>=found.length;
   paging.append(el('span',fmt(offset+1)+'–'+fmt(Math.min(offset+capacity,found.length))+' of '+fmt(found.length),'meta'),prev,next);
  }
 }
 search.oninput=()=>update();
 for(const [s] of checks)s.onchange=()=>update();
 update();
}
function by(items,get,show=words){
 return [...new Set(items.map(get).filter(Boolean))].sort().map(k=>[k,show(k)]);
}
function stat(p,label,n,fn,style='good'){
 const row=fn?button('',fn,'statLink'):el('div',null,'statLink');
 const title=el('span',null,'label');title.append(el('i',null,'dot '+style),label);
 row.append(title,el('strong',fmt(n)));p.append(row);
}
function metric(key,name,number,hint,fn){
 const host=button('',fn,'metric'+(key==='withheld'?' alert':''));
 const title=el('span',name,'metricTop');
 title.append(icon(key));host.append(title,el('strong',fmt(number)),el('small',hint));
 return host;
}
function roleName(source){
 return !pair?'Snapshot':source===latest?'Later':'Earlier';
}
function meta(source){
 return (source.source.version||'Version unreported')+' · '+compact(source.source.sha256);
}
function reqs(data){
 return data.devices.flatMap(d=>d.events.map(r=>({d,r})));
}
function sourceDetails(){
 const body=dialog('Evidence and limits','Report provenance');
 body.append(el('p','This report was reconstructed offline from saved logs and device records. It does not certify what was on the wire. Keep a separate copy of the receipt digest and the original TAR inputs.'));
 for(const data of inputs){
  const s=data.source,t=data.tasks;
  body.append(el('h3',roleName(data)+' · '+(s.version||'Version unreported')),
     properties([['Archive bytes',fmt(s.bytes)],['Expanded data',fmt(s.payload_bytes)+' bytes'],['Collection tasks',fmt(t.count)],
       ['Device records',fmt(data.summary.devices)],['Log files',fmt(s.logs)],['No device file reference',fmt(data.unreferenced_logs)],
       ['Tasks missing a linked log',fmt(t.missing_logs)],['Recorded task states',Object.entries(t.outcomes).map(([k,n])=>k+' '+fmt(n)).join(' · ')]]),
     proof('Archive SHA-256',s.sha256),proof('Inner TAR SHA-256',s.payload_sha256));
 }
 body.append(el('h3','What the counts mean'),el('p','A request is one structured session entry or an inferred marker in a supported legacy log. Every attempt counts separately. Log errors can also occur outside the reader catalog. Device-only or API records do not supply CLI evidence.'),
   el('p','The stored tables can include more routing scopes and processing than one command. A shared key is a narrow comparison, not a complete row match. Topology requires reciprocal source records.','note'),
   proof('Parser index SHA-256',model.index_sha256),el('h3','Verify from the original files'),el('p','Use the separately retained receipt digest. Review verification rebuilds the HTML, JSON and CSV files. Choose the same earlier and later inputs in their original order.'),
   proof('RelayMap CLI','relaymap archive verify REVIEW CURRENT.tar'+(pair?' --before EARLIER.tar':'')+' --expected RECEIPT_SHA256'));
}
function devicePanel(d,source=selected){
 const body=dialog(display(d),roleName(source)+' · Device '+d.id);
 const c=d.counts;
 body.append(properties([['Family',d.family||'No matched family'],['Address',model.identified?d.address||'Unreported':'Hidden'],
   ['Profile',d.profile||'No reviewed reader'],['Transport',d.transport.toUpperCase()],['Record status',badge(d.state)],
   ['Task and device status',d.task_state+' / '+d.device_state],['Source format',d.format||'No transcript'],
   ['Device member',fmt(d.member)],['Log member',fmt(d.log_member)],['Events',fmt(c.events)],
   ['Matched / parsed',fmt(c.matched)+' / '+fmt(c.parsed)],['Repeated attempts',fmt(c.repeats)],
   ['Event errors',fmt(c.reported_errors)]]));
 if(reasons[d.state])body.append(el('p',reasons[d.state],'note warn'));
 if(d.format==='legacy')body.append(el('p','These positions are inferred from paired text markers. They are ineligible for response restoration or live jobs.','note warn'));
 if(d.timing)body.append(el('p',fmt(d.timing.observed)+' recorded end times. Median '+fmt(d.timing.median_ms)+' ms, maximum '+fmt(d.timing.max_ms)+' ms. Times are relative to the command start, not a device performance benchmark.','note'));
 const actions=el('div',null,'btns');
 if(d.events.length)actions.append(button('View matched requests',()=>go('events',{device:d.id},source),'action'));
 actions.append(button('Inspect links',()=>go('links',{device:d.id},source),'tool'));body.append(actions);
 body.append(el('h3','Processed device tables'),sheet(['Table','State','Rows','Distinct keys','Skipped'],Object.entries(d.tables),([k,r])=>[fields[k],badge(r.status),fmt(r.rows),fmt(r.distinct),fmt(r.skipped)]));
 if(Object.keys(d.gaps).length){
  body.append(el('h3','Replies without a reader'),gapKeys(d.gaps));
 }
 if(d.unbound.length){
  body.append(el('h3','Public references without an enabled reader'),el('p','Row references use the 8.2.0 family matrix. Line numbers are the first three occurrences in this log.'),
    sheet(['Matrix rows','Text match','Events','Errors','Log lines'],d.unbound,g=>[g.matrix.join(', '),stateLabel(g.relation),fmt(g.events),fmt(g.errors),g.lines.join(', ')]));
  if(model.matrix[d.family]){
   const a=el('a','Open public family reference ↗');
   a.href=model.matrix[d.family];a.target='_blank';a.rel='noopener noreferrer';body.append(a);
  }
 }
 body.append(proof('Device record SHA-256',d.record_sha256),positionLink(source,d));
 if(d.log_sha256)body.append(proof('Compressed log SHA-256',d.log_sha256));
}
function eventPanel(d,r,source=selected){
 const b=dialog(r.dataset,roleName(source)+' · '+display(d)+' · Event '+r.event);
 const lines=r.first===r.last?fmt(r.first):fmt(r.first)+'–'+fmt(r.last);
 b.append(properties([['Device',openDevice(d,source)],['Reader',d.profile+' / '+r.dataset],['Request',badge(r.match)],
   ['Status',badge(r.status)],['Log member / line',fmt(d.log_member)+' / '+lines],['Source',stateLabel(d.format)],
   ['Response boundaries',words(r.frame)],['End time',r.end_ms==null?'Not recorded':fmt(r.end_ms)+' ms'],
   ['Accepted rows',r.status==='parsed'?fmt(r.rows):'Withheld'],
   ['Matrix rows',r.matrix.length?r.matrix.join(', '):'No exact text match']]));
 const reader=model.readers[d.profile+'/'+r.dataset];
 if(r.request)b.append(proof('Request as saved in the log',r.request));
 if(r.match==='scoped_recording'){
   b.append(el('p','The saved request includes a private VRF name. This table stays separate from the default routing table.','note'));
   if(r.scope){
     const q=r.scope;
     const vrfs=d.events.find(t=>t.event===q.inventory_event&&t.rows_sha256===q.inventory_sha256);
     b.append(el('h3','Scope evidence'),properties([
       ['Basis',stateLabel(q.basis)],['Inventory layout',words(q.inventory_kind)],['Earlier VRF inventory',vrfs?button('Event '+q.inventory_event,()=>eventPanel(d,vrfs,source)):'Unconfirmed'],
       ['Inventory row',fmt(q.inventory_row)],['Linked rows',fmt(q.linked_rows)],['Abbreviated interfaces',fmt(q.abbreviation_rows)]]));
     if(q.basis==='interface_membership')b.append(el('p','ARP scope was inferred from the earlier interface membership. The display does not name the VRF.','note warn'));
     if(q.basis==='named_cef_and_route_paths'){
       const anchor=(pos,hash)=>{
         const t=d.events.find(x=>x.event===pos&&x.rows_sha256===hash);
         return t?button('Event '+pos,()=>eventPanel(d,t,source)):'Unconfirmed';
       };
       b.append(el('h3','Named forwarding evidence'),properties([
         ['Named routes',anchor(q.route_event,q.route_rows_sha256)],
         ['Earlier unscoped routes',anchor(q.base_route_event,q.base_route_rows_sha256)],
         ['Recursive prefixes',fmt(q.recursive_rows)],['Terminal paths',fmt(q.recursive_paths)],
         ['Recursive attachments',fmt(q.attached_rows)],['Direct numeric paths',fmt(q.direct_paths)],
         ['Explicit next-hop VRF references',fmt(q.cross_scope_rows)],
         ['Membership checks',fmt(q.membership_rows)]]),
         el('p','These are separate observations. An unscoped route can corroborate a displayed path without establishing cross-VRF reachability.','note'));
     }
     if(q.scope_key)b.append(proof('Recorded scope SHA-256',q.scope_key));
   }
 } else if(r.match==='peer_recording'){
   b.append(el('p','This saved request names a BGP peer. Its address and any VRF name stay private.','note'));
   if(r.peer_advertisement){
     const q=r.peer_advertisement;
     const earlier=(pos,hash)=>{
       const t=d.events.find(x=>x.event===pos&&x.event<r.event&&x.rows_sha256===hash);
       return t?button('Event '+pos,()=>eventPanel(d,t,source)):'Unconfirmed';
     };
     const rows=[
       ['Earlier peer detail',earlier(q.detail_event,q.detail_rows_sha256)],
       ['Peer row',fmt(q.detail_row)+' of '+fmt(q.detail_rows)],
       ['Linked summary',earlier(q.summary_event,q.summary_rows_sha256)],
       ['Printed advertised prefixes',fmt(q.printed_prefixes)]
     ];
     if(q.named_scope)rows.push(['Earlier VRF inventory',earlier(q.inventory_event,q.inventory_sha256)],
       ['Inventory row',fmt(q.inventory_row)],['Route distinguisher',q.rd_confirmed?'Matched to inventory':'Absent on the empty display']);
     b.append(el('h3','Advertisement evidence'),properties(rows),
       el('p','The advertised total comes from this reply. The peer summary describes received prefixes. This evidence cannot establish acceptance or installation by the other router.','note'));
   }
 } else if(r.match!=='exact'){
   b.append(el('p','This reader applies only to the saved request. A filter or an abbreviation can affect the reply.','note warn'));
   if(reader.request&&reader.request!==r.request)b.append(proof('Related catalog entry',reader.request));
 }
 if(r.detail_correction){
   const c=r.detail_correction;
   b.append(el('h3','VRF values checked against the display'),properties([
     ['Rows corrected',fmt(c.corrected_rows)],['Interfaces recovered',fmt(c.added_interfaces)],
     ['Import occurrences recovered',fmt(c.added_rt_import)],['Export occurrences recovered',fmt(c.added_rt_export)],
     ['Stitching imports separated',fmt(c.separated_rt_import||0)],['Stitching exports separated',fmt(c.separated_rt_export||0)]]),
     el('p','The standard projection differed from the printed columns. Recovery used only this reply. The original locations and both row digests are retained. This response cannot be restored as a standard file.','note'),
     proof('Standard projection SHA-256',c.original_rows_sha256));
 }
 if(r.archive_recovery){
   b.append(el('p','An archive-only reader recovered this result after the standard reader reported “'+words(r.archive_recovery)+'”. It cannot supply a live job or restore an ordinary response file.','note'));
 }
 const link=d.ldp_check;
 if(link&&[link.cef_event,link.ldp_event,link.mpls_event].includes(r.event)){
   const linked=key=>{
     const v=d.events.find(t=>t.event===link[key+'_event']&&t.rows_sha256===link[key+'_rows_sha256']&&
       (key!=='cef'||t.context_sha256===link.cef_context_sha256));
     if(!v)return 'Unconfirmed';
     return r.event===v.event?'This event':button('Event '+v.event,()=>eventPanel(d,v,source));
   };
   const rows=[['CEF attached hosts',link.cef_adjacencies],['CEF next hops',link.cef_via_paths],['Global MPLS paths',link.mpls_global_paths]];
   b.append(el('h3','LDP and forwarding tables'),properties([
     ['CEF detail',linked('cef')],['LDP peers',linked('ldp')],['MPLS forwarding',linked('mpls')],
     ['LDP sources in all three',fmt(link.sources_in_all_three)+' of '+fmt(link.ldp_sources)],
     ['VPN rows excluded',fmt(link.mpls_vpn_paths_excluded)]]),
     sheet(['Table','Total','Paired','Other port','Address absent'],rows,([title,q])=>[title,fmt(q.total),fmt(q.paired),fmt(q.different_interface),fmt(q.address_absent)]),
     el('p','Pairing checks the LDP discovery address and interface in this device log. A missing pair can be valid. The peer identifier can differ from the source address. This does not establish packet delivery.','note'));
 }
 if(r.udld_check){
   const q=r.udld_check;
   const v=d.events.find(t=>t.event===q.inventory_event&&t.dataset===q.basis&&t.rows_sha256===q.inventory_sha256);
   b.append(el('h3','UDLD interface coverage'),properties([
     ['Earlier '+words(q.basis),v?button('Event '+v.event,()=>eventPanel(d,v,source)):'Unconfirmed'],
     ['Earlier rows',fmt(q.inventory_rows)],['Rows outside the port set',fmt(q.excluded_rows)],
     ['Port states',fmt(q.linked_rows)],['Mentions without a subblock',fmt(q.subblock_rows)],['Abbreviations checked',fmt(q.abbreviation_rows)]]),
     el('p','The earlier port set includes both groups. A mention without a subblock has no reported UDLD state. Disabled operation does not establish link direction.','note'),
     proof('Ordered interface mentions SHA-256',r.subblock_mentions_sha256));
 }
 const tree=d.tree_check;
 if(tree&&[tree.summary_event,tree.detail_event].includes(r.event)){
   const peer=r.event===tree.summary_event?'detail':'summary';
   const other=d.events.find(t=>t.event===tree[peer+'_event']&&t.rows_sha256===tree[peer+'_sha256']);
   b.append(el('h3','Spanning-tree count comparison'),properties([
     ['Other display',other?button(other.dataset+' · event '+other.event,()=>eventPanel(d,other,source)):'Unconfirmed'],
     ['Result',stateLabel(tree.state)],['Reason',stateLabel(tree.reason)],['Port rows',fmt(tree.ports)],
     ['Matching instances',fmt(tree.matched_instances)],['Different counts',fmt(tree.different_instances)],
     ['Unclassified states',fmt(tree.unclassified_instances)],['Detail only',fmt(tree.detail_only)],['Summary only',fmt(tree.summary_only)]]),
     el('p','The two displays were read independently and may describe different moments. Broken ports are kept separate from blocking ports.','note'));
 }
 if(r.cef_check){
   const z=r.cef_check;
   const cef=d.events.find(v=>v.event===z.cef_event&&v.rows_sha256===z.cef_rows_sha256&&v.context_sha256===z.cef_context_sha256);
   b.append(el('h3','MPLS and earlier CEF evidence'),properties([
     ['Earlier CEF display',cef?button('Event '+z.cef_event,()=>eventPanel(d,cef,source)):'Unconfirmed'],
     ['Global paths',fmt(z.global_paths)],['Equal numeric labels',fmt(z.numeric_label_matches)],
     ['Explicit markers',fmt(z.explicit_marker_pairs)],['Pop alongside absent CEF label',fmt(z.pop_with_absent_label)],
     ['VPN paths outside this comparison',fmt(z.vpn_paths)]]),
     el('p','A missing CEF label does not confirm a pop action. The comparison checks the printed paths only.','note'));
 }
 if(r.route_check){
   const q=r.route_check;
   const routes=d.events.find(t=>t.event===q.route_event&&t.rows_sha256===q.route_rows_sha256);
   b.append(el('h3','Forwarding evidence'),properties([
      ['Earlier route table',routes?button('Event '+q.route_event,()=>eventPanel(d,routes,source)):'Unconfirmed'],
      ['Prefixes with numeric paths',fmt(q.route_prefixes)],['Paths matched to routes',fmt(q.route_paths)],
      ['Also matched to CEF adjacencies',fmt(q.adjacent_paths)],['Route evidence alone',fmt(q.prior_paths)]]),
     el('p','This compares printed next hops and interfaces, including equal-cost paths. It does not confirm that a packet crossed the link or that both tables represent the same instant.','note'));
 }
 if(r.peer_check){
   const q=r.peer_check;
   const peers=d.events.find(t=>t.event===q.neighbor_event&&t.rows_sha256===q.neighbor_rows_sha256);
   b.append(el('h3','PIM neighbor check'),properties([
      ['Previous table',peers?button('Event '+q.neighbor_event,()=>eventPanel(d,peers,source)):'Unconfirmed'],
      ['Neighbor rows',fmt(q.neighbor_rows)],['Checked interfaces',fmt(q.interface_rows)],
      ['Remote designated routers matched',fmt(q.remote_dr_matches)]]),
     el('p','Neighbor counts and remote designated routers agree. A complete interface with no visible peer could still be absent.','note'));
 }
 if(r.absence_summary){
   b.append(el('p','This reply explicitly reports absence for the selected operation. It prints no numerical total. Other scopes and earlier errors remain separate.','note'));
 }
 if(r.empty_summary){
   b.append(el('p','This display reports an explicit zero total. No individual rows were created.','note'),
     properties(r.empty_summary.prefixes===0?[['Advertised prefixes',0]]:r.empty_summary.bindings===0?[['Displayed bindings',0]]:[['Printed mode',r.empty_summary.mode||'Unreported']]));
 }
 const references=el('div',null,'btns');
 for(const ref of reader.references||[]){
   const a=el('a',ref.label+' ↗');
   a.href=ref.url;a.rel='noopener noreferrer';a.target='_blank';references.append(a);
 }
 for(const name of reader.templates){
   const a=el('a',name+' ↗','mono');
   a.href='https://github.com/networktocode/ntc-templates/blob/'+model.template_revision+'/ntc_templates/templates/'+encodeURIComponent(name);
   a.rel='noopener noreferrer';a.target='_blank';references.append(a);
 }
 b.append(references);
 if(r.status!=='parsed')b.append(el('p',reasons[r.status]||'The original evidence does not support an accepted table. Review the raw input privately.','note warn'));
 if(r.routing_source_rows!=null)b.append(el('p',fmt(r.routing_source_rows)+' printed routing source entries are retained under the individual processes. They do not establish a peer relationship.','note'));
 if(r.group_source_rows!=null)b.append(el('p',fmt(r.group_source_rows)+' source entries are associated with the displayed groups. Counts exclude these nested entries.','note'));
 if(r.bgp_check){
   const q=r.bgp_check;
   const peer=d.events.find(t=>t.event===q.detail_event&&t.rows_sha256===q.detail_rows_sha256);
   b.append(el('h3','BGP peer comparison'),properties([
    ['Earlier detail',peer?button('Event '+q.detail_event,()=>eventPanel(d,peer,source)):'Unconfirmed'],
    ['Matched peer keys',fmt(q.summary_rows)],['Comparable states',fmt(q.state_agreements)],
    ['Named peers outside state check',fmt(q.named_detail_rows)],['Displayed prefix counts',fmt(q.numeric_cells)]]),
    el('p','Peer identities agree by address family, neighbor and remote AS. The summary has no VRF column. The detail does not verify the number of received prefixes.','note'));
 }
 if(r.message_totals){
   b.append(el('h3','BGP message totals'),properties(Object.entries(r.message_totals).map(([k,v])=>[words(k),fmt(v)])));
   if(r.message_totals.unreconciled)b.append(el('p','Some printed totals exceed the listed categories. The saved peer rows exclude the statistics panel.','note warn'));
 }
 if(r.context)b.append(el('h3','Evidence roles'),properties(Object.entries(r.context).map(([k,v])=>[words(k),fmt(v)])));
 if(r.port_counts?.length)b.append(el('h3','Port totals by type'),el('p','These source rows are aggregate counts and are excluded from individual hardware components.'),sheet(['Row','Type','Ports'],r.port_counts,v=>[v.row,v.type,fmt(v.count)]));
 if(r.overlap){
  const q=r.overlap;
  b.append(el('h3','Compared with device record'),el('p',q.projection+' · '+stateLabel(q.state)),
   properties([['Shared keys',fmt(q.shared)],['Only in parsed output',fmt(q.parsed_only)],['Only in saved table',fmt(q.saved_only)],
    ['Skipped rows',fmt(q.parsed_skipped)+' parsed · '+fmt(q.saved_skipped)+' saved'],
    ['Repeated keys',fmt(q.parsed_duplicates)+' parsed · '+fmt(q.saved_duplicates)+' saved']]),
   el('p','Compares distinct keys on one device. Scope, port, route path and other columns may differ. No record is assumed missing from the network.','note'));
 }
 if(r.status==='parsed'){
   b.append(el('h3','Recover this table locally'),el('p','Use the original inputs and receipt. The separate JSON file contains operational values. Treat it as private.'),
    proof('RelayMap CLI','relaymap archive table REVIEW CURRENT.tar'+(pair?' --before EARLIER.tar':'')+' --role '+source.role+' --device '+d.id+' --event '+r.event+' --expected RECEIPT_SHA256 --out NEW_FOLDER'));
 }
 b.append(el('h3','Source fingerprints'),positionLink(source,d,r),proof('Saved request',r.command_sha256),proof('Log entry or marker span',r.source_sha256));
 for(const [key,title] of [['body_sha256','Reader input'],['rows_sha256','Parsed rows'],['context_sha256','Row context']])if(r[key])b.append(proof(title,r[key]));
}
function linkPanel(edge,source){
 const b=dialog('Reciprocal observation',roleName(source)+' · '+edge.protocols.join(' + ').toUpperCase());
 b.append(el('p','Both records name the same port pair in opposite directions. Each remote IP has one recorded device owner. This does not demonstrate current connectivity.'));
 for(const [label,end] of [['Endpoint A',edge.a],['Endpoint B',edge.b]]){
  const d=devices(source,end.device);
  b.append(el('h3',label),properties([['Device',openDevice(d,source)],['Interface',end.port||'Hidden · '+compact(end.port_key)],
    ['Record member',fmt(d.member)],['Neighbors row',fmt(end.row)]]),proof('Device record SHA-256',d.record_sha256));
 }
}
function linkStatus(source,n){
 if(!pair)return 'reciprocal';
 const delta=pair.links;
 if(source===earlier)return delta.earlier_only.includes(n)?'earlier_only':delta.unpaired_earlier.includes(n)?'unpaired_earlier':'shared';
 return delta.later_only.includes(n)?'later_only':delta.unpaired_later.includes(n)?'unpaired_later':'shared';
}
// A union layout gives each corroborated device the same position on both sides.
const coordinateCache=new Map();
function coordinates(source,width,height,focus){
 const cacheKey=width+'-'+(focus?source.role+'-'+focus:'network');
 if(coordinateCache.has(cacheKey))return coordinateCache.get(cacheKey);
 const paired=new Map((pair?.pairs||[]).filter(p=>p.state==='paired').map(p=>[p.earlier,p.later]));
 const key=(run,id)=>run===latest?id:paired.get(id)||-id;
 const connections=[],degree=new Map(),seen=new Set();
 for(const data of focus?[source]:inputs){
  for(const edge of data.topology.links){
   if(focus&&![edge.a.device,edge.b.device].includes(focus))continue;
   const a=key(data,edge.a.device),b=key(data,edge.b.device);
   const identity=Math.min(a,b)+':'+Math.max(a,b);
   if(seen.has(identity))continue;
   seen.add(identity);connections.push([a,b]);
   for(const v of [a,b])degree.set(v,(degree.get(v)||0)+1);
  }
 }
 const center=focus?key(source,focus):null;
 const ids=[...degree.keys()].sort((a,b)=>b===center?1:a===center?-1:degree.get(b)-degree.get(a)||a-b).slice(0,180);
 const nodes=ids.map((k,i)=>{
  const a=i*2.39996323,t=.39*Math.sqrt((i+1)/ids.length);
  return {k,x:width*t*Math.cos(a),y:height*t*Math.sin(a),dx:0,dy:0};
 });
 const find=new Map(nodes.map(v=>[v.k,v]));
 const links=connections.filter(([a,b])=>find.has(a)&&find.has(b)).slice(0,720).map(([a,b])=>[find.get(a),find.get(b)]);
 const desired=Math.min(width*.24,Math.sqrt(width*height/ids.length)*.83);
 if(focus||ids.length===2){
  const around=nodes.filter(v=>v.k!==center);
  nodes.forEach(n=>{
    const i=around.indexOf(n),a=2*Math.PI*i/around.length;
    n.x=i<0?0:width*.31*Math.cos(a);n.y=i<0?0:height*.31*Math.sin(a);
  });
 }else{
  for(let step=0;step<190;step++){
   for(const n of nodes){n.dx=-n.x*.045;n.dy=-n.y*.13}
   for(let i=0;i<nodes.length;i++)for(let j=0;j<i;j++){
    const a=nodes[i],b=nodes[j],x=a.x-b.x,y=a.y-b.y,d=x*x+y*y;
    const f=Math.min(9,desired*desired*.18/Math.max(5,d));
    a.dx+=x*f;a.dy+=y*f;b.dx-=x*f;b.dy-=y*f;
   }
   for(const [a,b] of links){
    const x=b.x-a.x,y=b.y-a.y,d=Math.max(1,Math.hypot(x,y));
    const f=(d-desired*.83)/d*.46;
    a.dx+=x*f;a.dy+=y*f;b.dx-=x*f;b.dy-=y*f;
   }
   for(const n of nodes){
    const f=Math.min(.38,13/(1+Math.hypot(n.dx,n.dy)))*(1-step/195);
    n.x+=n.dx*f;n.y+=n.dy*f;
   }
  }
 }
 const scale=(axis,extent)=>{
  const min=Math.min(...nodes.map(n=>n[axis])),max=Math.max(...nodes.map(n=>n[axis]));
  for(const n of nodes)n[axis]=(max-min<1?extent/2:27+(extent-54)*(n[axis]-min)/(max-min));
 };
 scale('x',width);scale('y',height);
 // Resolve collisions after rescaling. The same union is used for every pass.
 const space=nodes.length<20?35:Math.min(23,Math.sqrt(width*height/nodes.length)*.65);
 for(let step=0;step<26;step++){
  for(let i=0;i<nodes.length;i++)for(let j=0;j<i;j++){
   const a=nodes[i],b=nodes[j],x=a.x-b.x,y=a.y-b.y,d=Math.hypot(x,y);
   if(d>=space)continue;
   const f=(space-d)*.5/Math.max(.01,d);
   a.x+=x*f;a.y+=y*f;b.x-=x*f;b.y-=y*f;
  }
  for(const n of nodes){n.x=Math.max(21,Math.min(width-21,n.x));n.y=Math.max(25,Math.min(height-22,n.y))}
 }
 const result=(data,id)=>find.get(key(data,id));
 if(coordinateCache.size>30)coordinateCache.clear();
 coordinateCache.set(cacheKey,result);
 return result;
}
function graph(source,large=false,focus=0){
 const frame=el('section',null,'dark'),head=el('div',null,'between');
 head.append(el('h2',focus?display(devices(source,focus)):'Reciprocal links'));
 if(!large)head.append(button('Explore links →',()=>go('links',{},source)));
 else if(focus)head.append(button('All devices',()=>go('links',{},source)));
 frame.append(head);
 const edges=source.topology.links.map((edge,i)=>({edge,from:edge.a.device,to:edge.b.device,state:linkStatus(source,i+1)})).filter(v=>!focus||v.from===focus||v.to===focus);
 const degree=new Map();
 for(const e of edges)for(const k of [e.from,e.to])degree.set(k,(degree.get(k)||0)+1);
 const width=large?1040:720,height=large?480:288;
 const box=el('div',null,'graph'+(large?' large':''));
 frame.append(box);
 if(!degree.size){
  box.append(el('div','No reciprocal link met the address, protocol and port checks for this selection.','empty'));
  return frame;
 }
 const hover=el('div',null,'hover');hover.hidden=true;
 const canvas=svg('svg',{viewBox:'0 0 '+width+' '+height,role:'group','aria-label':'Recorded neighbor links. Select a device for its evidence.'});
 box.append(canvas,hover);
 const point=coordinates(source,width,height,focus);
 const ids=[...degree.keys()].filter(k=>point(source,k));
 const nodes=ids.map(k=>({k,x:point(source,k).x,y:point(source,k).y}));
 const map=new Map(nodes.map(n=>[n.k,n]));
 const shown=edges.filter(e=>map.has(e.from)&&map.has(e.to)).slice(0,700);
 const marked=new Set();
 for(const e of [...shown].sort((a,b)=>Number(a.state!=='shared')-Number(b.state!=='shared'))){
   const a=map.get(e.from),b=map.get(e.to),special=!['reciprocal','shared'].includes(e.state);
   if(special){marked.add(e.from);marked.add(e.to)}
   const line=svg('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:special?'#ffbb55':'#73bdc4','stroke-width':special?2.6:1.6,'stroke-opacity':special?1:.58});
   if(special&&e.state.startsWith('unpaired'))line.setAttribute('stroke-dasharray','5 3');
   line.addEventListener('click',()=>linkPanel(e.edge,source));canvas.append(line);
 }
 for(const n of nodes){
  const d=devices(source,n.k),title=display(d)+' · '+degree.get(n.k)+' links';
  const g=svg('g',{role:'button',tabindex:0,'aria-label':title,transform:'translate('+n.x+' '+n.y+')'});
  const radius=Math.min(15,5+Math.sqrt(degree.get(n.k))*1.55)+(ids.length<=10?3:0);
  g.append(svg('circle',{r:radius+2,fill:'#123348'}),svg('circle',{r:radius,stroke:'#d4f5f3','stroke-width':1.4,fill:marked.has(n.k)?'#ffba50':'#6edcc5'}));
  if(ids.length<15||n.k===focus){
    const title=svg('text',{x:0,y:-radius-6,'text-anchor':'middle',fill:'#f3ffff','font-size':14,'font-weight':600});
    title.textContent='#'+n.k;g.append(title);
  }
  const reveal=()=>{hover.textContent=title;hover.hidden=false};
  g.onfocus=g.onmouseenter=reveal;
  g.onmouseleave=g.onblur=()=>{hover.hidden=true};
  g.onclick=()=>devicePanel(d,source);
  g.onkeydown=e=>{if([' ','Enter'].includes(e.key)){e.preventDefault();devicePanel(d,source)}};
  canvas.append(g);
 }
 const legend=el('div',null,'legend');
 for(const [color,label] of [['sea',pair?'Shared observation':'Recorded endpoint'],['gold','One input only']]){
  if(color==='gold'&&!pair)continue;
  const item=el('span');item.append(el('i',null,'dot '+color),label);legend.append(item);
 }
 legend.append(el('span',fmt(shown.length)+' of '+fmt(edges.length)+' links · '+fmt(nodes.length)+' devices'));
 frame.append(legend);
 return frame;
}
function overview(main){
 const s=selected.summary,top=selected.topology;
 const stats=el('div',null,'metrics');
 stats.append(metric('devices','Device records',s.devices,fmt(s.with_rows)+' with parsed responses',()=>go('devices')),
  metric('parsed','Parsed requests',s.parsed,'Of '+fmt(s.matched)+' matched · '+fmt(s.rows)+' rows',()=>go('events',{state:'parsed'})),
  metric('withheld','Withheld',s.withheld,'Matched, without an accepted table',()=>go('events',{state:'held'})),
  metric('links','Reciprocal links',top.links.length,fmt(top.considered)+' neighbor observations',()=>go('links')));
 main.append(stats);
 const split=el('div',null,'split');
 const coverage=panel('Reader coverage',null,button('See breakdown →',()=>go('coverage')));
 coverage.append(el('div',fmt(s.events)+' events','leadNumber'));
 const bar=el('div',null,'bar'),line=svg('svg',{viewBox:'0 0 1000 10',preserveAspectRatio:'none','aria-label':'Share of all logged events'});
 let left=0;
 for(const [v,c] of [[s.parsed,'#08796c'],[s.withheld,'#dea050'],[s.published,'#6189ad'],[s.filtered,'#8e73ad'],[s.unknown,'#d5e1e7']]){
   if(!v)continue;
   const w=1000*v/s.events;
   line.append(svg('rect',{x:left,y:0,width:w,height:10,fill:c}));left+=w;
 }
 bar.append(line);coverage.append(bar);
 stat(coverage,'Parsed',s.parsed,()=>go('events',{state:'parsed'}));
 stat(coverage,'Matched but withheld',s.withheld,()=>go('events',{state:'held'}),'warn');
 stat(coverage,'Published text without a reader',s.published,()=>go('coverage'),'blue');
 stat(coverage,'Filtered base only',s.filtered,()=>go('coverage'),'gray');
 stat(coverage,'Other events',s.unknown,()=>go('coverage'),'gray');
 coverage.append(el('p','Each attempt counts. Stored device tables and unprocessed logs are outside the event denominator.','note'));
 split.append(graph(selected),coverage);main.append(split);
 const bottom=el('div',null,'split');
 if(pair){
  const changes=panel('Across the two inputs','Only unique device identifiers with matching hardware and scope are compared.',button('Review changes →',()=>go('changes')));
  stat(changes,'Devices paired',pair.devices.paired||0,()=>go('changes'));
  stat(changes,'Devices seen only later',pair.devices.later_only||0,()=>go('changes',{state:'later_only'}),'blue');
  stat(changes,'Previously readable, now withheld',pair.requests.no_longer_readable||0,()=>go('changes',{state:'no_longer_readable'}),'warn');
  stat(changes,'Requests with different rows',pair.requests.rows_differ||0,()=>go('changes',{state:'rows_differ'}),'blue');
  stat(changes,'Multiple attempts to review',pair.requests.multiple_attempts||0,()=>go('changes',{state:'multiple_attempts'}),'gray');
  bottom.append(changes);
 }else{
  const tasks=panel('Collection tasks','Recorded task states cover the entire export. An entry may lack a corresponding device file.');
  for(const [name,value] of Object.entries(selected.tasks.outcomes).sort((a,b)=>b[1]-a[1]))stat(tasks,name,value,null,name==='ok'?'good':'blue');
  bottom.append(tasks);
 }
 const issues=panel('Withheld requests','Select a reason to see the original positions.',button('View all →',()=>go('events',{state:'held'})));
 for(const [key,count] of Object.entries(s.reasons).sort((a,b)=>b[1]-a[1]).slice(0,5))stat(issues,stateLabel(key),count,()=>go('events',{state:key}),'warn');
 if(!s.withheld)issues.append(el('p','No matched request was withheld. Unmatched requests still require independent review.','note'));
 bottom.append(issues);main.append(bottom);
}
function devicesView(main,filters){
 const data=selected.devices;
 const p=panel('Device records','Numbers follow file order within this input. Open a device for the processed tables, task status and log references.');
 listing(p,['Device','Family','Transport','Evidence','Events','Matched','Parsed','Withheld','Rows'],data,
   d=>[openDevice(d),d.family||'Unmapped',d.transport.toUpperCase(),badge(d.state),fmt(d.counts.events),fmt(d.counts.matched),fmt(d.counts.parsed),fmt(d.counts.withheld),fmt(d.counts.rows)],
   d=>devicePanel(d),d=>[display(d),d.family,d.profile,d.transport,d.address,'#'+d.id,d.state,d.record_sha256,d.log_sha256,d.format],
   [['family','All families',by(data,d=>d.family,x=>x),(d,k)=>d.family===k],
   ['state','All evidence',by(data,d=>d.state,stateLabel),(d,k)=>d.state===k],
   ['format','All formats',by(data,d=>d.format),(d,k)=>d.format===k]],filters);
 main.append(p);
}
function readerKey({d,r}){return d.family+' / '+r.dataset;}
function eventsView(main,filters){
 const data=reqs(selected);
 const p=panel('Matched requests','The event number is local to one device. Open a row for the source line, timing and digest. Recorded forms use an offline reader only.');
 const outcomes=[['parsed','All parsed'],['populated','With rows'],['empty','Verified zero'],['absent','Explicit absence'],['recovered','Archive recovery'],['corrected','Corrected projection'],['held','All withheld'],...by(data.filter(v=>v.r.status!=='parsed'),v=>v.r.status,stateLabel)];
 const dChoices=selected.devices.filter(d=>d.events.length).map(d=>[d.id,display(d)+' · #'+d.id]);
 listing(p,['Reader','Device','Event','Form','Result','Rows','End (ms)','Saved keys'],data,
  ({d,r})=>[button(r.dataset,()=>eventPanel(d,r)),display(d),fmt(r.event),badge(r.match),badge(r.absence_summary?'explicit_absence':r.empty_summary?'verified_zero':r.status),
       r.status==='parsed'?fmt(r.rows):'—',fmt(r.end_ms),r.overlap?badge(r.overlap.state):'—'],
  ({d,r})=>eventPanel(d,r),({d,r})=>[d.label,d.address,d.family,d.profile,r.dataset,r.request,r.status,r.source_sha256,r.command_sha256,r.rows_sha256,'#'+d.id],
  [['state','All outcomes',outcomes,({r},v)=>v==='held'?r.status!=='parsed':v==='empty'?!!r.empty_summary:v==='absent'?!!r.absence_summary:v==='populated'?r.status==='parsed'&&r.rows>0:v==='recovered'?!!r.archive_recovery:v==='corrected'?!!r.detail_correction:r.status===v],
   ['reader','All readers',by(data,readerKey,x=>x), (item,v)=>readerKey(item)===v],
   ['match','All forms',by(data,x=>x.r.match,stateLabel),({r},v)=>r.match===v],
   ['device','All devices',dChoices,({d},v)=>String(d.id)===v]],filters);
 main.append(p);
}
function linksView(main,filters){
 const t=selected.topology, current=selected;
 const data=t.links.map((edge,i)=>({edge,state:linkStatus(current,i+1),i:i+1}));
 const p=panel('Link evidence','Only opposite port pairs with a shared protocol and unique address owners qualify. Select a row for both supporting observations.');
 const byDevice=new Set(data.flatMap(d=>[d.edge.a.device,d.edge.b.device]));
 const dChoices=current.devices.filter(d=>byDevice.has(d.id)||d.id===Number(filters.device)).map(d=>[d.id,display(d)+' · #'+d.id]);
 const desc=end=>display(devices(current,end.device));
 const port=end=>end.port||compact(end.port_key);
 const chart=el('div');
 function diagram(device){chart.replaceChildren(graph(current,true,device))}
 diagram(Number(filters.device||0));
 main.append(chart,p);
 listing(p,['Link','First device','Port or hash','Second device','Port or hash','Protocol','Comparison'],data,
   ({edge,state,i})=>[button('#'+i,()=>linkPanel(edge,current)),desc(edge.a),port(edge.a),desc(edge.b),port(edge.b),edge.protocols.join(' + ').toUpperCase(),badge(state)],
   ({edge})=>linkPanel(edge,current),({edge,state})=>[desc(edge.a),desc(edge.b),port(edge.a),port(edge.b),...edge.protocols,state],
   [['device','All endpoints',dChoices,({edge},v)=>[edge.a.device,edge.b.device].includes(Number(v))],
    ['state','All evidence',by(data,d=>d.state,stateLabel),(d,v)=>d.state===v]],filters);
 const selector=$('filter-device');
 selector.addEventListener('change',()=>diagram(Number(selector.value)));
 p.querySelector('.tools button').addEventListener('click',()=>diagram(0));
 const other=panel('Unpaired neighbor rows','These counts are observations. They do not establish a missing physical link.');
 for(const [key,count] of Object.entries(t.unpaired))stat(other,words(key),count,null,'gray');
 main.append(other);
}
function comparisonPanel(item){
 const p=item.pair,entry=item.entry;
 const a=p.earlier?devices(earlier,p.earlier):null,b=p.later?devices(latest,p.later):null;
 const body=dialog(entry?entry.dataset:'Device comparison',stateLabel(item.state));
 body.append(properties([['Earlier device',a?openDevice(a,earlier):'—'],['Later device',b?openDevice(b,latest):'—'],['Identity',badge(p.state)]]));
 if(reasons[p.state])body.append(el('p',reasons[p.state],'note warn'));
 if(p.request_scope&&p.request_scope!=='matched_requests')body.append(el('p',p.request_scope==='api_record'?'API record. This comparison uses saved tables only.':'Matching processed records. No reviewed CLI reader is available for this family.','note warn'));
 if(entry){
  if(reasons[entry.state])body.append(el('p',reasons[entry.state],'note warn'));
  for(const [d,source,key] of [[a,earlier,'earlier'],[b,latest,'later']]){
    const choices=entry[key].map(i=>d.events.find(r=>r.event===i));
    body.append(el('h3',roleName(source)+' · '+fmt(choices.length)+(choices.length===1?' attempt':' attempts')),sheet(['Event','Status','Rows','Input line','Row digest'],choices,r=>[
        button('#'+r.event,()=>eventPanel(d,r,source)),badge(r.status),r.status==='parsed'?fmt(r.rows):'—',fmt(r.first),compact(r.rows_sha256)
    ]));
  }
 }
 if(p.tables){
   body.append(el('h3','Distinct keys in processed device tables'),
    el('p','Both tables must be present. A skipped row on either side blocks the one-sided counts. Repeated keys count once.'),
    sheet(['Table','State','Earlier only','Shared','Later only','Skipped (earlier / later)'],Object.entries(p.tables),([k,v])=>[fields[k],badge(v.state),fmt(v.earlier_only),fmt(v.shared),fmt(v.later_only),fmt(v.earlier_skipped)+' / '+fmt(v.later_skipped)]));
 }
}
function changesView(main,filters){
 const items=[];
 for(const p of pair.pairs){
   const a=p.earlier?devices(earlier,p.earlier):null,b=p.later?devices(latest,p.later):null;
   const item={pair:p,a:a?display(a):'—',b:b?display(b):'—'};
   items.push({...item,state:p.state,entry:null});
   for(const entry of p.requests||[])items.push({...item,state:entry.state,entry});
 }
 const split=el('div',null,'split');
 const p=panel('Evidence changes','One device row per pairing, plus one row per distinct request on comparable devices. A difference can reflect timing, collection scope or hardware state.');
 const l=panel('Device identity','Pairing requires a unique recorded device ID, matching hardware value, family and connection type.');
 for(const [k,v] of Object.entries(pair.devices))stat(l,stateLabel(k),v,()=>go('changes',{state:k}),k==='paired'?'good':'warn');
 const links=panel('Link comparison','Four-way matching uses the two paired device records and exact interface names at both ends.');
 for(const [k,f] of Object.entries(pair.links))if(f.length||k==='shared')stat(links,words(k),f.length,()=>go('links',{state:k},k.includes('earlier')?earlier:latest),k==='shared'?'good':'warn');
 split.append(l,links);main.append(split,p);
 const terms=el('div',null,'btns');
 for(const [k,v] of Object.entries(pair.requests))if(v>0)terms.append(button(stateLabel(k)+' · '+fmt(v),()=>go('changes',{state:k}),'pill'));
 p.append(terms);
 const label=(src,which,position)=>{
     if(!position||!src||!position.length)return '—';
     if(position.length>1)return fmt(position.length)+' attempts';
     const row=devices(src,which).events.find(v=>v.event===position[0]);
     return row.status==='parsed'?fmt(row.rows)+' rows':stateLabel(row.status);
 };
 listing(p,['Reader / device','Earlier','Later','Comparison','Earlier result','Later result'],items,
   item=>[button(item.entry?.dataset||'Device',()=>comparisonPanel(item)),item.a,item.b,badge(item.state),
       label(earlier,item.pair.earlier,item.entry?.earlier),label(latest,item.pair.later,item.entry?.later)],
   comparisonPanel,i=>[i.a,i.b,i.state,i.entry?.dataset,i.entry?.command_sha256],
   [['state','All comparisons',by(items,i=>i.state,stateLabel),(i,v)=>i.state===v],
     ['kind','All positions',[['device','Device identities'],['request','Requests']],(i,v)=>Boolean(i.entry)===(v==='request')]],filters);
}
const gapLabels={
 reported_error:'Recorded failure',delivery_unknown:'Delivery unknown',unconfirmed_frame:'Unconfirmed boundaries',
 session_setup:'Session setup',capability_probe:'Capability probe',blank:'Empty reply',
 flow_export_disabled:'Main-cache flow export disabled',
 diagnostic_marker:'Diagnostic marker',terminal_control:'Terminal controls or encoding',nonempty:'Other nonempty replies'
};
function gapKeys(gaps){
 return properties(Object.entries(gaps).sort((a,b)=>b[1]-a[1]).map(([k,v])=>[gapLabels[k]||words(k),fmt(v)]));
}
function gapView(source){
 const s=source.summary;
 const p=panel('Why requests remain unmatched','Each attempt without a reader contributes to one group. Delivery and framing problems take precedence. A diagnostic marker can occur alongside data. Other nonempty replies still need a reader.');
 p.append(el('div',fmt(s.events-s.matched)+' unmatched events','leadNumber'),gapKeys(s.gaps));
 if(s.archive_corrected)p.append(el('p',fmt(s.archive_corrected)+' prior projections were corrected against their printed fields. These remain an archive-only result.','note'));
 if(s.archive_recovered)p.append(el('p',fmt(s.archive_recovered)+' results used archive-only recovery. They cannot restore a response file.','note'));
 if(s.verified_absence)p.append(el('p',fmt(s.verified_absence)+' replies explicitly reported absence for their selected operation. These are separate from printed zeros.','note'));
 if(s.verified_empty)p.append(el('p',fmt(s.verified_empty)+' accepted tables reported an explicit zero. These are counted separately from empty replies.','note'));
 return p;
}
function publishedView(source){
 const data=[...source.published,...source.filtered].sort((a,b)=>(b.gaps.nonempty||0)-(a.gaps.nonempty||0)||b.devices-a.devices||b.events-a.events);
 const p=panel('Public requests without a table reader',
  'Ordered by other nonempty replies, then devices and event count. Filtered matches display just the published base. No unknown text is shown.');
 function show(entry){
  const b=dialog(entry.request,(entry.relation==='filtered'?'Filtered base':'Public matrix match')+' · '+entry.family);
  b.append(properties([['Matrix rows',entry.matrix.join(', ')],['Devices',fmt(entry.devices)],
    ['Recorded events',fmt(entry.events)],['Recorded errors',fmt(entry.errors)],
    ['Classification',entry.session?'Known optional session setup':'No enabled table reader']]));
  if(entry.relation==='filtered')b.append(el('p','The base matches the public text and the omitted ending matches a known filter. The full request differs. Its output could also differ.','note warn'));
  b.append(el('h3','Recorded outcomes'),gapKeys(entry.gaps));
  const a=el('a','Open public family matrix ↗');
  a.href=model.matrix[entry.family];a.rel='noopener noreferrer';a.target='_blank';b.append(a);
  const hits=source.devices.flatMap(d=>d.unbound.filter(v=>v.sha256===entry.sha256&&d.family===entry.family).map(v=>({d,v})));
  b.append(el('h3','Source positions'),el('p','Up to three sample lines per device. No response content is included.'),
    sheet(['Device','Events','Errors','Log lines'],hits,({d,v})=>[openDevice(d,source),fmt(v.events),fmt(v.errors),v.lines.join(', ')]),
    proof('Complete saved request SHA-256',entry.sha256));
 }
 listing(p,['Public text','Family','Devices','Events','Nonempty¹','Match'],data,
   d=>[button(d.request,()=>show(d)),d.family,fmt(d.devices),fmt(d.events),fmt(d.gaps.nonempty||0),
       d.session?badge('setup','blue'):badge(d.relation==='filtered'?'filtered':'exact')],show,d=>[d.request,d.family,d.sha256,d.matrix.join(' ')],
   [['family','All families',by(data,d=>d.family,x=>x),(d,k)=>d.family===k],
    ['relation','All references',[['published','Same text'],['filtered','Filtered base']],(d,k)=>d.relation===k],
    ['purpose','All requests',[['table','Without known session setup'],['setup','Known session setup']],(d,k)=>d.session===(k==='setup')]]);
 p.append(el('p','¹ Other nonempty replies after screening for delivery, boundaries, setup, terminal controls and diagnostic markers.','note'));
 return p;
}
function readerView(source){
 const data=source.readers;
 const p=panel('Results by reader','Each matched attempt is counted once under With rows, Verified zero, Explicit absence or Withheld. Recovery is a subset of accepted results. Select a reader or a count to see the original positions.');
 p.id='reader-outcomes';
 const open=(r,state='')=>go('events',{reader:r.family+' / '+r.dataset,state},source);
 const number=(r,key,state)=>r[key]?button(fmt(r[key]),()=>open(r,state)):'0';
 listing(p,['Reader','Family','Devices','Attempts','With rows','Verified zero','Explicit absence','Withheld','Rows','Recovery','Corrected','Most common hold'],data,
    r=>[button(r.dataset,()=>open(r)),r.family,fmt(r.devices),fmt(r.matched),
     number(r,'populated','populated'),number(r,'empty','empty'),number(r,'absent','absent'),number(r,'withheld','held'),fmt(r.rows),
     number(r,'recovered','recovered'),number(r,'corrected','corrected'),r.most_common_hold?button(stateLabel(r.most_common_hold)+' · '+fmt(r.reasons[r.most_common_hold]),()=>open(r,r.most_common_hold)):'—'],
    r=>open(r),r=>[r.family,r.dataset,...Object.keys(r.reasons)],
    [['family','Reader families',by(data,r=>r.family,x=>x),(r,k)=>r.family===k],
    ['set','All reader outcomes',[['withheld','With holds'],['empty','With verified zeros'],['absent','With explicit absence'],['recovered','With recoveries'],['corrected','With corrections']],(r,k)=>r[k]>0]],
    {prefix:'readers-'});
 return p;
}
function coverageView(main){
 const p=panel('Collection by family','This view counts observed events, including repeated attempts. A catalog match and a saved spelling are distinct. Neither establishes a complete reply.');
 const data=Object.entries(selected.families).sort((a,b)=>b[1].events-a[1].events);
 p.append(sheet(['Family','Devices','Events','Exact','Offline','Parsed','Withheld','Published only','Filtered base','Other'],data,
    ([key,n])=>[key!=='unassigned'?button(key,()=>go('devices',{family:key})):'Unmapped',...[n.devices,n.events,n.exact,n.offline,n.parsed,n.withheld,n.published,n.filtered,n.unknown].map(fmt)]));
 const formats=panel('How requests were recovered','Structured records are linked to the device and its task. Legacy entries are inferences between matching prompts. API-only device records remain outside CLI coverage.');
 formats.append(sheet(['Format','Devices','Events','Parsed exact','Parsed offline','Withheld','Rows'],Object.entries(selected.formats),
    ([k,v])=>[k==='unassigned'?'No session review':words(k),...[v.devices,v.events,v.exact_parsed,v.offline_parsed,v.withheld,v.rows].map(fmt)]));
 const note=el('p','Published only requires a whole request match. Filtered base means an exact public prefix followed by a recognized filter. Both remain outside reader coverage.','note');p.append(note);
 const t=panel('Saved device tables','These values come directly from device records. They can include data outside any one response or CLI request.');
 const fieldsData=Object.entries(fields).map(([key,name])=>{
    const docs=selected.devices.map(d=>d.tables[key]);
    const count=state=>fmt(docs.filter(v=>v.status===state).length);
    const sum=k=>fmt(docs.reduce((s,v)=>s+(v[k]||0),0));
    return [name,count('present'),count('absent'),count('invalid'),sum('rows'),docs.some(r=>'skipped'in r)?sum('skipped'):'—'];
 });
 t.append(sheet(['Table','Present','Absent','Invalid','Rows','Unprojected'],fieldsData,row=>row));
 const tasks=panel('Collection task states','Includes attempts that did not result in a device record. The statuses were saved by the source system.');
 tasks.append(sheet(['Recorded status','Total','Without device record'],Object.entries(selected.tasks.outcomes),([key,n])=>[key,fmt(n),fmt(selected.tasks.without_device[key]||0)]));
 main.append(readerView(selected),p,gapView(selected),publishedView(selected),formats,t,tasks);
}
function draw(filters={}){
 const main=$('content');main.replaceChildren();
 $('version').textContent='v'+model.version;
 $('title').textContent=pair?'Snapshot comparison':'Collection review';
 $('context').textContent=roleName(selected)+' · '+meta(selected);
 $('privacy').textContent=(model.identified?'Private report · device labels visible. ':'Device names and addresses hidden. ')+'Keep reports, response hashes and operational data private.';
 $('switch').hidden=!pair;
 $('switch').replaceChildren();
 for(const s of inputs){
   const control=button(roleName(s),()=>go(view,{},s),'');
   control.setAttribute('aria-pressed',String(s===selected));
   control.append(el('small',compact(s.source.sha256)));
   $('switch').append(control);
 }
 $('changeDownload').hidden=!pair;
 $('tabs').replaceChildren();
 for(const [key,title] of Object.entries(views)){
   if(!pair&&key==='changes')continue;
   const control=button('',()=>go(key),'');
   control.append(icon(key),title);control.dataset.view=key;
   if(key===view)control.setAttribute('aria-current','page');
   $('tabs').append(control);
 }
 ({overview,devices:devicesView,events:eventsView,links:linksView,changes:changesView,coverage:coverageView})[view](main,filters);
}
$('close').onclick=()=>$('detail').close();
$('receipt').onclick=sourceDetails;
document.querySelector('.logo').onclick=e=>{e.preventDefault();go('overview')};
window.addEventListener('hashchange',()=>{if(!positionFromLink())go('overview',{},latest);});
if(!positionFromLink())draw();
