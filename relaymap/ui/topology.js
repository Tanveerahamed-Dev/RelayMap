// Directed observations are the source of truth. Circuits retain their original row references.
function ranked() {
  const counts=new Map(devices.map(d=>[d.name,0]));
  for (const pair of run.circuits) {
    for (const name of [pair.source,pair.target]) if (counts.has(name)) counts.set(name,counts.get(name)+1);
  }
  return [...devices].sort((a,b)=>counts.get(b.name)-counts.get(a.name)||sorter.compare(a.name,b.name));
}
function adjacent(name, pair) {
  if (pair.source!==name && pair.target!==name) return null;
  const forward=pair.source===name;
  return {
    peer:forward ? pair.target : pair.source,
    local:forward ? pair.local_port : pair.remote_port,
    remote:forward ? pair.remote_port : pair.local_port,
    pair,forward,
    detail:links[pair.observations[0]-1]
  };
}
function card(device, refocus, missing) {
  const block = refocus && device ? button('',()=>refocus(device.name),'node') : element('div',null,'node');
  if (!refocus) block.classList.add('focus');
  if (!device) block.classList.add('unmatched');
  const head=element('div',null,'nodeHead');
  head.append(icon('devices',17),element('strong',device?.name || missing?.neighbor || 'Unknown device'));
  block.append(head,element('code',device?.host || missing?.address || 'No address'),
               device ? badge(device.status) : tag(human(missing?.match),'warn'));
  return block;
}
function topology() {
  const area=$('custom'), holder=$('table'), pages=$('pages');
  area.hidden=false;
  const rankedDevices=ranked();
  if (!rankedDevices.length) {
    holder.append(note('No devices','An observed network needs a device record.'));
    return;
  }
  const focus=picker(devices.map(d=>[d.name,d.name]),rankedDevices[0].name,'focusDevice');
  const tools=element('div',null,'topoTools');
  const data=button('Inspect evidence →',()=>inspect(focus.value));
  data.id='focusData';
  const modes=element('div',null,'toggle');
  const nearby=button('Neighborhood',()=>setMode(false),'segmentBtn');
  const entire=button('All devices',()=>setMode(true),'segmentBtn');
  modes.append(nearby,entire);
  const count=element('span',null,'muted');
  count.id='mapCount';
  let whole=false;
  function setMode(all) {
    whole=all;
    entire.setAttribute('aria-pressed',String(all));
    nearby.setAttribute('aria-pressed',String(!all));
    draw();
  }
  function refocus(name) {focus.value=name; setMode(false);}
  function draw() {
    holder.replaceChildren();
    pages.replaceChildren();
    if (whole) {
      count.textContent=number(devices.length)+' devices';
      return networkMap(holder,focus.value,refocus);
    }
    const pairs=run.circuits.map(p=>adjacent(focus.value,p)).filter(Boolean);
    count.textContent=number(pairs.length)+(pairs.length===1?' port pair':' port pairs');
    if (!pairs.length) {
      holder.append(note('No recorded neighbors','Connectivity is unknown. Inspect LLDP and CDP coverage.'));
      return;
    }
    let page=0;
    const size=6, total=pairs.length;
    function group() {
      const tree=element('div',null,'tree');
      const branches=element('div',null,'branches');
      const list=pairs.slice(page*size,(page+1)*size);
      for (const mobile of [false,true]) {
        const height=122*list.length;
        const drawing=svg('svg',{class:mobile?'narrow':'wide',viewBox:'0 0 1000 '+height,
          preserveAspectRatio:'none','aria-hidden':'true'});
        list.forEach(({pair},i)=>{
          const y=61+i*122;
          const path=mobile?'M29 0 V'+(y-15)+' Q29 '+y+' 66 '+y+' H720'
             :'M0 '+height/2+' C90 '+height/2+' 65 '+y+' 170 '+y+' H795';
          const wire=svg('path',{d:path,fill:'none',stroke:!pair.target?'#be852c':pair.both_ends?'#319e96':'#7394af',
            'stroke-width':1.9,'vector-effect':'non-scaling-stroke'});
          if (!pair.both_ends) wire.setAttribute('stroke-dasharray','6 5');
          drawing.append(wire);
        });
        branches.append(drawing);
      }
      for (const {peer,local,remote,pair,forward,detail} of list) {
        const port=button('',()=>inspect(detail.source,detail.protocol.toLowerCase()),'segment');
        const arrow=pair.both_ends?' ↔ ':forward?' → ':' ← ';
        port.append(element('strong',label(local)+arrow+label(remote)),element('span',
          pair.protocols.join(' + ')+' · '+(pair.both_ends?'Both ends':'One end')));
        port.title='Inspect '+detail.source+' '+detail.protocol+' evidence';
        const branch=element('div',null,'branch');
        branch.append(port,card(byName.get(peer),refocus,detail));
        branches.append(branch);
      }
      tree.append(card(byName.get(focus.value)),branches);
      holder.replaceChildren(tree,legend());
      if (total>size) {
        const bar=element('div',null,'pages');
        const prev=button('Previous',()=>{page--;group();},'outline compact');
        const next=button('Next',()=>{page++;group();},'outline compact');
        prev.disabled=page===0;
        next.disabled=(page+1)*size>=total;
        bar.append(element('span',number(page*size+1)+'–'+number(page*size+list.length)+' of '+number(total)),prev,next);
        pages.replaceChildren(bar);
      }
    }
    group();
  }
  focus.addEventListener('change',draw);
  tools.append(field('Focus device',focus),data,count,modes);
  area.append(tools);
  setMode(false);
}
function legend() {
  const row=element('div',null,'legend');
  row.append(element('span','Both ends reported','solid'),element('span','One end reported','dashed'),
             element('span','Select a device to refocus. Port labels open the evidence.'));
  return row;
}
function networkMap(holder,focus,refocus) {
  // An explicit bound keeps a large inventory responsive and never hides a network subset.
  if (devices.length>90 || run.circuits.length>600) {
    holder.append(note('Use Neighborhood for this snapshot',
      'The full map supports 90 devices and 600 port pairs. The Neighbors table includes every observation.'));
    return;
  }
  const graph=new Map(devices.map(d=>[d.name,new Set()]));
  for (const edge of run.circuits) if (graph.has(edge.target)) {
    graph.get(edge.source).add(edge.target);
    graph.get(edge.target).add(edge.source);
  }
  const layers = [];
  const seen = new Set([focus]);
  let pending = [focus];
  while (pending.length) {
    const layer = pending;
    pending=[];
    layers.push(layer);
    for (const name of layer) for (const neighbor of graph.get(name)) {
      if (!seen.has(neighbor)) {seen.add(neighbor);pending.push(neighbor);}
    }
  }
  const others=devices.filter(d=>!seen.has(d.name)).map(d=>d.name);
  if (others.length) layers.push(others);
  const height=Math.max(320,...layers.map(layer=>layer.length*100+64));
  const width=Math.max(640,layers.length*315+44);
  const pos=new Map();
  const map=svg('svg',{viewBox:'0 0 '+width+' '+height,width,height,role:'group',
    'aria-label':'All devices with matched neighbor reports'});
  layers.forEach((layer,x)=>layer.forEach((name,y)=>{
    const px=(x+.5)*width/layers.length;
    const py=height/2+(y-(layer.length-1)/2)*100;
    pos.set(name,[px,py]);
  }));
  const linked=run.circuits.filter(p=>pos.has(p.target));
  const counts=new Map();
  function interactive(node, title, act) {
    node.setAttribute('tabindex',0);
    node.setAttribute('role','button');
    node.setAttribute('aria-label',title);
    const tip=svg('title',{});
    tip.textContent=title;
    node.append(tip);
    node.addEventListener('click',act);
    node.addEventListener('keydown',e=>{
      if (['Enter',' '].includes(e.key)) {e.preventDefault();act();}
    });
  }
  for (const pair of linked) {
    const [x1,y1]=pos.get(pair.source),[x2,y2]=pos.get(pair.target);
    const key=JSON.stringify([pair.source,pair.target].sort());
    const ordinal=counts.get(key)||0;
    counts.set(key,ordinal+1);
    const tweak=Math.ceil(ordinal/2)*(ordinal%2?1:-1)*22;
    const path=x1===x2 ? 'M'+x1+' '+y1+' C'+(x1+160+tweak)+' '+y1+' '+(x2+160+tweak)+' '+y2+' '+x2+' '+y2
      : 'M'+x1+' '+y1+' C'+(x1+x2)/2+' '+(y1+tweak)+' '+(x1+x2)/2+' '+(y2+tweak)+' '+x2+' '+y2;
    const line=svg('path',{d:path,fill:'none',stroke:pair.both_ends?'#369f96':'#708faa',
      'stroke-width':2.8,'stroke-dasharray':pair.both_ends?'none':'6 5'});
    const report=links[pair.observations[0]-1];
    const caption=pair.source+' '+label(pair.local_port)+' / '+pair.target+' '+label(pair.remote_port);
    interactive(line,caption,()=>inspect(report.source,report.protocol.toLowerCase(),report.row));
    map.append(line);
  }
  for (const d of devices) {
    const [x,y]=pos.get(d.name);
    const node=svg('g',{transform:'translate('+x+' '+y+')'});
    const fill=d.name===focus?'#103c4b':'#ffffff';
    node.append(svg('rect',{x:-102,y:-33,width:204,height:66,rx:11,stroke:'#b6d1d6',fill}));
    const color=d.status==='complete'?'#11aa8c':d.status==='partial'?'#d7922a':'#dc5953';
    node.append(svg('circle',{cx:-82,cy:-9,r:5,fill:color}));
    for (const [line,value] of [d.name,d.host].entries()) {
      const text=svg('text',{x:-68,y:line===0?-4:17,'font-size':line===0?14:12,
        fill:d.name===focus?'white':line===0?'#0e3043':'#547081','font-weight':line===0?650:400});
      text.textContent=value.length>20 ? value.slice(0,19)+'…' : value;
      node.append(text);
    }
    interactive(node,d.name+' '+d.host+' '+d.status,()=>refocus(d.name));
    map.append(node);
  }
  const panel=element('div',null,'mapScroll');
  panel.tabIndex=0;
  panel.append(map);
  const tools=element('div',null,'mapZoom');
  let zoom=1;
  function resize(factor) {
    zoom=Math.min(2.5,Math.max(.12,factor));
    map.setAttribute('width',Math.ceil(width*zoom));
    map.setAttribute('height',Math.ceil(height*zoom));
  }
  function fit() {resize(Math.min(1.3,panel.clientWidth/width,580/height));}
  tools.append(button('−',()=>resize(zoom/1.25),'square'),button('Fit',fit,'outline compact'),
               button('+',()=>resize(zoom*1.25),'square'),element('span',number(linked.length)+' matched port pairs · '+
                 number(run.circuits.length-linked.length)+' unresolved pairs omitted'));
  holder.append(tools,panel,legend());
  fit();
}
