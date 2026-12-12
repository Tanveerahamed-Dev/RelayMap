// Packed pages stay inside this document. Decode one bounded gzip member at
// a time and confirm the exact number of rows before enabling any analysis.
async function unrollTables(model) {
  const banner=document.getElementById('loading');
  const tables=[];
  for (const snapshot of model.runs) for (const device of snapshot.devices) {
    for (const result of device.results) if (result.pages) tables.push(result);
  }
  if (typeof DecompressionStream!=='function') throw new Error('No gzip decoder');
  let total=0, complete=0;
  for (const result of tables) total+=result.pages.length;
  const decoder=new TextDecoder('utf-8',{fatal:true});
  for (const result of tables) {
    let count=0;
    result.rows=[];
    for (const block of result.pages.blocks) {
      if (!Number.isSafeInteger(block.size)||block.size<1||block.size>8388608) throw new Error('Invalid length');
      const data=atob(block.gzip);
      const bytes=new Uint8Array(data.length);
      for (let n=0;n<data.length;n++) bytes[n]=data.charCodeAt(n);
      const stream=new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
      const output=new Uint8Array(block.size);
      let offset=0;
      for (;;) {
        const {value,done}=await stream.read();
        if (done) break;
        if (offset+value.length>output.length) {
          await stream.cancel();
          throw new Error('Page too long');
        }
        output.set(value,offset);
        offset+=value.length;
      }
      if (offset!==block.size) throw new Error('Truncated page');
      const page=JSON.parse(decoder.decode(output));
      if (!Array.isArray(page.rows) || page.rows.length!==block.count || block.count>1024) throw new Error('Row mismatch');
      result.rows.push(...page.rows);
      if (page.route_index) {
        if (!Array.isArray(page.route_index)||page.route_index.length>block.count) throw new Error('Index mismatch');
        if (!result.route_index) result.route_index=[];
        result.route_index.push(...page.route_index);
      }
      block.gzip='';
      count+=page.rows.length;
      complete+=page.rows.length;
      banner.textContent='Opening offline evidence · '+complete.toLocaleString()+' of '+total.toLocaleString()+' packed rows';
    }
    if (count!==result.pages.length) throw new Error('Incomplete table');
    delete result.pages;
  }
  banner.hidden=true;
  document.getElementById('workspaceApp').hidden=false;
}

async function startWorkspace() {
  const source=document.getElementById('snapshot');
  const model=JSON.parse(source.textContent);
  source.textContent='';
  await unrollTables(model);
  showWorkspace(model);
}

startWorkspace().catch(()=>{
  const error=document.getElementById('loading');
  error.hidden=false;
  error.textContent='Could not open the complete table set. Use a browser with gzip stream support and verify the snapshot with RelayMap.';
  document.getElementById('workspaceApp').hidden=true;
});
