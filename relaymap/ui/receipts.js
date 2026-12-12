// Version-3 run history. No carried session is counted as a fresh attempt.
const receiptBanner=element('div',null,'notice');
$('metrics').before(receiptBanner);
function receiptInfo() {
  receiptBanner.replaceChildren();
  const parent=run.continuation;
  receiptBanner.hidden=!parent;
  if (parent) {
    receiptBanner.append(element('strong','Continued collection · '+number(parent.retained.length)+' retained devices'),
      element('p','Completed device evidence is from recovery '+parent.id.slice(0,12)+'. Contact totals refer only to this continuation. Device-level times and deliveries refer to the original session for retained devices.'),
      element('p',parent.retained.length?'Retained: '+parent.retained.slice(0,8).join(', ')+(parent.retained.length>8?'…':''):'The interrupted devices were collected again.'));
  }
}
$('snapshotPicker').addEventListener('change',receiptInfo);
receiptInfo();

// A report never embeds a raw command body. A local file is displayed only
// after the browser has matched its SHA-256 against this exact response.
function attachRawProof() {
  const detail=$('detail');
  if (!dialog.open || !detail.querySelector('.detailTitle') || detail.querySelector('#rawProof')) return;
  const key=detail.querySelector('h3')?.textContent;
  const name=$('modalTitle').textContent;
  const expected=detail.querySelector('.hash')?.textContent.match(/[0-9a-f]{64}/)?.[0];
  if (!expected) return;
  const sources=runs.flatMap((snapshot,i)=>snapshot.devices.flatMap((d,n)=>{
    if (d.name!==name || !d.results.some(r=>r.dataset===key && r.sha256===expected)) return [];
    const period=runs.length===2 ? (i===0?'Before':'After') : 'Run';
    return [period+' · raw/'+n+'-'+key+'.bin'];
  }));
  if (!sources.length) return;
  const proof=element('details');
  proof.id='rawProof';
  const summary=element('summary','Verify a raw response file','link');
  const explanation=element('p','Choose the matching local file. Only the first 64 KiB will be displayed after verification.','muted');
  const picker=element('input');
  picker.type='file';
  picker.accept='.bin';
  picker.setAttribute('aria-label','Choose local response body');
  const message=element('p',null,'muted');
  message.setAttribute('role','status');
  const box=element('pre',null,'rawDisplay');
  box.hidden=true;
  let current=0;
  picker.onchange=async()=>{
    const sequence=++current;
    box.hidden=true;
    box.textContent='';
    message.textContent='';
    const file=picker.files[0];
    if (!file) return;
    if (file.size>16*1024*1024) {
      message.textContent='File exceeds the maximum capture size.';
      return;
    }
    if (!globalThis.crypto?.subtle) {
      message.textContent='This browser cannot verify a local SHA-256. Use the inspect command.';
      return;
    }
    try {
      const bytes=await file.arrayBuffer();
      const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
        .map(value=>value.toString(16).padStart(2,'0')).join('');
      if (sequence!==current || !proof.isConnected || !dialog.open) return;
      if (hash!==expected) {
        message.textContent='SHA-256 mismatch. This file does not match the recorded response.';
        return;
      }
      message.textContent='SHA-256 verified · '+number(bytes.byteLength)+' bytes'+
        (bytes.byteLength>65536?' · truncated preview':'');
      box.textContent=new TextDecoder().decode(bytes.slice(0,65536))
        .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g,'�');
      box.hidden=false;
    } catch {
      message.textContent='Could not read or verify this local file.';
    }
  };
  proof.append(summary);
  proof.ontoggle=()=>{
    if (proof.open) {
      proof.append(explanation,...sources.map(s=>element('code',s,'hash')),picker,message,box);
    } else {
      current++;
      box.hidden=true;
      box.textContent='';
      picker.value='';
      message.textContent='';
      proof.replaceChildren(summary);
    }
  };
  detail.querySelector('.hash').after(proof);
}
new MutationObserver(attachRawProof).observe($('detail'),{childList:true});
dialog.addEventListener('close',()=>$('rawProof')?.remove());

function showDiscovery() {
  if (!dialog.open || !$('datasets').querySelector('[data-key="@session"][aria-pressed=true]')) return;
  const panel=$('detail');
  if (panel.querySelector('#discoveryProof') || !panel.querySelector('.facts')) return;
  const index=runs.length===2 ? ($('identity').textContent.startsWith('Before') ? 0 : 1) : active;
  const snapshot=runs[index];
  const reason=snapshot.discovery?.find(d=>d.device===$('modalTitle').textContent);
  if (!reason) return;
  const box=element('section',null,'info');
  box.id='discoveryProof';
  const carried=snapshot.continuation?.retained.includes(reason.device);
  box.append(element('strong',(carried?'Retained · ':'')+'Discovery · '+human(reason.reason)+
    (reason.round==null?'':' · Round '+reason.round)));
  if (reason.eligible_via.length) box.append(element('p','Approved evidence sources · '+reason.eligible_via.map(human).join(', ')));
  for (const ref of reason.evidence) {
    const line=element('p');
    line.append(button(ref.device+' · '+human(ref.dataset)+' · Row '+ref.row+' →',
      ()=>inspect(ref.device,ref.dataset,ref.row,index)));
    box.append(line);
  }
  if (reason.eligible_rows>reason.evidence.length) box.append(element('p','First '+reason.evidence.length+' of '+reason.eligible_rows+' matches shown.'));
  if (reason.conflicts) box.append(element('p',reason.conflicts+' conflicting identity reports excluded.'));
  panel.querySelector('.facts').after(box);
}
new MutationObserver(showDiscovery).observe($('detail'),{childList:true});
