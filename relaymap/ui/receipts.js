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
