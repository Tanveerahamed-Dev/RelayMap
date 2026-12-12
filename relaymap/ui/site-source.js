const assignedNotice=element('section',null,'info');
assignedNotice.id='assignedNotice';
$('metrics').before(assignedNotice);
function siteLabel(){
  const stamp=run.site_job;
  assignedNotice.hidden=!stamp;
  assignedNotice.replaceChildren();
  if(!stamp)return;
  assignedNotice.append(element('strong',stamp.site+' · Site collection'),
    element('p','Batch '+stamp.batch.slice(0,12)+' · '+human(stamp.method)),
    button('Assignment details →',()=>{
      showModal('Site assignment',stamp.site,false);
      $('detail').append(keyValues([['Site',stamp.site],['Collection method',human(stamp.method)],
        ['Batch',stamp.batch],['Snapshot ID',run.id]]),
        element('h3','Job SHA-256'),element('code',stamp.sha256,'hash'),
        note('Check assignment','Compare this hash with the site job in the independently reviewed manifest.','info'));
    }));
}
$('snapshotPicker').addEventListener('change',siteLabel);
siteLabel();
