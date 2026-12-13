// All statements apply to a saved display. Never infer current connectivity.
function iosHealthEvidence(panel,result){
  const scope=result.health_context;
  if(result.dataset==='clock'){
    const message={
      asterisk:'An asterisk precedes the time. The device marked this time as unauthoritative.',
      period:'A period precedes the time. Treat its synchronization status with caution.',
      unmarked:'The time has no leading symbol.'
    }[scope[0].state];
    panel.append(note('Clock marker',message+' The displayed timezone is a label. No conversion or accuracy check was performed.','notice'));
  }else if(result.dataset==='memory'){
    panel.append(note('Memory pools',number(scope.length)+' pools were reported. Each pool passed its own used + free = total check. Do not add independent pool totals together.','info'));
  }else if(result.dataset==='ntp'){
    const zero=scope.filter(r=>r.state==='reach_zero').length;
    const codes=new Map();
    scope.forEach((item,i)=>{if(item.role)codes.set(result.rows[i].mode_code,item.role);});
    const labels=Array.from(codes,([code,meaning])=>code+' '+meaning);
    if(result.rows.some(r=>r.configured))labels.push('~ configured');
    panel.append(note('Association display',number(zero)+' of '+number(scope.length)+' rows report zero octal reach. '+
      (labels.length?'Symbols in this display · '+labels.join(' · ')+'. ':'')+
      'The reach field is historical. It cannot establish current connectivity.',zero?'notice':'info'));
  }
}

function iosHealthChange(body,row){
  body.append(note('Display context changed',number(row.health_context_changes)+' matching rows have different clock markers, pool notes or association legends. Inspect the two saved replies.','notice'));
}
