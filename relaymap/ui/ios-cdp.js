// Keep the native NTC column visible and distinguish the separate IOS section.
function cdpEvidence(panel, result, platform) {
  const roles = new WeakMap();
  let explicit = 0;
  result.rows.forEach((row, i) => {
    const context = result.cdp_context[i];
    roles.set(row, context);
    if (context.management_ipv4) explicit++;
  });
  const title = {
    cisco_ios:'IOS CDP address evidence',
    cisco_xr:'IOS XR CDP address evidence',
    cisco_wlc_ssh:'AireOS CDP address evidence'
  }[platform];
  const text = (platform==='cisco_ios'
    ? 'An explicit management IPv4 address appears in '+number(explicit)+' of '+
      number(result.rows.length)+' rows. Only that address can qualify a listed target. '
    : 'RelayMap cannot establish a management address from this profile’s CDP display. '+
      'These rows cannot qualify an IP for collection. ')+
    'The native mgmt_address column comes from Entry address(es). Line numbers refer to the saved response.';
  const noteBox = note(title, text, explicit===result.rows.length?'info':'notice');
  noteBox.id = 'cdpEvidence';
  panel.append(noteBox);
  return roles;
}

function cdpColumns(fields, roles) {
  return [
    col('Management IPv4', row=>roles.get(row).management_ipv4),
    col('Management line', row=>roles.get(row).management_line),
    col('Address evidence', row=>human(roles.get(row).state)),
    col('Entry line', row=>roles.get(row).entry_line),
    ...fields.map(k=>col(k==='mgmt_address'?'mgmt_address (entry)':k,k))
  ];
}

function cdpChange(parent, change) {
  parent.append(note('CDP address evidence changed',
    number(change.cdp_address_changes)+' neighbor and port combinations changed. '+
    'Inspect both management sections. The native entry values may remain identical.', 'notice'));
}
