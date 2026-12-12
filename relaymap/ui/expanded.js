// Explicit platforms only. Auto-identification keeps its original scope.
for (const [id,name] of [
  ['cisco_wlc_ssh','Cisco AireOS'],['hp_comware','HPE Comware'],['hp_procurve','HP ProCurve'],
  ['aruba_os','ArubaOS'],['checkpoint_gaia','Check Point Gaia'],['extreme_exos','ExtremeXOS'],
  ['cisco_s300','Cisco S300'],['alcatel_sros','Nokia SR OS'],['alcatel_aos','Alcatel AOS'],
  ['brocade_fastiron','Brocade FastIron']
]) platformNames.set(id,name);
changeRun(active);
