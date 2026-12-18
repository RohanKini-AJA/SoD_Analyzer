// node test/engine_assign.js   - overlay append/replace, diff, people merge and the new-conflict check
const path=require('path');global.window={};require('../data/bundle.js');const E=require('../engine.js');
const ok=(c,m)=>{console.log((c?'PASS ':'FAIL ')+m);if(!c)process.exitCode=1};
const b=E.unpackBundle(window.SOD_BUNDLE),regs=b.registers.map(wb=>({wb,map:E.recommend(wb)}));
const m=E.buildModel(regs,b.sap,{});
const d=E.diffRoleImport(m,[{app:'Sauda',role:'state trader',fnId:'SAUF005',fnName:'x'},{app:'Sauda',role:'Brand New',fnId:'SAUF011',fnName:'y'},{app:'Sauda',role:'Brand New',fnId:'SAUF011',fnName:'y'}]);
ok(d.duplicates===1&&d.counts.new===1&&d.counts.changed===1,'diff: 1 new, 1 changed, 1 duplicate row');
ok(d.entries.find(e=>e.fileRole==='state trader').role==='State Trader','existing role spelling kept');
const defs=E.overlayFromDiff(d.entries,'t');const m2=E.buildModel(regs,b.sap,{roleOverlay:defs});
ok(E.pickList(m2).Sauda.some(p=>p.name==='Brand New'),'new role is offered');
const again=E.buildModel(regs,b.sap,{roleOverlay:defs.concat(defs)});ok(again.access.length===m2.access.length,'importing twice adds no duplicate links');
const ppl=E.buildPeople(m);ok(ppl.length<m.users.length&&ppl.some(p=>p.apps.length>1),'people merged across apps');
const r=E.assessAssignment(m,{accounts:[],sapRoles:[]},[],[{app:'Sauda',role:'State Trader'},{app:'SAP',role:'ZS_SD_CONMNT_MST'}]);
ok([...new Set(r.newRows.map(x=>x.riskId))].sort().join()==='O2C015,SAU012,SAU033','State Trader + ZS_SD_CONMNT_MST -> O2C015,SAU012,SAU033');
const p=ppl.find(x=>x.accounts.some(a=>a.app==='Sauda'&&a.roles.includes('State Trader')));
const r2=E.assessAssignment(m,p,[],[{app:'SAP',role:'ZS_SD_CONMNT_MST'}]);
ok([...new Set(r2.newRows.map(x=>x.riskId))].join()==='O2C015'&&r2.existingRows.length>0,'holder of State Trader: only O2C015 is new');
ok(E.assessAssignment(m,p,[],[{app:'Sauda',role:'State Trader'}]).added.picks.length===0,'already-held role is not added twice');
// register-style "wide" file with a "System (owner)" column and no Application column (as in the Sauda/TWMS/Trezix registers)
{const XLSX=require('../vendor/xlsx.full.min.js');const ws=XLSX.utils.aoa_to_sheet([['Function ID','System (owner)','Function Name','Currently Given To'],['SAUF005','Sauda','Create','HO Desk\nState Trader'],['ARBF006','SAP','x','Internal User']]);const wb=XLSX.utils.book_new();XLSX.utils.book_append_sheet(wb,ws,'Annexure 1 - Sauda Functions');
const r=E.parseRoleImportWorkbook(XLSX,XLSX.write(wb,{type:'buffer',bookType:'xlsx'}),'Sauda_SoD_Risk_Register_v9.xlsx','',m.apps);
ok(r.rows.length===3&&r.rows.every(x=>x.app==='Sauda'),'register-style file: application taken from "System (owner)" / file name, "SAP" falls back to the file application');}
