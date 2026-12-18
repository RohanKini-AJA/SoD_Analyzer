// node test/ui_test_newapp.js <folder with test_app_SoD_Risk_Register_v0.1.xlsx and test_app_users_to_add.xlsx>
const { chromium } = require('playwright'); const path=require('path');
const D=process.argv[2]; const ok=(c,m)=>{console.log((c?'PASS ':'FAIL ')+m);if(!c)process.exitCode=1};
(async()=>{
const b=await chromium.launch();const pg=await b.newPage({viewport:{width:1300,height:1100}});const errs=[];pg.on('pageerror',e=>errs.push(e.message));pg.on('dialog',d=>d.accept());
await pg.goto('file://'+path.resolve(__dirname,'../index.html'));await pg.waitForTimeout(2500);
const login=async r=>{await pg.click(`#loginRoleTabs [data-role="${r}"]`);await pg.fill('#loginPass','Aja123@');await pg.press('#loginPass','Enter');await pg.waitForTimeout(500)};
await login('admin');
await pg.setInputFiles('#fileRoleImport',[path.join(D,'test_app_SoD_Risk_Register_v0.1.xlsx')]);await pg.waitForTimeout(1800);
let t=await pg.innerText('#riPreview');
ok(/8 new/.test(t)&&/TST001/.test(t),'preview lists the 8 conflict rules');ok(/new application/i.test(t)&&/10 new role/i.test(t.replace(/\s+/g,' '))||/10 roles/.test(t),'preview: new application, 10 roles');
await pg.click('#riApply');await pg.waitForTimeout(3500);
let lg=await pg.innerText('#logList');ok(/10 new roles/.test(lg)&&/8 conflict rules added/.test(lg),'log: roles and rules recorded');
ok(!/Super Admin/.test(await pg.innerText('#roleImportCard')),'upload card no longer shows the role table');
await pg.click('#logList [data-logopen]');await pg.waitForTimeout(300);
ok(/Super Admin/.test(await pg.innerText('#logList'))&&/TST008/.test(await pg.innerText('#logList')),'Activity log opens to the roles and rules table');
await pg.setInputFiles('#fileUsers',[path.join(D,'test_app_users_to_add.xlsx')]);await pg.waitForTimeout(3500);
lg=await pg.innerText('#logList');ok(/6 user rows added/.test(lg),'log: users recorded');
// existing registers: nothing new
const six=process.argv[3];
await pg.click('#logoutBtn');await login('viewer');
await pg.fill('#uSearch','91000003');await pg.press('#uSearch','Enter');await pg.waitForTimeout(800);
ok(/Test Buyer Three/.test(await pg.innerText('#uProfile')),'viewer finds the added test user');
await pg.selectOption('.prow[data-i="0"] [data-f="app"]','test_app');await pg.selectOption('.prow[data-i="0"] [data-f="role"]','Procurement Officer');await pg.waitForTimeout(500);
const r=await pg.innerText('#simResult');ok(/TST007/.test(r),'new conflict TST007 (create PO + post goods receipt)');
const all=await pg.innerText('#simAll');ok(/TST004/.test(all)&&/Existing/.test(all)&&/New/.test(all),'combined table shows existing TST004 and new TST007');
await pg.click('#logoutBtn');await login('admin');
// remove a single row, then a Replace upload, then revert it
for(const b of await pg.$$('#logList [data-logopen]')){if(/View table/.test(await b.innerText())){await b.click();await pg.waitForTimeout(150);break;}}
await pg.waitForSelector('#logList [data-rmrisk]');
await pg.locator('#logList [data-rmrisk]').first().click();await pg.waitForTimeout(3000);
ok(/Conflict rules \(7\)/.test(await pg.innerText('#logList')),'single rule row removed (8 -> 7)');
const XLSX=require('../vendor/xlsx.full.min.js'),fs=require('fs'),os=require('os');const f2=path.join(os.tmpdir(),'buyer_replace.xlsx');
const wb=XLSX.utils.book_new();XLSX.utils.book_append_sheet(wb,XLSX.utils.aoa_to_sheet([['Application','Role','Function ID','Function Name'],['test_app','Buyer','TAF007','Create Purchase Order']]),'Roles');fs.writeFileSync(f2,XLSX.write(wb,{type:'buffer',bookType:'xlsx'}));
await pg.setInputFiles('#fileRoleImport',[f2]);await pg.waitForTimeout(1800);
await pg.selectOption('[data-riact="0"]','replace');await pg.click('#riApply');await pg.waitForTimeout(3500);
const ents=await pg.$$eval('#logList [data-logrm]',x=>x.length);ok(ents===3,'roles upload, users upload and the Replace upload can each be reverted');
await pg.locator('#logList [data-logrm]').first().click();await pg.waitForTimeout(3500);   // newest = the Replace
for(const b of await pg.$$('#logList [data-logopen]')){if(/View table/.test(await b.innerText())){await b.click();await pg.waitForTimeout(150);}}
const txt=await pg.innerText('#logList');ok(/Reverted/.test(txt),'log shows the revert');
ok(/Buyer[\s\S]*?TAF007[^;]*; TAF008/.test(txt),'Buyer is back to both functions (TAF007; TAF008) after reverting the Replace');
await pg.locator('#logList [data-logrm]').last().click();await pg.waitForTimeout(3500);
ok(!/test_app/.test(await pg.innerText('#riList')),'all test_app roles gone after reverting the first upload');
await pg.click('#logoutBtn');await login('viewer');await pg.fill('#uSearch','91000003');await pg.press('#uSearch','Enter');await pg.waitForTimeout(800);
const apps=await pg.$$eval('.prow[data-i="0"] [data-f="app"] option',o=>o.map(x=>x.textContent));ok(!apps.includes('test_app'),'test_app no longer offered to the viewer');
console.log('errors',errs);await b.close();})();
