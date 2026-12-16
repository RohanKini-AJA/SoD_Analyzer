const { chromium } = require('playwright'); const path=require('path'); const XLSX=require('../vendor/xlsx.full.min.js'); const fs=require('fs');
const ok=(c,m)=>console.log((c?'PASS ':'FAIL ')+m);
(async()=>{
 const b=await chromium.launch(); const ctx=await b.newContext({viewport:{width:1300,height:1000}}); const pg=await ctx.newPage();
 const errs=[]; pg.on('pageerror',e=>errs.push(e.message)); pg.on('console',m=>{if(m.type()==='error')errs.push(m.text())});
 await pg.goto('file://'+path.resolve(__dirname,'../index.html')); await pg.waitForTimeout(2500);
 const login=async r=>{await pg.click(`#loginRoleTabs [data-role="${r}"]`);await pg.fill('#loginPass','Aja123@');await pg.press('#loginPass','Enter');await pg.waitForTimeout(500)};
 await login('admin');
 ok(await pg.isVisible('#roleImportCard')&&!(await pg.isVisible('#uSearch')),'admin lands on Settings (import), not on assign page');
 ok(await pg.locator('#nav [data-page="check"]').isHidden(),'admin has no Check access button');
 // add a user manually
 await pg.fill('#usId','30099999'); await pg.fill('#usName','Asha Verma'); await pg.fill('#usEmail','asha.verma@awl.in'); await pg.fill('#usDes','Sr Executive'); await pg.fill('#usDept','Sales');
 await pg.selectOption('#usApp','Sauda'); await pg.selectOption('#usRole','State Trader'); await pg.click('#usAdd'); await pg.waitForTimeout(1500);
 ok(/1 added user/.test(await pg.innerText('#usCountTag')),'user added: '+await pg.innerText('#usCountTag'));
 // upload users file (one new, one existing)
 const wb=XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb,XLSX.utils.aoa_to_sheet([['User ID','Name','Email','Designation','Department','Application','Role'],['30088888','Ravi Rao','ravi.rao@awl.in','Manager','Finance','ARIBA',''],['30025816','Neeraj Bansal','','','','Sauda','State Trader']]),'U');
 fs.writeFileSync(require('os').tmpdir()+'/us.xlsx',XLSX.write(wb,{type:'buffer',bookType:'xlsx'}));
 await pg.setInputFiles('#fileUsers',require('os').tmpdir()+'/us.xlsx'); await pg.waitForTimeout(1500);
 console.log('toast:',await pg.locator('#toast').innerText());
 await pg.click('#logoutBtn'); await login('viewer');
 ok(await pg.isVisible('#uSearch'),'viewer sees assign page');
 await pg.fill('#uSearch','asha verma'); await pg.waitForTimeout(150); ok(await pg.locator('.u-opt').count()===1,'viewer finds the new user by name');
 await pg.press('#uSearch','Enter'); await pg.waitForTimeout(200);
 const prof=await pg.innerText('#uProfile'); ok(/Sr Executive/.test(prof)&&/Sales/.test(prof)&&/State Trader/.test(prof),'profile shows designation, department, role');
 await pg.selectOption('.prow[data-i="0"] [data-f="app"]','Sauda');
 ok((await pg.$$eval('.prow[data-i="0"] [data-f="role"] option',o=>o.filter(x=>x.disabled).map(x=>x.textContent))).some(t=>/State Trader/.test(t)),'its current role is greyed');
 await pg.fill('#uSearch','30088888'); await pg.press('#uSearch','Enter'); await pg.waitForTimeout(200);
 ok(/Finance/.test(await pg.innerText('#uProfile')),'user added from file is found by ID');
 await pg.fill('#uSearch','30025816'); await pg.waitForTimeout(150); ok(await pg.locator('.u-opt').count()===1,'existing user not duplicated');
 console.log('errors',errs); await b.close();
})();
