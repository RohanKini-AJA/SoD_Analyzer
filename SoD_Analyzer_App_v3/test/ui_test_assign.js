const { chromium } = require('playwright'); const path=require('path'); const XLSX=require('../vendor/xlsx.full.min.js'); const fs=require('fs'); // npm i playwright
const ok=(c,m)=>console.log((c?'PASS ':'FAIL ')+m);
async function boot(large){
 const b=await chromium.launch(); const ctx=await b.newContext({viewport:{width:1300,height:1000}}); const pg=await ctx.newPage();
 const errs=[]; pg.on('pageerror',e=>errs.push(e.message)); pg.on('console',m=>{if(m.type()==='error')errs.push(m.text())});
 if(large) await pg.addInitScript('window.SOD_LIVE_BUDGET_MS=0.0001');
 await pg.goto('file://'+path.resolve(__dirname,'../index.html')); await pg.waitForTimeout(2500);
 await pg.click('#loginRoleTabs [data-role="viewer"]'); await pg.fill('#loginPass','Aja123@'); await pg.press('#loginPass','Enter'); await pg.waitForTimeout(400);
 return {b,pg,errs};
}
(async()=>{
 // ---- live mode
 let {b,pg,errs}=await boot(false);
 await pg.fill('#uSearch','30025816'); await pg.press('#uSearch','Enter');
 await pg.selectOption('.prow[data-i="0"] [data-f="app"]','SAP');
 await pg.selectOption('.prow[data-i="0"] [data-f="role"]','ZS_SD_CONMNT_MST'); await pg.waitForTimeout(200);
 const v=await pg.innerText('.verdict'); console.log(v.slice(0,160).replace(/\n/g,' '));
 ok(/new risk/.test(v),'live: new conflict shown');
 const ids=await pg.$$eval('#simTbl tbody tr td:nth-child(4)',t=>[...new Set(t.map(x=>x.textContent.trim()))]); console.log('new ids',ids);
 ok(ids.join()==='O2C015','only O2C015 is new (SAU012/033 already held)');
 ok(await pg.isVisible('#simExist').catch(()=>false)||await pg.locator('details.fold').count()>0,'existing conflicts section');
 await pg.click('#saveAssign'); await pg.waitForTimeout(200);
 ok(await pg.locator('#toast').innerText().then(t=>/Choose Approved/.test(t)),'save blocked without decision');
 await pg.selectOption('#apvDecision','mitigated'); await pg.fill('#apvName','Mgr'); await pg.fill('#apvNote','Log review');
 await pg.click('#saveAssign'); await pg.waitForTimeout(300);
 ok(/ZS_SD_CONMNT_MST/.test(await pg.innerText('#uProfile')),'saved role now in current access');
 await pg.selectOption('.prow[data-i="0"] [data-f="app"]','SAP');
 const opt=await pg.$$eval('.prow[data-i="0"] [data-f="role"] option',o=>o.filter(x=>x.disabled).map(x=>x.textContent));
 ok(opt.some(t=>/ZS_SD_CONMNT_MST/.test(t)),'saved SAP role greyed');
 // ---- import
 const wb=XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb,XLSX.utils.aoa_to_sheet([['Application','Role','Function ID','Function Name','Access'],['Sauda','State Trader','SAUF005','Create Contract',''],['Sauda','New Regional Trader','SAUF005','x',''],['Sauda','New Regional Trader','SAUF011','y',''],['Sauda','New Regional Trader','SAUF011','y','']]),'S');
 fs.writeFileSync(require('os').tmpdir()+'/imp.xlsx',XLSX.write(wb,{type:'buffer',bookType:'xlsx'}));
 await pg.click('#logoutBtn'); await pg.click('#loginRoleTabs [data-role="admin"]'); await pg.fill('#loginPass','Aja123@'); await pg.press('#loginPass','Enter'); await pg.waitForTimeout(500);
 await pg.setInputFiles('#fileRoleImport',require('os').tmpdir()+'/imp.xlsx'); await pg.waitForTimeout(800);
 console.log((await pg.innerText('#riPreview')).slice(0,700));
 
 await pg.click('#riApply'); await pg.waitForTimeout(1500);
 ok(/2 imported roles/.test(await pg.innerText('#riCountTag')),'import applied: '+await pg.innerText('#riCountTag'));
 await pg.click('#logoutBtn'); await pg.click('#loginRoleTabs [data-role="viewer"]'); await pg.fill('#loginPass','Aja123@'); await pg.press('#loginPass','Enter'); await pg.waitForTimeout(500);
 await pg.fill('#uSearch','30025816'); await pg.press('#uSearch','Enter'); await pg.waitForTimeout(200);
 const has=await pg.$$eval('.prow[data-i="0"] [data-f="role"] option',o=>1); await pg.selectOption('.prow[data-i="0"] [data-f="app"]','Sauda');
 const roles=await pg.$$eval('.prow[data-i="0"] [data-f="role"] option',o=>o.map(x=>x.value));
 ok(roles.includes('New Regional Trader'),'Viewer-side role list has the imported role');
 console.log('errors',errs); await b.close();
 // ---- large mode: check on save
 ({b,pg,errs}=await boot(true));
 await pg.fill('#uSearch','30025816'); await pg.press('#uSearch','Enter');
 await pg.selectOption('.prow[data-i="0"] [data-f="app"]','SAP'); await pg.selectOption('.prow[data-i="0"] [data-f="role"]','ZS_SD_CONMNT_MST'); await pg.waitForTimeout(200);
 ok(/runs when you press Save|ready to save/.test(await pg.innerText('#simResult')) && !(await pg.locator('#simTbl').count()),'large: no live check');
 await pg.click('#saveAssign'); await pg.waitForTimeout(500);
 ok(/new risk/.test(await pg.innerText('.verdict')),'large: first Save runs check and shows conflict');
 console.log('errors',errs); await b.close();
})();
