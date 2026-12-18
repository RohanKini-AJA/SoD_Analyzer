const { chromium } = require('playwright'); const path=require('path'),fs=require('fs'),os=require('os');const XLSX=require('../vendor/xlsx.full.min.js');
const D=process.argv[2]||'.';  // folder with the six register .xlsx files
const ok=(c,m)=>console.log((c?'PASS ':'FAIL ')+m);
(async()=>{const b=await chromium.launch();const pg=await b.newPage({viewport:{width:1300,height:1000}});const errs=[];pg.on('pageerror',e=>errs.push(e.message));
await pg.goto('file://'+path.resolve(__dirname,'../index.html'));await pg.waitForTimeout(2500);
const login=async r=>{await pg.click(`#loginRoleTabs [data-role="${r}"]`);await pg.fill('#loginPass','Aja123@');await pg.press('#loginPass','Enter');await pg.waitForTimeout(500)};
await login('admin');
const files=fs.readdirSync(D).filter(f=>/SoD_Risk_Register.*xlsx$/.test(f)).map(f=>{const t=os.tmpdir()+'/'+f.replace(/^[0-9a-f]+-/,'');fs.copyFileSync(path.join(D,f),t);return t});
await pg.setInputFiles('#fileRoleImport',files);await pg.waitForTimeout(3000);
const t=await pg.innerText("#riPreview");console.log(t.slice(0,2500));
ok((t.match(/✓/g)||[]).length===6,'all six files read');ok(/TEG/.test(t)&&/5 roles for TEG/.test(t),'TEG read as 5 modules');
await pg.screenshot({path:require('os').tmpdir()+'/reg6.png'});
// bad file
const wb=XLSX.utils.book_new();XLSX.utils.book_append_sheet(wb,XLSX.utils.aoa_to_sheet([['Name','Value'],['a','b']]),'x');fs.writeFileSync(os.tmpdir()+'/bad.xlsx',XLSX.write(wb,{type:'buffer',bookType:'xlsx'}));
await pg.setInputFiles('#fileRoleImport',os.tmpdir()+'/bad.xlsx');await pg.waitForTimeout(800);console.log((await pg.innerText('#riPreview')).slice(0,400));
ok(/nothing was read/.test(await pg.innerText('#riPreview')),'bad file: plain explanation');
await pg.click('#logoutBtn');await login('viewer');
const n=await pg.$$eval('#uBrowse option',o=>o.length);ok(n>5000,'browse list has '+n+' users');
await pg.selectOption('#uBrowseApp','Trezix');await pg.waitForTimeout(300);const n2=await pg.$$eval('#uBrowse option',o=>o.length);ok(n2<n&&n2>1,'filtered by app: '+n2);
const val=await pg.$$eval('#uBrowse option',o=>o[3].value);await pg.selectOption('#uBrowse',val);await pg.waitForTimeout(300);
ok(await pg.isVisible('#uProfile .u-card')&&!(await pg.locator('#stepAssign.hidden').count()),'picking from list opens profile + assign step');
console.log((await pg.innerText('#uProfile')).slice(0,200).replace(/\n/g,' | '));console.log('errors',errs);await b.close()})();
