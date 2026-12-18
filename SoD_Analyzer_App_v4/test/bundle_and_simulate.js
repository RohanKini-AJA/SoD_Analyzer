// node test/bundle_and_simulate.js <xlsx folder>
// 1) the packed data (data/bundle.js) must give the same results as reading the Excel files;
// 2) the access-request check ("simulate") must find the expected conflicts.
const fs = require('fs'), path = require('path');
const XLSX = require('../vendor/xlsx.full.min.js'), E = require('../engine.js');
global.window = {}; require('../data/bundle.js');
const dir = process.argv[2] || path.resolve(__dirname, '../..');
let fail = 0;
const ok = (cond, msg) => { console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`); if (!cond) fail++; };

// --- from the Excel files (searches subfolders like "SoD Risk Registers", skipping SoD_Analyzer_App)
const appDir = path.resolve(__dirname, '..');
function findXlsx(d) {
  const out = [];
  for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
    const full = path.join(d, ent.name);
    if (ent.isDirectory()) {
      if (full === appDir || ent.name === 'node_modules' || ent.name.startsWith('.')) continue;
      out.push(...findXlsx(full));
    } else if (/\.xlsx$/i.test(ent.name) && !ent.name.startsWith('~$') && !/^Book1/i.test(ent.name)) out.push(full);
  }
  return out.sort((a, b) => path.basename(a).localeCompare(path.basename(b)));
}
const regs = []; let sapWb = null;
for (const fp of findXlsx(dir)) {
  const wb = E.readWorkbook(XLSX, fs.readFileSync(fp), path.basename(fp));
  const k = E.classify(wb); if (k === 'register') regs.push({ wb, map: E.recommend(wb) }); else if (k === 'sap') sapWb = wb;
}
const mA = E.buildModel(regs, E.buildSap(sapWb, E.recommendSap(sapWb)), {});
const iA = E.runIntra(mA), xA = E.runInter(mA);
// --- from the bundle
const b = E.unpackBundle(window.SOD_BUNDLE);
const mB = E.buildModel(b.registers.map((wb) => ({ wb, map: E.recommend(wb) })), b.sap, {});
const iB = E.runIntra(mB), xB = E.runInter(mB);
const key = (i, x) => JSON.stringify({ an: i.matrix.filter((m) => m.status === 'ANOMALY').map((m) => m.app + m.role + m.riskId).sort(), cr: i.userLevel.length, x: x.rows.filter((r) => r.result === 'CONFLICT').map((r) => r.key + r.userId).sort(), cov: [x.coverage.assignments, x.coverage.resolved, x.coverage.counted] });
ok(key(iA, xA) === key(iB, xB), `bundle = Excel files (anomalies ${iB.matrix.filter((m) => m.status === 'ANOMALY').length}, SAP conflicts ${xB.rows.filter((r) => r.result === 'CONFLICT').length}, coverage ${xB.coverage.resolved}/${xB.coverage.assignments})`);
ok(!mB.issues.some((i) => /packed SAP/.test(i.type)), 'packed SAP data covers every T-code the rules test');

// --- access-request check
const picks = E.pickList(mB);
const P = (app, name) => { const p = picks[app].find((x) => x.name.toLowerCase() === name.toLowerCase()); if (!p) throw new Error(`no ${app} › ${name}`); return { app, name: p.name, kind: p.kind }; };
const ids = (r) => r.conflicts.map((c) => c.riskId).sort().join(',');
let r = E.simulate(mB, [P('Sauda', 'State Trader')], []);
ok(ids(r) === 'SAU012,SAU033', `Sauda State Trader alone -> ${ids(r)}`);
r = E.simulate(mB, [P('Sauda', 'State Trader')], ['ZS_SD_CONMNT_MST']);
ok(ids(r) === 'O2C015,SAU012,SAU033', `+ SAP ZS_SD_CONMNT_MST -> ${ids(r)}`);
r = E.simulate(mB, [P('Sauda', 'HO Desk')], []);
ok(r.conflicts.length === 0, `Sauda HO Desk alone -> ${r.conflicts.length} conflicts`);
r = E.simulate(mB, [P('TWMS', 'Manager - All approval')], []);
ok(!r.conflicts.some((c) => c.riskId === 'TWM010'), 'TWMS Manager - All approval does not break TWM010');
r = E.simulate(mB, [P('TWMS', 'QC - Approval')], []);
ok(r.conflicts.some((c) => c.riskId === 'TWM010'), 'TWMS QC - Approval breaks TWM010');
r = E.simulate(mB, [P('TEG', 'Contracting'), P('TEG', 'Accounts')], []);
ok(r.conflicts.some((c) => c.riskId === 'TEG001'), `TEG Contracting + Accounts -> ${ids(r)}`);
r = E.simulate(mB, [P('TEG', 'Contracting')], []);
ok(r.conflicts.length === 0, 'TEG Contracting alone -> no conflict');
const dms013 = mB.rules.find((x) => x.riskId === 'DMS013');
const dmsRole = picks['SIFY DMS'].find((p) => E.simulate(mB, [{ app: 'SIFY DMS', name: p.name, kind: p.kind }], []).functions.some((f) => dms013.sides[0].includes(f.id)));
const ivyRole = picks.IVY.find((p) => E.simulate(mB, [{ app: 'IVY', name: p.name, kind: p.kind }], []).functions.some((f) => dms013.sides.slice(1).flat().includes(f.id)));
r = E.simulate(mB, [P('SIFY DMS', dmsRole.name), P('IVY', ivyRole.name)], []);
ok(r.conflicts.some((c) => c.riskId === 'DMS013' && c.kind === 'Across applications'), `SIFY DMS ${dmsRole.name} + IVY ${ivyRole.name} -> DMS013 across applications`);
// every role on its own must agree with the role-level analysis
let agree = 0, total = 0;
for (const app of mB.apps) for (const p of picks[app]) {
  if (p.kind !== 'role') continue;
  total++;
  const sim = E.simulate(mB, [{ app, name: p.name, kind: p.kind }], []).conflicts.filter((c) => c.kind !== 'Across applications').map((c) => c.riskId).sort().join(',');
  const mat = iB.matrix.filter((m) => m.app === app && m.role.toLowerCase() === p.name.toLowerCase() && m.status === 'ANOMALY').map((m) => m.riskId).sort().join(',');
  if (sim === mat) agree++; else console.log('   differs:', app, p.name, sim, '|', mat);
}
ok(agree === total, `single-role check agrees with the role analysis for ${agree}/${total} roles`);
// every SAP role type that has T-codes counts by default – display roles included
ok(E.SAP_CATEGORIES.every((c) => mB.settings.sapCountCategories.includes(c)), 'all SAP role types are counted by default');
r = E.simulate(mB, [], ['ZS_DISPLY_ALL']);
ok(r.sapNotes.length === 0, 'display-only SAP role ZS_DISPLY_ALL is counted (no "not counted" note)');
// a display role holding a rule T-code now completes an application + SAP conflict
const dsp = [...mB.sap.roleT].filter(([role, t]) => E.sapCategory(role) === 'Display-only' && t.size).map(([role]) => role);
const dspHit = dsp.some((role) => mB.inter.some((rule) => rule.tcodes.some((t) => mB.sap.roleT.get(role).has(t))));
ok(dsp.length > 0 && dspHit, `${dsp.length} display roles carry rule T-codes and can now complete an SAP conflict`);
// roles with no T-code are never offered
ok([...mB.sap.roleT.keys()].length === 291, `SAP role list = ${mB.sap.roleT.size} roles, all from the T-code file`);
r = E.simulate(mB, [], ['ZD_MM_COMMON_DSP_C9010']);
ok(/not in the SAP role file/.test(r.sapNotes[0] || ''), `role without T-codes is reported, not counted ("${r.sapNotes[0]}")`);
console.log(fail ? `\n${fail} FAILED` : '\nALL PASSED');
process.exit(fail ? 1 : 0);
