/* SoD Analyzer – UI.
   Pages:  Check access (pick roles → conflict table, one row per conflicting function pair)  ·  Settings (data files, rules, column mapping).
   The registers and the SAP file are pre-loaded from data/bundle.js; all analysis logic lives in engine.js. */
(function () {
  'use strict';
  const E = window.SoDEngine;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = (v) => String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const lc = (v) => String(v || '').toLowerCase().trim();
  const tick = () => new Promise((r) => setTimeout(r, 30));
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const fmt = (n) => (typeof n === 'number' ? n.toLocaleString() : n);
  const plural = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many || one + 's'}`;
  const uniq = (a) => Array.from(new Set(a || []));
  const SAP_APP = 'SAP';

  const CUSTOM_STORAGE_KEY = 'sod_custom_risks_v1';
  const CUSTOM_FN_STORAGE_KEY = 'sod_custom_functions_v1';
  const AUTH_STORAGE_KEY = 'sod_auth_user_v1';
  const OVERLAY_KEY = 'sod_role_overlay_v1';
  const LEDGER_KEY = 'sod_assignments_v1';
  const USERS = {
    admin1 : { role: 'admin',  label: 'Admin',  salt: '6b5ae4ae13643888', hash: '5b9d6f9318dd5930a8ee44bc825b60828487cfddcd10bbf91132dc14cd859ffe' },
    admin2 : { role: 'admin',  label: 'Admin',  salt: 'a2d5525ddf30b965', hash: '19848a16ae95c91a5edac7b6fa63c1398d70ce4d685c97dfc01a4d1f601edeb9' },
    viewer1: { role: 'viewer', label: 'Viewer', salt: 'd27c0490480b78b8', hash: '707e7f8e702b61022d19955c99dc48a06ed5c916c438cde37bfee1c816bc45c0' },
    viewer2: { role: 'viewer', label: 'Viewer', salt: '47ff4a563f3484d5', hash: '5bb4b448ab4111e33b87a6b2a775e275f1f223b6a0655531c34eb2a8433c9562' },
    viewer3: { role: 'viewer', label: 'Viewer', salt: 'b5a2d963eaf7ca7f', hash: 'c45017ddc18f26cdd7bcd48ad0f0e212fcd3e4ce26aec34e8d8247849d87443b' },
    viewer4: { role: 'viewer', label: 'Viewer', salt: '944208d7c31ece65', hash: '9085a9ed008733d93ae32ba0fd5befd7976ddec2b3f7ecb461b6a69b48e48b66' },
  };
  function sha256Fallback(str) {
    const bytes = Array.from(new TextEncoder().encode(str));
    const bitLen = bytes.length * 8;
    bytes.push(0x80);
    while ((bytes.length % 64) !== 56) bytes.push(0);
    const hi = Math.floor(bitLen / 0x100000000) >>> 0;
    const lo = bitLen >>> 0;
    bytes.push((hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff);
    bytes.push((lo >>> 24) & 0xff, (lo >>> 16) & 0xff, (lo >>> 8) & 0xff, lo & 0xff);
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const w = new Uint32Array(64);
    for (let off = 0; off < bytes.length; off += 64) {
      for (let i = 0; i < 16; i++) {
        const j = off + i * 4;
        w[i] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H.map((x) => x.toString(16).padStart(8, '0')).join('');
  }
  async function sha256Hex(str) {
    if (window.crypto && window.crypto.subtle) {
      try {
        const buf = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
        return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
      } catch (e) {}
    }
    return sha256Fallback(str);
  }
  // Admin maintains the data (Settings); the Viewer assigns access. Set to true if the Admin should also be able to assign access.
  const ADMIN_CAN_ASSIGN = false;
  const state = {
    page: 'login', user: null, mode: 'intra', regs: [], sapWb: null, sapRec: null, sapMap: null, sap: null, sapKey: null, sapPre: null, bundle: null,
    settings: clone(E.DEFAULT_SETTINGS), recSettings: null, customRisks: [], customFunctions: [], result: null, dirty: false,
    rows: [], picks: [], sapPicks: [], focus: null,
    approval: { decision: 'auto', approver: '', note: '' },
    roleOverlay: { version: 0, defs: [], users: [] }, ledger: [], people: [], perf: {}, sel: null, assessed: null,
  };
  function loadStoredCustomRisks() {
    try { const raw = localStorage.getItem(CUSTOM_STORAGE_KEY); if (raw) { const arr = JSON.parse(raw); if (Array.isArray(arr)) state.customRisks = arr; } } catch (e) {}
    try { const raw = localStorage.getItem(CUSTOM_FN_STORAGE_KEY); if (raw) { const arr = JSON.parse(raw); if (Array.isArray(arr)) state.customFunctions = arr; } } catch (e) {}
  }
  function saveStoredCustomRisks() {
    try { localStorage.setItem(CUSTOM_STORAGE_KEY, JSON.stringify(state.customRisks)); } catch (e) {}
    try { localStorage.setItem(CUSTOM_FN_STORAGE_KEY, JSON.stringify(state.customFunctions)); } catch (e) {}
  }
  // Admin role import (overlay): the newest of the copy saved in this browser and data/overlay.js (published by the Admin) wins.
  function loadOverlay() {
    let local = null; try { local = JSON.parse(localStorage.getItem(OVERLAY_KEY)); } catch (e) {}
    const best = [local, window.SOD_OVERLAY].filter((x) => x && Array.isArray(x.defs)).sort((a, b) => (b.version || 0) - (a.version || 0))[0];
    state.roleOverlay = best ? { version: best.version || 0, defs: best.defs, users: Array.isArray(best.users) ? best.users : [], risks: Array.isArray(best.risks) ? best.risks : [], log: Array.isArray(best.log) ? best.log : [] } : { version: 0, defs: [], users: [], risks: [], log: [] };
  }
  function saveOverlay() { state.roleOverlay.version = Date.now(); try { localStorage.setItem(OVERLAY_KEY, JSON.stringify(state.roleOverlay)); } catch (e) {} }
  const newId = () => 'b' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
  const who = () => (state.user && state.user.username) || 'unknown';
  function logAdd(e) { (state.roleOverlay.log = state.roleOverlay.log || []).push(Object.assign({ id: newId(), at: new Date().toISOString(), by: who(), detail: [] }, e)); }
  function loadLedger() { try { const a = JSON.parse(localStorage.getItem(LEDGER_KEY)); if (Array.isArray(a)) state.ledger = a; } catch (e) {} }
  function saveLedger() { try { localStorage.setItem(LEDGER_KEY, JSON.stringify(state.ledger)); } catch (e) {} }
  function loadStoredAuth() {
    try {
      const raw = sessionStorage.getItem(AUTH_STORAGE_KEY);
      if (raw) {
        const u = JSON.parse(raw);
        if (u && u.username && Object.prototype.hasOwnProperty.call(USERS, u.username) && u.role === USERS[u.username].role) state.user = u;
      }
    } catch (e) {}
  }
  function saveStoredAuth() {
    try { if (state.user) sessionStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(state.user)); else sessionStorage.removeItem(AUTH_STORAGE_KEY); } catch (e) {}
  }

  // ============================================================ chrome
  function overlay(on, text, sub) { $('#overlay').classList.toggle('on', on); if (text) $('#ovText').textContent = text; $('#ovSub').textContent = sub || ''; }
  $('#footYear').textContent = new Date().getFullYear();
  window.addEventListener('beforeprint', () => ($('#printDate').textContent = new Date().toLocaleString()));
  $('#themeBtn').onclick = () => {
    const cur = document.documentElement.getAttribute('data-theme');
    const dark = cur ? cur === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    document.documentElement.setAttribute('data-theme', dark ? 'light' : 'dark');
  };
  function updateAuthChrome() {
    const loggedIn = !!state.user;
    const isAdmin = loggedIn && state.user.role === 'admin';
    $('#nav').classList.toggle('hidden', !loggedIn);
    $('#userBar').classList.toggle('hidden', !loggedIn);
    if (loggedIn) {
      $('#userBadge').textContent = state.user.label;
      $('#userBadge').title = state.user.username || '';
      $('#userBadge').classList.toggle('viewer', !isAdmin);
      const dataBtn = $('#nav [data-page="data"]');
      if (dataBtn) dataBtn.classList.toggle('hidden', !isAdmin);
      const chkBtn = $('#nav [data-page="check"]');
      if (chkBtn) chkBtn.classList.toggle('hidden', isAdmin && !ADMIN_CAN_ASSIGN);
    }
  }
  const CAN_ROUTE = (location.protocol === 'http:' || location.protocol === 'https:') && !window.__TAURI__ && !window.__TAURI_INTERNALS__ && !/tauri\.localhost$/i.test(location.hostname);
  const PAGE_PATHS = { login: '/', check: '/viewer', data: '/admin' };
  function syncUrl(page) {
    if (!CAN_ROUTE || !window.history || !window.history.replaceState) return;
    const target = PAGE_PATHS[page] || '/';
    if (location.pathname !== target) {
      try { window.history.replaceState(null, '', target); } catch (e) {}
    }
  }
  function routeRoleFromUrl() {
    if (!CAN_ROUTE) return '';
    const p = location.pathname.replace(/\/+$/, '').toLowerCase();
    return p === '/admin' ? 'admin' : p === '/viewer' ? 'viewer' : '';
  }
  function selectLoginTab(role, focusInput) {
    const tab = $(`#loginRoleTabs [data-role="${role}"]`);
    if (!tab) return;
    $$('#loginRoleTabs [data-role]').forEach((x) => x.classList.toggle('on', x === tab));
    const u = $('#loginUser');
    if (u) {
      u.removeAttribute('readonly');
      u.value = '';
      u.placeholder = role === 'admin' ? 'e.g. admin1 or admin2' : 'e.g. viewer1 – viewer4';
      if (focusInput) u.focus();
    }
    $('#loginErr').classList.add('hidden');
  }
  function go(page) {
    updateAuthChrome();
    if (!state.user || page === 'login') {
      state.page = 'login';
      ['login', 'check', 'data'].forEach((p) => $('#p-' + p).classList.toggle('hidden', p !== 'login'));
      syncUrl('login');
      window.scrollTo({ top: 0 });
      return;
    }
    if (state.user.role !== 'admin' && page === 'data') page = 'check';
    if (state.user.role === 'admin' && !ADMIN_CAN_ASSIGN && page === 'check') page = 'data';
    if (page !== 'data' && !state.result && state.user.role === 'admin') page = 'data';
    state.page = page;
    ['login', 'check', 'data'].forEach((p) => $('#p-' + p).classList.toggle('hidden', p !== page));
    $$('#nav [data-page]').forEach((b) => { b.classList.toggle('on', b.dataset.page === page); b.disabled = b.dataset.page !== 'data' && !state.result; });
    syncUrl(page);
    if (page === 'check') renderCheck();
    if (page === 'data') renderData();
    window.scrollTo({ top: 0 });
  }
  $$('#nav [data-page]').forEach((b) => (b.onclick = () => go(b.dataset.page)));
  $$('#loginRoleTabs [data-role]').forEach((b) => (b.onclick = () => selectLoginTab(b.dataset.role, true)));
  $('#loginForm').onsubmit = async (e) => {
    e.preventDefault();
    const rawUser = lc($('#loginUser').value);
    const pass = $('#loginPass').value;
    const errEl = $('#loginErr');
    const acct = Object.prototype.hasOwnProperty.call(USERS, rawUser) ? USERS[rawUser] : null;
    if (!acct || !pass) { errEl.textContent = 'Invalid username or password.'; errEl.classList.remove('hidden'); return; }
    const digest = await sha256Hex(`${acct.salt}:${pass}`);
    if (digest !== acct.hash) { errEl.textContent = 'Invalid username or password.'; errEl.classList.remove('hidden'); return; }
    errEl.classList.add('hidden');
    $('#loginPass').value = '';
    state.user = { role: acct.role, label: acct.label, username: rawUser };
    saveStoredAuth();
    go(state.result ? 'check' : (acct.role === 'admin' ? 'data' : 'check'));
  };
  $('#logoutBtn').onclick = () => {
    state.user = null;
    state.rows = []; state.picks = []; state.sapPicks = []; state.sel = null; state.assessed = null;
    state.approval = { decision: 'auto', approver: '', note: '' };
    saveStoredAuth();
    if ($('#loginUser')) $('#loginUser').value = '';
    $('#loginPass').value = '';
    $('#loginErr').classList.add('hidden');
    go('login');
  };
  let noteTimer;
  function toast(msg, kind) {
    let el = $('#toast');
    if (!el) { el = document.createElement('div'); el.id = 'toast'; document.body.appendChild(el); }
    el.className = 'banner ' + (kind || ''); el.textContent = msg; el.style.display = 'flex';
    clearTimeout(noteTimer); noteTimer = setTimeout(() => (el.style.display = 'none'), 5000);
  }
  const markDirty = () => { state.dirty = true; renderDirty(); };
  function renderDirty() { const el = $('#dirtyBar'); if (el) el.classList.toggle('hidden', !state.dirty || !state.result); }

  // ============================================================ running the analysis
  function canRun() { return state.regs.length > 0 && (state.mode === 'intra' || !!state.sapWb || !!state.sapPre); }
  function currentSap() {
    if (state.mode !== 'inter') return null;
    if (state.sapWb) {
      const key = JSON.stringify(state.sapMap);
      if (!state.sap || state.sapKey !== key) { state.sap = E.buildSap(state.sapWb, state.sapMap); state.sapKey = key; }
      return state.sap;
    }
    return state.sapPre;
  }
  async function runAnalysis(silent) {
    overlay(true, silent ? 'Preparing the data' : 'Applying the settings', 'Reading roles, functions and risk rules' + (state.mode === 'inter' ? ', then SAP T-codes' : ''));
    await tick();
    try {
      // Only the model is needed: the access check (E.simulate) runs on it directly when roles are chosen.
      const runSettings = Object.assign({}, state.settings, { customRisks: state.customRisks.concat(state.roleOverlay.risks || []), customFunctions: state.customFunctions, roleOverlay: state.roleOverlay.defs });
      const model = E.buildModel(state.regs.map((r) => ({ wb: r.wb, map: r.map })), currentSap(), runSettings);
      state.result = { model, picks: E.pickList(model), at: new Date() };
      state.userWarnings = applyExtraUsers(model);                           // users added by the Admin
      state.people = E.buildPeople(model);                                   // one entry per person, accounts of all applications merged
      state.perf = E.benchmarkApps(model, () => performance.now());           // decides live check vs check-on-save
      if (state.sel) state.sel = state.people.find((p) => p.key === state.sel.key) || null;
      state.assessed = null;
      state.dirty = false; renderDirty();   // rows that no longer fit the new data are corrected in renderCheck()
      overlay(false);
      return true;
    } catch (err) { console.error(err); overlay(false); toast('The analysis failed: ' + err.message, 'warn'); return false; }
  }

  // ============================================================ PAGE 1 – Check access
  function sapRoleOptions() {
    const sap = state.result && state.result.model.sap;
    if (!sap) return [];
    const counted = new Set(state.settings.sapCountCategories);
    return [...sap.roleT.keys()].map((r) => ({ name: r, cat: E.sapCategory(r), counted: counted.has(E.sapCategory(r)) }))
      .sort((a, b) => (b.counted - a.counted) || a.name.localeCompare(b.name));
  }

  // ---------- role rows: each row = one Application + one Role. "+ Add row" appends a row, "−" removes one.
  // state.rows is the source of truth; state.picks / state.sapPicks are derived from it (used by the check and the Excel export).
  function appList() {
    const { model } = state.result;
    const apps = model.apps.slice().sort((a, b) => a.localeCompare(b));
    return model.sap && state.mode === 'inter' ? [...apps, SAP_APP] : apps;
  }
  const defaultApp = (list) => (list.includes('Sauda') ? 'Sauda' : list[0]);
  // Roles offered for an application: {name, kind, meta, counted}
  function roleChoices(app) {
    if (app === SAP_APP) return sapRoleOptions().map((r) => ({ name: r.name, kind: 'sap', meta: r.counted ? r.cat : `${r.cat} – not counted`, counted: r.counted }));
    return (state.result.picks[app] || []).map((p) => ({ name: p.name, kind: p.kind, meta: `${p.kind === 'module' ? 'Module · ' : ''}${plural(p.fns, 'function')}`, counted: true }));
  }
  function syncPicks() {
    const chosen = state.rows.filter((r) => r.role);
    state.picks = chosen.filter((r) => r.app !== SAP_APP).map((r) => ({ app: r.app, name: r.role, kind: (roleChoices(r.app).find((x) => x.name === r.role) || {}).kind || 'role' }));
    state.sapPicks = chosen.filter((r) => r.app === SAP_APP).map((r) => r.role);
  }

  // ============================================================ PAGE 1 – Assign access to a user
  // Step 1 pick a person (name / user ID / email)  ->  Step 2 pick Application + Role rows  ->  Step 3 conflict check, then Save.
  // The check compares what the person ALREADY holds with what they would hold after the change, so only conflicts caused by the
  // new roles are reported as new; conflicts they already have are listed separately (collapsed).
  const LIVE_BUDGET_MS = () => window.SOD_LIVE_BUDGET_MS || 120;
  function liveCheck() {
    // one live check = two simulations (before + after). If the slowest application/SAP scope would exceed the budget, check on Save instead.
    const worst = Math.max(0, ...Object.values(state.perf || {}));
    return worst * 2 <= LIVE_BUDGET_MS();
  }
  const ledgerFor = (p) => state.ledger.filter((l) => l.key === p.key && l.decision !== 'rejected');
  const ledgerExtra = (p) => ledgerFor(p).flatMap((l) => l.items);
  const rowSig = (adds) => JSON.stringify(adds.map((x) => x.app + '|' + x.role).sort());
  const additions = () => state.rows.filter((r) => r.role).map((r) => ({ app: r.app, role: r.role }));
  const currentHeld = () => E.currentAccess(state.result.model, state.sel, ledgerExtra(state.sel));
  const levelCounts = (rows) => {
    const by = new Map(); rows.forEach((r) => by.set(r.riskId, r.level));
    const lv = [...by.values()];
    return { high: lv.filter((l) => /^(high|critical)/i.test(l)).length, med: lv.filter((l) => /^medium/i.test(l)).length, low: lv.filter((l) => /^low/i.test(l)).length };
  };

  function searchPeople(q) {
    const toks = lc(q).split(/\s+/).filter(Boolean);
    if (!toks.length) return [];
    const out = [];
    for (const p of state.people) {
      if (toks.every((t) => p.hay.includes(t))) { out.push(p); if (out.length >= 12) break; }
    }
    return out;
  }
  // browse list: choose an existing user from a drop-down (optionally narrowed to one application)
  let browseKey = '';
  function fillBrowse() {
    const appSel = $('#uBrowseApp'), list = $('#uBrowse'), apps = state.result ? state.result.model.apps : [];
    const keepApp = appSel.value;
    const key = state.people.length + '|' + apps.join(',') + '|' + keepApp;
    if (key === browseKey) return; browseKey = key;
    appSel.innerHTML = '<option value="">All applications</option>' + apps.map((a) => `<option ${a === keepApp ? 'selected' : ''}>${esc(a)}</option>`).join('');
    const f = appSel.value, people = f ? state.people.filter((p) => p.apps.includes(f)) : state.people;
    list.innerHTML = `<option value="">Choose a user… (${fmt(people.length)})</option>` + people.map((p) => `<option value="${esc(p.key)}">${esc(p.name)} — ${esc(p.ids[0] || '')}${p.designations[0] ? ' · ' + esc(p.designations[0]) : ''}</option>`).join('');
  }
  let searchHits = [], searchIdx = -1, searchWired = false;
  function drawSearch() {
    const box = $('#uResults');
    if (!searchHits.length) { const q = $('#uSearch').value.trim(); box.innerHTML = q ? '<div class="u-none">No user found. Try a name, a user ID or an email.</div>' : ''; box.classList.toggle('on', !!q); return; }
    box.classList.add('on');
    box.innerHTML = searchHits.map((p, i) => `<div class="u-opt ${i === searchIdx ? 'act' : ''}" role="option" data-i="${i}">
      <b>${esc(p.name)}</b><span class="u-sub">${esc([p.ids[0], p.emails[0]].filter(Boolean).join(' · '))}</span>
      <span class="u-sub">${esc([p.designations[0], p.departments[0]].filter(Boolean).join(' · ') || 'Designation / department not in the registers')} — ${esc(p.apps.join(', '))}</span></div>`).join('');
    $$('#uResults .u-opt').forEach((el) => (el.onmousedown = (e) => { e.preventDefault(); chooseUser(searchHits[+el.dataset.i]); }));
  }
  function chooseUser(p) {
    state.sel = p; state.rows = [{ app: defaultApp(appList()), role: '' }]; state.assessed = null;
    state.approval = { decision: 'auto', approver: '', note: '' };
    $('#uSearch').value = ''; searchHits = []; drawSearch();
    renderCheck();
  }
  function wireSearch() {
    if (searchWired) return; searchWired = true;
    $('#uBrowseApp').addEventListener('change', () => { browseKey = ''; fillBrowse(); });
    $('#uBrowse').addEventListener('change', (e) => { const p = state.people.find((x) => x.key === e.target.value); e.target.value = ''; if (p) chooseUser(p); });
    const inp = $('#uSearch');
    inp.addEventListener('input', () => { searchHits = searchPeople(inp.value); searchIdx = searchHits.length ? 0 : -1; drawSearch(); });
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' && searchHits.length) { e.preventDefault(); searchIdx = (searchIdx + 1) % searchHits.length; drawSearch(); }
      else if (e.key === 'ArrowUp' && searchHits.length) { e.preventDefault(); searchIdx = (searchIdx - 1 + searchHits.length) % searchHits.length; drawSearch(); }
      else if (e.key === 'Enter') { e.preventDefault(); if (searchHits[searchIdx]) chooseUser(searchHits[searchIdx]); }
      else if (e.key === 'Escape') { searchHits = []; inp.value = ''; drawSearch(); }
    });
    inp.addEventListener('blur', () => setTimeout(() => $('#uResults').classList.remove('on'), 120));
    inp.addEventListener('focus', () => { if (inp.value.trim()) { searchHits = searchPeople(inp.value); drawSearch(); } });
  }

  function renderProfile() {
    const el = $('#uProfile'), p = state.sel;
    if (!p) { el.innerHTML = ''; return; }
    const cur = currentHeld(), led = ledgerFor(p);
    const lists = (a) => (a.modules.length ? a.modules : a.roles);
    const rows = p.accounts.map((a) => `<tr><td><b>${esc(a.app)}</b></td><td class="mono">${esc(a.userId)}</td><td>${lists(a).length ? lists(a).map((r) => `<span class="tag">${esc(r)}</span>`).join(' ') : '<span class="muted">No role listed</span>'}</td><td>${esc(a.active === 'Yes' ? 'Active' : a.active === 'No' ? 'Inactive' : (a.status && !/^(true|false)$/i.test(a.status) ? a.status : '—'))}</td></tr>`).join('');
    const ledRows = led.flatMap((l) => l.items.map((x) => `<tr><td><b>${esc(x.app)}</b></td><td class="mono muted">via this tool</td><td><span class="tag tag-custom">${esc(x.role)}</span></td><td>${esc(new Date(l.at).toLocaleDateString())}</td></tr>`)).join('');
    const sapAll = cur.sapRoles.length;
    el.innerHTML = `<div class="u-card">
      <div class="u-head"><div><h3>${esc(p.name)}</h3><div class="u-sub">${esc(p.ids.concat(p.emails).filter((v, i, a) => a.indexOf(v) === i).join(' · '))}</div></div><span class="pill ${p.status === 'Active' ? 'good' : p.status === 'Inactive' ? 'bad' : 'n'}">${esc(p.status)}</span></div>
      <div class="u-grid">
        <div><span class="k-lbl">Title / designation</span><div>${esc(p.designations.join(', ') || '—')}</div></div>
        <div><span class="k-lbl">Department</span><div>${esc(p.departments.join(', ') || '—')}</div></div>
        <div><span class="k-lbl">Applications</span><div>${p.apps.map((a) => `<span class="tag">${esc(a)}</span>`).join(' ')}</div></div>
        <div><span class="k-lbl">Current access level</span><div>${plural(cur.picks.length, 'role')} in ${plural(uniq(cur.picks.map((x) => x.app)).length, 'application')}${sapAll ? ` · ${plural(sapAll, 'SAP role')}` : ''}</div></div>
      </div>
      <div class="tbl-wrap" style="margin-top:12px"><table class="t"><thead><tr><th>Application</th><th>User ID</th><th>Current role(s)</th><th>Status</th></tr></thead><tbody>${rows}${ledRows}</tbody></table></div>
      ${sapAll ? `<details class="u-sap"><summary>${plural(sapAll, 'SAP role')} held</summary><div class="u-sapl">${cur.sapRoles.map((r) => `<span class="tag mono">${esc(r)}</span>`).join(' ')}</div></details>` : ''}
    </div>`;
  }

  function renderCheck() {
    if (!state.result) {
      $('#stepAssign').classList.add('hidden'); $('#stepResult').classList.add('hidden');
      $('#uProfile').innerHTML = `<div class="banner warn slim"><div>No risk register data is loaded yet. Please sign in as <b>Admin</b> to load data on the Admin page.</div></div>`;
      return;
    }
    $('#uBox').classList.remove('hidden');
    wireSearch();
    $('#uCount').textContent = `${fmt(state.people.length)} people · ${fmt(state.result.model.users.length)} user accounts`;
    fillBrowse();
    renderProfile();
    $('#stepAssign').classList.toggle('hidden', !state.sel);
    $('#stepResult').classList.toggle('hidden', !state.sel);
    if (!state.sel) { $('#simPicker').innerHTML = ''; $('#simResult').innerHTML = ''; return; }
    renderPicker();
  }

  function renderPicker() {
    const list = appList(), cur = currentHeld();
    if (!state.rows.length) state.rows = [{ app: defaultApp(list), role: '' }];
    state.rows.forEach((r) => {
      if (!list.includes(r.app)) { r.app = defaultApp(list); r.role = ''; }
      if (r.role && (!roleChoices(r.app).some((x) => x.name === r.role) || E.isHeld(cur, r.app, r.role))) r.role = '';
    });
    syncPicks();
    const single = state.rows.length === 1, nChosen = additions().length;
    const rowHtml = (r, i) => {
      const taken = new Set(state.rows.filter((x, j) => j !== i && x.app === r.app && x.role).map((x) => x.role));
      const choices = roleChoices(r.app), free = choices.filter((x) => !E.isHeld(cur, r.app, x.name) && !taken.has(x.name));
      const sel = choices.find((x) => x.name === r.role);
      const noun = r.app === SAP_APP ? 'SAP role' : r.app === 'TEG' ? 'module' : 'role';
      const opt = (x) => {
        const held = E.isHeld(cur, r.app, x.name), tk = taken.has(x.name);
        return `<option value="${esc(x.name)}" ${x.name === r.role ? 'selected' : ''} ${held || tk ? 'disabled' : ''}>${esc(x.name)}${held ? '  ✓ already assigned' : tk ? '  (added in another row)' : x.counted ? '' : ' (not counted)'}</option>`;
      };
      return `<div class="prow ${r.role ? '' : 'empty'}" data-i="${i}">
        <span class="prow-n" aria-hidden="true">${i + 1}</span>
        <select class="prow-app" data-f="app" aria-label="Application to assign, row ${i + 1}">${list.map((a) => `<option ${a === r.app ? 'selected' : ''}>${esc(a)}</option>`).join('')}</select>
        <select class="prow-role" data-f="role" aria-label="Role to assign, row ${i + 1}"><option value="">${free.length ? `Select a ${noun}…` : `Nothing left to assign in ${esc(r.app)}`}</option>${choices.map(opt).join('')}</select>
        <span class="prow-meta" title="${esc(sel ? sel.meta : '')}">${sel ? esc(sel.meta) : ''}</span>
        <button type="button" class="rowbtn" data-rm="${i}" aria-label="${single ? 'Clear' : 'Remove'} row ${i + 1}" ${single && !r.role ? 'disabled' : ''}>−</button>
      </div>`;
    };
    $('#simPicker').innerHTML = `
      <div class="prows" role="group" aria-label="Access to assign">
        <div class="prow prow-h" aria-hidden="true"><span></span><span>Application</span><span>Role</span><span>Details</span><span></span></div>
        ${state.rows.map(rowHtml).join('')}
      </div>
      <div class="pfoot">
        <button type="button" class="btn" id="simAdd">+ Add row</button>
        ${nChosen || !single ? '<button type="button" class="btn ghost small" id="simClear">Clear all</button>' : ''}
        ${state.ledger.length ? '<button type="button" class="btn ghost small" id="ledgerXls">⬇ Assignment log (Excel)</button>' : ''}
        <span class="count">${nChosen ? `${plural(nChosen, 'role')} to assign` : 'Nothing selected yet'} · roles already held are greyed out</span>
      </div>`;
    $$('#simPicker .prow[data-i] select').forEach((sel) => (sel.onchange = () => {
      const r = state.rows[+sel.closest('.prow').dataset.i];
      if (sel.dataset.f === 'app') { r.app = sel.value; r.role = ''; state.focus = { i: state.rows.indexOf(r), f: 'role' }; } else r.role = sel.value;
      state.assessed = null; renderPicker();
    }));
    $$('#simPicker [data-rm]').forEach((b) => (b.onclick = () => {
      const i = +b.dataset.rm;
      if (state.rows.length === 1) state.rows[0].role = ''; else state.rows.splice(i, 1);
      state.focus = { i: Math.min(i, state.rows.length - 1), f: 'role' }; state.assessed = null; renderPicker();
    }));
    $('#simAdd').onclick = () => { const last = state.rows[state.rows.length - 1]; state.rows.push({ app: last ? last.app : defaultApp(list), role: '' }); state.focus = { i: state.rows.length - 1, f: 'role' }; renderPicker(); };
    if ($('#simClear')) $('#simClear').onclick = () => { state.rows = []; state.assessed = null; state.approval = { decision: 'auto', approver: '', note: '' }; state.focus = { i: 0, f: 'app' }; renderPicker(); };
    if ($('#ledgerXls')) $('#ledgerXls').onclick = exportLedger;
    if (state.focus) { const el = $(`#simPicker .prow[data-i="${state.focus.i}"] [data-f="${state.focus.f}"]`); if (el) el.focus(); state.focus = null; }
    renderSimResult();
  }

  function approvalMeta(n) {
    const d = state.approval.decision;
    if (d === 'mitigated') return { label: 'Approved with Mitigation', cls: 'warn' };
    if (d === 'rejected') return { label: 'Rejected', cls: 'bad' };
    if (d === 'approved') return { label: 'Approved', cls: 'good' };
    return n ? { label: 'Approval Blocked', cls: 'bad' } : { label: 'Approved (No Conflict)', cls: 'good' };
  }
  const approvalOK = () => ['approved', 'mitigated'].includes(state.approval.decision) && state.approval.approver.trim() && state.approval.note.trim();

  function runAssessment() {
    const adds = additions(), sig = rowSig(adds);
    if (state.assessed && state.assessed.sig === sig) return state.assessed.a;
    const a = E.assessAssignment(state.result.model, state.sel, ledgerExtra(state.sel), adds);
    state.assessed = { sig, a }; return a;
  }

  function renderSimResult() {
    const el = $('#simResult'), { model } = state.result, adds = additions();
    const totalRisks = model.rules.length + model.inter.length;
    const live = liveCheck();
    const sig = rowSig(adds);
    if (!adds.length) {
      el.innerHTML = `<div class="sim-empty"><div class="se-icon">?</div><div><b>Choose an application and a role to assign</b><span>${live ? `The check runs against ${plural(totalRisks, 'risk rule')} as soon as you choose a role.` : 'This data set is large, so the conflict check runs when you press Save.'}</span></div></div>`;
      return;
    }
    let a = null;
    if (live) a = runAssessment(); else if (state.assessed && state.assessed.sig === sig) a = state.assessed.a;

    let html = '';
    if (!a) {
      html += `<div class="verdict pend"><div class="vd-icon">…</div><div><div class="vd-title">${plural(adds.length, 'role')} ready to save</div><div class="vd-sub">The data set is large, so the conflict check runs when you press <b>Save access</b>. If a conflict is found, nothing is saved until you decide what to do.</div></div></div>`;
    } else {
      const n = a.newRiskIds.length, lv = levelCounts(a.newRows), exist = a.existingRows.length;
      const apv = approvalMeta(n);
      html += `<div class="kpis" id="simKpis">
        <div class="kpi"><div class="k-lbl">Approval status</div><div class="v" id="apvPill"><span class="pill ${apv.cls}">${esc(apv.label)}</span></div><div class="k-sub">${n ? 'Needs a decision before saving' : 'Can be saved'}</div></div>
        <div class="kpi"><div class="k-lbl">Rules checked</div><div class="v">${fmt(a.checkedRules)}</div><div class="k-sub">${fmt(totalRisks)} loaded${a.added.sapRoles.length || a.cur.sapRoles.length ? '' : ' · add SAP roles to include SAP rules'}</div></div>
        <div class="kpi"><div class="k-lbl">New conflicts from this change</div><div class="v">${fmt(n)} <span class="muted small" style="font-weight:500">(${plural(a.newRows.length, 'pair')})</span></div><div class="k-sub">${n ? `${lv.high} High · ${lv.med} Medium · ${lv.low} Low` : '0 High · 0 Medium · 0 Low'}</div></div>
        <div class="kpi"><div class="k-lbl">Conflicts the user already has</div><div class="v">${fmt(uniq(a.existingRows.map((r) => r.riskId)).length)}</div><div class="k-sub">Not caused by this change</div></div>
      </div>`;
      html += `<div class="verdict ${n ? 'bad' : 'good'}"><div class="vd-icon">${n ? '!' : '✓'}</div><div>
        <div class="vd-title">${n ? `Conflict – this change creates ${plural(n, 'new risk')}` : 'No new conflict – this access can be added'}</div>
        <div class="vd-sub">${n ? `${plural(a.newRows.length, 'conflicting function pair')} would be created by ${a.added.picks.map((x) => x.name).concat(a.added.sapRoles).map(esc).join(', ')}. Choose a different role, or approve with a mitigating control below.` : `Checked ${plural(a.checkedRules, 'rule')} against everything ${esc(state.sel.name)} already holds plus the new role(s).${exist ? ` The user already has ${plural(uniq(a.existingRows.map((r) => r.riskId)).length, 'conflict')} from earlier access (shown below).` : ''}`}</div></div>
        <div class="vd-actions noprint"><button class="btn small" id="simXls">⬇ Download (Excel)</button><button class="btn small ghost" id="simPrint">Print / PDF</button></div></div>`;
      const notes = a.notes.slice();
      if (a.existingSapWithoutTcodes) notes.push(`${plural(a.existingSapWithoutTcodes, 'existing SAP role')} of this user could not be checked (no T-codes in the SAP file).`);
      if (notes.length) html += `<div class="banner slim">${notes.map(esc).join('<br>')}</div>`;
      if (n) {
        html += `<div class="apv-card" id="apvCard">
          <div class="field"><label for="apvDecision">Decision</label><select id="apvDecision">
            <option value="auto" ${state.approval.decision === 'auto' ? 'selected' : ''}>Hold – needs a decision</option>
            <option value="approved" ${state.approval.decision === 'approved' ? 'selected' : ''}>Approved</option>
            <option value="mitigated" ${state.approval.decision === 'mitigated' ? 'selected' : ''}>Approved with Mitigating Control</option>
            <option value="rejected" ${state.approval.decision === 'rejected' ? 'selected' : ''}>Rejected (do not assign)</option></select></div>
          <div class="field"><label for="apvName">Approver / Manager name</label><input type="text" id="apvName" value="${esc(state.approval.approver)}" placeholder="Required to approve"></div>
          <div class="field"><label for="apvNote">Mitigating control / remarks</label><input type="text" id="apvNote" value="${esc(state.approval.note)}" placeholder="Required to approve; reason if rejected"></div></div>`;
        html += `<div class="card flush"><div class="pad-x top" id="simTbl"></div></div>`;
      }
      if (exist || n) html += `<div class="card flush"><div class="card-head pad"><div><h2>All conflicts on the combined access</h2><p class="card-sub">${plural(uniq(a.existingRows.concat(a.newRows).map((r) => r.riskId)).length, 'risk')} in total – ${plural(exist ? uniq(a.existingRows.map((r) => r.riskId)).length : 0, 'existing risk')} the user already has, ${plural(n, 'new risk')} from this change. Only the <b>new</b> ones need a decision.</p></div></div><div class="pad-x" id="simAll"></div></div>`;
    }
    html += `<div class="save-bar noprint"><button type="button" class="btn primary" id="saveAssign">Save access${a && a.newRiskIds.length ? ' / record decision' : ''}</button><span class="muted small" id="saveHint"></span></div>`;
    el.innerHTML = html;
    if (a) {
      const n = a.newRiskIds.length;
      $('#simPrint').onclick = () => window.print();
      $('#simXls').onclick = () => exportCheck(a);
      if (n) {
        $('#apvDecision').onchange = (e) => { state.approval.decision = e.target.value; const m = approvalMeta(n); $('#apvPill').innerHTML = `<span class="pill ${m.cls}">${esc(m.label)}</span>`; };
        $('#apvName').oninput = (e) => (state.approval.approver = e.target.value);
        $('#apvNote').oninput = (e) => (state.approval.note = e.target.value);
        const rank = (l) => (/^(high|critical)/i.test(l) ? 0 : /^medium/i.test(l) ? 1 : /^low/i.test(l) ? 2 : 3);
        dataTable($('#simTbl'), resultCols(rank), a.newRows, { pageSize: 1000, empty: 'No conflicts.' });
      }
      if ($('#simAll')) {
        const rk = (l) => (/^(high|critical)/i.test(l) ? 0 : /^medium/i.test(l) ? 1 : /^low/i.test(l) ? 2 : 3);
        const all = a.newRows.map((r) => Object.assign({}, r, { status: 'New' })).concat(a.existingRows.map((r) => Object.assign({}, r, { status: 'Existing' })));
        const cols = [{ key: 'status', label: 'Status', render: (x) => `<span class="pill ${x.status === 'New' ? 'bad' : 'warn'}">${x.status}</span>`, value: (x) => x.status }].concat(resultCols(rk));
        dataTable($('#simAll'), cols, all, { pageSize: 50, empty: 'None.' });
      }
    }
    $('#saveAssign').onclick = doSave;
  }
  function resultCols(rank) {
    return RESULT_COLS.map(([key, label]) => ({ key, label,
      cls: key === 'desc' ? 'wrap' : /^role[12]$/.test(key) ? 'role-cell' : /^fn[12]$|riskId/.test(key) ? 'mono' : '',
      render: key === 'level' ? (x) => pill(x.level) : key === 'type' ? (x) => `<span class="tag ${x.type === 'Inter' ? 'tag-inter' : ''}">${esc(x.type)}</span>` : key === 'riskId' ? (x) => `<b>${esc(x.riskId)}</b>${x.custom ? ' <span class="tag tag-custom">Custom</span>' : ''}` : undefined,
      value: key === 'level' ? (x) => rank(x.level) + ' ' + x.level : undefined }));
  }

  // ---------- Save: large data sets are checked here (first press), then saved (second press if a decision is needed)
  async function doSave() {
    const adds = additions(); if (!adds.length) { toast('Choose at least one role to assign first.', 'warn'); return; }
    let a = state.assessed && state.assessed.sig === rowSig(adds) ? state.assessed.a : null;
    if (!a) {
      overlay(true, 'Checking for conflicts', 'Comparing the new access with everything this user already holds'); await tick();
      try { a = runAssessment(); } finally { overlay(false); }
      renderSimResult();
      if (a.newRows.length) { toast('Conflict found – decide below before saving.', 'warn'); const c = $('#apvCard') || $('#simKpis'); if (c) c.scrollIntoView({ behavior: 'smooth', block: 'center' }); return; }
    }
    const n = a.newRiskIds.length, d = state.approval.decision;
    if (n && d === 'rejected') { commitLedger(a, 'rejected'); toast('Request recorded as rejected – no access added.', 'good'); return; }
    if (n && !approvalOK()) { toast('Choose Approved / Approved with Mitigating Control and enter the approver name and remarks.', 'warn'); const c = $('#apvCard'); if (c) c.scrollIntoView({ behavior: 'smooth', block: 'center' }); return; }
    commitLedger(a, n ? d : 'no-conflict');
    toast(`Saved: ${plural(adds.length, 'role')} assigned to ${state.sel.name}.`, 'good');
  }
  function commitLedger(a, decision) {
    const adds = additions(), p = state.sel;
    state.ledger.push({ id: Date.now().toString(36), at: new Date().toISOString(), by: state.user ? state.user.username : '', key: p.key, name: p.name, ids: p.ids.slice(0, 4), emails: p.emails.slice(0, 2),
      designation: p.designations.join(', '), department: p.departments.join(', '), items: adds, newConflicts: a.newRiskIds, decision,
      approver: decision === 'no-conflict' ? '' : state.approval.approver.trim(), note: decision === 'no-conflict' ? '' : state.approval.note.trim() });
    saveLedger();
    state.rows = [{ app: defaultApp(appList()), role: '' }]; state.assessed = null; state.approval = { decision: 'auto', approver: '', note: '' };
    renderCheck();
  }
  function exportLedger() {
    const wb = XLSX.utils.book_new();
    const data = state.ledger.flatMap((l) => l.items.map((x) => ({ 'Saved At': new Date(l.at).toLocaleString(), 'Saved By': l.by, 'User': l.name, 'User IDs': l.ids.join(', '), 'Email': (l.emails || []).join(', '), 'Designation': l.designation || '', 'Department': l.department || '',
      'Application': x.app, 'Role': x.role, 'Decision': l.decision, 'New Conflicts': l.newConflicts.join(', '), 'Approver': l.approver, 'Remarks': l.note })));
    XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(data), 'Assignments');
    XLSX.writeFile(wb, `SoD_Assignment_Log_${new Date().toISOString().slice(0, 10)}.xlsx`);
  }


  // ============================================================ PAGE 3 – Data & settings (load files + feature selection)
  $$('.mode').forEach((el) => (el.onclick = () => { if (el.dataset.mode === 'inter' && !state.sapWb && !state.sapPre) { toast('Add the SAP role → T-code file first.', 'warn'); return; } state.mode = el.dataset.mode; markDirty(); renderData(); }));
  function wireDrop(zone, input, handler) {
    input.onchange = () => { handler([...input.files]); input.value = ''; };
    zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('over'); });
    zone.addEventListener('dragleave', () => zone.classList.remove('over'));
    zone.addEventListener('drop', (e) => { e.preventDefault(); zone.classList.remove('over'); handler([...e.dataTransfer.files]); });
  }
  wireDrop($('#dropReg'), $('#fileReg'), (f) => loadFiles(f, 'register'));
  wireDrop($('#dropSap'), $('#fileSap'), (f) => loadFiles(f, 'sap'));

  async function loadFiles(files, zone) {
    for (const file of files) {
      if (file.name.startsWith('~$')) continue;
      overlay(true, `Reading ${file.name}`, file.size > 2e6 ? 'Large workbook – this takes a few seconds.' : '');
      await tick();
      try {
        const buf = await file.arrayBuffer();
        const wb = E.readWorkbook(XLSX, new Uint8Array(buf), file.name);
        const kind = E.classify(wb);
        if (kind === 'sap' || (zone === 'sap' && kind !== 'register')) {
          state.sapWb = wb; state.sapRec = E.recommendSap(wb); state.sapMap = clone(state.sapRec); state.sap = null; state.sapKey = null; state.sapPre = null;
          state.mode = 'inter';
          toast(`${file.name} loaded as the SAP role → T-code file.`, 'good');
        } else if (kind === 'register') {
          const old = state.regs.findIndex((r) => r.wb.fileName === file.name || lc(r.wb.label) === lc(wb.label));
          const rec = E.recommend(wb);
          const entry = { wb, rec, map: clone(rec) };
          if (old >= 0) { state.regs[old] = entry; toast(`${wb.label} register replaced with ${file.name}.`, 'good'); } else { state.regs.push(entry); toast(`${wb.label} register added.`, 'good'); }
        } else toast(`${file.name} was skipped: it is neither a risk register nor the SAP role → T-code file.`, 'warn');
        markDirty();
      } catch (err) { console.error(err); toast(`${file.name}: ${err.message}`, 'warn'); }
    }
    overlay(false); state.recSettings = null; prepareSettings(); renderData();
  }

  function renderFiles() {
    $$('.mode').forEach((m) => m.classList.toggle('on', m.dataset.mode === state.mode));
    $('#regList').innerHTML = state.regs.map((r, i) => {
      const m = r.rec;
      const part = (ok, t) => `<span class="chip ${ok ? 'ok' : 'no'}">${ok ? '✓' : '✗'} ${esc(t)}</span>`;
      return `<div class="file"><div><div class="nm">${esc(r.wb.label)} ${r.wb.packed ? '<span class="tag">Pre-loaded</span>' : '<span class="tag tag-req">Added now</span>'}</div><div class="meta">${esc(r.wb.fileName)}</div>
        <div class="chips">${part(!!m.functions, 'Functions')}${part(!!m.keyPairs, 'Risk rules')}${part(m.users.length > 0, m.users.length > 1 ? `${m.users.length} user lists` : 'User list')}${part(!!m.inter, 'SAP rules')}</div></div>
        <button class="x" data-rm="${i}" title="Remove from the analysis">✕</button></div>`;
    }).join('') || '<p class="muted">No registers loaded.</p>';
    $$('#regList [data-rm]').forEach((b) => (b.onclick = () => { state.regs.splice(+b.dataset.rm, 1); markDirty(); state.recSettings = null; prepareSettings(); renderData(); }));
    const sapName = state.sapWb ? state.sapWb.fileName : state.sapPre ? state.sapPre.fileName : '';
    $('#sapList').innerHTML = sapName ? `<div class="file"><div><div class="nm">${esc(sapName)} ${state.sapWb ? '<span class="tag tag-req">Added now</span>' : '<span class="tag">Pre-loaded</span>'}</div>
      <div class="meta">${state.sapWb ? fmt(state.sapWb.sheets[state.sapMap.sheet].rows.length) + ' role → T-code rows' : `${fmt(state.sapPre.rows)} rows · ${fmt(state.sapPre.roleT.size)} SAP roles`}</div></div><button class="x" id="rmSap" title="Remove">✕</button></div>` : '<p class="muted">No SAP file loaded – only the inside-the-application check is possible.</p>';
    if ($('#rmSap')) $('#rmSap').onclick = () => { state.sapWb = null; state.sap = null; state.sapPre = null; state.mode = 'intra'; markDirty(); renderData(); };
    $('#dataInfo').textContent = state.bundle ? `Pre-loaded data packed on ${new Date(state.bundle.builtAt).toLocaleString()}.` : '';
  }

  // ---------- feature selection (column mapping)
  const GROUP_TITLES = { functions: 'Functions – who is given each function', keyPairs: 'Risk rules (Key Pairs)', inter: 'SAP rules (Inter SAP)' };
  function ctxFor(reg) {
    const m = reg.map, fnIds = new Set(), roles = new Set();
    if (m.functions) {
      const sh = reg.wb.sheets[m.functions.sheet];
      const ic = m.functions.cols.id.col, gc = m.functions.cols.givenTo.col;
      sh.rows.forEach((r) => { if (ic >= 0 && r[ic]) fnIds.add(String(r[ic]).trim().toUpperCase()); if (gc >= 0) E.parseGivenTo(r[gc]).forEach((e) => roles.add(lc(e.role))); });
    }
    return { fnIds, roles };
  }
  function candidateUserSheets(reg) {
    const used = new Set([reg.map.functions && reg.map.functions.sheet, reg.map.keyPairs && reg.map.keyPairs.sheet, reg.map.inter && reg.map.inter.sheet]);
    return reg.wb.sheetNames.filter((n) => !used.has(n) && !/document|risk rating|application risk|scope dim/i.test(n));
  }
  function prepareSettings() {
    if (!state.recSettings) { state.recSettings = recommendSettings(); state.settings = Object.assign(clone(state.settings), { nonHolding: state.recSettings.nonHolding }); }
  }
  function recommendSettings() {
    const s = clone(E.DEFAULT_SETTINGS);
    s.nonHolding = accessDetails().filter((d) => /^(view|view only|default display|display|display only|read only)$/i.test(d.detail)).map((d) => d.detail);
    return s;
  }
  function accessDetails() {
    const cnt = {};
    state.regs.forEach((reg) => {
      const m = reg.map;
      if (!m.functions || m.accessModel === 'moduleFlags') return;
      const gc = m.functions.cols.givenTo.col; if (gc < 0) return;
      reg.wb.sheets[m.functions.sheet].rows.forEach((r) => E.parseGivenTo(r[gc]).forEach((e) => { if (e.detail && !/users$/.test(e.detail)) cnt[e.detail] = (cnt[e.detail] || 0) + 1; }));
    });
    return Object.entries(cnt).sort((a, b) => b[1] - a[1]).map(([detail, n]) => ({ detail, n }));
  }
  const confClass = (c) => (c >= 75 ? 'h' : c >= 50 ? 'm' : 'l');
  function sampleVals(sheet, c) { if (c < 0) return ''; const out = []; for (const r of sheet.rows) { const v = String(r[c] || '').trim(); if (v) out.push(v.replace(/\s+/g, ' ').slice(0, 50)); if (out.length >= 3) break; } return out.join('  ·  '); }
  const skipField = (reg, group, key) => group === 'users' && key === 'role' && reg.map.accessModel === 'moduleFlags';
  const groupsInUse = (reg) => [['functions', reg.map.functions], ['keyPairs', reg.map.keyPairs], ...(state.mode === 'inter' ? [['inter', reg.map.inter]] : []), ...reg.map.users.filter((u) => u.include !== false).map((u) => ['users', u])];
  function attention(reg) {
    const out = [];
    if (!reg.map.functions) out.push('No Functions sheet found');
    if (!reg.map.keyPairs) out.push('No Key Pairs sheet found');
    if (!reg.map.users.some((u) => u.include !== false)) out.push('No user list selected');
    groupsInUse(reg).forEach(([g, gm]) => {
      if (!gm) return;
      Object.entries(E.FIELD_SPECS[g].fields).forEach(([k, f]) => {
        if (!f.req || skipField(reg, g, k)) return;
        const c = gm.cols[k];
        if (!c || c.col < 0) out.push(`Choose a column for “${f.label}” (${gm.sheet})`);
        else if (!c.user && c.confidence < 50) out.push(`Check “${f.label}” – low match (${c.confidence}%)`);
      });
    });
    return out;
  }
  function regConfidence(reg) {
    const vals = [];
    groupsInUse(reg).forEach(([g, gm]) => gm && Object.entries(E.FIELD_SPECS[g].fields).forEach(([k, f]) => { if (f.req && !skipField(reg, g, k)) { const c = gm.cols[k]; vals.push(c && c.col >= 0 ? (c.user ? 100 : c.confidence) : 0); } }));
    return vals.length ? Math.round(vals.reduce((a, b) => a + b, 0) / vals.length) : 0;
  }
  function regCounts(reg) {
    const m = reg.map, distinct = (gm, key) => { if (!gm || !gm.cols[key] || gm.cols[key].col < 0) return 0; const c = gm.cols[key].col, s = new Set(); reg.wb.sheets[gm.sheet].rows.forEach((r) => { const v = String(r[c] || '').trim(); if (v && /\d/.test(v) && v.length < 30) s.add(v.toUpperCase()); }); return s.size; };
    const users = m.users.filter((u) => u.include !== false).reduce((a, u) => a + reg.wb.sheets[u.sheet].rows.length, 0);
    return [plural(distinct(m.functions, 'id'), 'function'), plural(distinct(m.keyPairs, 'riskId'), 'risk rule'), plural(users, 'user row'), ...(state.mode === 'inter' ? [plural(distinct(m.inter, 'riskId'), 'SAP rule')] : [])].join(' · ');
  }
  function fieldRows(reg, group, gm, rec, ri, ui) {
    const sh = reg.wb.sheets[gm.sheet];
    return Object.entries(E.FIELD_SPECS[group].fields).map(([key, f]) => {
      if (skipField(reg, group, key)) return `<tr><td>${esc(f.label)}</td><td colspan="2"><span class="muted">Not needed – each person's role is their set of modules (ticked below).</span></td></tr>`;
      const cur = gm.cols[key] || { col: -1 };
      const r = rec && rec.sheet === gm.sheet ? rec.cols[key] : null;
      const opts = [`<option value="-1">— not used —</option>`].concat(sh.header.map((h, i) => (h ? `<option value="${i}" ${i === cur.col ? 'selected' : ''}>${r && r.col === i ? '★ ' : ''}${esc(h)}</option>` : ''))).join('');
      const why = cur.user ? `<span class="tag">Your choice</span>${r && r.col >= 0 ? ` <span class="muted">recommended: <span class="star">★</span> ${esc(r.header)}</span>` : ''}`
        : cur.col >= 0 ? `<span class="conf ${confClass(cur.confidence)}">${cur.confidence}% match</span>` : f.req ? '<span class="conf l">Required – pick a column</span>' : '<span class="muted">Optional – not in this sheet</span>';
      return `<tr><td>${esc(f.label)}${f.req ? '<span class="req">*</span>' : ''}</td>
        <td><select data-reg="${ri}" data-group="${group}" data-ui="${ui === undefined ? '' : ui}" data-key="${key}">${opts}</select></td>
        <td><div class="why">${why}</div><div class="sample" title="${esc(cur.reason || '')}">${esc(sampleVals(sh, cur.col)) || '&nbsp;'}</div></td></tr>`;
    }).join('');
  }

  function renderData() {
    renderFiles();
    renderDirty();
    const attn = state.regs.map(attention);
    // Blocking = a sheet or required column is missing (the check can't run correctly). Soft = a column was matched with low confidence.
    const blocking = attn.flat().filter((x) => !/low match/.test(x)).length;
    const soft = attn.flat().length - blocking;
    $('#setMsg').innerHTML = blocking
      ? `<div class="banner warn"><div><b>${plural(blocking, 'file setting')} ${blocking === 1 ? 'needs' : 'need'} fixing</b> – see <b>Advanced → Column mapping</b> below (opened for you).</div></div>`
      : `<div class="banner good"><div><b>Everything is set up.</b> You only need to change something here if you add a new file.${soft ? ` <span class="muted">(${plural(soft, 'column match')} could be double-checked under Advanced.)</span>` : ''}</div></div>`;
    if (blocking && state.advOpen === undefined) state.advOpen = true;
    $('#advSec').open = !!state.advOpen;
    $('#recBanner').innerHTML = `<p class="hint" style="margin-top:0">The app reads each file by matching its columns automatically (<span class="star">★</span> = recommended). Open a file only if a new or changed file is read wrongly.</p>`;
    $('#mapArea').innerHTML = state.regs.map((reg, ri) => {
      const m = reg.map, items = attn[ri], conf = regConfidence(reg);
      const open = reg.open !== undefined ? reg.open : items.length > 0;
      const sheetSel = (group, cur) => `<select class="sheetsel" data-reg="${ri}" data-sheet="${group}">${reg.wb.sheetNames.map((n) => `<option ${n === cur ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select>`;
      let html = `<details class="reg" data-ri="${ri}" ${open ? 'open' : ''}><summary><span class="caret">▶</span>
        <div class="reg-id"><b>${esc(reg.wb.label)}</b><span>${esc(regCounts(reg))}</span></div>
        <span class="status ${items.length ? 'warn' : 'good'}">${items.length ? `${items.length} to check` : 'Ready'}</span>
        <span class="conf ${confClass(conf)}" title="How well the chosen columns match what the analysis needs">${conf}%</span>
        <span class="edit-hint">${open ? 'Hide columns' : 'Review columns'}</span></summary><div class="body">`;
      if (items.length) html += `<div class="banner warn slim">${items.map(esc).join('<br>')}</div>`;
      html += `<p class="hint">Each row is one piece of information the analysis needs, the column it is read from (<span class="star">★</span> = recommended) and a preview of its values. Change a dropdown only if the preview looks wrong.</p>`;
      html += `<div class="secthead"><h4>How access is given</h4><select data-reg="${ri}" data-access="1">
          <option value="roleText" ${m.accessModel === 'roleText' ? 'selected' : ''}>${reg.rec.accessModel === 'roleText' ? '★ ' : ''}By role – the role names listed against each function</option>
          <option value="moduleFlags" ${m.accessModel === 'moduleFlags' ? 'selected' : ''}>${reg.rec.accessModel === 'moduleFlags' ? '★ ' : ''}By module – Yes/No module columns on the user list</option></select></div>`;
      for (const group of ['functions', 'keyPairs', 'inter']) {
        if (group === 'inter' && state.mode !== 'inter') continue;
        const gm = m[group];
        html += `<div class="secthead"><h4>${GROUP_TITLES[group]}</h4>${gm ? `<span class="muted">sheet</span>${sheetSel(group, gm.sheet)}` : '<span class="conf l">sheet not found</span>'}</div>`;
        if (gm) html += `<table class="map">${fieldRows(reg, group, gm, reg.rec[group], ri)}</table>`;
      }
      html += `<div class="secthead"><h4>User lists</h4><span class="muted">tick every sheet that lists people and their roles</span></div><div class="checks">` +
        candidateUserSheets(reg).map((n) => { const u = m.users.find((x) => x.sheet === n); return `<label><input type="checkbox" data-reg="${ri}" data-usersheet="${esc(n)}" ${u && u.include !== false ? 'checked' : ''}>${esc(n)}${reg.rec.users.some((x) => x.sheet === n) ? '<span class="star">★</span>' : ''}</label>`; }).join('') + `</div>`;
      m.users.forEach((u, ui) => {
        if (u.include === false) return;
        html += `<div class="secthead sub"><h4>${esc(u.sheet)}</h4></div><table class="map">${fieldRows(reg, 'users', u, reg.rec.users.find((x) => x.sheet === u.sheet), ri, ui)}</table>`;
        if (m.accessModel === 'moduleFlags') {
          const sh = reg.wb.sheets[u.sheet], recU = reg.rec.users.find((x) => x.sheet === u.sheet);
          html += `<p class="hint">Module columns – “Yes” gives the person every function of that module:</p><div class="checks">` + sh.header.map((h, i) => (h ? `<label><input type="checkbox" data-reg="${ri}" data-ui="${ui}" data-flag="${i}" ${u.flagCols && u.flagCols.includes(i) ? 'checked' : ''}>${esc(h)}${recU && recU.flagCols.includes(i) ? '<span class="star">★</span>' : ''}</label>` : '')).join('') + `</div>`;
        }
      });
      return html + `</div></details>`;
    }).join('');
    if (state.mode === 'inter' && state.sapWb) {
      const sm = state.sapMap, sh = state.sapWb.sheets[sm.sheet];
      const rows = Object.entries(E.FIELD_SPECS.sap.fields).map(([key, f]) => {
        const cur = sm.cols[key], r = state.sapRec.sheet === sm.sheet ? state.sapRec.cols[key] : null;
        return `<tr><td>${esc(f.label)}${f.req ? '<span class="req">*</span>' : ''}</td><td><select data-sap="${key}"><option value="-1">— not used —</option>${sh.header.map((h, i) => `<option value="${i}" ${i === cur.col ? 'selected' : ''}>${r && r.col === i ? '★ ' : ''}${esc(h)}</option>`).join('')}</select></td>
        <td><div class="why">${cur.user ? '<span class="tag">Your choice</span>' : cur.col >= 0 ? `<span class="conf ${confClass(cur.confidence)}">${cur.confidence}% match</span>` : ''}</div><div class="sample">${esc(sampleVals(sh, cur.col)) || '&nbsp;'}</div></td></tr>`;
      }).join('');
      const ok = sm.cols.role.col >= 0 && sm.cols.tcode.col >= 0;
      $('#mapArea').insertAdjacentHTML('beforeend', `<details class="reg" data-sap="1" ${state.sapOpen ? 'open' : ''}><summary><span class="caret">▶</span>
        <div class="reg-id"><b>SAP role → T-code file</b><span>${fmt(sh.rows.length)} rows · ${esc(state.sapWb.fileName)}</span></div>
        <span class="status ${ok ? 'good' : 'warn'}">${ok ? 'Ready' : '1 to check'}</span><span class="edit-hint">${state.sapOpen ? 'Hide columns' : 'Review columns'}</span></summary><div class="body">
        <div class="secthead"><h4>Sheet</h4><select id="sapSheet">${state.sapWb.sheetNames.map((n) => `<option ${n === sm.sheet ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select></div><table class="map">${rows}</table></div></details>`);
    }
    renderCustomRisks();
    renderRoleImport();
    renderUsers();
    renderLog();
    renderRules();
    wireData();
  }

  // ---------- Admin custom risks (upload Excel/CSV or add inline; persisted in localStorage)
  wireDrop($('#dropCustomRisk'), $('#fileCustomRisk'), (f) => uploadCustomRisks(f));
  function mergeCustomRisks(incoming) {
    for (const r of incoming) {
      const idx = state.customRisks.findIndex((x) => x.kind === r.kind && x.riskId === r.riskId && (r.kind !== 'inter' || (x.fnIds || []).join(',') === (r.fnIds || []).join(',')));
      if (idx >= 0) state.customRisks[idx] = r;
      else state.customRisks.push(r);
    }
    saveStoredCustomRisks();
  }
  async function applyCustomRisksNow(msg) {
    if (canRun()) {
      await runAnalysis(true);
      if (state.page === 'data') renderData();
    } else {
      markDirty();
      renderCustomRisks();
    }
    toast(msg, 'good');
  }
  function mergeCustomFunctions(incoming) {
    for (const f of incoming) {
      const id = String(f.id || '').trim().toUpperCase();
      if (!id) continue;
      const clean = { id, app: String(f.app || '').trim(), name: String(f.name || '').trim() || id, module: String(f.module || '').trim(), givenTo: String(f.givenTo || '').trim() };
      const idx = state.customFunctions.findIndex((x) => x.id === id);
      if (idx >= 0) state.customFunctions[idx] = clean;
      else state.customFunctions.push(clean);
    }
    saveStoredCustomRisks();
  }
  async function uploadCustomRisks(files) {
    let added = 0, addedFns = 0; const warns = [];
    for (const file of files) {
      if (file.name.startsWith('~$')) continue;
      try {
        const buf = await file.arrayBuffer();
        const res = E.parseCustomRisksWorkbook(XLSX, new Uint8Array(buf), file.name);
        if (res.functions && res.functions.length) { mergeCustomFunctions(res.functions); addedFns += res.functions.length; }
        if (res.risks.length) { mergeCustomRisks(res.risks); added += res.risks.length; }
        warns.push(...res.warnings);
      } catch (err) { warns.push(`${file.name}: ${err.message}`); }
    }
    state.crUploadWarns = warns;
    if (added || addedFns) {
      const parts = [];
      if (added) parts.push(plural(added, 'custom risk'));
      if (addedFns) parts.push(plural(addedFns, 'custom function'));
      await applyCustomRisksNow(`Loaded ${parts.join(' and ')} – active for Check access.`);
    } else { renderCustomRisks(); toast(warns[0] || 'No valid risk or function rows found in the uploaded file.', 'warn'); }
  }
  function syncCrKind() {
    const inter = $('#crKind').value === 'inter';
    $('#crSide2Wrap').classList.toggle('hidden', inter);
    $('#crSapFnWrap').classList.toggle('hidden', !inter);
    $('#crTcodesWrap').classList.toggle('hidden', !inter);
    $('label[for="crSide1"]').textContent = inter ? 'Application Function ID(s) (comma-separated)' : 'Side 1 Function ID(s) (comma-separated)';
  }
  $('#crKind').onchange = syncCrKind;
  function openAddMissingFunction(fnId) {
    $('#cfBox').open = true;
    $('#cfId').value = fnId || '';
    if (!$('#cfApp').value && state.result && state.result.model.apps.length) $('#cfApp').value = state.result.model.apps.includes('Sauda') ? 'Sauda' : state.result.model.apps[0];
    syncRoleOptions();
    ($('#cfApp').value ? $('#cfName') : $('#cfApp')).focus();
  }
  function syncRoleOptions() {
    if (!state.result || !$('#roleOptions')) return;
    const app = $('#cfApp').value.trim();
    const picks = state.result.picks[app] || [];
    $('#roleOptions').innerHTML = picks.map((p) => `<option value="${esc(p.name)}">`).join('');
  }
  $('#cfApp').oninput = syncRoleOptions;
  $('#cfAddBtn').onclick = async () => {
    const id = $('#cfId').value.trim().toUpperCase();
    const app = $('#cfApp').value.trim() || (state.result && state.result.model.apps[0]) || 'Custom';
    const name = $('#cfName').value.trim() || id;
    const givenTo = $('#cfRoles').value.trim();
    const mod = $('#cfMod').value.trim();
    if (!id) { toast('Enter a Function ID (e.g. SAUF999).', 'warn'); return; }
    if (!givenTo && !mod) { toast('Enter at least one role (or module for TEG) that holds this function.', 'warn'); return; }
    mergeCustomFunctions([{ id, app, name, module: mod, givenTo }]);
    $('#cfId').value = ''; $('#cfName').value = ''; $('#cfRoles').value = ''; $('#cfMod').value = '';
    await applyCustomRisksNow(`Function ${id} (${app}) saved and linked.`);
  };
  $('#crAddBtn').onclick = async () => {
    const kind = $('#crKind').value;
    const riskId = $('#crId').value.trim().toUpperCase();
    const level = $('#crLevel').value || 'Medium';
    const desc = $('#crDesc').value.trim();
    const s1 = E.splitIds($('#crSide1').value);
    if (!riskId) { toast('Enter a Risk ID (e.g. CUST001).', 'warn'); return; }
    if (!s1.length) { toast('Enter at least one valid Function ID in Side 1.', 'warn'); return; }
    let usedFns = s1;
    if (kind === 'intra') {
      const s2 = E.splitIds($('#crSide2').value);
      if (!s2.length) { toast('Enter at least one valid Function ID in Side 2.', 'warn'); return; }
      usedFns = [...s1, ...s2];
      mergeCustomRisks([{ kind: 'intra', riskId, level, desc: desc || `${riskId} (Custom risk)`, sides: [s1, s2] }]);
    } else {
      const sapFunction = $('#crSapFn').value.trim();
      const tcodes = E.parseCustomTcodes($('#crTcodes').value);
      if (!tcodes.length) { toast('Enter at least one SAP T-code (e.g. ME21N, ME22N).', 'warn'); return; }
      mergeCustomRisks([{ kind: 'inter', riskId, level, desc: desc || `${riskId} (Custom Inter-SAP risk)`, fnIds: s1, sapFunction, tcodes }]);
    }
    const existingIds = new Set((state.result ? state.result.model.functions : []).map((f) => f.id));
    const firstMissing = usedFns.find((f) => !existingIds.has(f));
    $('#crId').value = ''; $('#crDesc').value = ''; $('#crSide1').value = ''; $('#crSide2').value = ''; $('#crSapFn').value = ''; $('#crTcodes').value = '';
    await applyCustomRisksNow(firstMissing
      ? `Risk ${riskId} added. Function ${firstMissing} was not found – add it below.`
      : `Custom risk ${riskId} added – active for Check access.`);
    if (firstMissing) openAddMissingFunction(firstMissing);
  };
  function downloadCustomRisksWorkbook(rows, fnRows, fileName) {
    const wb = XLSX.utils.book_new();
    const intra = rows.filter((r) => r.kind !== 'inter').map((r) => ({
      'Risk ID': r.riskId,
      Description: r.desc,
      'Risk Level': r.level,
      'Side 1 (Function IDs)': (r.sides[0] || []).join(', '),
      'Side 2 (Function IDs)': (r.sides.slice(1).flat()).join(', '),
    }));
    const inter = rows.filter((r) => r.kind === 'inter').map((r) => ({
      'Risk ID': r.riskId,
      Description: r.desc,
      'Risk Level': r.level,
      'Application Function ID(s)': (r.fnIds || []).join(', '),
      'SAP Function': r.sapFunction || '',
      'SAP T-codes': (r.tcodes || []).join(', '),
    }));
    const fns = (fnRows || []).map((f) => ({
      'Function ID': f.id,
      Application: f.app,
      'Function Name': f.name,
      Module: f.module || '',
      'Currently Given To': f.givenTo || '',
    }));
    const ws1 = XLSX.utils.json_to_sheet(intra.length ? intra : [{ 'Risk ID': '', Description: '', 'Risk Level': '', 'Side 1 (Function IDs)': '', 'Side 2 (Function IDs)': '' }]);
    ws1['!cols'] = [{ wch: 12 }, { wch: 52 }, { wch: 12 }, { wch: 24 }, { wch: 24 }];
    XLSX.utils.book_append_sheet(wb, ws1, 'Intra Risks');
    const ws2 = XLSX.utils.json_to_sheet(inter.length ? inter : [{ 'Risk ID': '', Description: '', 'Risk Level': '', 'Application Function ID(s)': '', 'SAP Function': '', 'SAP T-codes': '' }]);
    ws2['!cols'] = [{ wch: 12 }, { wch: 52 }, { wch: 12 }, { wch: 26 }, { wch: 28 }, { wch: 24 }];
    XLSX.utils.book_append_sheet(wb, ws2, 'Inter SAP');
    const ws3 = XLSX.utils.json_to_sheet(fns.length ? fns : [{ 'Function ID': '', Application: '', 'Function Name': '', Module: '', 'Currently Given To': '' }]);
    ws3['!cols'] = [{ wch: 14 }, { wch: 16 }, { wch: 32 }, { wch: 18 }, { wch: 32 }];
    XLSX.utils.book_append_sheet(wb, ws3, 'Functions');
    XLSX.writeFile(wb, fileName);
  }
  $('#dlRiskTemplate').onclick = () => {
    downloadCustomRisksWorkbook([
      { kind: 'intra', riskId: 'CUST001', desc: 'Example: Same user can create sauda AND approve discounts', level: 'High', sides: [['SAUF013'], ['SAUF012']] },
      { kind: 'inter', riskId: 'CUST_SAP01', desc: 'Example: Same user can register supplier in Ariba AND maintain PO in SAP', level: 'Medium', fnIds: ['ARBF006'], sapFunction: 'Maintain Purchase Order', tcodes: ['ME21N', 'ME22N'] },
    ], [
      { id: 'SAUF999', app: 'Sauda', name: 'Example Custom Function', module: 'Trading', givenTo: 'HO Desk, MAAS' },
    ], 'SoD_Custom_Risks_Template.xlsx');
  };
  $('#expCustomRisks').onclick = () => downloadCustomRisksWorkbook(state.customRisks, state.customFunctions, `SoD_Custom_Risks_${new Date().toISOString().slice(0, 10)}.xlsx`);
  $('#clrCustomRisks').onclick = async () => {
    state.customRisks = []; state.customFunctions = []; state.crUploadWarns = []; saveStoredCustomRisks();
    await applyCustomRisksNow('Cleared all custom risks and functions.');
  };
  function renderCustomRisks() {
    syncCrKind();
    const list = state.customRisks;
    const fnList = state.customFunctions;
    $('#crCountTag').textContent = plural(list.length, 'custom risk');
    $('#cfCountTag').textContent = plural(fnList.length, 'custom function');
    $('#expCustomRisks').classList.toggle('hidden', !list.length && !fnList.length);
    $('#clrCustomRisks').classList.toggle('hidden', !list.length && !fnList.length);
    const fnMap = {};
    if (state.result) state.result.model.functions.forEach((f) => (fnMap[f.id] = f));
    if (state.result && $('#fnOptions')) {
      $('#fnOptions').innerHTML = state.result.model.functions.slice(0, 800).map((f) => `<option value="${esc(f.id)}">${esc(f.app + ' – ' + f.name)}</option>`).join('');
    }
    if (state.result && $('#appOptions')) {
      $('#appOptions').innerHTML = state.result.model.apps.map((a) => `<option value="${esc(a)}">`).join('');
      syncRoleOptions();
    }
    const sap = state.result && state.result.model.sap;
    const issues = (state.crUploadWarns || []).map(esc);
    const missingSet = new Set();
    list.forEach((r) => {
      const fns = r.kind === 'inter' ? (r.fnIds || []) : (r.sides || []).flat();
      const missingFn = fns.filter((f) => Object.keys(fnMap).length && !fnMap[f]);
      if (missingFn.length) {
        missingFn.forEach((f) => missingSet.add(f));
        issues.push(esc(`${r.riskId}: Function ID(s) not found (${missingFn.join(', ')}) – add the missing function(s) below so roles can match them.`));
      }
      if (r.kind === 'inter' && sap && sap.scope) {
        const outOfScope = (r.tcodes || []).filter((t) => !sap.scope.has(t));
        if (outOfScope.length) issues.push(esc(`${r.riskId}: SAP T-code(s) ${outOfScope.join(', ')} are not in the pre-packed SAP bundle (91 T-codes). Drop the full S4 Role → T-code Excel file in Section 2 to test them.`));
      }
      if (r.kind === 'inter' && state.mode !== 'inter') issues.push(esc(`${r.riskId}: Inter-SAP risk will only be checked when “Within applications + SAP” is selected in Section 1.`));
    });
    const addBtns = [...missingSet].map((f) => `<button type="button" class="btn small warn-act" data-add-fn="${esc(f)}">+ Add function ${esc(f)}</button>`).join('');
    $('#crWarn').innerHTML = issues.length ? `<div class="banner warn slim"><div>${issues.join('<br>')}${addBtns ? `<div>${addBtns}</div>` : ''}</div></div>` : '';
    $$('#crWarn [data-add-fn]').forEach((b) => (b.onclick = () => openAddMissingFunction(b.dataset.addFn)));
    if (fnList.length || missingSet.size) $('#cfBox').open = true;
    $('#crList').innerHTML = list.map((r, i) => {
      const fns = r.kind === 'inter' ? (r.fnIds || []) : (r.sides || []).flat();
      const apps = uniq(fns.map((f) => (fnMap[f] ? fnMap[f].app : null)).filter(Boolean));
      const kindTag = r.kind === 'inter'
        ? '<span class="tag tag-inter">Inter-SAP</span>'
        : apps.length > 1 ? '<span class="tag tag-inter">Cross-app</span>' : '<span class="tag">Intra</span>';
      const def = r.kind === 'inter'
        ? `${(r.fnIds || []).join(', ')}  ↔  SAP: ${(r.tcodes || []).join(', ')}${r.sapFunction ? ' (' + r.sapFunction + ')' : ''}`
        : (r.sides || []).map((s) => s.join(', ')).join('  ↔  ');
      return `<div class="cr-item"><div><div class="cr-top"><b>${esc(r.riskId)}</b>${kindTag}${pill(r.level)}${apps.length ? `<span class="muted small">${esc(apps.join(' + '))}</span>` : ''}</div>
        <div>${esc(r.desc)}</div><div class="cr-def">${esc(def)}</div></div>
        <button type="button" class="x" data-cr-rm="${i}" title="Remove custom risk">✕</button></div>`;
    }).join('');
    $$('#crList [data-cr-rm]').forEach((b) => (b.onclick = async () => {
      const removed = state.customRisks.splice(+b.dataset.crRm, 1)[0];
      saveStoredCustomRisks();
      await applyCustomRisksNow(`Removed custom risk ${removed ? removed.riskId : ''}.`);
    }));
    $('#cfList').innerHTML = fnList.map((f, i) => `<div class="cr-item"><div><div class="cr-top"><b>${esc(f.id)}</b><span class="tag">${esc(f.app)}</span>${f.module ? `<span class="muted small">${esc(f.module)}</span>` : ''}</div>
      <div>${esc(f.name)}</div><div class="cr-def">${f.givenTo ? `Roles: ${esc(f.givenTo)}` : 'No roles assigned'}</div></div>
      <button type="button" class="x" data-cf-rm="${i}" title="Remove custom function">✕</button></div>`).join('');
    $$('#cfList [data-cf-rm]').forEach((b) => (b.onclick = async () => {
      const removed = state.customFunctions.splice(+b.dataset.cfRm, 1)[0];
      saveStoredCustomRisks();
      await applyCustomRisksNow(`Removed custom function ${removed ? removed.id : ''}.`);
    }));
  }

  function renderRules() {
    const s = state.settings, r = state.recSettings;
    const details = accessDetails();
    const rec = (txt) => `<span class="recbadge"><span class="star">★</span> Recommended: ${esc(txt)}</span>`;
    // Only settings that change the access check are shown. Everyday options first; rule tuning lives under Advanced.
    let html = `<h2>D. What counts as access</h2><p class="card-sub">The defaults (<span class="star">★</span>) match how the registers are written. Most people never change these.</p>
      <div class="opt first"><div class="lbl"><b>Access levels to ignore</b><small>Ticked levels only let a person <i>look</i>, so they can't cause a conflict.</small>${rec(r.nonHolding.join(', ') || 'none')}
        <div class="checks">${details.map((d) => `<label><input type="checkbox" data-nonhold="${esc(d.detail)}" ${s.nonHolding.includes(d.detail) ? 'checked' : ''}>${esc(d.detail)}</label>`).join('') || '<span class="muted">No access levels found in the files.</span>'}</div></div></div>`;
    if (state.mode === 'inter') html += `<div class="opt"><div class="lbl"><b>SAP role types to include</b><small>Every SAP role that has T-codes is checked, including display, report, firefighter and cutover roles. Roles with no T-code in the SAP file are left out automatically. Untick a type only if you want to ignore it.</small>${rec('All role types')}
        <div class="checks">${E.SAP_CATEGORIES.map((c) => `<label><input type="checkbox" data-sapcat="${esc(c)}" ${s.sapCountCategories.includes(c) ? 'checked' : ''}>${esc(c)}</label>`).join('')}</div></div></div>`;
    $('#rulesCard').innerHTML = html;
    $('#advRules').innerHTML = `
      <div class="opt first"><div class="lbl"><b>Parts of one risk a role may hold</b><small>Each risk has two parts. Holding more parts than this number is a conflict. Keep it at 1.</small>${rec('1')}</div><input type="number" min="1" max="3" id="optSides" value="${s.maxSides}"></div>
      <div class="opt"><div class="lbl"><b>Risks written on three or more rows</b><small>Row 1 is one duty; the other rows are alternative ways of doing the second duty (e.g. TWM010).</small>${rec('Row 1 + any other row')}</div>
        <select id="optMulti"><option value="firstVsRest" ${s.multiRow !== 'anyTwo' ? 'selected' : ''}>★ Row 1 + any other row</option><option value="anyTwo" ${s.multiRow === 'anyTwo' ? 'selected' : ''}>Any two rows</option></select></div>`;
  }

  function wireData() {
    const rerender = () => { markDirty(); renderData(); };
    $$('#mapArea details.reg').forEach((d) => d.addEventListener('toggle', () => {
      if (d.dataset.sap) state.sapOpen = d.open; else state.regs[+d.dataset.ri].open = d.open;
      const h = $('.edit-hint', d); if (h) h.textContent = d.open ? 'Hide columns' : 'Review columns';
    }));
    $$('#mapArea select[data-key]').forEach((sel) => (sel.onchange = () => {
      const reg = state.regs[+sel.dataset.reg], g = sel.dataset.group, gm = g === 'users' ? reg.map.users[+sel.dataset.ui] : reg.map[g], c = +sel.value;
      gm.cols[sel.dataset.key] = { col: c, header: c >= 0 ? reg.wb.sheets[gm.sheet].header[c] : '', reason: 'Your choice', confidence: 100, user: true };
      reg.open = true; rerender();
    }));
    $$('#mapArea select[data-sheet]').forEach((sel) => (sel.onchange = () => {
      const reg = state.regs[+sel.dataset.reg], g = sel.dataset.sheet, recG = reg.rec[g];
      reg.map[g] = recG && recG.sheet === sel.value ? clone(recG) : { sheet: sel.value, cols: E.recommendColumns(reg.wb.sheets[sel.value], E.FIELD_SPECS[g], ctxFor(reg)) };
      reg.open = true; rerender();
    }));
    $$('#mapArea select[data-access]').forEach((sel) => (sel.onchange = () => { const reg = state.regs[+sel.dataset.reg]; reg.map.accessModel = sel.value; reg.open = true; rerender(); }));
    $$('#mapArea input[data-usersheet]').forEach((cb) => (cb.onchange = () => {
      const reg = state.regs[+cb.dataset.reg], n = cb.dataset.usersheet;
      let u = reg.map.users.find((x) => x.sheet === n);
      if (!u) { const recU = reg.rec.users.find((x) => x.sheet === n); u = recU ? clone(recU) : { sheet: n, cols: E.recommendColumns(reg.wb.sheets[n], E.FIELD_SPECS.users, ctxFor(reg)), accessModel: 'roleText', flagCols: [] }; reg.map.users.push(u); }
      u.include = cb.checked; reg.open = true; rerender();
    }));
    $$('#mapArea input[data-flag]').forEach((cb) => (cb.onchange = () => {
      const u = state.regs[+cb.dataset.reg].map.users[+cb.dataset.ui], i = +cb.dataset.flag;
      u.flagCols = (u.flagCols || []).filter((x) => x !== i); if (cb.checked) u.flagCols.push(i); markDirty();
    }));
    $$('#mapArea select[data-sap]').forEach((sel) => (sel.onchange = () => { const c = +sel.value; state.sapMap.cols[sel.dataset.sap] = { col: c, header: c >= 0 ? state.sapWb.sheets[state.sapMap.sheet].header[c] : '', user: true, confidence: 100, reason: 'Your choice' }; state.sap = null; state.sapOpen = true; rerender(); }));
    if ($('#sapSheet')) $('#sapSheet').onchange = (e) => { state.sapMap = { sheet: e.target.value, cols: E.recommendColumns(state.sapWb.sheets[e.target.value], E.FIELD_SPECS.sap, {}) }; state.sap = null; state.sapOpen = true; rerender(); };
    const s = state.settings;
    $('#optSides').onchange = (e) => { s.maxSides = Math.max(1, +e.target.value || 1); markDirty(); };
    $('#optMulti').onchange = (e) => { s.multiRow = e.target.value; markDirty(); };
    $$('#rulesCard input[data-nonhold]').forEach((cb) => (cb.onchange = () => { s.nonHolding = $$('#rulesCard input[data-nonhold]').filter((x) => x.checked).map((x) => x.dataset.nonhold); markDirty(); }));
    $$('#rulesCard input[data-sapcat]').forEach((cb) => (cb.onchange = () => { s.sapCountCategories = $$('#rulesCard input[data-sapcat]').filter((x) => x.checked).map((x) => x.dataset.sapcat); markDirty(); }));
  }
  $('#resetRec').onclick = () => {
    state.regs.forEach((r) => { r.map = clone(r.rec); delete r.open; });
    if (state.sapRec) { state.sapMap = clone(state.sapRec); state.sap = null; }
    state.recSettings = recommendSettings(); state.settings = clone(state.recSettings); markDirty(); renderData();
  };
  function validate() {
    const errs = [];
    if (!state.regs.length) errs.push('Add at least one risk register.');
    if (state.mode === 'inter' && !state.sapWb && !state.sapPre) errs.push('Add the SAP role → T-code file, or choose “Inside each application”.');
    state.regs.forEach((reg) => {
      attention(reg).filter((x) => !/low match/.test(x)).forEach((x) => errs.push(`${reg.wb.label}: ${x}`));
      if (reg.map.accessModel === 'moduleFlags' && !reg.map.users.some((u) => u.include !== false && u.flagCols && u.flagCols.length)) errs.push(`${reg.wb.label}: tick the module columns, or choose “By role”`);
    });
    if (state.mode === 'inter' && state.sapWb && (state.sapMap.cols.role.col < 0 || state.sapMap.cols.tcode.col < 0)) errs.push('SAP file: choose the role name and T-code columns');
    return errs;
  }
  const applyBtn = async () => {
    const errs = validate();
    if (errs.length) { if (state.page !== 'data') go('data'); $('#setMsg').innerHTML = `<div class="banner warn"><div><b>Please fix these first:</b><br>${errs.map(esc).join('<br>')}</div></div>`; $('#moreSec').open = true; $('#advSec').open = true; window.scrollTo({ top: 0, behavior: 'smooth' }); return; }
    if (await runAnalysis()) { toast('Settings applied.', 'good'); go('check'); }
  };
  $('#advSec').addEventListener('toggle', (e) => (state.advOpen = e.target.open));
  $('#run').onclick = applyBtn;
  $('#dirtyApply').onclick = applyBtn;

  // ============================================================ generic table
  function dataTable(el, cols, rows, opts) {
    opts = opts || {};
    const st = { q: '', sort: null, dir: 1, page: 0, size: opts.pageSize || 50 };
    const id = 't' + Math.random().toString(36).slice(2, 8);
    el.innerHTML = `<div class="toolbar tight">${opts.filters || ''}<input type="search" placeholder="Search" id="${id}q"><span class="count" id="${id}n"></span></div><div class="tbl-wrap"><table class="t"><thead><tr>${cols.map((c, i) => `<th data-i="${i}">${esc(c.label)}</th>`).join('')}</tr></thead><tbody id="${id}b"></tbody></table></div><div class="pager" id="${id}p"></div>`;
    const text = (r, c) => { const v = typeof c.value === 'function' ? c.value(r) : r[c.key]; return v === null || v === undefined ? '' : v; };
    function draw() {
      let data = rows;
      if (st.q) { const q = lc(st.q); data = data.filter((r) => cols.some((c) => lc(text(r, c)).includes(q))); }
      if (st.sort !== null) { const c = cols[st.sort]; data = data.slice().sort((a, b) => { const x = text(a, c), y = text(b, c); return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * st.dir; }); }
      const pages = Math.max(1, Math.ceil(data.length / st.size)); st.page = Math.min(st.page, pages - 1);
      const slice = data.slice(st.page * st.size, st.page * st.size + st.size);
      $(`#${id}b`, el).innerHTML = slice.length ? slice.map((r) => `<tr>${cols.map((c) => `<td class="${c.cls || ''}">${c.render ? c.render(r) : esc(text(r, c))}</td>`).join('')}</tr>`).join('') : `<tr><td colspan="${cols.length}" class="empty">${esc(opts.empty || 'Nothing to show.')}</td></tr>`;
      $(`#${id}n`, el).textContent = plural(data.length, 'row');
      $(`#${id}p`, el).innerHTML = pages > 1 ? `<button class="btn small" data-p="-1" ${st.page ? '' : 'disabled'}>‹ Previous</button><span>Page ${st.page + 1} of ${pages}</span><button class="btn small" data-p="1" ${st.page < pages - 1 ? '' : 'disabled'}>Next ›</button>` : '';
      $$(`#${id}p [data-p]`, el).forEach((b) => (b.onclick = () => { st.page += +b.dataset.p; draw(); }));
      $$('th', el).forEach((th) => th.classList.toggle('sorted', +th.dataset.i === st.sort));
    }
    $(`#${id}q`, el).oninput = (e) => { st.q = e.target.value; st.page = 0; draw(); };
    $$('th', el).forEach((th) => (th.onclick = () => { const i = +th.dataset.i; st.dir = st.sort === i ? -st.dir : 1; st.sort = i; draw(); }));
    draw();
    return el;
  }
  // Risk-level badge: High = red, Medium = amber, Low = green, anything else neutral.
  const pill = (v) => {
    const s = String(v || 'Not rated');
    const cls = /^(high|critical)/i.test(s) ? 'bad' : /^medium/i.test(s) ? 'warn' : /^low/i.test(s) ? 'good' : 'n';
    return `<span class="pill ${cls}">${esc(s)}</span>`;
  };

  // ============================================================ result rows: one row per conflicting function pair
  // Columns (in this order): Application 1 | Type | Application 2 | Risk ID | Description | Function 1 | Function 1 Name | Function 1 Role |
  //                          Function 2 | Function 2 Name | Function 2 Role | Risk Level
  // Each "Role" column names the selected role(s) that give that function, so it is clear which role brings which half.
  const RESULT_COLS = [
    ['app1', 'Application 1'], ['type', 'Type'], ['app2', 'Application 2'], ['riskId', 'Risk ID'], ['desc', 'Description'],
    ['fn1', 'Function 1'], ['fn1Name', 'Function 1 Name'], ['role1', 'Function 1 Role'],
    ['fn2', 'Function 2'], ['fn2Name', 'Function 2 Name'], ['role2', 'Function 2 Role'], ['level', 'Risk Level'],
  ];
  const roleName = (src) => String(src).split(' › ').slice(1).join(' › ') || String(src);
  function conflictRows(conflicts) { return E.conflictRows(conflicts, state.settings); }
  // Excel for one assignment check: Approval Summary (with the user's details) | SoD Conflicts (new) | Existing Conflicts | Roles To Assign
  function exportCheck(a) {
    const p = state.sel, wb = XLSX.utils.book_new(), lv = levelCounts(a.newRows), n = a.newRiskIds.length;
    const sheet = (data, header, widths) => { const ws = XLSX.utils.json_to_sheet(data, { header }); ws['!cols'] = widths.map((w) => ({ wch: w })); if (data.length) ws['!autofilter'] = { ref: ws['!ref'] }; return ws; };
    const apv = approvalMeta(n);
    const summary = [{ 'User': p.name, 'User IDs': p.ids.join(', '), 'Email': p.emails.join(', '), 'Designation': p.designations.join(', '), 'Department': p.departments.join(', '), 'Applications': p.apps.join(', '),
      'Approval Status': apv.label, 'Rules Checked': a.checkedRules, 'New Conflicts': n, 'High Risks': lv.high, 'Medium Risks': lv.med, 'Low Risks': lv.low, 'Existing Conflicts (before)': uniq(a.existingRows.map((r) => r.riskId)).length,
      'Approver': state.approval.approver || '', 'Mitigating Control / Remarks': state.approval.note || '', 'Checked At': new Date().toLocaleString() }];
    XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(summary), 'Approval Summary');
    const toOut = (rows) => rows.map((r) => Object.fromEntries(RESULT_COLS.map(([k, l]) => [l, r[k]])));
    const widths = [16, 8, 16, 12, 50, 14, 32, 26, 14, 32, 26, 11], hdr = RESULT_COLS.map(([, l]) => l);
    XLSX.utils.book_append_sheet(wb, sheet(toOut(a.newRows), hdr, widths), 'SoD Conflicts');
    XLSX.utils.book_append_sheet(wb, sheet(toOut(a.existingRows), hdr, widths), 'Existing Conflicts');
    const roles = [...a.cur.picks.map((x) => ({ Application: x.app, Role: x.name, Status: 'Already held' })), ...a.cur.sapRoles.map((x) => ({ Application: SAP_APP, Role: x, Status: 'Already held' })),
      ...a.added.picks.map((x) => ({ Application: x.app, Role: x.name, Status: 'To assign' })), ...a.added.sapRoles.map((x) => ({ Application: SAP_APP, Role: x, Status: 'To assign' }))];
    XLSX.utils.book_append_sheet(wb, sheet(roles, ['Application', 'Role', 'Status'], [18, 40, 14]), 'Roles');
    XLSX.writeFile(wb, `SoD_Access_Check_${String(p.name).replace(/[^\w.-]+/g, '_')}_${new Date().toISOString().slice(0, 10)}.xlsx`);
  }

  // ============================================================ Admin: roles & functions import
  // The import only holds roles and the functions they give. It is merged into the registers in the engine (applyRoleOverlay), so
  // the person assigning access sees the new roles in the role lists. Nothing is added until the Admin has looked at the comparison.
  const RI_SAMPLE = [
    ['Application', 'Role', 'Function ID', 'Function Name', 'Access'],
    ['Sauda', 'State Trader', 'SAUF005', 'Create Contract', ''],
    ['Sauda', 'New Regional Trader', 'SAUF005', 'Create Contract', ''],
    ['Sauda', 'New Regional Trader', 'SAUF011', 'Approve Contract', 'Approve'],
  ];
  let riPending = null;   // {diff, warnings, files}
  // one plain-language line per uploaded file, so it is always clear what was read and, if not, why and what to do
  function fileReportHtml(report) {
    return `<div class="ri-files">${report.map((f) => f.problem
      ? `<div class="ri-file bad"><span class="ri-ic">✗</span><div><b>${esc(f.name)}</b> – nothing was read.<br><span class="muted">${esc(f.problem)}</span><br><span class="muted">What to do: download the template under the upload box and put the roles and functions in that layout, or check that you chose the right file.</span></div></div>`
      : `<div class="ri-file ok"><span class="ri-ic">✓</span><div><b>${esc(f.name)}</b> – read ${plural(f.roles, 'role')} for ${esc(f.apps.join(', '))} (${plural(f.rows, 'function line')})${f.skipped ? `<br><span class="muted">${plural(f.skipped, 'blank or note row')} ignored.</span>` : ''}</div></div>`).join('')}</div>`;
  }
  async function importRoles(files) {
    if (!state.result) { toast('Load the registers and press Apply changes first.', 'warn'); return; }
    const rows = [], warns = [], names = [], report = [], rules = []; let rulesAlready = 0, rulesInter = 0;
    for (const file of files) {
      if (file.name.startsWith('~$')) continue;
      try {
        const buf = await file.arrayBuffer();
        const res = E.parseRoleImportWorkbook(XLSX, new Uint8Array(buf), file.name, $('#riDefApp').value, state.result.model.apps);
        const rr = E.parseRegisterRules(XLSX, new Uint8Array(buf), file.name, state.result.model);
        for (const r of rr.rules) if (!rules.some((x) => x.riskId === r.riskId)) rules.push(r);
        rulesAlready += rr.already; rulesInter += rr.inter;
        rows.push(...res.rows); names.push(file.name);
        report.push({ name: file.name, rows: res.rows.length, skipped: res.skipped, apps: uniq(res.rows.map((r) => r.app)), roles: uniq(res.rows.map((r) => r.app + '|' + lc(r.role))).length,
          rules: rr.rules.length, problem: res.rows.length || rr.rules.length ? '' : (res.warnings[0] || 'The file has no rows with a role, a function and an application. If your file has no Application column, choose the application in the box above the upload area first.') });
      } catch (err) { report.push({ name: file.name, problem: `The file could not be opened (${err.message}). Save it as .xlsx or .csv and try again.` }); }
    }
    if (!rows.length && !rules.length) { riPending = null; renderRoleImport(); $('#riPreview').innerHTML = fileReportHtml(report); return; }
    riPending = { diff: E.diffRoleImport(state.result.model, rows), warnings: warns, file: names.join(', '), report, rules, rulesAlready, rulesInter, batch: newId() };
    renderRoleImport();
  }
  const fnTxt = (f) => `${f.id}${f.name ? ' – ' + f.name : ''}${f.detail ? ' (' + f.detail + ')' : ''}`;
  function renderRoleImport() {
    if (!$('#riPreview')) return;
    const defs = state.roleOverlay.defs;
    $('#riCountTag').textContent = plural(uniq(defs.map((d) => d.app + '|' + lc(d.role))).length, 'imported role');
    $('#riClear').classList.toggle('hidden', !defs.length);
    $('#riPublish').classList.toggle('hidden', !defs.length && !(state.roleOverlay.users || []).length);
    const apps = state.result ? state.result.model.apps : [];
    const keep = $('#riDefApp').value;
    $('#riDefApp').innerHTML = `<option value="">(file must have an Application column)</option>` + apps.map((a) => `<option ${a === keep ? 'selected' : ''}>${esc(a)}</option>`).join('');
    $('#riList').innerHTML = defs.length ? `<p class="muted small">${plural(uniq(defs.map((d) => d.app + '|' + lc(d.role))).length, 'imported role')} from ${plural(uniq(defs.map((d) => d.batch || d.file)).length, 'upload')} – open <b>3. Activity log</b> below to see the table, revert an upload or remove a single row.</p>` : '<p class="muted small">Nothing imported yet.</p>';
    renderSuggestions();
    const pv = $('#riPreview');
    if (!riPending) { pv.innerHTML = ''; return; }
    const d = riPending.diff, c = d.counts, stLbl = { new: 'New role', changed: 'Differs', same: 'Identical' };
    let h = fileReportHtml(riPending.report || []) + `<div class="ri-sum"><b>${esc(riPending.file)}</b>: ${plural(c.roles, 'role')} – <span class="pill good">${c.new} new</span> <span class="pill warn">${c.changed} differ from existing</span> <span class="pill n">${c.same} identical</span>${d.duplicates ? ` · ${plural(d.duplicates, 'duplicate row')} in the file ignored` : ''}</div>`;
    const w = riPending.warnings.concat(d.conflictsInFile);
    if (w.length) h += `<div class="banner warn slim"><div>${w.slice(0, 8).map(esc).join('<br>')}${w.length > 8 ? `<br>… and ${w.length - 8} more` : ''}</div></div>`;
    h += `<div class="ri-sum">Conflict rules (SoD flags) in the file: <span class="pill ${riPending.rules.length ? 'good' : 'n'}">${riPending.rules.length} new</span> <span class="pill n">${riPending.rulesAlready} already loaded</span>${riPending.rulesInter ? ` <span class="muted small">· the file also has a cross-system (SAP) sheet; those rules are not read here – use the SAP section under “Registers, SAP file &amp; rules”</span>` : ''}</div>`;
    if (riPending.rules.length) h += `<details class="card flush fold" open><summary class="card-head pad"><div><h2>New conflict rules that will be added</h2><p class="card-sub">Each rule lists the functions one person must not hold together.</p></div><span class="more">Show</span></summary><div class="pad-x"><table class="t"><thead><tr><th>Risk ID</th><th>Level</th><th>Description</th><th>Function sets that must not be held together</th></tr></thead><tbody>${riPending.rules.map((x) => `<tr><td class="mono"><b>${esc(x.riskId)}</b></td><td>${pill(x.level)}</td><td>${esc(x.desc)}</td><td class="mono">${x.sides.map((sd) => esc(sd.join(' + '))).join('  ⟷  ')}</td></tr>`).join('')}</tbody></table></div></details>`;
    if (!c.new && !c.changed && !riPending.rules.length) h += `<div class="banner slim"><div><b>Nothing to import.</b> Everything in ${riPending.report.length > 1 ? 'these files' : 'this file'} is already loaded in the app.</div></div>`;
    h += `<p class="muted small">Default is <b>Append</b>: only functions the role does not have yet are added, nothing is removed. Choose <b>Replace</b> to make the role exactly match the file, or <b>Skip</b> to ignore it.</p>`;
    h += `<div class="tbl-wrap"><table class="t ri-t"><thead><tr><th>Application</th><th>Role</th><th>Status</th><th>Existing (today)</th><th>In the new file</th><th>Difference</th><th>Action</th></tr></thead><tbody>`;
    d.entries.forEach((e, i) => {
      const diff = [];
      if (e.added.length) diff.push(`<span class="ri-add">+ ${e.added.length} added: ${esc(e.added.join(', '))}</span>`);
      if (e.removed.length) diff.push(`<span class="ri-rem">− ${e.removed.length} not in new file: ${esc(e.removed.join(', '))}</span>`);
      if (e.levelChanged.length) diff.push(`<span class="ri-chg">~ access changed: ${esc(e.levelChanged.map((x) => `${x.id} ${x.from || '—'} → ${x.to}`).join('; '))}</span>`);
      if (e.spellingDiffers) diff.push(`<span class="muted">file spells the role “${esc(e.fileRole)}” – existing spelling is kept</span>`);
      if (e.newApp) diff.push('<span class="ri-add">new application</span>');
      if (e.unknownFns.length) diff.push(`<span class="ri-chg">function not in the registers: ${esc(e.unknownFns.join(', '))}</span>`);
      if (e.foreignFns.length) diff.push(`<span class="ri-chg">belongs to another application: ${esc(e.foreignFns.join(', '))}</span>`);
      if (e.moduleApp) diff.push('<span class="muted">module-based application: functions can only be added to a module</span>');
      if (e.otherModule && e.otherModule.length) diff.push(`<span class="ri-chg">already under another module, not moved: ${esc(e.otherModule.join(', '))}</span>`);
      if (e.status === 'same') diff.push('<span class="muted">no difference</span>');
      h += `<tr class="ri-${e.status}"><td><b>${esc(e.app)}</b></td><td>${esc(e.role)}</td><td><span class="pill ${e.status === 'new' ? 'good' : e.status === 'changed' ? 'warn' : 'n'}">${stLbl[e.status]}</span></td>
        <td class="ri-fn"><div class="ri-scroll">${e.existing.length ? e.existing.map((f) => `<div>${esc(fnTxt(f))}</div>`).join('') : '<span class="muted">— (role does not exist)</span>'}</div></td>
        <td class="ri-fn"><div class="ri-scroll">${e.incoming.map((f) => `<div class="${e.added.includes(f.id) ? 'ri-add' : ''}">${esc(fnTxt(f))}</div>`).join('')}</div></td>
        <td><div class="ri-scroll">${diff.join('<br>')}</div></td>
        <td><select data-riact="${i}"><option value="append" ${e.action === 'append' ? 'selected' : ''}>Append</option>${e.moduleApp ? '' : `<option value="replace" ${e.action === 'replace' ? 'selected' : ''}>Replace</option>`}<option value="skip" ${e.action === 'skip' ? 'selected' : ''}>Skip</option></select></td></tr>`;
    });
    h += `</tbody></table></div><div class="cr-bar"><button type="button" class="btn primary small" id="riApply">Apply import</button><button type="button" class="btn small ghost" id="riCancel">Cancel</button></div>`;
    pv.innerHTML = h;
    $$('#riPreview [data-riact]').forEach((s) => (s.onchange = () => { d.entries[+s.dataset.riact].action = s.value; }));
    $('#riCancel').onclick = () => { riPending = null; renderRoleImport(); };
    $('#riApply').onclick = async () => {
      const fresh = E.overlayFromDiff(d.entries, riPending.file), rulesNew = riPending.rules || [], batch = riPending.batch;
      if (!fresh.length && !rulesNew.length) { toast('Nothing to apply – every role is skipped or already identical.', 'warn'); return; }
      const detail = d.entries.filter((e) => e.action !== 'skip' && (e.action === 'replace' || e.added.length)).map((e) => `${e.status === 'new' ? 'NEW role' : e.action === 'replace' ? 'REPLACED role' : 'UPDATED role'}: ${e.app} › ${e.role} – ${e.action === 'replace' ? `now exactly ${e.incoming.length} function(s)` : `+${e.added.length} function(s): ${e.added.join(', ')}`}${e.newApp ? ' (new application)' : ''}`)
        .concat(rulesNew.map((x) => `NEW rule: ${x.riskId} (${x.level}) – ${x.desc}`));
      const nNew = d.entries.filter((e) => e.action !== 'skip' && e.status === 'new').length, nUpd = d.entries.filter((e) => e.action !== 'skip' && e.status !== 'new' && (e.action === 'replace' || e.added.length)).length;
      fresh.forEach((x) => { x.batch = batch; x.by = who(); });
      state.roleOverlay.risks = (state.roleOverlay.risks || []).concat(rulesNew.map((x) => Object.assign({}, x, { batch, file: riPending.file })));
      logAdd({ kind: 'roles', file: riPending.file, batch, summary: [nNew && `${plural(nNew, 'new role')}`, nUpd && `${plural(nUpd, 'role')} updated`, rulesNew.length && `${plural(rulesNew.length, 'conflict rule')} added`].filter(Boolean).join(', ') || 'Imported', detail });
      // a Replace supersedes any earlier import entries for the same role
      const replaced = new Set(fresh.filter((x) => x.mode === 'replace').map((x) => x.app + '|' + lc(x.role)));
      const superseded = state.roleOverlay.defs.filter((x) => replaced.has(x.app + '|' + lc(x.role)));
      if (superseded.length) { const le = state.roleOverlay.log.find((x) => x.batch === batch); if (le) le.superseded = superseded; }   // kept so "Revert" can bring them back
      state.roleOverlay.defs = state.roleOverlay.defs.filter((x) => !replaced.has(x.app + '|' + lc(x.role))).concat(fresh);
      saveOverlay(); riPending = null;
      await runAnalysis(true); renderData();
      toast(`Imported – ${[fresh.length && plural(fresh.length, 'role entry', 'role entries'), rulesNew.length && plural(rulesNew.length, 'conflict rule')].filter(Boolean).join(' and ')} – available now when assigning access. See the Activity log below to review or remove it.`, 'good');
    };
  }
  // Starter risk rules suggested from function names for the applications the Admin imported.  Nothing is applied until the Admin ticks it and presses Add.
  function renderSuggestions() {
    const box = $('#riSuggest'); if (!box) return;
    const model = state.result && state.result.model, apps = model ? uniq(state.roleOverlay.defs.map((d) => d.app)) : [];
    const list = apps.flatMap((a) => E.suggestRules(model, a));
    if (!list.length) { box.innerHTML = apps.length ? `<div class="banner slim"><div><b>No risk rules suggested.</b> The function names of ${apps.map(esc).join(', ')} do not show an obvious do-and-approve pair. Add the rules yourself under <i>Custom risk rules</i>; until then no conflict can be reported for ${apps.length > 1 ? 'these applications' : 'this application'}.</div></div>` : ''; return; }
    box.innerHTML = `<div class="card flush"><div class="card-head pad"><div><h2>Suggested risk rules</h2><p class="card-sub">Guessed from the function names – <b>review each one</b>. A rule only starts working when you tick it and press Add. These are a starting point, not a full rule set: the Admin / risk owner must still decide which combinations are a real risk for ${apps.map(esc).join(', ')}.</p></div></div>
      <div class="pad-x"><table class="t"><thead><tr><th></th><th>Application</th><th>Type</th><th>Level</th><th>One person should not hold both</th><th>Why</th></tr></thead><tbody>${list.map((x, i) => `<tr><td><input type="checkbox" data-sg="${i}" ${/possible/.test(x.kind) ? '' : 'checked'}></td><td>${esc(x.app)}</td><td>${esc(x.kind)}</td><td>${pill(x.level)}</td><td>${esc(x.fnNames[0])} <b>+</b> ${esc(x.fnNames[1])}</td><td class="muted small">${esc(x.reason)}</td></tr>`).join('')}</tbody></table>
      <div class="cr-bar"><button type="button" class="btn primary small" id="sgAdd">Add ticked rules</button><span class="muted small">Rows marked “possible” are not ticked – tick them only if the two functions really belong together.</span></div></div></div>`;
    $('#sgAdd').onclick = async () => {
      const pick = $$('#riSuggest [data-sg]').filter((c) => c.checked).map((c) => list[+c.dataset.sg]);
      if (!pick.length) { toast('Tick at least one rule to add.', 'warn'); return; }
      const batch = newId();
      state.roleOverlay.risks = (state.roleOverlay.risks || []).concat(pick.map((x) => ({ kind: 'intra', riskId: x.riskId, desc: x.desc, level: x.level, app: x.app, sides: x.sides, batch, file: 'Suggested rules' })));
      logAdd({ kind: 'rules', file: 'Suggested rules', batch, summary: `${plural(pick.length, 'conflict rule')} accepted from suggestions`, detail: pick.map((x) => `NEW rule: ${x.riskId} (${x.level}) – ${x.desc}`) });
      saveOverlay(); await runAnalysis(true); renderData(); toast(`Added ${plural(pick.length, 'risk rule')}. They apply to every check from now on.`, 'good');
    };
  }

  // ---------- Activity log: what the Admin added / updated / removed, with an undo (Remove) per upload
  const logOpen = new Set();
  function renderLog() {
    const box = $('#logList'); if (!box) return;
    const o = state.roleOverlay, log = (o.log || []).slice().reverse();
    $('#logCountTag').textContent = plural(log.length, 'entry', 'entries');
    if (!log.length) { box.innerHTML = '<p class="muted">Nothing yet. Every upload, added user and removal shows here, with who did it and when.</p>'; return; }
    const KIND = { roles: 'Roles & rules uploaded', rules: 'Rules added', users: 'Users added', removed: 'Removed' };
    const defsI = (o.defs || []).map((d, i) => [d, i]), risksI = (o.risks || []).map((r, i) => [r, i]), usersI = (o.users || []).map((u, i) => [u, i]);
    const tbl = (head, rows) => `<table class="t"><thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}<th></th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
    const panel = (e) => {
      if (e.removedAt || e.kind === 'removed' || !e.batch) return (e.detail || []).length ? `<div class="ri-scroll">${e.detail.map((x) => `<div>${esc(x)}</div>`).join('')}</div>` : '<p class="muted small">No table kept for this entry.</p>';
      const d = defsI.filter((x) => x[0].batch === e.batch), r = risksI.filter((x) => x[0].batch === e.batch), u = usersI.filter((x) => x[0].batch === e.batch);
      let h = '';
      if (d.length) h += `<h4>Roles and functions (${d.length})</h4>` + tbl(['Application', 'Role', 'Mode', 'Functions'], d.map(([x, i]) => `<tr><td>${esc(x.app)}</td><td>${esc(x.role)}</td><td>${esc(x.mode)}</td><td><b>${x.fns.length}</b> <span class="muted small">${esc(x.fns.map((f) => f.id + (f.name ? ' – ' + f.name : '')).join('; '))}</span></td><td><button type="button" class="btn small ghost" data-rmdef="${i}">Remove row</button></td></tr>`));
      if (r.length) h += `<h4>Conflict rules (${r.length})</h4>` + tbl(['Risk ID', 'Level', 'Description', 'Functions that must not be held together'], r.map(([x, i]) => `<tr><td class="mono"><b>${esc(x.riskId)}</b></td><td>${pill(x.level)}</td><td>${esc(x.desc)}</td><td class="mono">${x.sides.map((sd) => esc(sd.join(' + '))).join('  ⟷  ')}</td><td><button type="button" class="btn small ghost" data-rmrisk="${i}">Remove row</button></td></tr>`));
      if (u.length) h += `<h4>Users (${u.length})</h4>` + tbl(['User ID', 'Name', 'Application', 'Role'], u.map(([x, i]) => `<tr><td class="mono">${esc(x.userId)}</td><td>${esc(x.name || '')}</td><td>${esc(x.app)}</td><td>${esc(x.role || '')}</td><td><button type="button" class="btn small ghost" data-rmuser="${i}">Remove row</button></td></tr>`));
      return h || '<p class="muted small">Every row of this upload has been removed.</p>';
    };
    box.innerHTML = `<table class="t"><thead><tr><th>When</th><th>By</th><th>What</th><th>File</th><th>Result</th><th>Status</th><th></th></tr></thead><tbody>${log.map((e) => {
      const live = e.batch && !e.removedAt && e.kind !== 'removed', open = logOpen.has(e.id), hasBody = live || (e.detail || []).length;
      return `<tr><td class="nowrap">${esc(new Date(e.at).toLocaleString())}</td><td>${esc(e.by)}</td><td>${esc(KIND[e.kind] || e.kind)}</td><td>${esc(e.file || '')}</td><td>${esc(e.summary || '')}</td>
        <td>${e.removedAt ? `<span class="pill n">Reverted</span><div class="muted small">${esc(new Date(e.removedAt).toLocaleString())} by ${esc(e.removedBy || '')}</div>` : e.kind === 'removed' ? '' : '<span class="pill good">In use</span>'}</td>
        <td class="nowrap">${hasBody ? `<button type="button" class="btn small ghost" data-logopen="${esc(e.id)}">${open ? '▾ Hide table' : '▸ View table'}</button>` : ''} ${live ? `<button type="button" class="btn small ghost" data-logrm="${esc(e.id)}">Revert upload</button>` : ''}</td></tr>${open && hasBody ? `<tr><td colspan="7" class="logdet">${panel(e)}</td></tr>` : ''}`; }).join('')}</tbody></table>`;
    $$('#logList [data-logopen]').forEach((b) => (b.onclick = () => { const id = b.dataset.logopen; logOpen.has(id) ? logOpen.delete(id) : logOpen.add(id); renderLog(); }));
    $$('#logList [data-logrm]').forEach((b) => (b.onclick = () => removeBatch(b.dataset.logrm)));
    const rowRm = (attr, list, label) => $$(`#logList [${attr}]`).forEach((b) => (b.onclick = async () => {
      const i = +b.dataset[attr.slice(5)], it = o[list][i]; if (!it) return;
      if (!window.confirm(`Remove this row?\n\n${label(it)}`)) return;
      o[list].splice(i, 1);
      logAdd({ kind: 'removed', file: it.file, summary: `Removed one row: ${label(it)}` });
      const e = (o.log || []).find((x) => x.batch === it.batch && x.kind !== 'removed');
      if (e && !['defs', 'risks', 'users'].some((k) => (o[k] || []).some((x) => x.batch === e.batch))) { e.removedAt = new Date().toISOString(); e.removedBy = who(); }   // nothing left of that upload
      saveOverlay(); await runAnalysis(true); renderData(); toast('Row removed.', 'good');
    }));
    rowRm('data-rmdef', 'defs', (x) => `${x.app} › ${x.role} (${x.fns.length} function(s))`);
    rowRm('data-rmrisk', 'risks', (x) => `${x.riskId} – ${x.desc}`);
    rowRm('data-rmuser', 'users', (x) => `${x.name || x.userId} (${x.userId}) › ${x.app}`);
  }
  async function removeBatch(id) {
    const e = (state.roleOverlay.log || []).find((x) => x.id === id); if (!e || !e.batch) return;
    const o = state.roleOverlay, nd = (o.defs || []).filter((x) => x.batch === e.batch).length, nr = (o.risks || []).filter((x) => x.batch === e.batch).length, nu = (o.users || []).filter((x) => x.batch === e.batch).length;
    const back = (e.superseded || []).filter((x) => !(o.defs || []).some((y) => y.batch !== e.batch && y.app === x.app && lc(y.role) === lc(x.role)));
    const what = [nd && plural(nd, 'imported role entry', 'imported role entries'), nr && plural(nr, 'conflict rule'), nu && plural(nu, 'added user row')].filter(Boolean).join(', ') || 'nothing that is still in use';
    if (!window.confirm(`Revert this upload?\n\n${e.file || ''}\nThis takes out: ${what}.${back.length ? `\nIt also brings back ${plural(back.length, 'role entry', 'role entries')} from earlier uploads that this one had replaced.` : ''}\n\nAccess already saved in the assignment log is not changed. The log keeps a record of the revert.`)) return;
    o.defs = (o.defs || []).filter((x) => x.batch !== e.batch).concat(back).sort((a, b) => String(a.at).localeCompare(String(b.at))); o.risks = (o.risks || []).filter((x) => x.batch !== e.batch); o.users = (o.users || []).filter((x) => x.batch !== e.batch);
    e.removedAt = new Date().toISOString(); e.removedBy = who(); delete e.superseded;
    logAdd({ kind: 'removed', file: e.file, summary: `Reverted the upload “${e.file || e.summary}” (${what}${back.length ? `; ${plural(back.length, 'earlier role entry', 'earlier role entries')} restored` : ''})` });
    saveOverlay(); riPending = null; await runAnalysis(true); renderData(); toast('Upload reverted. It is no longer used for any check.', 'good');
  }
  function downloadRoleTemplate() {
    const wb = XLSX.utils.book_new(), ws = XLSX.utils.aoa_to_sheet(RI_SAMPLE); ws['!cols'] = [16, 28, 14, 30, 12].map((w) => ({ wch: w }));
    XLSX.utils.book_append_sheet(wb, ws, 'Roles and Functions');
    XLSX.writeFile(wb, 'SoD_Roles_Functions_Template.xlsx');
  }
  // Publish: the Admin's imports are saved in THIS browser. To give them to everybody, save data/overlay.js into the app folder (it is read at start-up).
  function publishOverlay() {
    const js = '/* Generated by Settings > Roles & functions import - copy into the data folder of the app. */\nwindow.SOD_OVERLAY = ' + JSON.stringify(state.roleOverlay) + ';\n';
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([js], { type: 'text/javascript' })); a.download = 'overlay.js'; document.body.appendChild(a); a.click(); a.remove();
    toast('Saved overlay.js – put it in the app’s data folder (replace the old one) to share these roles with other computers.', 'good');
  }

  // ============================================================ Admin: add users (one by one, or from a file)
  // New users are kept with the Admin's import (same storage / overlay.js). They are added to the user list before the
  // people index is built, so they can be searched and assigned like everybody else. A user who is already in the data is not duplicated.
  const USER_COLS = { userId: [/^user\s*id$|^employee\s*(code|id)$|^emp\s*(code|id)$|^login$|^username$/i, /user\s*id|employee|login/i], name: [/^(user\s*)?name$|^employee\s*name$|^full\s*name$/i, /name/i], email: [/^e-?mail(\s*id)?$/i, /e-?mail/i],
    designation: [/^designation$|^(job\s*)?title$/i, /designation|title/i], department: [/^dep[a-z]*ment$|^dept$/i, /dep[a-z]*ment|dept|division/i], app: [/^app(lication)?(\s*name)?$/i, /application|system/i], role: [/^roles?$|^role\s*name$/i, /role|module/i] };
  const USER_SAMPLE = [['User ID', 'Name', 'Email', 'Designation', 'Department', 'Application', 'Role'], ['30099999', 'Asha Verma', 'asha.verma@awl.in', 'Sr Executive', 'Sales', 'Sauda', 'State Trader'], ['30099999', 'Asha Verma', 'asha.verma@awl.in', 'Sr Executive', 'Sales', 'ARIBA', '']];
  function applyExtraUsers(model) {
    const have = new Set(model.users.map((u) => u.app + '|' + lc(u.userId))), moduleApps = E.moduleAppsOf(model), skipped = [];
    for (const x of state.roleOverlay.users || []) {
      const app = model.apps.find((a) => lc(a) === lc(x.app));
      if (!app) { skipped.push(`${x.userId}: application “${x.app}” is not loaded`); continue; }
      const roles = String(x.role || '').split(/[;\n]+/).map((r) => r.trim()).filter(Boolean);
      const id = String(x.userId).trim(), id0 = lc(id).replace(/@.*$/, '');
      if (!roles.length && have.has(app + '|' + lc(id))) continue;
      for (const role of roles.length ? roles : ['']) {
        if (role && model.users.some((u) => u.app === app && lc(u.userId) === lc(id) && (lc(u.role) === lc(role) || (u.modules || []).some((m) => lc(m) === lc(role))))) continue;
        model.users.push({ app, sheet: 'Added by Admin', userId: id, name: x.name || id, status: 'Active', designation: x.designation || '', department: x.department || '', email: x.email || (/@/.test(id) ? id : ''), active: 'Yes',
          role: moduleApps.has(app) ? '' : role, modules: moduleApps.has(app) && role ? [role] : [], sapIds: /^\d{4,}$/.test(id0) ? [id0] : [], sapRoles: null, sapRolesSource: 'None', regRisks: null });
      }
      have.add(app + '|' + lc(id));
    }
    return skipped;
  }
  function addUsers(list, batch) {
    const cur = state.roleOverlay.users = state.roleOverlay.users || [];
    let added = 0;
    for (const u of list) {
      if (cur.some((c) => lc(c.userId) === lc(u.userId) && lc(c.app) === lc(u.app) && lc(c.role) === lc(u.role))) continue;
      cur.push(Object.assign({}, u, { batch })); added++;
    }
    return added;
  }
  async function importUsers(files) {
    if (!state.result) { toast('Load the registers and press Apply changes first.', 'warn'); return; }
    const list = [], warns = [];
    for (const file of files) {
      if (file.name.startsWith('~$')) continue;
      try {
        const wb = E.readWorkbook(XLSX, new Uint8Array(await file.arrayBuffer()), file.name);
        for (const n of wb.sheetNames) {
          const sh = wb.sheets[n], c = {};
          Object.entries(USER_COLS).forEach(([k, res]) => { c[k] = -1; for (const re of res) { const i = sh.header.findIndex((h) => re.test(String(h).trim())); if (i >= 0) { c[k] = i; break; } } });
          if (c.userId < 0 || c.app < 0) continue;
          const g = (r, i) => (i >= 0 ? String(r[i] === undefined ? '' : r[i]).trim() : '');
          sh.rows.forEach((r) => { const userId = g(r, c.userId); if (userId) list.push({ userId, name: g(r, c.name), email: g(r, c.email), designation: g(r, c.designation), department: g(r, c.department), app: g(r, c.app), role: g(r, c.role) }); });
        }
      } catch (err) { warns.push(`${file.name}: ${err.message}`); }
    }
    if (!list.length) { toast(warns[0] || 'No users found. The file needs at least “User ID” and “Application” columns – see the template.', 'warn'); return; }
    const batch = newId(), n = addUsers(list, batch);
    if (n) logAdd({ kind: 'users', file: files.map((f) => f.name).join(', '), batch, summary: `${plural(n, 'user row')} added`, detail: list.slice(0, 300).map((u) => `${u.name || u.userId} (${u.userId}) › ${u.app}${u.role ? ' › ' + u.role : ''}`) });
    saveOverlay(); await runAnalysis(true); renderData();
    toast(`${plural(n, 'user row')} added${n < list.length ? ` (${list.length - n} already there)` : ''}.`, 'good');
  }
  function renderUsers() {
    if (!$('#usList')) return;
    const us = state.roleOverlay.users || [], model = state.result && state.result.model;
    $('#usCountTag').textContent = plural(uniq(us.map((u) => lc(u.userId))).length, 'added user');
    $('#usClear').classList.toggle('hidden', !us.length);
    const apps = model ? model.apps.filter((a) => true) : [], keep = $('#usApp').value;
    $('#usApp').innerHTML = apps.map((a) => `<option ${a === (keep || defaultApp(apps)) ? 'selected' : ''}>${esc(a)}</option>`).join('');
    const roles = model ? (state.result.picks[$('#usApp').value] || []) : [];
    $('#usRole').innerHTML = '<option value="">(no role yet – assign later)</option>' + roles.map((r) => `<option>${esc(r.name)}</option>`).join('');
    $('#usList').innerHTML = us.length ? `<table class="t"><thead><tr><th>User ID</th><th>Name</th><th>Email</th><th>Designation</th><th>Department</th><th>Application</th><th>Role</th><th></th></tr></thead><tbody>${us.map((u, i) => `<tr><td class="mono">${esc(u.userId)}</td><td>${esc(u.name)}</td><td>${esc(u.email)}</td><td>${esc(u.designation)}</td><td>${esc(u.department)}</td><td>${esc(u.app)}</td><td>${esc(u.role)}</td><td><button type="button" class="btn small ghost" data-usdel="${i}">Remove</button></td></tr>`).join('')}</tbody></table>` : '<p class="muted small">No users added yet.</p>';
    if (state.userWarnings && state.userWarnings.length) $('#usList').insertAdjacentHTML('afterbegin', `<div class="banner warn slim"><div><b>Ignored:</b> ${state.userWarnings.map(esc).join('<br>')}</div></div>`);
    $$('#usList [data-usdel]').forEach((b) => (b.onclick = async () => { { const u = state.roleOverlay.users.splice(+b.dataset.usdel, 1)[0]; logAdd({ kind: 'removed', summary: 'Removed one added user', detail: [`${u.name || u.userId} (${u.userId}) › ${u.app}${u.role ? ' › ' + u.role : ''}`] }); } saveOverlay(); await runAnalysis(true); renderData(); toast('User entry removed.', 'good'); }));
  }
  function wireUsers() {
    if (!$('#usAdd')) return;
    wireDrop($('#dropUsers'), $('#fileUsers'), importUsers);
    $('#usApp').onchange = () => { const roles = state.result ? (state.result.picks[$('#usApp').value] || []) : []; $('#usRole').innerHTML = '<option value="">(no role yet – assign later)</option>' + roles.map((r) => `<option>${esc(r.name)}</option>`).join(''); };
    $('#usTemplate').onclick = () => { const wb = XLSX.utils.book_new(), ws = XLSX.utils.aoa_to_sheet(USER_SAMPLE); ws['!cols'] = [12, 22, 26, 18, 16, 14, 22].map((w) => ({ wch: w })); XLSX.utils.book_append_sheet(wb, ws, 'Users'); XLSX.writeFile(wb, 'SoD_Users_Template.xlsx'); };
    $('#usClear').onclick = async () => { logAdd({ kind: 'removed', summary: `Removed all ${(state.roleOverlay.users || []).length} added user rows` }); state.roleOverlay.users = []; saveOverlay(); await runAnalysis(true); renderData(); toast('Added users cleared.', 'good'); };
    $('#usAdd').onclick = async () => {
      const g = (id) => $('#' + id).value.trim(), u = { userId: g('usId'), name: g('usName'), email: g('usEmail'), designation: g('usDes'), department: g('usDept'), app: $('#usApp').value, role: $('#usRole').value };
      if (!u.userId || !u.name) { toast('Enter at least the user ID and the name.', 'warn'); return; }
      if (!state.result) { toast('Load the registers first.', 'warn'); return; }
      const exists = state.people.some((p) => p.accounts.some((a) => a.app === u.app && lc(a.userId) === lc(u.userId)));
      if (exists && !u.role) { toast(`${u.userId} already exists in ${u.app}. Pick a role to add to the existing user, or search for them on the assign page.`, 'warn'); return; }
      const batch = newId(); addUsers([u], batch); logAdd({ kind: 'users', file: 'Entered by hand', batch, summary: '1 user added', detail: [`${u.name} (${u.userId}) › ${u.app}${u.role ? ' › ' + u.role : ''}`] });
      saveOverlay(); await runAnalysis(true);
      ['usId', 'usName', 'usEmail', 'usDes', 'usDept'].forEach((id) => ($('#' + id).value = '')); renderData();
      toast(`${u.name} added – they can now be found on the assign page.`, 'good');
    };
  }

  // ============================================================ start-up
  (async function start() {
    loadStoredCustomRisks();
    loadOverlay(); loadLedger();
    if ($('#dropRoleImport')) {
      wireDrop($('#dropRoleImport'), $('#fileRoleImport'), importRoles);
      $('#riTemplate').onclick = downloadRoleTemplate; $('#riPublish').onclick = publishOverlay;
      $('#riClear').onclick = async () => { logAdd({ kind: 'removed', summary: `Removed all imported roles (${state.roleOverlay.defs.length}) and imported rules (${(state.roleOverlay.risks || []).length})` }); state.roleOverlay.defs = []; state.roleOverlay.risks = []; saveOverlay(); riPending = null; await runAnalysis(true); renderData(); toast('Imported roles cleared.', 'good'); };
    }
    wireUsers();
    if ($('#loginUser')) {
      $('#loginUser').removeAttribute('readonly');
      if (['viewer', 'admin'].includes(lc($('#loginUser').value))) $('#loginUser').value = '';
      $('#loginUser').placeholder = 'e.g. viewer1 or admin1';
    }
    loadStoredAuth();
    if (window.SOD_BUNDLE) {
      const b = E.unpackBundle(window.SOD_BUNDLE);
      state.bundle = { builtAt: b.builtAt };
      state.regs = b.registers.map((wb) => { const rec = E.recommend(wb); return { wb, rec, map: clone(rec) }; });
      state.sapPre = b.sap; state.mode = b.sap ? 'inter' : 'intra';
      prepareSettings();
      await runAnalysis(true);
    } else {
      prepareSettings();
    }
    const initRole = routeRoleFromUrl();
    if (!state.user && initRole) selectLoginTab(initRole, false);
    const startPage = state.user
      ? (initRole === 'admin' && state.user.role === 'admin' ? 'data' : initRole === 'viewer' ? 'check' : (state.result ? 'check' : (state.user.role === 'admin' ? 'data' : 'check')))
      : 'login';
    go(startPage);
  })();
})();
