import {
  ITERATIONS, deriveKeys, keysFromMaster, encryptJSON, decryptJSON, newDataKey, unwrapDataKey, makeCredential, userKeyFor,
} from './crypto.js';
import {
  FREQ, TAG_COLORS, uid, toYearly, periods, blankData, importSheet, migrateData, newItem,
  nextOccurrence, addPeriod, daysUntil, isoDate, today, merge3, reconcile, actualStats, amountFromAverage, PERIOD_WORD, fixedMonthly,
  cleanCode, newHolding, holdingStats, tradesInOrder,
} from './model.js';

const $ = (id) => document.getElementById(id);
const fmt = new Intl.NumberFormat('en-AU', { style: 'currency', currency: 'AUD' });
const money = (n) => (Math.abs(n) < 0.005 ? '–' : fmt.format(n).replace('-', '−'));
const PERIOD_LABELS = ['Week', 'Month', 'Quarter', 'Year'];
const PERIOD_CLS = ['c-w', 'c-m', 'c-q', 'c-y'];
const clone = (o) => JSON.parse(JSON.stringify(o));
const UPCOMING_DAYS = 60;
const POLL_MS = 15e3;

// Session state. Lives only in memory; locking reloads the page to wipe it.
const S = {
  dek: null, auth: null, me: null, users: [], version: 0,
  data: null, base: null, // base = last version known to be on the server
  saveTimer: null, saving: null, pending: false, syncing: null, needSync: false,
  undo: [], redo: [], lastSnap: '',
  open: new Set(), // item ids with the details row open
  tagPicker: null, // item id whose tag picker is open
  month: today().slice(0, 7), // month shown in the Spending card
  status: { text: 'Saved · encrypted', kind: 'ok' },
  lastActive: Date.now(),
};

// ------------------------------------------------------------------ utils

// Which sections/groups are folded is a per-device view preference. Only
// random ids are stored, nothing about the budget itself.
const COLLAPSE_KEY = 'financevault:collapsed';
const collapsed = new Set((() => { try { return JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '[]'); } catch { return []; } })());
const isCollapsed = (id) => collapsed.has(id);
// Whether items with a "cancelled" tag are shown is also a per-device choice.
const SHOW_CANCELLED_KEY = 'financevault:showCancelled';
let showCancelled = localStorage.getItem(SHOW_CANCELLED_KEY) === '1';
function setShowCancelled(on) {
  showCancelled = on;
  localStorage.setItem(SHOW_CANCELLED_KEY, on ? '1' : '0');
}
function setCollapsed(id, on) {
  if (on) collapsed.add(id); else collapsed.delete(id);
  localStorage.setItem(COLLAPSE_KEY, JSON.stringify([...collapsed]));
}

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  let value;
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'style') for (const [p, val] of Object.entries(v)) el.style.setProperty(p, val);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'value') value = v;
    else if (k === 'checked') el.checked = Boolean(v);
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  if (value !== undefined) {
    el.value = value;
    if ('defaultValue' in el && tag !== 'select') el.defaultValue = String(value);
  }
  return el;
}

async function api(method, path, body, auth = S.auth) {
  const headers = {};
  if (auth) headers.Authorization = 'Bearer ' + auth;
  if (body) headers['Content-Type'] = 'application/json';
  const r = await fetch('/api' + path, {
    method, headers, body: body ? JSON.stringify(body) : undefined, cache: 'no-store', credentials: 'omit',
  });
  let j = {};
  try { j = await r.json(); } catch { /* empty */ }
  if (!r.ok) throw Object.assign(new Error(j.error || `HTTP ${r.status}`), { status: r.status, retryAfter: j.retryAfter });
  return j;
}

const waitText = (s) => (s >= 120 ? `${Math.ceil(s / 60)} minutes` : `${s} seconds`);
function errorText(e) {
  if (e.status === 401) return 'Wrong name or password.';
  if (e.status === 429) return `Too many attempts. Try again in ${waitText(e.retryAfter || 30)}.`;
  if (e.name === 'OperationError') return 'Could not decrypt. Wrong password or damaged data.';
  return e.message || String(e);
}

function strength(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z\d]/.test(pw)) pool += 33;
  return pw.length * Math.log2(pool || 1); // rough entropy in bits
}
function passwordProblem(pw, pw2) {
  if (pw.length < 12) return 'Use at least 12 characters.';
  if (pw !== pw2) return 'Passwords do not match.';
  if (strength(pw) < 50) return 'That password is too easy to guess. Try a longer passphrase.';
  return null;
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const fmtDateTime = (iso) => new Date(iso).toLocaleString('en-AU', { dateStyle: 'medium', timeStyle: 'short' });
const fmtDay = (d) => d.toLocaleDateString('en-AU', { weekday: 'short', day: 'numeric', month: 'short' });

async function decryptUsers(list) {
  return Promise.all(list.map(async (u) => ({ id: u.id, createdAt: u.createdAt, name: await decryptJSON(S.dek, u.name).catch(() => '?') })));
}
const myName = () => S.users.find((u) => u.id === S.me.id)?.name || '';

// ------------------------------------------------------- fingerprint unlock
//
// Only in the Android app, which provides window.FinanceVaultApp (bridge version 2+).
// The app keeps { name, master, salt } encrypted by a key in the phone's secure
// hardware that only works after a fingerprint or screen-lock check. `master` is the
// PBKDF2 result, so unlocking this way skips the slow step and the password itself
// is never stored.

const APP = window.FinanceVaultApp;
/** The Android app's version (it adds FinanceVaultApp/<version> to its user agent), or '' in a browser. */
const APP_VERSION = APP ? (/FinanceVaultApp\/([\w.-]+)/.exec(navigator.userAgent)?.[1] || '') : '';
const bioCapable = typeof APP?.bioStatus === 'function';
const BIO_ASKED_KEY = 'financevault:bioAsked';
const MANUAL_LOCK_KEY = 'financevault:manualLock';
const bioStatus = () => { try { return JSON.parse(APP.bioStatus()); } catch { return { available: false, saved: false }; } };
const appWaiting = new Map();
let appSeq = 0;
window.FinanceVaultAppResult = (id, json) => {
  const done = appWaiting.get(String(id));
  appWaiting.delete(String(id));
  let r = {};
  try { r = JSON.parse(json); } catch { /* ignore */ }
  done?.(r);
};
/** Ask the app to do something that needs the user (a fingerprint prompt). */
const appCall = (method, ...args) => new Promise((resolve) => {
  const id = String(++appSeq);
  appWaiting.set(id, resolve);
  APP[method](id, ...args);
});

function setupBioUnlock() {
  if (!bioCapable) return;
  const st = bioStatus();
  const btn = $('unlock-bio');
  btn.hidden = !st.saved;
  if (!st.saved) return;
  if (st.name && !$('unlock-name').value) $('unlock-name').value = st.name;
  btn.onclick = () => bioUnlock();
  // Ask straight away when the app opens, but not right after pressing Lock.
  const manual = sessionStorage.getItem(MANUAL_LOCK_KEY);
  sessionStorage.removeItem(MANUAL_LOCK_KEY);
  if (manual) return;
  if (document.visibilityState === 'visible') bioUnlock();
  else document.addEventListener('visibilitychange', function once() {
    if (document.visibilityState !== 'visible') return;
    document.removeEventListener('visibilitychange', once);
    if (!$('screen-unlock').hidden) bioUnlock();
  });
}

let bioBusy = false;
async function bioUnlock() {
  if (bioBusy) return;
  bioBusy = true;
  const err = $('unlock-err');
  err.textContent = '';
  try {
    const r = await appCall('bioUnlock');
    if (!r.ok) {
      if (r.invalidated) {
        $('unlock-bio').hidden = true;
        localStorage.removeItem(BIO_ASKED_KEY);
        err.textContent = 'Fingerprint unlock was turned off because the fingerprints on this phone changed. Unlock with your password to turn it on again.';
      } else if (r.error) {
        err.textContent = r.error;
      }
      $('unlock-pw').focus();
      return;
    }
    const saved = JSON.parse(r.data);
    err.textContent = 'Unlocking…';
    await signIn(saved.name, '', saved);
  } catch (ex) {
    if (ex.stale) {
      APP.bioClear();
      $('unlock-bio').hidden = true;
      localStorage.removeItem(BIO_ASKED_KEY);
      err.textContent = 'Your password has changed since fingerprint unlock was set up. Unlock with your password to turn it on again.';
      $('unlock-pw').focus();
    } else {
      err.textContent = errorText(ex);
    }
  } finally {
    bioBusy = false;
  }
}

/** Save this sign-in behind the fingerprint. Resolves to an error message, or ''. */
async function turnOnBio() {
  const r = await appCall('bioSave', JSON.stringify(S.unlock));
  if (r.ok) {
    localStorage.setItem(BIO_ASKED_KEY, '1');
    setStatus('Fingerprint unlock is on for this phone', 'ok');
    return '';
  }
  return r.error || (r.cancelled ? '' : 'Could not turn on fingerprint unlock.');
}

/** After a password sign-in in the app, offer fingerprint unlock once. Returns true if shown. */
function offerBio() {
  if (!bioCapable || !S.unlock?.master || localStorage.getItem(BIO_ASKED_KEY)) return false;
  const st = bioStatus();
  if (!st.available || (st.saved && st.name === S.unlock.name)) return false;
  const msg = h('p', { class: 'error' });
  openSheet({
    title: () => 'Unlock faster?',
    build: () => h('div', { class: 'sheet-form' },
      h('p', {}, 'Unlock FinanceVault on this phone with your fingerprint (or the phone\'s screen lock) instead of typing your password.'),
      h('p', { class: 'muted small' }, 'Your password isn\'t stored. The phone keeps the key it unlocks, protected by its secure hardware. You can turn this off in Settings.'),
      msg,
      h('button', { type: 'button', class: 'primary sheet-done', onclick: async () => {
        msg.textContent = '';
        const e = await turnOnBio();
        if (e) msg.textContent = e; else if (localStorage.getItem(BIO_ASKED_KEY)) $('sheet').close();
      } }, 'Use fingerprint'),
      h('button', { type: 'button', class: 'sheet-done', onclick: () => { localStorage.setItem(BIO_ASKED_KEY, '1'); $('sheet').close(); } }, 'Not now')),
  });
  return true;
}

function bioRow(row) {
  if (!bioCapable) return null;
  const st = bioStatus();
  const msg = h('p', { class: 'small error' });
  const title = 'Fingerprint unlock (this phone)';
  if (!st.available) return row(title, 'Set up a fingerprint or screen lock on this phone to use this. It needs Android 11 or newer.', null);
  return h('div', {}, st.saved
    ? row(title, `On${st.name ? ` for ${st.name}` : ''}. The app asks for your fingerprint when it opens.`,
      h('button', { onclick: () => { APP.bioClear(); localStorage.setItem(BIO_ASKED_KEY, '1'); renderSettings(); } }, 'Turn off'))
    : row(title, 'Unlock with your fingerprint or the phone\'s screen lock instead of typing your password.',
      h('button', { onclick: async () => { msg.textContent = ''; const e = await turnOnBio(); if (e) msg.textContent = e; renderSettings(); } }, 'Turn on')),
  msg);
}

// ------------------------------------------------------------------ gate

function showScreen(id) {
  for (const s of ['screen-loading', 'screen-insecure', 'screen-unlock', 'screen-setup']) $(s).hidden = s !== id;
  const focus = { 'screen-unlock': 'unlock-name', 'screen-setup': 'setup-code' }[id];
  if (focus) $(focus).focus();
}

async function boot() {
  if (!window.isSecureContext || !globalThis.crypto?.subtle) return showScreen('screen-insecure');
  try {
    const meta = await api('GET', '/meta?u=' + '0'.repeat(64));
    $('unlock-note').hidden = !meta.legacy;
    showScreen(meta.initialized ? 'screen-unlock' : 'screen-setup');
    // Offer the Android app download, except inside the app itself.
    if (meta.initialized && !APP) api('GET', '/app-info').then((a) => { $('unlock-app').hidden = !a.available; }).catch(() => {});
    if (meta.initialized) setupBioUnlock();
  } catch (e) {
    $('screen-loading').textContent = 'Could not reach the server: ' + errorText(e);
  }
}

$('setup-pw').addEventListener('input', (e) => {
  const bits = strength(e.target.value);
  const bar = $('setup-meter');
  bar.style.setProperty('width', Math.min(100, (bits / 90) * 100) + '%');
  bar.className = bits < 50 ? 'weak' : bits < 75 ? 'ok' : 'strong';
});

// A chosen backup file: 'full' (a server vault file, restored as-is with everyone's sign-ins)
// or 'download' (a backup downloaded from Settings, which needs a new name and password).
let setupBackup = null;

$('setup-file').addEventListener('change', async () => {
  const file = $('setup-file').files[0];
  const info = $('setup-file-info');
  setupBackup = null;
  info.textContent = '';
  $('setup-err').textContent = '';
  if (file) {
    let b = null;
    try { b = JSON.parse(await file.text()); } catch { /* not JSON */ }
    if (!b?.iv || !b?.ct) {
      info.textContent = 'That is not a FinanceVault backup file.';
    } else if (Array.isArray(b.users) || (b.format === 1 && b.authHash)) {
      setupBackup = { kind: 'full', b };
      const when = b.updatedAt ? ` saved ${fmtDateTime(b.updatedAt)}` : '';
      info.textContent = Array.isArray(b.users)
        ? `Full vault file${when}, ${b.users.length} ${b.users.length === 1 ? 'person' : 'people'}. Everyone signs in with their existing name and password.`
        : `Vault file in the old single-password format${when}. Sign in with that password afterwards and it will be upgraded.`;
    } else {
      setupBackup = { kind: 'download', b };
      info.textContent = 'Downloaded backup. Choose your name and a password below; enter the backup\'s old password if it is different.';
    }
  }
  const full = setupBackup?.kind === 'full';
  $('setup-new').hidden = full;
  for (const id of ['setup-name', 'setup-pw', 'setup-pw2']) $(id).disabled = full;
  $('setup-file-pw-row').hidden = setupBackup?.kind !== 'download';
  $('setup-sheet').hidden = !!setupBackup;
  $('screen-setup').querySelector('button[type=submit]').textContent = full ? 'Restore vault' : 'Create encrypted vault';
});

$('screen-setup').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('setup-err');
  const btn = e.target.querySelector('button[type=submit]');
  if ($('setup-file').files[0] && !setupBackup) return (err.textContent = 'That is not a FinanceVault backup file.');

  if (setupBackup?.kind === 'full') {
    btn.disabled = true;
    err.textContent = 'Restoring…';
    try {
      await api('POST', '/restore', { code: $('setup-code').value, vault: setupBackup.b }, null);
      e.target.reset();
      $('setup-file').dispatchEvent(new Event('change'));
      err.textContent = '';
      $('unlock-info').textContent = 'Vault restored. Sign in with your usual name and password.';
      await boot();
    } catch (ex) {
      err.textContent = ex.status === 403 ? 'Wrong setup code. Check the container log.' : errorText(ex);
    } finally {
      btn.disabled = false;
    }
    return;
  }

  const name = $('setup-name').value.trim();
  const pw = $('setup-pw').value;
  if (!name) return (err.textContent = 'Enter your name.');
  const problem = passwordProblem(pw, $('setup-pw2').value);
  if (problem) return (err.textContent = problem);
  let data;
  try {
    const paste = setupBackup ? '' : $('setup-paste').value.trim();
    data = paste ? importSheet(paste) : blankData();
  } catch (ex) {
    return (err.textContent = 'Import failed: ' + ex.message);
  }
  btn.disabled = true;
  try {
    if (setupBackup) {
      err.textContent = 'Decrypting backup…';
      try {
        data = migrateData(await openBackup(setupBackup.b, $('setup-file-pw').value || pw));
      } catch (ex) {
        if (ex.name === 'OperationError') throw new Error('Could not open the backup. Check the backup password.');
        throw ex;
      }
      if (!Array.isArray(data.sections)) throw new Error('Backup contents are not valid.');
    }
    err.textContent = 'Encrypting…';
    const dek = await newDataKey();
    const { cred } = await makeCredential(name, pw, dek);
    const enc = await encryptJSON(dek, data);
    await api('POST', '/setup', { code: $('setup-code').value, user: cred, ...enc }, null);
    await signIn(name, pw);
    e.target.reset();
  } catch (ex) {
    err.textContent = ex.status === 403 ? 'Wrong setup code. Check the container log.' : errorText(ex);
  } finally {
    btn.disabled = false;
  }
});

$('screen-unlock').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('unlock-err');
  const btn = e.target.querySelector('button[type=submit]');
  btn.disabled = true;
  err.textContent = 'Unlocking…';
  try {
    await signIn($('unlock-name').value, $('unlock-pw').value);
    $('unlock-pw').value = '';
  } catch (ex) {
    err.textContent = errorText(ex);
    $('unlock-pw').select();
  } finally {
    btn.disabled = false;
  }
});

/** Sign in with a password, or with `saved` ({ master, salt }) from fingerprint unlock. */
async function signIn(name, pw, saved = null) {
  if (!name.trim()) throw new Error('Enter your name.');
  const meta = await api('GET', '/meta?u=' + await userKeyFor(name));
  if (saved && (meta.legacy || saved.salt !== meta.salt)) throw Object.assign(new Error('stale'), { stale: true });
  const keys = saved ? await keysFromMaster(saved.master) : await deriveKeys(pw, meta.salt, meta.iterations);
  const { kek, auth } = keys;
  if (meta.legacy) {
    // One-time upgrade from the single-password format.
    const old = await api('GET', '/vault', null, auth);
    const data = migrateData(await decryptJSON(kek, old));
    const dek = await newDataKey();
    const { cred } = await makeCredential(name, pw, dek);
    await api('POST', '/migrate', { user: cred, ...(await encryptJSON(dek, data)) }, auth);
    return signIn(name, pw);
  }
  let v;
  try {
    v = await api('GET', '/vault', null, auth);
  } catch (e) {
    if (saved && e.status === 401) throw Object.assign(new Error('stale'), { stale: true });
    throw e;
  }
  S.dek = await unwrapDataKey(kek, v.me.wrap);
  // Kept in memory (like the data key) so this phone can turn on fingerprint unlock.
  S.unlock = { name: name.trim(), master: saved ? saved.master : keys.master, salt: meta.salt };
  S.auth = auth;
  S.me = v.me;
  S.users = await decryptUsers(v.users);
  S.data = migrateData(await decryptJSON(S.dek, v));
  S.base = clone(S.data);
  S.version = v.version;
  S.lastSnap = JSON.stringify(S.data);
  enterApp();
}

// What to show after unlocking, chosen per device in Settings. #log in the address
// (e.g. from a home-screen shortcut) always opens Log spending.
const START_KEY = 'financevault:start';
const START_OPTIONS = [
  ['last', 'Where I left off'], ['overview', 'Overview'], ['budget', 'Budget'], ['plan', 'Plan'], ['stocks', 'Stocks'], ['log', 'Log spending'],
];
const startScreen = () => (START_OPTIONS.some(([k]) => k === localStorage.getItem(START_KEY)) ? localStorage.getItem(START_KEY) : 'last');

function enterApp() {
  $('gate').hidden = true;
  $('app').hidden = false;
  const start = location.hash === '#log' ? 'log' : location.hash === '#stocks' ? 'stocks' : startScreen();
  if (location.hash === '#stocks') history.replaceState(null, '', location.pathname + location.search);
  if (start === 'log') tab = 'overview';
  else if (start !== 'last') tab = start;
  render();
  if (!offerBio() && start === 'log') openLog();
  startIdleWatch();
  setInterval(checkRemote, POLL_MS);
  loadAbout();
  loadBackupHealth();
  setInterval(() => { loadAbout(); loadBackupHealth(); }, 6 * 60 * 60 * 1000);
  // Share prices: on opening, then every few minutes while the app is on screen.
  refreshQuotes();
  setInterval(() => { if (!document.hidden) refreshQuotes(); }, 60e3);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { checkRemote(); refreshQuotes(); } });
  document.addEventListener('keydown', onKey);
  // The Android widget opens the Stocks tab with #stocks.
  addEventListener('hashchange', () => {
    if (location.hash !== '#stocks') return;
    history.replaceState(null, '', location.pathname + location.search);
    if ($('sheet').open) $('sheet').close();
    setTab('stocks');
  });
}

async function lock() {
  try { await flushSave(); } catch { /* reload anyway */ }
  location.reload(); // drops keys and data from memory
}

function startIdleWatch() {
  const bump = () => (S.lastActive = Date.now());
  for (const ev of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart']) {
    addEventListener(ev, bump, { passive: true });
  }
  setInterval(() => {
    const mins = Number(S.data.settings.idleMinutes) || 10;
    if (Date.now() - S.lastActive > mins * 60e3) lock();
  }, 10e3);
}

addEventListener('beforeunload', (e) => {
  if (S.pending || S.saving) e.preventDefault();
});

// --------------------------------------------------------- saving & sync

function setStatus(text, kind = '') {
  S.status = { text, kind };
  const el = $('status');
  if (el) { el.textContent = text; el.className = 'status ' + kind; }
}

/** Call after every edit to S.data. Records undo and schedules an encrypted save. */
function changed() {
  const snap = JSON.stringify(S.data);
  if (snap === S.lastSnap) return;
  S.undo.push(S.lastSnap);
  if (S.undo.length > 200) S.undo.shift();
  S.redo = [];
  S.lastSnap = snap;
  markDirty();
}

function markDirty() {
  S.pending = true;
  setStatus('Unsaved changes…');
  updateUndoButtons();
  clearTimeout(S.saveTimer);
  S.saveTimer = setTimeout(flushSave, 700);
}

async function flushSave() {
  clearTimeout(S.saveTimer);
  while (S.saving || S.syncing) await (S.saving || S.syncing);
  if (!S.pending) return;
  S.pending = false;
  const snap = JSON.stringify(S.data);
  S.saving = (async () => {
    setStatus('Saving…');
    try {
      const enc = await encryptJSON(S.dek, JSON.parse(snap));
      const r = await api('PUT', '/vault', { version: S.version, ...enc });
      S.version = r.version;
      S.base = JSON.parse(snap);
      if (!S.pending) setStatus('Saved · encrypted', 'ok');
    } catch (e) {
      S.pending = true;
      if (e.status === 409) S.needSync = true;
      else if (e.status === 401 || e.status === 429) setStatus('Session rejected. Lock and unlock again.', 'err');
      else {
        setStatus('Save failed. Retrying…', 'err');
        S.saveTimer = setTimeout(flushSave, 5000);
      }
    }
  })();
  try { await S.saving; } finally { S.saving = null; }
  if (S.needSync) {
    S.needSync = false;
    await syncFromServer();
    await flushSave();
  }
}

async function checkRemote() {
  if (!S.dek || S.saving || S.syncing || document.hidden) return;
  try {
    const r = await api('GET', '/version');
    if (r.version !== S.version) await syncFromServer();
  } catch { /* offline: try again next tick */ }
}

/** Pull a newer version saved on another device, merging any unsaved local edits into it. */
function syncFromServer() {
  if (S.syncing) return S.syncing;
  S.syncing = (async () => {
    const v = await api('GET', '/vault');
    const theirs = migrateData(await decryptJSON(S.dek, v));
    S.users = await decryptUsers(v.users);
    S.me = v.me;
    const hadLocal = S.pending;
    reconcile(S.data, hadLocal ? merge3(S.base, S.data, theirs) : theirs);
    S.base = theirs;
    S.version = v.version;
    S.lastSnap = JSON.stringify(S.data);
    S.undo = [];
    S.redo = [];
    render({ keepTyping: true });
    if (hadLocal) {
      setStatus('Merged with changes from another device', 'ok');
      markDirty();
    } else {
      setStatus('Updated from another device', 'ok');
    }
  })().finally(() => { S.syncing = null; });
  return S.syncing;
}

// ---------------------------------------------------------------- undo

function applySnapshot(snap) {
  reconcile(S.data, JSON.parse(snap));
  S.lastSnap = snap;
  markDirty();
  render();
}
function undo() {
  if (!S.undo.length) return;
  S.redo.push(S.lastSnap);
  applySnapshot(S.undo.pop());
}
function redo() {
  if (!S.redo.length) return;
  S.undo.push(S.lastSnap);
  applySnapshot(S.redo.pop());
}
function updateUndoButtons() {
  const u = $('btn-undo');
  const r = $('btn-redo');
  // On the phone the one button also redoes (hold), so it stays on while either can.
  if (u) u.disabled = isPhone ? !S.undo.length && !S.redo.length : !S.undo.length;
  if (r) r.disabled = !S.redo.length;
}

function onKey(e) {
  if (!(e.ctrlKey || e.metaKey) || $('settings').open || $('logdlg').open || $('sheet').open) return;
  const k = e.key.toLowerCase();
  if (k !== 'z' && k !== 'y') return;
  // Let text fields undo their own typing; otherwise undo the last change.
  const a = document.activeElement;
  if (a && 'defaultValue' in a && a.tagName !== 'SELECT' && a.value !== a.defaultValue) return;
  e.preventDefault();
  if (k === 'y' || e.shiftKey) redo(); else undo();
}

// ------------------------------------------------------------------ render

let renderQueued = false;
function scheduleRender() {
  if (renderQueued) return;
  renderQueued = true;
  setTimeout(() => { renderQueued = false; render(); }, 0);
}

function render({ keepTyping = false } = {}) {
  const a = document.activeElement;
  const focus = a?.dataset?.k ? { k: a.dataset.k, s: a.selectionStart, e: a.selectionEnd, v: a.value } : null;
  const picker = S.tagPicker ? tagPickerEl() : null;
  document.body.classList.toggle('phone', isPhone);
  document.body.classList.toggle('desk', !isPhone);
  document.body.dataset.tab = tab;
  if (isPhone) {
    $('app').replaceChildren(...[h('div', { class: 'sticky-head' }, topbar(), tab === 'budget' ? budgetBarPhone() : null),
      h('div', { class: 'content' }, phoneContent()), picker, tabBar()].filter(Boolean));
  } else {
    $('app').replaceChildren(...[rail(), h('div', { class: 'desk-main' },
      h('div', { class: 'sticky-head' }, topbar(), tab === 'budget' ? budgetBar() : null),
      h('div', { class: 'content' }, deskContent())), picker].filter(Boolean));
    spyJump();
  }
  if (S.sheet && $('sheet').open) renderSheet();
  pushWidget();
  pushReminders();
  updateUndoButtons();
  positionTagPicker();
  if (focus) {
    const el = document.querySelector(`[data-k="${CSS.escape(focus.k)}"]`);
    if (el) {
      if (keepTyping && el.value !== focus.v) el.value = focus.v;
      el.focus();
      try { if (focus.s != null) el.setSelectionRange(focus.s, focus.e); } catch { /* not a text input */ }
    }
  }
}

function commit(fn) {
  return (e) => { fn(e.target.value, e); changed(); scheduleRender(); };
}

const textIn = (k, value, set, attrs = {}) =>
  h('input', { type: 'text', ...attrs, dataset: { k }, value: value ?? '', onchange: commit(set) });

const parseAmount = (v) => {
  const n = parseFloat(String(v).replace(/[^0-9.-]/g, ''));
  return Number.isFinite(n) ? Math.round(n * 100) / 100 : 0;
};
const amountIn = (k, value, set) =>
  h('input', {
    type: 'text', inputmode: 'decimal', class: 'num', placeholder: '0.00', 'aria-label': 'Amount', dataset: { k },
    value: value ? Number(value).toFixed(2) : '', onchange: commit((v) => set(parseAmount(v))),
  });

const freqIn = (k, value, set) =>
  h('select', { dataset: { k }, value, 'aria-label': 'Frequency', onchange: commit(set) },
    Object.entries(FREQ).map(([key, f]) => h('option', { value: key }, f.label)));

const periodCells = (yearly, cls = '') =>
  periods(yearly).map((n, i) => h('td', { class: `num ${PERIOD_CLS[i]} ${cls}${n < 0 ? ' neg' : ''}`, 'data-label': PERIOD_LABELS[i] }, money(n)));

const tagById = (id) => S.data.tags.find((t) => t.id === id);
/** The tag (if any) that leaves this item out of the totals. */
const excludedBy = (it) => (it.tags || []).map(tagById).find((t) => t?.exclude || t?.cancel);
/** True when the item has a "cancelled" tag. */
const isCancelled = (it) => (it.tags || []).some((id) => tagById(id)?.cancel);
/** Items shown in the tables: cancelled ones only when "Show cancelled items" is on. */
const shown = (it) => showCancelled || !isCancelled(it);
/** Yearly amount the item adds to totals: 0 when one of its tags leaves it out. */
const countedYearly = (it) => (excludedBy(it) ? 0 : toYearly(it.amount, it.freq));
const sectionYearly = (s) => s.items.reduce((sum, i) => sum + countedYearly(i), 0);
const incomeYearly = () => S.data.income.reduce((sum, i) => sum + toYearly(i.amount, i.freq), 0);
const spendYearly = () => S.data.sections.reduce((sum, s) => sum + sectionYearly(s), 0);

/** Remember the old price (once per day) before an amount or frequency change. */
function recordPrice(it) {
  if (!(Number(it.amount) > 0)) return;
  const t = today();
  it.history ??= [];
  if (it.history.at(-1)?.date === t) return;
  it.history.push({ date: t, amount: it.amount, freq: it.freq });
}
const setAmount = (it, v) => { if (v !== it.amount) { recordPrice(it); it.amount = v; } };
const setFreq = (it, v) => { if (v !== it.freq) { recordPrice(it); it.freq = v; } };

function priceChange(it) {
  const last = it.history?.at(-1);
  if (!last) return null;
  const prev = toYearly(last.amount, last.freq);
  const cur = toYearly(it.amount, it.freq);
  if (!prev || Math.abs(cur - prev) < 0.005) return null;
  return { pct: ((cur - prev) / prev) * 100, last };
}

// ---- Bill rises: a bill logged noticeably higher than the one before it. Shown, never notified.
const RISE_FREQS = new Set(['monthly', 'quarterly', 'halfyearly', 'yearly']);
const DAY_MS = 86400000;
function billRise(it) {
  if (!RISE_FREQS.has(it.freq) || isCancelled(it)) return null;
  const list = S.data.entries.filter((e) => e.item === it.id && amt(e) > 0).sort((a, b) => a.date.localeCompare(b.date));
  const last = list.at(-1);
  if (!last || Date.parse(today()) - Date.parse(last.date) > 60 * DAY_MS) return null;
  const prev = list.slice(0, -1).reverse().find((e) => Date.parse(last.date) - Date.parse(e.date) >= 20 * DAY_MS);
  if (!prev) return null;
  const up = amt(last) - amt(prev);
  const pct = (up / amt(prev)) * 100;
  if (pct < 10 || up < 2) return null;
  return { it, last, prev, pct, seen: (S.data.riseSeen || []).includes(last.id) };
}
const billRises = () => S.data.sections.flatMap((s) => s.items.map(billRise)).filter((r) => r && !r.seen);
function riseBadge(it) {
  const r = billRise(it);
  if (!r || r.seen) return null;
  return h('span', { class: 'trend up rise', title: `Last bill ${money(amt(r.last))} on ${fmtShort(r.last.date)}, was ${money(amt(r.prev))} on ${fmtShort(r.prev.date)}` },
    `▲ bill +${r.pct.toFixed(0)}%`);
}
function riseCard() {
  const list = billRises();
  if (!list.length) return null;
  const seen = (r) => { S.data.riseSeen = [...(S.data.riseSeen || []), r.last.id].slice(-100); changed(); render(); };
  return h('section', { class: 'card rise-card', id: 'card-rise' },
    h('div', { class: 'card-head' }, h('h2', {}, list.length === 1 ? 'A bill went up' : 'Bills that went up')),
    h('div', { class: 'rise-body' }, list.map((r) => {
      const now = Math.round(amt(r.last) * 100) / 100;
      const under = (Number(r.it.amount) || 0) < now - 0.005;
      return h('div', { class: 'rise-row' },
        h('div', { class: 'rise-text' },
          h('div', {}, h('strong', {}, r.it.name || 'Untitled'), ' ', h('span', { class: 'trend up' }, `▲ ${r.pct.toFixed(0)}%`)),
          h('div', { class: 'muted small' }, `${money(now)} on ${fmtShort(r.last.date)}, was ${money(amt(r.prev))} on ${fmtShort(r.prev.date)}`
            + (under ? ` · budget ${money(r.it.amount)}` : ''))),
        h('div', { class: 'rise-acts' },
          under ? h('button', { onclick: () => { setAmount(r.it, now); seen(r); } }, `Budget ${money(now)}`) : null,
          h('button', { class: 'link', onclick: () => seen(r), title: 'Hide this until the next bill' }, 'OK')));
    })));
}

function topbar() {
  if (!isPhone) {
    return h('header', { class: 'topbar' },
      h('h1', { class: 'page-title' }, TABS.find(([k]) => k === tab)[1]),
      h('span', { id: 'status', class: 'status ' + S.status.kind }, S.status.text),
      h('div', { class: 'spacer' }),
      h('span', { class: 'muted small who' }, myName()),
      h('button', { id: 'btn-undo', class: 'icon-btn', title: 'Undo (Ctrl+Z)', 'aria-label': 'Undo', onclick: undo }, '↶'),
      h('button', { id: 'btn-redo', class: 'icon-btn', title: 'Redo (Ctrl+Y)', 'aria-label': 'Redo', onclick: redo }, '↷'));
  }
  // Phone: no Lock button (closing the app locks it, and it locks itself when idle).
  const bp = backupProblem();
  return h('header', { class: 'topbar ph-top' },
    h('h1', { class: 'page-title' }, TABS.find(([k]) => k === tab)[1]),
    h('span', { id: 'status', class: 'status ' + S.status.kind }, S.status.text),
    h('div', { class: 'spacer' }),
    undoButton(),
    h('button', { class: 'ph-icon' + (bp ? ' warn' : ''), title: bp ? 'Backups need attention' : 'Settings', 'aria-label': bp ? 'Settings (backups need attention)' : 'Settings',
      onclick: bp ? () => { setPane = 'backups'; openSettings(); } : openSettings }, navIcon('settings')));
}

/** Undo; press and hold for redo (the phone has room for one button). */
function undoButton() {
  let timer = null, held = false;
  const stop = () => { clearTimeout(timer); timer = null; };
  return h('button', {
    id: 'btn-undo', class: 'ph-icon', title: 'Undo (hold to redo)', 'aria-label': 'Undo. Press and hold to redo.',
    onpointerdown: () => { held = false; stop(); timer = setTimeout(() => { held = true; timer = null; if (S.redo.length) { redo(); setStatus('Redone', 'ok'); } else setStatus('Nothing to redo'); }, 550); },
    onpointerup: stop, onpointerleave: stop, onpointercancel: stop,
    oncontextmenu: (e) => e.preventDefault(),
    onclick: () => { if (held) { held = false; return; } undo(); },
  }, navIcon('undo'));
}

function tagLegend() {
  if (!S.data.tags.length) return null;
  return h('div', { class: 'legend' }, S.data.tags.map((t) =>
    h('span', { class: 'chip' + (t.exclude || t.cancel ? ' excl' : ''), style: { '--tag': t.color },
      title: t.cancel ? 'Items with this tag are left out of the totals and hidden (Settings → Show cancelled items)' : t.exclude ? 'Items with this tag are left out of the totals' : null },
    h('i'), t.name, t.cancel ? h('span', { class: 'muted' }, showCancelled ? ' · shown' : ' · hidden') : t.exclude ? h('span', { class: 'muted' }, ' · not in totals') : null)));
}

function offsetCard() {
  const req = spendYearly();
  const inc = incomeYearly();
  const rows = S.data.sections.map((s) => {
    const y = sectionYearly(s);
    const t = s.transfer;
    const ty = toYearly(t.amount, t.freq);
    const diff = (ty - y) / FREQ[t.freq].per;
    return h('tr', {},
      h('td', {}, s.name, s.account ? h('span', { class: 'acct' }, s.account) : null),
      h('td', {}, amountIn(`tr-a-${s.id}`, t.amount, (v) => (t.amount = v))),
      h('td', {}, freqIn(`tr-f-${s.id}`, t.freq, (v) => (t.freq = v))),
      ...periodCells(y),
      h('td', { class: 'num ' + (t.amount ? (diff < -0.005 ? 'neg' : 'pos') : 'muted') },
        t.amount ? `${diff >= 0 ? '+' : ''}${money(diff)} / ${FREQ[t.freq].short}` : ''),
      h('td'));
  });
  const incomeRows = S.data.income.map((i, idx) => h('tr', {},
    h('td', {}, textIn(`in-n-${i.id}`, i.name, (v) => (i.name = v), { placeholder: 'Name', class: 'item-in' })),
    h('td', {}, amountIn(`in-a-${i.id}`, i.amount, (v) => (i.amount = v))),
    h('td', {}, freqIn(`in-f-${i.id}`, i.freq, (v) => (i.freq = v))),
    ...periodCells(toYearly(i.amount, i.freq)),
    h('td'),
    h('td', {}, h('button', {
      class: 'icon', title: 'Remove', 'aria-label': 'Remove income',
      onclick: () => { S.data.income.splice(idx, 1); changed(); render(); },
    }, '✕'))));

  return h('section', { class: 'card', id: 'card-offset' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Offset')),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {},
        h('th', {}, 'Bucket'), h('th', { class: 'num' }, 'Actual transferred'), h('th'),
        PERIOD_LABELS.map((p) => h('th', { class: 'num' }, p)),
        h('th', { class: 'num' }, 'vs required'), h('th'))),
      h('tbody', {}, rows,
        h('tr', { class: 'total' }, h('td', {}, 'Sub-total'), h('td'), h('td'), ...periodCells(req), h('td'), h('td')),
        h('tr', { class: 'group' }, h('td', { colspan: 9 }, 'Income')),
        incomeRows,
        h('tr', {}, h('td', { colspan: 9 }, h('button', {
          class: 'link',
          onclick: () => { S.data.income.push({ id: uid(), name: '', amount: 0, freq: 'weekly' }); changed(); render(); },
        }, '+ Add income'))),
        h('tr', { class: 'total net' }, h('td', {}, 'Net'), h('td'), h('td'), ...periodCells(inc - req), h('td'), h('td'))))));
}

function accountsCard() {
  const accts = new Map();
  for (const s of S.data.sections) {
    const key = s.account || '';
    const a = accts.get(key) || { req: 0, transfer: 0, sections: [] };
    a.req += sectionYearly(s);
    a.transfer += toYearly(s.transfer.amount, s.transfer.freq);
    a.sections.push(s.name);
    accts.set(key, a);
  }
  const rows = [...accts.entries()].map(([name, a]) => {
    const diff = (a.transfer - a.req) / 52;
    return h('tr', {},
      h('td', {}, name ? h('strong', {}, name) : h('span', { class: 'muted' }, 'No account set')),
      h('td', { class: 'muted wrap' }, a.sections.join(', ')),
      ...periodCells(a.req),
      h('td', { class: 'num' }, money(a.transfer / 52)),
      h('td', { class: 'num ' + (a.transfer ? (diff < -0.005 ? 'neg' : 'pos') : 'muted') }, a.transfer ? `${diff >= 0 ? '+' : ''}${money(diff)}` : ''));
  });
  return h('section', { class: 'card', id: 'card-accounts' },
    h('div', { class: 'card-head' }, h('h2', {}, 'By account'),
      h('span', { class: 'muted small' }, 'Set the account on each section (e.g. Joint or Personal). Transfers come from the Offset table.')),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {},
        h('th', {}, 'Account'), h('th', {}, 'Covers'),
        PERIOD_LABELS.map((p) => h('th', { class: 'num' }, `Needs / ${p.toLowerCase()}`)),
        h('th', { class: 'num' }, 'Transferred / wk'), h('th', { class: 'num' }, 'Over/under / wk'))),
      h('tbody', {}, rows))));
}

// Desktop budget: a read-only table per section. Click a row (or press Enter on it) to
// edit that item in the side panel; ⋯ edits the section or a group.
const COLS_KEY = 'financevault:cols';
let budgetCols = (() => {
  try { const c = JSON.parse(localStorage.getItem(COLS_KEY)); if (Array.isArray(c) && c.length) return c.filter((i) => i >= 0 && i < 4); } catch { /* default */ }
  return [1, 3];
})();
function toggleCol(i) {
  const set = new Set(budgetCols);
  if (set.has(i)) { if (set.size === 1) return; set.delete(i); } else set.add(i);
  budgetCols = [0, 1, 2, 3].filter((x) => set.has(x));
  localStorage.setItem(COLS_KEY, JSON.stringify(budgetCols));
  render();
}
let budgetFind = '';
const findMatch = (it) => {
  const q = budgetFind.trim().toLowerCase();
  return !q || [it.name, it.provider, it.notes].some((x) => (x || '').toLowerCase().includes(q));
};

/** The bar under the page title on Budget: jump to a section, find an item, pick columns. */
function budgetBar() {
  return h('div', { class: 'budget-bar' },
    sectionJump(),
    h('div', { class: 'bb-tools' },
      (() => { const n = reviewList().length; return n ? h('button', { class: 'rv-btn', onclick: openReview, title: 'Items more than 10% off their budget' }, `Review (${n})`) : null; })(),
      h('input', {
        type: 'search', class: 'bb-find', placeholder: 'Find an item…', 'aria-label': 'Find an item', dataset: { k: 'budget-find' }, value: budgetFind,
        oninput: (e) => { budgetFind = e.target.value; render({ keepTyping: true }); },
      }),
      h('span', { class: 'muted small' }, 'Show'),
      PERIOD_LABELS.map((p, i) => h('button', {
        class: 'col-chip' + (budgetCols.includes(i) ? ' on' : ''), 'aria-pressed': String(budgetCols.includes(i)), onclick: () => toggleCol(i),
      }, p))));
}

function dueCell(it) {
  const next = nextOccurrence(it.nextDue, it.freq);
  if (!next) return h('span', { class: 'muted' }, '–');
  const days = daysUntil(next);
  return [h('div', {}, fmtDay(next)),
    h('div', { class: 'sub' + (days <= 7 ? ' soon' : '') }, days === 0 ? 'today' : days === 1 ? 'tomorrow' : `in ${days} days`)];
}

function amountCell(it) {
  const amount = Number(it.amount) || 0;
  const pc = priceChange(it);
  const st = it.fixed ? null : statsFor(it);
  const rb = riseBadge(it);
  return [
    h('div', {}, amount ? money(amount) : '–', amount ? h('span', { class: 'muted' }, ` / ${PER_WORD[it.freq] || FREQ[it.freq].short}`) : null),
    (it.fixed || pc || st || rb) ? h('div', { class: 'sub badges' },
      it.fixed ? h('span', { class: 'pill', title: 'Fixed price: counted in Spending automatically every month.' }, 'Fixed') : null,
      pc ? h('span', { class: 'delta ' + (pc.pct > 0 ? 'up' : 'down'), title: `Was ${money(pc.last.amount)} ${FREQ[pc.last.freq].label.toLowerCase()} until ${pc.last.date}` },
        `${pc.pct > 0 ? '▲' : '▼'} ${Math.abs(pc.pct).toFixed(0)}%`) : null,
      st ? h('span', { class: 'muted', title: trendText(st) }, `avg ${money(st.avg)}/${FREQ[st.per].short} `, trendBadge(st)) : null,
      rb) : null];
}

const PER_WORD = { daily: 'day', weekly: 'week', fortnightly: 'fortnight', monthly: 'month', quarterly: 'quarter', halfyearly: 'half-year', yearly: 'year' };
const tagNote = (t) => (t.cancel ? (showCancelled ? 'cancelled, shown' : 'cancelled, hidden') : t.exclude ? 'not in totals' : '');
/** An item's tag dots; hovering them shows what each tag is. */
function tagDots(tags) {
  if (!tags.length) return h('span', { class: 'b-dots' }, h('i', { class: 'dot none' }));
  return h('span', { class: 'b-dots has' },
    tags.map((t) => h('i', { class: 'dot', style: { '--tag': t.color } })),
    h('span', { class: 'tag-tip', role: 'tooltip' }, tags.map((t) => h('span', { class: 'tt-row' },
      h('i', { class: 'dot', style: { '--tag': t.color } }), t.name, tagNote(t) ? h('span', { class: 'muted' }, ' · ' + tagNote(t)) : null))));
}
const editItem = (id) => { openSheet(itemSheet(id)); render(); };

// ---- Drag to reorder (desktop): items within or between sections and groups, and
// whole sections by their ⠿ handle. The page is not redrawn mid-drag; only classes change.
let drag = null; // { kind: 'item' | 'sec', id }
const clearDropMarks = () => document.querySelectorAll('.drop-before, .drop-after, .drop-into').forEach((x) => x.classList.remove('drop-before', 'drop-after', 'drop-into'));
const halfOf = (e, el) => { const r = el.getBoundingClientRect(); return e.clientY < r.top + r.height / 2 ? 'before' : 'after'; };

/** Move an item to a section and group, before or after another item (or to the end). */
function moveItemTo(itemId, sec, groupId, refId = null, where = 'after') {
  const from = itemLoc(itemId);
  if (!from || (refId === itemId)) return;
  const it = from.it;
  from.s.items.splice(from.s.items.indexOf(it), 1);
  it.group = sec.groups.some((g) => g.id === groupId) ? groupId : '';
  let at;
  const ref = refId ? sec.items.find((x) => x.id === refId) : null;
  if (ref) at = sec.items.indexOf(ref) + (where === 'after' ? 1 : 0);
  else { at = -1; sec.items.forEach((x, i) => { if (groupOfIn(sec, x) === it.group) at = i; }); at = at < 0 ? sec.items.length : at + 1; }
  sec.items.splice(at, 0, it);
  if (it.group) setCollapsed(it.group, false);
  changed(); render();
}

function dragAttrs(kind, id, onDrop) {
  return {
    draggable: kind ? 'true' : null,
    ondragstart: kind ? (e) => {
      drag = { kind, id };
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', id);
      e.currentTarget.classList.add('dragging');
    } : null,
    ondragend: (e) => { e.currentTarget.classList.remove('dragging'); clearDropMarks(); drag = null; },
    ondragover: (e) => {
      const mark = drag && onDrop(e, false);
      if (!mark) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'move';
      clearDropMarks();
      e.currentTarget.classList.add('drop-' + mark);
    },
    ondragleave: (e) => { if (!e.currentTarget.contains(e.relatedTarget)) e.currentTarget.classList.remove('drop-before', 'drop-after', 'drop-into'); },
    ondrop: (e) => { if (!drag) return; e.preventDefault(); const d = drag; clearDropMarks(); drag = null; onDrop(e, true, d); },
  };
}

function sectionCard(s) {
  const groups = s.groups;
  const cols = budgetCols;
  const ncols = 3 + cols.length;
  const figs = (y, cls = '') => cols.map((i) => h('td', { class: 'num ' + cls + (periods(y)[i] < 0 ? ' neg' : '') }, money(periods(y)[i])));
  const searching = Boolean(budgetFind.trim());
  const visible = (it) => shown(it) && findMatch(it);

  const row = (it) => {
    const tags = (it.tags || []).map(tagById).filter(Boolean);
    const excl = excludedBy(it);
    const open = () => editItem(it.id);
    return h('tr', {
      ...dragAttrs('item', it.id, (e, doIt, d) => {
        if (drag?.kind !== 'item' && d?.kind !== 'item') return null;
        const where = halfOf(e, e.currentTarget);
        if (doIt) moveItemTo(d.id, s, groupOfIn(s, it), it.id, where);
        return where;
      }),
      class: 'brow' + (excl ? ' excluded' : '') + (isCancelled(it) ? ' cancelled' : '') + (S.sheet?.itemId === it.id ? ' editing' : ''),
      tabindex: '0', title: excl ? `${excl.cancel ? 'Cancelled: not' : 'Not'} counted in totals (tag "${excl.name}")` : 'Click to edit',
      onclick: open, onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } },
    },
    h('td', { class: 'b-item' }, h('div', { class: 'b-item-in' },
      tagDots(tags),
      h('div', {}, h('div', { class: 'b-name' }, it.name || 'Untitled', it.notes ? h('span', { class: 'b-note', title: it.notes }, ' ✎') : null),
        it.provider ? h('div', { class: 'sub' }, it.provider) : null))),
    h('td', { class: 'b-due' }, dueCell(it)),
    h('td', { class: 'b-amt' }, amountCell(it)),
    ...figs(countedYearly(it) || (excl ? 0 : toYearly(it.amount, it.freq)), excl ? 'muted' : ''));
  };

  const ungrouped = s.items.filter((it) => !groupOfIn(s, it) && visible(it));
  const hiddenCount = s.items.filter((it) => !shown(it)).length;
  const groupBlocks = groups.map((g) => {
    const items = s.items.filter((it) => it.group === g.id && visible(it));
    if (searching && !items.length) return null;
    const gy = items.reduce((sum, it) => sum + countedYearly(it), 0);
    const gf = isCollapsed(g.id) && !searching;
    return h('tbody', { class: 'bgroup' },
      h('tr', {
        class: 'bgroup-head',
        ...dragAttrs(null, g.id, (e, doIt, d) => {
          if ((d || drag)?.kind !== 'item') return null;
          if (doIt) moveItemTo(d.id, s, g.id);
          return 'into';
        }),
      },
        h('td', { colspan: 3 }, h('div', { class: 'bg-title' },
          h('button', { class: 'icon toggle', 'aria-expanded': String(!gf), 'aria-label': (gf ? 'Expand ' : 'Collapse ') + g.name, onclick: () => { setCollapsed(g.id, !gf); render(); } }, gf ? '▸' : '▾'),
          h('span', { class: 'bg-name' }, g.name), h('span', { class: 'muted small' }, plural(items.length, 'item')),
          h('button', { class: 'icon more', title: 'Rename, move or delete this group', 'aria-label': `Edit group ${g.name}`, onclick: () => openSheet(groupSheet(s.id, g.id)) }, '⋯'))),
        ...figs(gy, 'bg-fig')),
      gf ? null : [items.map(row),
        searching ? null : h('tr', { class: 'badd' }, h('td', { colspan: ncols }, h('button', { class: 'link', onclick: () => phoneAddItem(s.id, g.id) }, `+ Add to ${g.name}`)))]);
  });
  if (searching && !ungrouped.length && groupBlocks.every((b) => !b)) return null;

  const y = sectionYearly(s);
  const folded = isCollapsed(s.id) && !searching;
  return h('section', { class: 'card bsec' + (folded ? ' collapsed' : ''), id: `sec-${s.id}` },
    h('div', {
      class: 'card-head',
      ...dragAttrs(null, s.id, (e, doIt, d) => {
        const k = (d || drag)?.kind;
        if (k === 'item') { if (doIt) moveItemTo(d.id, s, ''); return 'into'; }
        if (k !== 'sec' || (d || drag).id === s.id) return null;
        const where = halfOf(e, e.currentTarget.parentElement);
        if (doIt) {
          const secs = S.data.sections;
          const moving = secs.find((x) => x.id === d.id);
          secs.splice(secs.indexOf(moving), 1);
          secs.splice(secs.indexOf(s) + (where === 'after' ? 1 : 0), 0, moving);
          changed(); render();
        }
        return where;
      }),
    },
      h('span', { class: 'drag-handle', title: 'Drag to move this section', 'aria-hidden': 'true', ...dragAttrs('sec', s.id, () => null) }, '⠿'),
      h('button', { class: 'icon toggle', 'aria-expanded': String(!folded), 'aria-label': (folded ? 'Expand ' : 'Collapse ') + s.name, onclick: () => { setCollapsed(s.id, !folded); render(); } }, folded ? '▸' : '▾'),
      h('h2', { class: 'bsec-name' }, s.name || 'Untitled'),
      s.account ? h('span', { class: 'acct', title: 'Account it is paid from' }, s.account) : null,
      h('span', { class: 'muted' }, `${money(y / 12)} / month · ${plural(s.items.length - hiddenCount, 'item')}${hiddenCount ? ` · ${hiddenCount} cancelled hidden` : ''}`),
      h('div', { class: 'spacer' }),
      h('button', { onclick: () => phoneAddItem(s.id, '') }, '+ Add item'),
      h('button', { class: 'icon-btn', title: 'Rename, add a group, move or delete this section', 'aria-label': `Edit section ${s.name}`, onclick: () => openSheet(sectionSheet(s.id)) }, '⋯')),
    folded ? null : h('div', { class: 'table-wrap' }, h('table', { class: 'btable' },
      h('thead', {}, h('tr', {},
        h('th', { scope: 'col', class: 'b-item' }, 'Item'), h('th', { scope: 'col', class: 'b-due' }, 'Next due'), h('th', { scope: 'col', class: 'b-amt' }, 'Amount'),
        cols.map((i) => h('th', { scope: 'col', class: 'num' }, PERIOD_LABELS[i])))),
      h('tbody', {}, ungrouped.map(row),
        !ungrouped.length && !groups.length ? h('tr', {}, h('td', { colspan: ncols, class: 'muted' }, searching ? 'No matches.' : 'No items yet. Use + Add item.')) : null),
      groupBlocks,
      searching ? null : h('tfoot', {}, h('tr', { class: 'total' }, h('td', { colspan: 3 }, 'Total'), ...figs(y))))));
}

// ------------------------------------------------------------ phone layout
//
// On a phone the page becomes three tabs (Overview, Budget, Plan). The budget is a
// list you read at a glance; tapping an item, group or section opens a sheet to edit it.

const PHONE_MQ = matchMedia('(max-width: 760px)');
let isPhone = PHONE_MQ.matches;
PHONE_MQ.addEventListener('change', (e) => { isPhone = e.matches; applyTextSize(); if (S.data) render(); });
const TAB_KEY = 'financevault:tab';
const TABS = [['overview', 'Overview'], ['budget', 'Budget'], ['plan', 'Plan'], ['stocks', 'Stocks']];
let tab = TABS.some(([k]) => k === localStorage.getItem(TAB_KEY)) ? localStorage.getItem(TAB_KEY) : 'overview';
function setTab(t) {
  tab = t;
  if (t === 'stocks') refreshQuotes();
  localStorage.setItem(TAB_KEY, t);
  render();
  scrollTo(0, 0);
}

function phoneContent() {
  if (tab === 'budget') {
    const secs = S.data.sections.map(sectionPhone).filter(Boolean);
    if (budgetFind.trim()) return secs.length ? secs : h('p', { class: 'muted pad' }, `Nothing matches "${budgetFind.trim()}".`);
    return [...secs, addSectionBar()];
  }
  if (tab === 'plan') return [planSummaryPhone(), transfersPhone(), incomePhone(), accountsPhone(), byTagPhone()].filter(Boolean);
  if (tab === 'stocks') return [sharesPhone(), dividendCard(), valueCard(), taxCard()];
  return overviewCards();
}

// ---- Desktop: a slim rail of views down the left, one view at a time (the same
// four views as the phone's tabs). Budget adds a row of section buttons.
const NAV_ICON = {
  overview: 'M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z',
  budget: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  plan: 'M12 3v9h9A9 9 0 1 1 12 3zM15 3.5A9 9 0 0 1 20.5 9H15z',
  stocks: 'M3 17l6-6 4 4 8-8M15 7h6v6',
  settings: 'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4',
  lock: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4',
  signin: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',
  prefs: 'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4',
  tags: 'M3 12V4h8l10 10-8 8zM7.5 7.5h.01',
  backups: 'M4 7h16v13H4zM3 4h18v3H3zM10 11h4',
  data: 'M7 4v13M3 13l4 4 4-4M17 20V7M13 11l4-4 4 4',
  about: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v6M12 7.5h.01',
  undo: 'M9 14L4 9l5-5M4 9h11a5 5 0 0 1 0 10h-3',
  plus: 'M12 5v14M5 12h14',
  chev: 'M9 6l6 6-6 6',
  search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM21 21l-4.3-4.3',
};
function navIcon(k) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  for (const [a, v] of Object.entries({ width: 22, height: 22, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
    'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(a, v);
  const p = document.createElementNS(NS, 'path');
  p.setAttribute('d', NAV_ICON[k]);
  svg.append(p);
  return svg;
}

function rail() {
  const [addLabel, add] = tab === 'stocks' ? ['Add a trade', () => openTrade()] : ['Log spending', () => openLog()];
  const btn = (k, label, onclick, on = false) => h('button', { class: 'rail-btn' + (on ? ' on' : ''), 'aria-current': on ? 'page' : null, onclick },
    navIcon(k), h('span', {}, label));
  return h('nav', { class: 'rail', 'aria-label': 'Views' },
    h('span', { class: 'lock-icon rail-logo', title: 'FinanceVault', 'aria-hidden': 'true' }),
    h('button', { class: 'rail-add', title: addLabel, 'aria-label': addLabel, onclick: add }, '+'),
    TABS.map(([k, label]) => btn(k, label, () => setTab(k), tab === k)),
    h('div', { class: 'spacer' }),
    (() => {
      const b = btn('settings', 'Settings', backupProblem() ? () => { setPane = 'backups'; openSettings(); } : openSettings);
      if (backupProblem()) { b.classList.add('warn'); b.title = 'Backups need attention'; b.append(h('span', { class: 'sr-only' }, ' (backups need attention)')); }
      return b;
    })(),
    btn('lock', 'Lock', () => { sessionStorage.setItem(MANUAL_LOCK_KEY, '1'); lock(); }),
    SERVER.version ? h('button', { class: 'rail-ver' + (newerBuild() ? ' new' : ''), title: newerBuild() ? `v${newerBuild().version} is available` : 'About this version', onclick: () => { setPane = 'about'; openSettings(); } },
      SERVER.version === 'dev' ? 'dev' : 'v' + SERVER.version, newerBuild() ? h('span', { class: 'sr-only' }, ' (update available)') : null) : null);
}

function deskContent() {
  if (tab === 'budget') {
    const cards = S.data.sections.map(sectionCard).filter(Boolean);
    if (budgetFind.trim()) return cards.length ? cards : h('p', { class: 'muted' }, `Nothing matches "${budgetFind.trim()}".`);
    return [...cards, addSectionBar()];
  }
  if (tab === 'plan') return [offsetCard(), accountsCard(), byTagCard()];
  if (tab === 'stocks') return [sharesCard(), dividendCard(), valueCard(), taxCard()];
  return overviewCards();
}

function sectionJump() {
  return h('nav', { class: 'sec-jump', 'aria-label': 'Budget sections' }, S.data.sections.map((s) =>
    h('button', { class: 'jump', dataset: { sec: s.id }, onclick: () => {
      const el = $(`sec-${s.id}`);
      if (el) scrollTo({ top: el.getBoundingClientRect().top + scrollY - jumpOffset(), behavior: 'smooth' });
    } }, s.name || 'Untitled')));
}
const jumpOffset = () => ((document.querySelector('.desk-main .sticky-head')?.offsetHeight ?? 0) + 12) * textZoom;

/** Highlight the section button for the section at the top of the screen. */
function spyJump() {
  const btns = [...document.querySelectorAll('.sec-jump .jump')];
  if (!btns.length) return;
  const line = jumpOffset() + 8;
  let cur = btns[0];
  for (const b of btns) {
    const el = $(`sec-${b.dataset.sec}`);
    if (el && el.getBoundingClientRect().top <= line) cur = b;
  }
  // At the very bottom the last sections can't reach the top: pick the last one.
  if (innerHeight + scrollY >= document.documentElement.scrollHeight - 2) cur = btns.at(-1);
  for (const b of btns) b.classList.toggle('on', b === cur);
}
let spyQueued = false;
addEventListener('scroll', () => {
  if (spyQueued || isPhone || tab !== 'budget') return;
  spyQueued = true;
  requestAnimationFrame(() => { spyQueued = false; spyJump(); });
}, { passive: true });

function budgetBarPhone() {
  const n = reviewList().length;
  return h('div', { class: 'ph-bbar' },
    h('div', { class: 'ph-find-row' },
      h('label', { class: 'ph-find' }, navIcon('search'),
        h('input', {
          type: 'search', placeholder: 'Find an item', 'aria-label': 'Find an item', dataset: { k: 'budget-find' }, value: budgetFind,
          oninput: (e) => { budgetFind = e.target.value; render({ keepTyping: true }); },
        })),
      n ? h('button', { class: 'rv-btn', onclick: openReview, title: 'Items more than 10% off their budget' }, `Review (${n})`) : null),
    tagLegend());
}

function tabBar() {
  const tb = ([k, label]) => h('button', { class: 'tb' + (tab === k ? ' on' : ''), 'aria-current': tab === k ? 'page' : null, onclick: () => setTab(k) }, navIcon(k), h('span', {}, label));
  const [addLabel, add] = tab === 'stocks' ? ['Add a trade', () => openTrade()] : ['Log spending', () => openLog()];
  return h('nav', { class: 'tabbar', 'aria-label': 'Views' },
    TABS.slice(0, 2).map(tb),
    h('button', { class: 'tb-add', title: addLabel, 'aria-label': addLabel, onclick: add }, navIcon('plus')),
    TABS.slice(2).map(tb));
}

const groupOfIn = (s, it) => (s.groups.some((g) => g.id === it.group) ? it.group : '');
const dots = (parts) => parts.filter(Boolean).flatMap((p, i) => (i ? [' · ', p] : [p]));
const perShort = (f) => ` /${FREQ[f].short}`;

function itemLine(it) {
  const tags = (it.tags || []).map(tagById).filter(Boolean);
  const excl = excludedBy(it);
  const next = nextOccurrence(it.nextDue, it.freq);
  const days = next ? daysUntil(next) : null;
  const amount = Number(it.amount) || 0;
  const y = toYearly(amount, it.freq);
  const st = it.fixed ? null : statsFor(it);
  const due = next ? h('span', { class: days <= 7 ? 'soon' : '' }, days === 0 ? 'due today' : days === 1 ? 'due tomorrow' : `due ${fmtDay(next)}`) : null;
  return h('button', {
    class: 'pitem' + (tags.length ? ' tagged' : '') + (excl ? ' excluded' : '') + (isCancelled(it) ? ' cancelled' : ''),
    style: tags[0] ? { '--tag': tags[0].color } : null,
    title: excl ? `${excl.cancel ? 'Cancelled: not' : 'Not'} counted in totals (tag "${excl.name}")` : null,
    onclick: () => openSheet(itemSheet(it.id)),
  },
  h('span', { class: 'pi-main' },
    h('span', { class: 'pi-name' }, it.name || 'Untitled', tags.map((t) => h('i', { class: 'dot', style: { '--tag': t.color }, title: t.name }))),
    h('span', { class: 'pi-sub' }, dots([it.provider, due, it.fixed ? 'fixed' : null]))),
  h('span', { class: 'pi-fig' },
    h('span', { class: 'pi-amt' }, amount ? money(amount) : '–', amount ? h('span', { class: 'muted' }, perShort(it.freq)) : null),
    h('span', { class: 'pi-sub' }, it.freq !== 'monthly' && y ? `${money(y / 12)} /mo` : null, trendBadge(st), riseBadge(it))));
}

function sectionPhone(s) {
  const searching = Boolean(budgetFind.trim());
  const vis = (it) => shown(it) && findMatch(it);
  if (searching && !s.items.some(vis)) return null;
  const folded = !searching && isCollapsed(s.id);
  const hidden = s.items.filter((it) => !shown(it)).length;
  const y = sectionYearly(s);
  const ungrouped = s.items.filter((it) => !groupOfIn(s, it) && vis(it));
  const total = (label, yr) => h('span', { class: 'p-sum' }, label, h('strong', {}, money(yr / 12)), h('span', { class: 'muted' }, ' /mo'));
  return h('section', { class: 'card psec' + (folded ? ' collapsed' : ''), id: `sec-${s.id}` },
    h('div', { class: 'card-head psec-head' },
      h('button', { class: 'p-toggle', 'aria-expanded': String(!folded), onclick: () => { setCollapsed(s.id, !folded); render(); } },
        h('span', { class: 'chev', 'aria-hidden': 'true' }, folded ? '▸' : '▾'),
        h('span', { class: 'p-name' }, s.name || 'Untitled', s.account ? h('span', { class: 'acct' }, s.account) : null),
        total('', y)),
      h('button', { class: 'icon more', 'aria-label': `Edit section ${s.name}`, onclick: () => openSheet(sectionSheet(s.id)) }, '⋯')),
    folded ? null : h('div', { class: 'plist' },
      ungrouped.map(itemLine),
      s.groups.map((g) => {
        const items = s.items.filter((it) => it.group === g.id && vis(it));
        if (searching && !items.length) return null;
        const gf = !searching && isCollapsed(g.id);
        return h('div', { class: 'pgroup' + (gf ? ' collapsed' : '') },
          h('div', { class: 'pgroup-head' },
            h('button', { class: 'p-toggle', 'aria-expanded': String(!gf), onclick: () => { setCollapsed(g.id, !gf); render(); } },
              h('span', { class: 'chev', 'aria-hidden': 'true' }, gf ? '▸' : '▾'),
              h('span', { class: 'p-name' }, g.name, h('span', { class: 'muted small' }, ` · ${plural(items.length, 'item')}`)),
              total('', items.reduce((t, it) => t + countedYearly(it), 0))),
            h('button', { class: 'icon more', 'aria-label': `Edit group ${g.name}`, onclick: () => openSheet(groupSheet(s.id, g.id)) }, '⋯')),
          gf ? null : [items.map(itemLine),
            h('button', { class: 'link p-add', onclick: () => phoneAddItem(s.id, g.id) }, `+ Add to ${g.name}`)]);
      }),
      h('div', { class: 'p-add-row' },
        h('button', { class: 'link', onclick: () => phoneAddItem(s.id, '') }, '+ Add item'),
        hidden ? h('span', { class: 'muted small' }, `${hidden} cancelled hidden`) : null)));
}

function phoneAddItem(sectionId, groupId) {
  const s = S.data.sections.find((x) => x.id === sectionId);
  if (!s) return;
  const it = newItem(groupId);
  let at = -1;
  s.items.forEach((x, i) => { if (groupOfIn(s, x) === groupId) at = i; });
  s.items.splice(at < 0 ? s.items.length : at + 1, 0, it);
  if (groupId) setCollapsed(groupId, false);
  setCollapsed(s.id, false);
  changed(); render();
  openSheet(itemSheet(it.id), () => {
    // Closed without filling anything in: drop the empty item again.
    const loc = itemLoc(it.id);
    if (loc && !loc.it.name && !(Number(loc.it.amount) > 0) && !loc.it.provider && !loc.it.notes) {
      loc.s.items.splice(loc.s.items.indexOf(loc.it), 1); changed(); render();
    }
  });
  $('sheet-body').querySelector('input')?.focus();
}

// ----- sheets: a bottom panel for editing one thing on a phone

function openSheet(sheet, onClose = null) {
  S.sheet = sheet;
  S.sheetClose = onClose;
  renderSheet();
  if (!$('sheet').open) $('sheet').showModal();
}
function renderSheet() {
  const sh = S.sheet;
  const body = sh?.build();
  if (!body) { if ($('sheet').open) $('sheet').close(); return; }
  $('sheet-title').textContent = sh.title();
  $('sheet-body').replaceChildren(body);
}
$('sheet').addEventListener('close', () => {
  const fn = S.sheetClose;
  const wasItem = S.sheet?.itemId;
  S.sheet = null; S.sheetClose = null;
  fn?.();
  if (wasItem && !isPhone) render();
});

const field = (label, input, hint) => h('label', { class: 'f' }, h('span', { class: 'f-label' }, label), input, hint ? h('span', { class: 'muted small' }, hint) : null);
const sheetIn = (k, value, set, attrs = {}) => h('input', { type: 'text', ...attrs, dataset: { k }, value: value ?? '', onchange: commit(set) });

function itemSheet(id) {
  return {
    itemId: id,
    title: () => { const l = itemLoc(id); return l ? (l.it.name || 'New item') : 'Item'; },
    build: () => {
      const loc = itemLoc(id);
      if (!loc) return null;
      const { s, it } = loc;
      const next = nextOccurrence(it.nextDue, it.freq);
      const pc = priceChange(it);
      const y = toYearly(it.amount, it.freq);
      const excl = excludedBy(it);
      const siblings = s.items.filter((x) => groupOfIn(s, x) === groupOfIn(s, it));
      const pos = siblings.indexOf(it);
      const move = (d) => {
        const other = siblings[pos + d];
        if (!other) return;
        const a = s.items.indexOf(it), b = s.items.indexOf(other);
        [s.items[a], s.items[b]] = [s.items[b], s.items[a]]; changed(); render();
      };
      return h('div', { class: 'sheet-form' },
        field('Item', sheetIn(`ed-n-${id}`, it.name, (v) => (it.name = v), { placeholder: 'e.g. Electricity', autocomplete: 'off' })),
        field('Provider', sheetIn(`ed-p-${id}`, it.provider, (v) => (it.provider = v), { placeholder: 'e.g. OVO', autocomplete: 'off' })),
        h('div', { class: 'f-row' },
          field('Amount', amountIn(`ed-a-${id}`, it.amount, (v) => setAmount(it, v))),
          field('Every', freqIn(`ed-f-${id}`, it.freq, (v) => setFreq(it, v)))),
        h('p', { class: 'muted small f-calc' },
          y ? dots([`${money(y / 52)} /wk`, `${money(y / 12)} /mo`, `${money(y)} /yr`]) : 'No amount yet',
          pc ? h('span', { class: 'delta ' + (pc.pct > 0 ? 'up' : 'down') }, `  ${pc.pct > 0 ? '▲' : '▼'}${Math.abs(pc.pct).toFixed(1)}% since ${pc.last.date}`) : null,
          excl ? h('span', {}, ` · not in totals (${excl.name})`) : null),
        h('label', { class: 'check' },
          h('input', {
            type: 'checkbox', checked: it.fixed,
            onchange: (e) => { it.fixed = e.target.checked; it.fixedSince = it.fixed ? (it.fixedSince || today().slice(0, 7)) : ''; changed(); render(); },
          }),
          h('span', {}, h('strong', {}, 'Fixed price'), h('br'), h('span', { class: 'muted small' }, 'Counted in Spending automatically each month. Leave unticked for bills that vary, and log what they cost.'))),
        field('Next due', h('input', {
          type: 'date', dataset: { k: `ed-d-${id}` }, value: next ? isoDate(next) : '',
          onchange: commit((v) => (it.nextDue = v)),
        }), 'Rolls forward by the frequency once it passes.'),
        S.data.sections.length > 1 ? field('Section', h('select', {
          dataset: { k: `ed-sec-${id}` }, value: s.id,
          onchange: (e) => { const to = S.data.sections.find((x) => x.id === e.target.value); if (to) moveItemTo(it.id, to, ''); },
        }, S.data.sections.map((x) => h('option', { value: x.id }, x.name || 'Untitled')))) : null,
        s.groups.length ? field('Group', h('select', {
          dataset: { k: `ed-g-${id}` }, value: groupOfIn(s, it),
          onchange: commit((v) => {
            s.items.splice(s.items.indexOf(it), 1);
            it.group = v;
            let at = -1;
            s.items.forEach((x, i) => { if (groupOfIn(s, x) === v) at = i; });
            s.items.splice(at < 0 ? s.items.length : at + 1, 0, it);
          }),
        }, h('option', { value: '' }, 'No group'), s.groups.map((g) => h('option', { value: g.id }, g.name)))) : null,
        S.data.tags.length ? h('div', { class: 'f' }, h('span', { class: 'f-label' }, 'Tags'),
          h('div', { class: 'tag-toggles' }, S.data.tags.map((t) => {
            const on = (it.tags || []).includes(t.id);
            return h('button', {
              type: 'button', class: 'chip toggle' + (on ? ' on' : ''), style: { '--tag': t.color }, 'aria-pressed': String(on),
              onclick: () => {
                const set = new Set(it.tags || []);
                if (on) set.delete(t.id); else set.add(t.id);
                it.tags = S.data.tags.map((x) => x.id).filter((x) => set.has(x));
                changed(); render();
              },
            }, h('i'), t.name);
          }))) : null,
        field('Notes', h('textarea', {
          rows: '3', dataset: { k: `ed-notes-${id}` }, value: it.notes || '',
          placeholder: 'Policy number, reference, phone number, renewal notes…', onchange: commit((v) => (it.notes = v)),
        })),
        loggedList(it),
        it.history?.length ? h('div', { class: 'history' },
          h('div', { class: 'label' }, 'Price history'),
          h('ul', {}, [...it.history].reverse().map((p) => h('li', {},
            h('span', {}, `Until ${new Date(p.date).toLocaleDateString('en-AU', { dateStyle: 'medium' })}: ${money(p.amount)} ${FREQ[p.freq].label.toLowerCase()}`),
            h('button', { type: 'button', class: 'icon', title: 'Remove this entry', 'aria-label': 'Remove this price-history entry', onclick: () => { it.history.splice(it.history.indexOf(p), 1); changed(); render(); } }, '✕'))))) : null,
        h('div', { class: 'sheet-actions' },
          h('button', { type: 'button', disabled: pos <= 0, onclick: () => move(-1) }, '↑ Move up'),
          h('button', { type: 'button', disabled: pos >= siblings.length - 1, onclick: () => move(1) }, '↓ Move down'),
          h('button', {
            type: 'button', class: 'danger',
            onclick: () => {
              if (it.name && !confirm(`Remove "${it.name}"?`)) return;
              s.items.splice(s.items.indexOf(it), 1); changed(); render();
            },
          }, 'Remove')),
        h('button', { type: 'button', class: 'primary sheet-done', onclick: () => $('sheet').close() }, 'Done'));
    },
  };
}

function sectionSheet(id) {
  return {
    title: () => 'Section',
    build: () => {
      const secs = S.data.sections;
      const i = secs.findIndex((x) => x.id === id);
      if (i < 0) return null;
      const s = secs[i];
      const move = (d) => { const j = i + d; if (j < 0 || j >= secs.length) return; [secs[i], secs[j]] = [secs[j], secs[i]]; changed(); render(); };
      return h('div', { class: 'sheet-form' },
        field('Name', sheetIn(`ed-s-n-${id}`, s.name, (v) => (s.name = v.trim() || 'Untitled'))),
        field('Account', sheetIn(`ed-s-a-${id}`, s.account, (v) => (s.account = v.trim()), { placeholder: 'e.g. Joint, K, A' }), 'Which account this is paid from. Used on the Plan tab.'),
        h('p', { class: 'muted small' }, `${plural(s.items.length, 'item')} · ${money(sectionYearly(s) / 12)} /mo`),
        h('div', { class: 'sheet-actions' },
          h('button', { type: 'button', onclick: () => {
            const g = { id: uid(), name: 'New group' };
            s.groups.push(g); setCollapsed(s.id, false); changed(); render();
            openSheet(groupSheet(s.id, g.id));
            $('sheet-body').querySelector('input')?.select();
          } }, '+ Add group'),
          h('button', { type: 'button', disabled: i === 0, onclick: () => move(-1) }, '↑ Move up'),
          h('button', { type: 'button', disabled: i === secs.length - 1, onclick: () => move(1) }, '↓ Move down'),
          h('button', {
            type: 'button', class: 'danger',
            onclick: () => { if (confirm(`Delete the "${s.name}" section and its ${s.items.length} items?`)) { secs.splice(i, 1); changed(); render(); } },
          }, 'Delete section')),
        h('button', { type: 'button', class: 'primary sheet-done', onclick: () => $('sheet').close() }, 'Done'));
    },
  };
}

function groupSheet(sectionId, groupId) {
  return {
    title: () => 'Group',
    build: () => {
      const s = S.data.sections.find((x) => x.id === sectionId);
      const groups = s?.groups || [];
      const i = groups.findIndex((g) => g.id === groupId);
      if (i < 0) return null;
      const g = groups[i];
      const items = s.items.filter((it) => it.group === g.id);
      const move = (d) => { const j = i + d; if (j < 0 || j >= groups.length) return; [groups[i], groups[j]] = [groups[j], groups[i]]; changed(); render(); };
      return h('div', { class: 'sheet-form' },
        field('Group name', sheetIn(`ed-g-n-${groupId}`, g.name, (v) => (g.name = v.trim() || 'Group')), `In ${s.name}. Group related items, e.g. everything for one car.`),
        h('div', { class: 'sheet-actions' },
          h('button', { type: 'button', disabled: i === 0, onclick: () => move(-1) }, '↑ Move up'),
          h('button', { type: 'button', disabled: i === groups.length - 1, onclick: () => move(1) }, '↓ Move down'),
          h('button', {
            type: 'button', class: 'danger',
            onclick: () => {
              if (items.length && !confirm(`Delete the "${g.name}" group? Its ${items.length} items will be kept, without a group.`)) return;
              for (const it of items) it.group = '';
              groups.splice(i, 1); changed(); render();
            },
          }, 'Delete group')),
        h('button', { type: 'button', class: 'primary sheet-done', onclick: () => $('sheet').close() }, 'Done'));
    },
  };
}

// ----- Plan tab: the Offset, account and tag tables as lists that fit a phone

const wkMo = (y) => h('span', { class: 'p-fig' }, h('strong', {}, money(perAmount(y))), h('span', { class: 'muted' }, planPer === 'mo' ? ' /mo' : ' /wk'));

function offsetPhone() {
  const req = spendYearly();
  const inc = incomeYearly();
  return h('section', { class: 'card', id: 'card-offset' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Offset'), h('span', { class: 'muted small' }, 'What each section needs, and what you transfer for it')),
    h('div', { class: 'plist' },
      S.data.sections.map((s) => {
        const y = sectionYearly(s);
        const t = s.transfer;
        const diff = (toYearly(t.amount, t.freq) - y) / FREQ[t.freq].per;
        return h('div', { class: 'prow' },
          h('div', { class: 'p-line' }, h('span', { class: 'p-name' }, s.name, s.account ? h('span', { class: 'acct' }, s.account) : null), wkMo(y)),
          h('div', { class: 'p-edit' },
            h('span', { class: 'muted small' }, 'Transfer'),
            amountIn(`tr-a-${s.id}`, t.amount, (v) => (t.amount = v)),
            freqIn(`tr-f-${s.id}`, t.freq, (v) => (t.freq = v)),
            t.amount ? h('span', { class: 'small ' + (diff < -0.005 ? 'neg' : 'pos') }, `${diff >= 0 ? '+' : ''}${money(diff)}${perShort(t.freq)}`) : null));
      }),
      h('div', { class: 'prow total' }, h('div', { class: 'p-line' }, h('strong', {}, 'Needed'), wkMo(req))),
      h('div', { class: 'p-label' }, 'Income'),
      S.data.income.map((i, idx) => h('div', { class: 'prow' },
        h('div', { class: 'p-edit' },
          textIn(`in-n-${i.id}`, i.name, (v) => (i.name = v), { placeholder: 'Name', class: 'grow' }),
          h('button', { class: 'icon', 'aria-label': 'Remove income', onclick: () => { if (!i.name || confirm(`Remove "${i.name}"?`)) { S.data.income.splice(idx, 1); changed(); render(); } } }, '✕')),
        h('div', { class: 'p-edit' },
          amountIn(`in-a-${i.id}`, i.amount, (v) => (i.amount = v)),
          freqIn(`in-f-${i.id}`, i.freq, (v) => (i.freq = v)),
          h('span', { class: 'muted small' }, `${money(toYearly(i.amount, i.freq) / 12)} /mo`)))),
      h('button', { class: 'link p-add', onclick: () => { S.data.income.push({ id: uid(), name: '', amount: 0, freq: 'weekly' }); changed(); render(); } }, '+ Add income'),
      h('div', { class: 'prow total' }, h('div', { class: 'p-line' }, h('strong', {}, 'Net'),
        h('span', { class: inc - req < 0 ? 'neg' : 'pos' }, wkMo(inc - req))))));
}

const PLAN_PER_KEY = 'fv:planPer';
let planPer = localStorage.getItem(PLAN_PER_KEY) === 'mo' ? 'mo' : 'wk';
const perAmount = (y) => (planPer === 'mo' ? y / 12 : y / 52);
const perWord = () => (planPer === 'mo' ? 'month' : 'week');

function planSummaryPhone() {
  const req = spendYearly();
  const inc = incomeYearly();
  const spare = inc - req;
  const seg = (k, label) => h('button', { class: planPer === k ? 'on' : '', 'aria-pressed': String(planPer === k), onclick: () => { planPer = k; localStorage.setItem(PLAN_PER_KEY, k); render(); } }, label);
  return h('section', { class: 'card ph-card', id: 'card-offset' },
    h('div', { class: 'ph-sum-head' }, h('span', { class: 'muted' }, `Needed each ${perWord()}`), h('div', { class: 'seg-sm', role: 'group', 'aria-label': 'Show per' }, seg('wk', 'Week'), seg('mo', 'Month'))),
    h('div', { class: 'ph-big' }, money(perAmount(req))),
    h('div', { class: 'muted' }, inc ? [`Income ${money(perAmount(inc))} · `, h('span', { class: spare < 0 ? 'neg' : 'pos' }, spare < 0 ? `${money(perAmount(-spare))} short` : `${money(perAmount(spare))} spare`)]
      : h('button', { class: 'link', onclick: () => addIncome() }, 'Add your income')));
}

/** A tappable list row: name and detail on the left, figures on the right, then ›. */
const tapRow = (onclick, name, sub, fig, figSub, label) => h('button', { class: 'ph-tap', onclick, 'aria-label': label },
  h('span', { class: 'pt-main' }, h('span', { class: 'pt-name' }, name), sub ? h('span', { class: 'pt-sub' }, sub) : null),
  h('span', { class: 'pt-fig' }, fig, figSub || null),
  h('span', { class: 'pt-chev', 'aria-hidden': 'true' }, navIcon('chev')));

function transfersPhone() {
  if (!S.data.sections.length) return null;
  return h('section', { class: 'card ph-card', id: 'card-transfers' },
    h('div', { class: 'ph-card-head' }, h('h2', {}, 'Transfers')),
    S.data.sections.map((s) => {
      const y = sectionYearly(s);
      const t = s.transfer;
      const diff = (toYearly(t.amount, t.freq) - y) / FREQ[t.freq].per;
      return tapRow(() => openSheet(transferSheet(s.id)),
        [s.name || 'Untitled', s.account ? h('span', { class: 'acct' }, s.account) : null],
        y > 0.005 ? `needs ${money(perAmount(y))} a ${perWord()}` : 'nothing budgeted',
        t.amount ? h('span', { class: 'num' }, money(t.amount), h('span', { class: 'muted' }, perShort(t.freq))) : h('span', { class: 'muted' }, 'Not set'),
        t.amount ? h('span', { class: 'pt-sub ' + (diff < -0.005 ? 'neg' : 'pos') }, `${diff >= 0 ? '+' : ''}${money(diff)}${perShort(t.freq)}`) : null,
        `Transfer for ${s.name || 'section'}`);
    }));
}

function addIncome() {
  const i = { id: uid(), name: '', amount: 0, freq: 'weekly' };
  S.data.income.push(i);
  changed();
  if (tab !== 'plan') setTab('plan'); else render();
  openSheet(incomeSheet(i.id));
  $('sheet-body').querySelector('input')?.focus();
}

function incomePhone() {
  return h('section', { class: 'card ph-card', id: 'card-income' },
    h('div', { class: 'ph-card-head' }, h('h2', {}, 'Income'), h('button', { class: 'link', onclick: addIncome }, '+ Add')),
    S.data.income.length
      ? S.data.income.map((i) => tapRow(() => openSheet(incomeSheet(i.id)), i.name || 'Unnamed', FREQ[i.freq]?.label,
        h('span', { class: 'num' }, i.amount ? money(i.amount) : '–', i.amount ? h('span', { class: 'muted' }, perShort(i.freq)) : null), null, `Income: ${i.name || 'unnamed'}`))
      : h('p', { class: 'muted small pad' }, 'Add what comes in, and Plan shows what is spare.'));
}

function transferSheet(id) {
  return {
    title: () => { const s = S.data.sections.find((x) => x.id === id); return s ? `Transfer for ${s.name || 'section'}` : 'Transfer'; },
    build: () => {
      const s = S.data.sections.find((x) => x.id === id);
      if (!s) return null;
      const t = s.transfer;
      const y = sectionYearly(s);
      const diff = (toYearly(t.amount, t.freq) - y) / FREQ[t.freq].per;
      return h('div', { class: 'sheet-form' },
        y > 0.005 ? h('p', { class: 'muted' }, `${s.name || 'This section'} needs `, h('strong', {}, money(y / 52)), ' a week (', money(y / 12), ' a month)',
          s.account ? `, paid from account ${s.account}.` : '.') : h('p', { class: 'muted' }, `Nothing is budgeted in ${s.name || 'this section'} yet.`),
        h('div', { class: 'set-grid' },
          field('Transfer', amountIn(`tr-a-${s.id}`, t.amount, (v) => (t.amount = v))),
          field('How often', freqIn(`tr-f-${s.id}`, t.freq, (v) => (t.freq = v)))),
        t.amount ? h('p', { class: diff < -0.005 ? 'neg' : 'pos' }, diff < -0.005 ? `${money(-diff)} ${FREQ[t.freq].label.toLowerCase()} short of what it needs` : Math.abs(diff) < 0.005 ? 'Exactly what it needs' : `${money(diff)} ${FREQ[t.freq].label.toLowerCase()} more than it needs`) : null,
        h('div', { class: 'sheet-actions' }, h('button', { type: 'button', class: 'primary', onclick: () => $('sheet').close() }, 'Done')));
    },
  };
}

function incomeSheet(id) {
  return {
    title: () => 'Income',
    build: () => {
      const idx = S.data.income.findIndex((x) => x.id === id);
      if (idx < 0) return null;
      const i = S.data.income[idx];
      return h('div', { class: 'sheet-form' },
        field('Name', sheetIn(`in-n-${i.id}`, i.name, (v) => (i.name = v.trim()), { placeholder: 'e.g. Pay' })),
        h('div', { class: 'set-grid' },
          field('Amount', amountIn(`in-a-${i.id}`, i.amount, (v) => (i.amount = v))),
          field('How often', freqIn(`in-f-${i.id}`, i.freq, (v) => (i.freq = v)))),
        i.amount ? h('p', { class: 'muted' }, `${money(toYearly(i.amount, i.freq) / 12)} a month`) : null,
        h('div', { class: 'sheet-actions' },
          h('button', { type: 'button', class: 'danger', onclick: () => { if (!i.name || confirm(`Remove "${i.name}"?`)) { S.data.income.splice(idx, 1); changed(); render(); $('sheet').close(); } } }, 'Remove'),
          h('div', { class: 'spacer' }),
          h('button', { type: 'button', class: 'primary', onclick: () => $('sheet').close() }, 'Done')));
    },
  };
}

function accountsPhone() {
  const accts = new Map();
  for (const s of S.data.sections) {
    const key = s.account || '';
    const a = accts.get(key) || { req: 0, transfer: 0, sections: [] };
    a.req += sectionYearly(s);
    a.transfer += toYearly(s.transfer.amount, s.transfer.freq);
    a.sections.push(s.name);
    accts.set(key, a);
  }
  return h('section', { class: 'card', id: 'card-accounts' },
    h('div', { class: 'card-head' }, h('h2', {}, 'By account')),
    h('div', { class: 'plist' }, [...accts.entries()].map(([name, a]) => {
      const diff = (a.transfer - a.req) / 52;
      return h('div', { class: 'prow' },
        h('div', { class: 'p-line' },
          h('span', { class: 'p-name' }, name ? h('strong', {}, name) : h('span', { class: 'muted' }, 'No account set'), h('br'), h('span', { class: 'muted small' }, a.sections.join(', '))),
          wkMo(a.req)),
        a.transfer ? h('div', { class: 'p-line small' }, h('span', { class: 'muted' }, `Transferring ${money(a.transfer / 52)} /wk`),
          h('span', { class: diff < -0.005 ? 'neg' : 'pos' }, `${diff >= 0 ? '+' : ''}${money(diff)} /wk`)) : null);
    })));
}

function tagTotals() {
  const totals = new Map([['', 0], ...S.data.tags.map((t) => [t.id, 0])]);
  for (const s of S.data.sections) for (const it of s.items) {
    const ids = (it.tags || []).filter((id) => id && totals.has(id));
    for (const k of ids.length ? ids : ['']) totals.set(k, totals.get(k) + toYearly(it.amount, it.freq));
  }
  return totals;
}

function byTagPhone() {
  if (!S.data.tags.length) return null;
  const totals = tagTotals();
  const row = (name, color, y) => h('div', { class: 'prow' + (color ? ' tagged' : ''), style: color ? { '--tag': color } : null },
    h('div', { class: 'p-line' }, h('span', { class: 'p-name' }, color ? h('i', { class: 'dot' }) : null, name), wkMo(y)));
  return h('section', { class: 'card', id: 'card-tags' },
    h('div', { class: 'card-head' }, h('h2', {}, 'By tag')),
    h('div', { class: 'plist' }, S.data.tags.map((t) => row(t.name, t.color, totals.get(t.id))), row('Untagged', null, totals.get(''))));
}

// ------------------------------------------------------------------- shares
// Prices come from this server (/api/quotes), which asks Yahoo Finance and keeps
// answers 15 minutes. Only ASX codes are sent; units and amounts stay in the vault.
// The last prices are kept on this device so the view still shows them offline.
const QUOTES_KEY = 'financevault:quotes';
const QUOTE_EVERY = 5 * 60e3;
let quotes = (() => { try { return JSON.parse(localStorage.getItem(QUOTES_KEY)) || {}; } catch { return {}; } })();
const QS = { busy: false, error: '', at: 0 };
const fmt3 = new Intl.NumberFormat('en-AU', { style: 'currency', currency: 'AUD', minimumFractionDigits: 3, maximumFractionDigits: 3 });
const sharePrice = (p) => (p == null ? '–' : p < 1 ? fmt3.format(p) : fmt.format(p));
const fmtYmd = (iso) => new Date(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)).toLocaleDateString('en-AU', { day: 'numeric', month: 'short', year: 'numeric' });
const fmtUnits = (n) => n.toLocaleString('en-AU', { maximumFractionDigits: 4 });
const signed = (n) => (n > 0.005 ? '+' : '') + money(n);
const gainCls = (n) => (n == null || Math.abs(n) < 0.005 ? 'muted' : n > 0 ? 'pos' : 'neg');
const pctText = (p) => (p == null ? '' : `${p > 0.005 ? '▲' : p < -0.005 ? '▼' : ''}${Math.abs(p).toFixed(2)}%`);
/** "+$1,234.00 ▲9.42%" in green, or red when down. */
const gainEl = (n, pct, tag = 'span') => h(tag, { class: 'gain ' + gainCls(n) }, n == null ? '–' : signed(n), pct != null && n != null && Math.abs(n) >= 0.005 ? h('span', { class: 'g-pct' }, ' ' + pctText(pct)) : null);
const quoteOf = (x) => (quotes[x.code]?.price != null ? quotes[x.code] : null);
const statsOf = (x) => holdingStats(x, quoteOf(x));
const holdingById = (id) => S.data.shares.find((x) => x.id === id);

async function refreshQuotes(force = false) {
  const codes = [...new Set(S.data.shares.map((x) => x.code).filter((c) => /^[A-Z0-9]{1,6}$/.test(c)))];
  if (!codes.length || QS.busy || (!force && Date.now() - QS.at < QUOTE_EVERY)) return;
  QS.busy = true;
  QS.at = Date.now();
  scheduleRender();
  try {
    const r = await api('GET', '/quotes?codes=' + codes.join(','));
    let named = false;
    for (const [c, q] of Object.entries(r.quotes || {})) {
      if (q.price != null) quotes[c] = q;
      else if (!quotes[c]?.price) quotes[c] = { error: q.error };
      // Fill in the company name the first time a code is priced.
      for (const x of S.data.shares) if (x.code === c && !x.name && q.name) { x.name = q.name; named = true; }
    }
    try { localStorage.setItem(QUOTES_KEY, JSON.stringify(quotes)); } catch { /* full */ }
    QS.error = '';
    if (named) changed();
  } catch (e) {
    QS.error = e.status === 503 ? e.message : `Couldn't update prices just now (${e.message})`;
  } finally {
    QS.busy = false;
    scheduleRender();
  }
}

function sharesTotals() {
  const t = { cost: 0, value: 0, gain: 0, day: 0, realised: 0, divs: 0, invested: 0, missing: 0, prev: 0, pricedCost: 0, priced: 0 };
  for (const x of S.data.shares) {
    const st = statsOf(x);
    t.cost += st.cost; t.realised += st.realised; t.divs += st.divs; t.invested += st.invested;
    if (st.units && st.value == null) t.missing++;
    if (st.value != null && st.units) { t.value += st.value; t.gain += st.gain; t.pricedCost += st.cost; t.priced++; }
    if (st.day != null) { t.day += st.day; t.prev += st.value - st.day; }
  }
  t.gainPct = t.pricedCost > 0 ? (t.gain / t.pricedCost) * 100 : null;
  if (!t.priced) t.gain = t.day = null;
  t.dayPct = t.prev > 0 ? (t.day / t.prev) * 100 : null;
  t.banked = t.realised + t.divs;
  return t;
}

// The Android app's home-screen widget shows these totals. It can't work them out
// itself (the vault is encrypted), so the page hands them over whenever they change.
let widgetSent = '';
function pushWidget() {
  if (typeof APP?.sharesSummary !== 'function') return;
  const t = sharesTotals();
  const times = S.data.shares.map((x) => quotes[x.code]?.time).filter(Boolean);
  const r = (n) => Math.round((n || 0) * 100) / 100;
  const json = JSON.stringify({
    count: S.data.shares.filter((x) => statsOf(x).units > 0).length, priced: t.priced,
    value: r(t.value), cost: r(t.pricedCost), gain: r(t.gain), gainPct: r(t.gainPct), day: r(t.day), dayPct: r(t.dayPct),
    sold: r(t.banked), at: times.length ? Math.max(...times) : 0,
  });
  if (json === widgetSent) return;
  widgetSent = json;
  try { APP.sharesSummary(json); } catch { /* older app */ }
}

// ------------------------------------------------------------ bill reminders
//
// Only in the Android app (bridge version 5). Which bills to be reminded about, and
// when, is a choice for each phone, kept in localStorage. The app can't work out due
// dates itself (the vault is encrypted), so the page hands it the next few months of
// them whenever something changes, as it does for the widget.

const REMIND_KEY = 'financevault:remind';
const REMIND_DEFAULT = { on: false, which: 'manual', picked: [], days: 1, again: true, hour: 9, amounts: true };
const remindCapable = typeof APP?.billReminders === 'function';
const remindPrefs = () => {
  try { return { ...REMIND_DEFAULT, ...JSON.parse(localStorage.getItem(REMIND_KEY) || '{}') }; } catch { return { ...REMIND_DEFAULT }; }
};
const REMIND_WHICH = [
  ['manual', 'Bills I pay myself (a due date, not fixed price)'],
  ['dated', 'Every bill with a due date'],
  ['pick', 'Only the ones I choose'],
];
const REMIND_DAYS = [[0, 'On the day it\'s due'], [1, '1 day before'], [2, '2 days before'], [3, '3 days before'], [7, 'A week before']];
const REMIND_AHEAD = 120; // days of due dates handed to the app each time
/** Bills that can have a reminder: a due date, not cancelled, not daily. */
const remindable = () => S.data.sections.flatMap((s) => s.items.filter((it) => it.nextDue && it.freq !== 'daily' && !isCancelled(it)).map((it) => ({ s, it })));
function remindItems(p) {
  return remindable().filter(({ it }) => (p.which === 'manual' ? !it.fixed : p.which === 'pick' ? p.picked.includes(it.id) : true));
}
/** Already logged in Spending in the run-up to this due date, so no need to remind. */
function paidFor(it, due) {
  const w = { weekly: 6, fortnightly: 13 }[it.freq] ?? 20;
  const from = isoDate(new Date(+due.slice(0, 4), +due.slice(5, 7) - 1, +due.slice(8, 10) - w));
  return S.data.entries.some((e) => e.item === it.id && e.date >= from && e.date <= due);
}
const shiftDays = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
/** The reminders to hand to the app: { key, name, due, amount, on: [days to remind] }. */
function remindList(p = remindPrefs()) {
  const t = new Date();
  t.setHours(0, 0, 0, 0);
  const end = shiftDays(t, REMIND_AHEAD);
  const out = [];
  for (const { it } of remindItems(p)) {
    const anchor = +it.nextDue.slice(8, 10);
    let d = nextOccurrence(it.nextDue, it.freq);
    for (let i = 0; d && d <= end && i < 60; i++, d = addPeriod(d, it.freq, anchor)) {
      const due = isoDate(d);
      if (paidFor(it, due)) continue;
      const on = new Set([isoDate(shiftDays(d, -p.days))]);
      if (p.again) on.add(due);
      out.push({ key: `${it.id}:${due}`, name: it.name || 'Untitled', due, amount: Math.round((Number(it.amount) || 0) * 100) / 100, on: [...on] });
    }
  }
  return out.sort((a, b) => (a.due < b.due ? -1 : a.due > b.due ? 1 : 0)).slice(0, 400);
}
let remindSent = '';
function pushReminders() {
  if (!remindCapable || !S.data) return;
  const p = remindPrefs();
  const json = JSON.stringify({ on: p.on, hour: p.hour, amounts: p.amounts, bills: p.on ? remindList(p) : [] });
  if (json === remindSent) return;
  remindSent = json;
  try { APP.billReminders(json); } catch { /* older app */ }
}
const remindAllowed = () => { try { return JSON.parse(APP.remindStatus()).allowed !== false; } catch { return true; } };
// The app calls this after Android's "Allow notifications?" question is answered.
window.FinanceVaultRemindChanged = () => { if ($('settings').open) renderSettings(); };

function remindCard(card, row) {
  if (!remindCapable) {
    return card('Bill reminders', APP
      ? 'Update the FinanceVault app on this phone to get reminders when a bill is due.'
      : 'Open FinanceVault in the Android app to get a notification on your phone when a bill is due.');
  }
  const p = remindPrefs();
  const save = (patch) => { localStorage.setItem(REMIND_KEY, JSON.stringify({ ...remindPrefs(), ...patch })); pushReminders(); renderSettings(); };
  const sel = (label, value, options, onchange) => h('select', { 'aria-label': label, value: String(value), onchange: (e) => onchange(e.target.value) },
    options.map(([k, text]) => h('option', { value: String(k) }, text)));
  const kids = [row('Remind me on this phone', 'A notification when a bill is coming up. To do this, the names, dates and amounts of those bills are kept on this phone.',
    h('input', { type: 'checkbox', class: 'switch', id: 'remind-on', 'aria-label': 'Bill reminders', checked: p.on, onchange: (e) => save({ on: e.target.checked }) }))];
  if (p.on) {
    if (!remindAllowed()) {
      kids.push(h('div', { class: 'update-row' }, h('span', {}, 'Notifications are turned off for FinanceVault on this phone.'),
        h('button', { class: 'primary', onclick: () => APP.openNotifySettings?.() }, 'Turn them on')));
    }
    kids.push(row('Which bills', 'Fixed-price bills are usually paid automatically, so by default they don\'t get a reminder.',
      sel('Which bills', p.which, REMIND_WHICH, (v) => save({ which: v }))));
    if (p.which === 'pick') {
      const list = remindable();
      kids.push(list.length
        ? h('div', { class: 'remind-pick' }, list.map(({ s, it }) => h('label', { class: 'inline' },
          h('input', { type: 'checkbox', checked: p.picked.includes(it.id), onchange: (e) => save({ picked: e.target.checked ? [...p.picked, it.id] : p.picked.filter((x) => x !== it.id) }) }),
          h('span', {}, it.name || 'Untitled'), h('span', { class: 'muted small' }, `${s.name}${it.fixed ? ' · fixed' : ''}`))))
        : h('p', { class: 'set-desc' }, 'No bills have a due date yet. Set one in the budget.'));
    }
    kids.push(
      row('When', null, sel('When', p.days, REMIND_DAYS, (v) => save({ days: +v }))),
      p.days ? row('Again on the day', 'A second reminder on the day it\'s due.',
        h('input', { type: 'checkbox', class: 'switch', 'aria-label': 'Again on the day', checked: p.again, onchange: (e) => save({ again: e.target.checked }) })) : null,
      row('Time', null, sel('Time', p.hour, Array.from({ length: 16 }, (_, i) => [i + 6, new Date(2000, 0, 1, i + 6).toLocaleTimeString('en-AU', { hour: 'numeric' })]), (v) => save({ hour: +v }))),
      row('Show amounts', 'Off shows only the bill\'s name, for example on the lock screen.',
        h('input', { type: 'checkbox', class: 'switch', 'aria-label': 'Show amounts', checked: p.amounts, onchange: (e) => save({ amounts: e.target.checked }) })));
    const next = remindList(p).slice(0, 4);
    kids.push(h('div', { class: 'set-subtitle' }, 'Coming up'),
      next.length
        ? h('ul', { class: 'remind-next' }, next.map((b) => h('li', {}, h('span', {}, b.name), h('span', { class: 'muted small' },
          ` · due ${fmtYmd(b.due)}${p.amounts && b.amount ? ` · ${money(b.amount)}` : ''}`))))
        : h('p', { class: 'set-desc' }, 'Nothing in the next few months. Bills already logged in Spending are left out.'),
      h('div', { class: 'btn-row' }, h('button', { onclick: () => APP.testReminder?.() }, 'Send a test reminder')));
  }
  return card('Bill reminders', null, ...kids);
}

function quotesLine() {
  if (QS.busy) return 'Updating prices…';
  if (QS.error) return QS.error;
  const times = S.data.shares.map((x) => quotes[x.code]?.time).filter(Boolean);
  if (!times.length) return S.data.shares.length ? 'No prices yet' : '';
  const t = new Date(Math.max(...times));
  const sameDay = t.toDateString() === new Date().toDateString();
  const when = t.toLocaleString('en-AU', sameDay ? { timeStyle: 'short' } : { dateStyle: 'medium', timeStyle: 'short' });
  const stale = S.data.shares.some((x) => quotes[x.code]?.stale);
  return `Prices as of ${when}${stale ? ' (couldn\'t refresh)' : ''} · ASX, about 20 min delayed`;
}

function sharesKpis() {
  const t = sharesTotals();
  const tile = (label, value, sub) => h('div', { class: 'kpi' }, h('div', { class: 'kpi-label' }, label), h('div', { class: 'kpi-value' }, value), h('div', { class: 'kpi-sub' }, sub));
  return h('div', { class: 'kpis shares-kpis' },
    tile('Worth now', t.priced ? money(t.value) : '–', t.missing ? `${plural(t.missing, 'holding')} without a price` : `You paid ${money(t.cost)}`),
    tile('Gain', gainEl(t.gain, t.gainPct), 'On the shares you hold'),
    tile('Today', gainEl(t.day, t.dayPct), 'Since yesterday\'s close'),
    tile('Sold + dividends', h('span', { class: gainCls(t.banked) }, signed(t.banked)), dots([Math.abs(t.realised) >= 0.005 ? `Sales ${signed(t.realised)}` : null, t.divs >= 0.005 ? `Dividends ${money(t.divs)}` : null]).join('') || 'None yet'));
}

// ------------------------------------------------------------------ charts
// Small hand-built SVG charts: one accent colour for the data, recessive grid,
// a dashed reference line in the secondary text colour, a hover tooltip, and a
// table view so nothing depends on seeing the chart.

const SVGNS = 'http://www.w3.org/2000/svg';
function svg(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null && v !== false) el.setAttribute(k, v);
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}
/** Round up to a tidy axis maximum, with its tick step. */
function niceMax(v) {
  if (!(v > 0)) return { max: 1, step: 1 };
  const raw = v / 4;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  return { max: Math.ceil(v / step) * step, step };
}
const moneyShort = (n) => (Math.abs(n) >= 1e6 ? `$${(n / 1e6).toFixed(1)}m` : Math.abs(n) >= 1e4 ? `$${Math.round(n / 1e3)}k` : Math.abs(n) >= 1e3 ? `$${(n / 1e3).toFixed(1)}k` : `$${Math.round(n)}`);

/** Chart frame with a tooltip and a chart / table switch. */
function chartFrame(key, chart, table) {
  const asTable = S.chartTable?.has(key);
  return h('div', { class: 'chart' },
    asTable ? table : chart,
    h('div', { class: 'chart-foot' }, h('button', { class: 'link small', onclick: () => {
      S.chartTable ??= new Set();
      if (asTable) S.chartTable.delete(key); else S.chartTable.add(key);
      render();
    } }, asTable ? 'Show as chart' : 'Show as table')));
}
function showTip(wrap, x, y, lines) {
  let tip = wrap.querySelector('.chart-tip');
  if (!tip) { tip = h('div', { class: 'chart-tip', role: 'status' }); wrap.append(tip); }
  tip.replaceChildren(...lines.map((l, i) => h('div', { class: i ? '' : 'tt-head' }, l)));
  tip.hidden = false;
  const w = wrap.clientWidth;
  x /= textZoom; y /= textZoom;
  tip.style.left = Math.min(Math.max(8, x - tip.offsetWidth / 2), w - tip.offsetWidth - 8) + 'px';
  tip.style.top = Math.max(0, y - tip.offsetHeight - 10) + 'px';
}
const hideTip = (wrap) => { const t = wrap.querySelector('.chart-tip'); if (t) t.hidden = true; };

// ---- Overview: this month first, then what's due, where it's going and shares.

const daysIn = (key) => new Date(+key.slice(0, 4), +key.slice(5, 7), 0).getDate();
const monthName = (key) => new Date(+key.slice(0, 4), +key.slice(5, 7) - 1, 1).toLocaleDateString('en-AU', { month: 'long' });
const openSpendDetails = () => openSheet({ title: () => `Spending · ${monthLabel(S.month)}`, build: () => spendDetails() });

function monthHero() {
  const key = S.month;
  const now = today().slice(0, 7);
  const isNow = key === now;
  const { total } = monthSpend(key);
  const budget = spendYearly() / 12;
  const dim = daysIn(key);
  const day = +today().slice(8, 10);
  let note = null;
  let mark = null;
  if (isNow && budget > 0) {
    const expected = (budget * day) / dim;
    const diff = expected - total;
    mark = (day / dim) * 100;
    if (total > budget + 0.005) note = h('p', { class: 'pace-note neg' }, `${money(total - budget)} over this month's budget`);
    else if (Math.abs(diff) < 1) note = h('p', { class: 'pace-note' }, 'Right where you\'d expect by today');
    else if (diff > 0) note = h('p', { class: 'pace-note pos' }, `On track: ${money(diff)} under where you'd expect by today`);
    else note = h('p', { class: 'pace-note neg' }, `${money(-diff)} ahead of where you'd expect by today`);
  } else if (key < now && budget > 0) {
    const diff = budget - total;
    note = h('p', { class: 'pace-note ' + (diff >= 0 ? 'pos' : 'neg') }, diff >= 0 ? `Came in ${money(diff)} under budget` : `Went ${money(-diff)} over budget`);
  }
  const inc = incomeYearly() / 12;
  const left = inc - budget;
  const title = isNow ? `${monthName(key)} so far` : monthLabel(key);
  return h('section', { class: 'card hero', id: 'card-spend' },
    h('div', { class: 'hero-main' },
      h('div', { class: 'card-head spend-head hero-head' },
        h('h2', {}, title),
        isNow ? h('span', { class: 'muted small' }, `${plural(dim - day, 'day')} left`) : null,
        h('div', { class: 'month-nav' },
          h('button', { class: 'icon', 'aria-label': 'Previous month', onclick: () => { S.month = shiftMonth(key, -1); render(); } }, '◀'),
          h('button', { class: 'icon', 'aria-label': 'Next month', onclick: () => { S.month = shiftMonth(key, 1); render(); } }, '▶'),
          isNow ? null : h('button', { class: 'link', onclick: () => { S.month = now; render(); } }, 'This month')),
        h('div', { class: 'spacer' }),
        isPhone ? null : h('button', { onclick: () => openBankImport() }, 'Import statement'),
        isPhone ? null : h('button', { class: 'primary', onclick: () => openLog() }, '+ Log spending')),
      h('div', { class: 'hero-fig' },
        h('span', { class: 'hero-total' }, total > 0.005 ? money(total) : '$0'),
        budget > 0 ? h('span', { class: 'muted' }, `of ${money(budget)} budgeted`) : h('span', { class: 'muted' }, 'No budget yet')),
      h('div', { class: 'pace' }, bar(total, budget),
        mark != null ? h('i', { class: 'pace-mark', style: { left: mark.toFixed(1) + '%' }, title: 'Where you\'d expect to be by today' }) : null),
      note),
    h('div', { class: 'hero-side' },
      h('div', { class: 'hs-row' }, h('span', { class: 'muted' }, 'Income / month'),
        inc ? h('strong', {}, money(inc)) : h('button', { class: 'link', onclick: () => setTab('plan') }, 'Add your income')),
      h('div', { class: 'hs-row' }, h('span', { class: 'muted' }, 'Budgeted / month'), h('strong', {}, money(budget))),
      inc ? h('div', { class: 'hs-row hs-total' }, h('span', { class: 'muted' }, 'Left over'), h('strong', { class: left < 0 ? 'neg' : 'pos' }, signed(left))) : null));
}

function whereCard() {
  const key = S.month;
  const { bySec } = monthSpend(key);
  const rows = S.data.sections.map((s) => ({ name: s.name || 'Untitled', spent: bySec.get(s.id) || 0, budget: sectionYearly(s) / 12 }))
    .filter((r) => r.spent > 0.005 || r.budget > 0.005);
  if ((bySec.get('') || 0) > 0.005) rows.push({ name: 'Other', spent: bySec.get(''), budget: 0 });
  const n = S.data.entries.filter((e) => e.date.startsWith(key)).length;
  return h('section', { class: 'card', id: 'card-where' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Where it\'s going'), h('div', { class: 'spacer' }),
      h('button', { class: 'link', onclick: openSpendDetails }, n ? `Entries (${n})` : 'Details')),
    h('div', { class: 'where-body' }, rows.length
      ? rows.map((r) => h('div', { class: 'sp-row' },
        h('div', { class: 'sp-line' }, h('span', {}, r.name),
          h('span', { class: 'sp-fig' }, r.spent > 0.005 ? money(r.spent) : '$0', r.budget ? h('span', { class: 'muted' }, ` / ${money(r.budget)}`) : null)),
        bar(r.spent, r.budget)))
      : h('p', { class: 'muted small' }, 'Add items to your budget and log spending to see it here.')),
    reviewNudge('card-foot'));
}

let dueDays = 14;
const DUE_FIXED_KEY = 'fv:dueFixedOpen';
function upcomingCard() {
  const list = [];
  let anyDates = false;
  for (const s of S.data.sections) for (const it of s.items) {
    if (!it.nextDue || isCancelled(it)) continue;
    anyDates = true;
    const d = nextOccurrence(it.nextDue, it.freq);
    if (!d) continue;
    const days = daysUntil(d);
    if (days <= dueDays) list.push({ it, d, days });
  }
  list.sort((a, b) => a.d - b.d);
  const when = (n) => (n === 0 ? 'today' : n === 1 ? 'tomorrow' : `in ${n} days`);
  const other = dueDays === 14 ? 60 : 14;
  return h('section', { class: 'card', id: 'card-due' },
    h('div', { class: 'card-head' }, h('h2', {}, `Due next ${dueDays} days`), h('div', { class: 'spacer' }),
      (() => { const tot = list.reduce((t, x) => t + (Number(x.it.amount) || 0), 0); return tot > 0.005 ? h('span', { class: 'muted small' }, money(tot)) : null; })()),
    list.length
      ? h('table', { class: 'due-table' }, h('tbody', {}, (() => {
        // Fixed-price items pay themselves: fold them into one row, closed unless opened.
        const row = ({ it, d, days }) => h('tr', { class: 'due-row' + (it.fixed ? ' due-fixed' : ''), onclick: () => (isPhone ? openSheet(itemSheet(it.id)) : editItem(it.id)) },
          h('td', {}, h('div', {}, it.name || 'Untitled'),
            h('div', { class: 'due-sub' + (days <= 3 && !it.fixed ? ' soon' : '') }, dots([`${fmtDay(d)} · ${when(days)}`,
              it.fixed ? 'paid automatically' : null, paidFor(it, isoDate(d)) ? 'logged' : null]))),
          h('td', { class: 'num' }, money(Number(it.amount) || 0)));
        const manual = list.filter((x) => !x.it.fixed), fixed = list.filter((x) => x.it.fixed);
        const open = localStorage.getItem(DUE_FIXED_KEY) === '1';
        const toggle = () => { localStorage.setItem(DUE_FIXED_KEY, open ? '0' : '1'); render(); };
        return [
          manual.map(row),
          !manual.length ? h('tr', {}, h('td', { colspan: '2', class: 'muted small' }, 'Nothing to pay yourself.')) : null,
          fixed.length ? h('tr', { class: 'due-row due-group', tabindex: '0', 'aria-expanded': String(open), onclick: toggle, onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } } },
            h('td', {}, h('div', {}, h('span', { class: 'due-caret' }, open ? '▾ ' : '▸ '), `Fixed price · ${plural(fixed.length, 'item')}`),
              h('div', { class: 'due-sub' }, 'Paid automatically')),
            h('td', { class: 'num muted' }, money(fixed.reduce((t, x) => t + (Number(x.it.amount) || 0), 0)))) : null,
          open ? fixed.map(row) : null];
      })()))
      : h('p', { class: 'muted small pad' }, anyDates ? `Nothing due in the next ${dueDays} days.` : 'Give a bill a "Next due" date and it shows here.'),
    anyDates ? h('div', { class: 'card-foot' }, h('button', { class: 'link small', onclick: () => { dueDays = other; render(); } }, `Show the next ${other} days`)) : null);
}

function sharesOverview() {
  if (!S.data.shares.length) return null;
  const t = sharesTotals();
  return h('section', { class: 'card', id: 'card-shares-sum' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Shares'), h('div', { class: 'spacer' }),
      h('button', { class: 'link', onclick: () => setTab('stocks') }, 'Stocks →')),
    h('div', { class: 'mini-shares' },
      h('div', { class: 'mini-worth' }, t.priced ? money(t.value) : '–'),
      h('div', { class: 'mini-day' }, gainEl(t.day, t.dayPct), h('span', { class: 'muted' }, ' today')),
      h('div', { class: 'hs-row' }, h('span', { class: 'muted' }, 'Gain on shares held'), gainEl(t.gain, t.gainPct)),
      Math.abs(t.banked) >= 0.005 ? h('div', { class: 'hs-row' }, h('span', { class: 'muted' }, 'Sold + dividends'), h('span', { class: gainCls(t.banked) }, signed(t.banked))) : null,
      holdingsMini(),
      h('p', { class: 'muted small' }, quotesLine())));
}

/** Each holding you still have: what it's worth, today's move and the gain since you bought. */
const MINI_MAX = 8;
function holdingsMini() {
  const rows = S.data.shares.map((x) => ({ x, st: statsOf(x) })).filter((r) => r.st.units > 0)
    .sort((a, b) => (b.st.value ?? -1) - (a.st.value ?? -1));
  if (!rows.length) return null;
  const pct = (n, p) => h('span', { class: gainCls(n) }, n == null ? '–' : pctText(p) || '0.00%');
  const tip = (r) => [r.x.name || r.x.code, r.st.day != null ? `today ${signed(r.st.day)}` : null, r.st.gain != null ? `gain ${signed(r.st.gain)}` : null].filter(Boolean).join(' · ');
  return h('div', { class: 'mini-holdings' },
    h('table', { class: 'mini-table' },
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Holding'), h('th', { scope: 'col', class: 'num' }, 'Worth'),
        h('th', { scope: 'col', class: 'num' }, 'Today'), h('th', { scope: 'col', class: 'num' }, 'Overall'))),
      h('tbody', {}, rows.slice(0, MINI_MAX).map((r) => h('tr', { title: tip(r), tabindex: '0', onclick: () => openSheet(holdingSheet(r.x.id)), onkeydown: (e) => { if (e.key === 'Enter') openSheet(holdingSheet(r.x.id)); } },
        h('th', { scope: 'row' }, h('div', { class: 'mh-code' }, r.x.code), r.x.name ? h('div', { class: 'mh-name' }, r.x.name) : null),
        h('td', { class: 'num' }, r.st.value != null ? money(r.st.value) : '–'),
        h('td', { class: 'num' }, pct(r.st.day, r.st.dayPct)),
        h('td', { class: 'num' }, pct(r.st.gain, r.st.gainPct)))))),
    rows.length > MINI_MAX ? h('button', { class: 'link small', onclick: () => setTab('stocks') }, `and ${rows.length - MINI_MAX} more on Stocks`) : null);
}

/** The Overview's cards, the same on a computer and a phone (a phone stacks the grid). */
const overviewCards = () => [monthHero(), recapCard(), h('div', { class: 'ov-grid' }, [riseCard(), upcomingCard(), whereCard(), sharesOverview()].filter(Boolean)), trendCard()].filter(Boolean);

// ---- Last month in review: on the Overview for the first week of a month, until dismissed (per device).
const RECAP_KEY = 'fv:recapDone';
function recapCard() {
  const now = today();
  if (+now.slice(8, 10) > 7) return null;
  const key = shiftMonth(now.slice(0, 7), -1);
  if (localStorage.getItem(RECAP_KEY) === key) return null;
  const { total, bySec } = monthSpend(key);
  if (total < 0.005) return null;
  const budget = spendYearly() / 12;
  const inc = incomeYearly() / 12;
  const over = S.data.sections.map((s) => ({ name: s.name || 'Untitled', d: (bySec.get(s.id) || 0) - sectionYearly(s) / 12 }))
    .filter((r) => r.d > 0.5).sort((a, b) => b.d - a.d).slice(0, 3);
  const n = S.data.entries.filter((e) => e.date.startsWith(key)).length;
  const diff = budget - total;
  const stat = (label, val, cls = '') => h('div', { class: 'recap-stat' }, h('span', { class: 'muted small' }, label), h('strong', { class: cls }, val));
  return h('section', { class: 'card recap', id: 'card-recap' },
    h('div', { class: 'card-head' }, h('h2', {}, `${monthName(key)} in review`), h('div', { class: 'spacer' }),
      h('button', { class: 'link', onclick: () => { S.month = key; render(); scrollTo({ top: 0, behavior: 'smooth' }); } }, `Open ${monthName(key)}`),
      h('button', { class: 'icon', 'aria-label': 'Dismiss', title: 'Dismiss', onclick: () => { localStorage.setItem(RECAP_KEY, key); render(); } }, '✕')),
    h('div', { class: 'recap-stats' },
      stat('Spent', money(total)),
      budget > 0 ? stat(diff >= 0 ? 'Under budget' : 'Over budget', money(Math.abs(diff)), diff >= 0 ? 'pos' : 'neg') : null,
      inc ? stat(inc - total >= 0 ? 'Left from income' : 'More than income', money(Math.abs(inc - total)), inc - total >= 0 ? 'pos' : 'neg') : null,
      stat('Entries logged', String(n))),
    h('p', { class: 'recap-over' }, over.length
      ? ['Ran over: ', ...over.flatMap((r, i) => [i ? ', ' : '', h('strong', {}, r.name), ` ${money(r.d)} over`])]
      : 'Every section stayed within its budget.'));
}

// ---- spending by month (Overview)

/** What was spent in a month: logged spending plus fixed-price items not logged that month. */
function monthSpend(key) {
  const bySec = new Map();
  let total = 0;
  const add = (sid, v) => { bySec.set(sid, (bySec.get(sid) || 0) + v); total += v; };
  const list = S.data.entries.filter((e) => e.date.startsWith(key));
  for (const e of list) add(entryLoc(e).s?.id || '', amt(e));
  const logged = new Set(list.map((e) => e.item).filter(Boolean));
  for (const s of S.data.sections) for (const it of s.items) {
    const v = logged.has(it.id) || excludedBy(it) ? 0 : fixedMonthly(it, key);
    if (v > 0) add(s.id, v);
  }
  return { total, bySec };
}

function trendCard() {
  const now = today().slice(0, 7);
  const firsts = [...S.data.entries.map((e) => e.date.slice(0, 7)),
    ...S.data.sections.flatMap((s) => s.items.filter((it) => it.fixed && it.fixedSince).map((it) => it.fixedSince))].sort();
  if (!firsts.length) return null;
  let start = shiftMonth(now, -11);
  if (firsts[0] > start) start = firsts[0];
  const months = [];
  for (let k = start; k <= now; k = shiftMonth(k, 1)) months.push({ key: k, ...monthSpend(k) });
  const budget = spendYearly() / 12;
  const head = h('div', { class: 'card-head' }, h('h2', {}, 'Last 12 months'),
    h('span', { class: 'muted small' }, budget ? `Budget ${money(budget)} a month (today's budget)` : ''));
  if (months.length < 2) {
    return h('section', { class: 'card', id: 'card-trend' }, head,
      h('p', { class: 'muted small pad' }, 'This fills in as you log spending: after a second month you will see each month against your budget here.'));
  }

  // Sections that went over their budget most often.
  const overs = S.data.sections.map((s) => {
    const b = sectionYearly(s) / 12;
    const n = b > 0 ? months.filter((m) => m.key !== now && (m.bySec.get(s.id) || 0) > b + 0.005).length : 0;
    return { s, n };
  }).filter((x) => x.n > 0).sort((a, b) => b.n - a.n).slice(0, 3);
  const done = months.filter((m) => m.key !== now).length;

  const W = isPhone ? 360 : 760, H = 220, L = 46, R = 8, T = 14, B = 26;
  const { max, step } = niceMax(Math.max(budget, ...months.map((m) => m.total)) * 1.05);
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const band = (W - L - R) / months.length;
  const bw = Math.min(24, band * 0.62);
  const label = (k) => new Date(+k.slice(0, 4), +k.slice(5, 7) - 1, 1).toLocaleDateString('en-AU', { month: 'short' });
  const grid = [];
  for (let v = 0; v <= max + 1e-9; v += step) {
    grid.push(svg('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: v ? 'c-grid' : 'c-base' }),
      svg('text', { x: L - 6, y: y(v) + 4, class: 'c-axis', 'text-anchor': 'end' }, moneyShort(v)));
  }
  const wrapRef = {};
  const bars = months.map((m, i) => {
    const x = L + band * i + (band - bw) / 2;
    const top = y(m.total), base = y(0);
    const hgt = Math.max(0, base - top);
    const r = Math.min(4, hgt);
    const d = hgt ? `M${x},${base} V${top + r} Q${x},${top} ${x + r},${top} H${x + bw - r} Q${x + bw},${top} ${x + bw},${top + r} V${base} Z` : '';
    const partial = m.key === now;
    const tip = [monthLabel(m.key) + (partial ? ' (so far)' : ''), `Spent ${money(m.total)}`,
      budget ? (m.total > budget ? `${money(m.total - budget)} over budget` : `${money(budget - m.total)} under budget`) : ''].filter(Boolean);
    const enter = (e) => { const wrap = wrapRef.el; const rr = wrap.getBoundingClientRect(); const bb = e.currentTarget.getBoundingClientRect(); showTip(wrap, bb.left - rr.left + bb.width / 2, (top / H) * rr.height, tip); };
    const g = svg('g', { class: 'c-col' + (partial ? ' partial' : ''), tabindex: '0', role: 'img', 'aria-label': tip.join(', ') },
      d ? svg('path', { d, class: 'c-bar' }) : null,
      svg('rect', { x: L + band * i, y: T, width: band, height: H - T - B, class: 'c-hit' }),
      svg('text', { x: x + bw / 2, y: H - 8, class: 'c-axis', 'text-anchor': 'middle' }, label(m.key)));
    g.addEventListener('mouseenter', enter); g.addEventListener('focus', enter);
    g.addEventListener('mouseleave', () => hideTip(wrapRef.el)); g.addEventListener('blur', () => hideTip(wrapRef.el));
    return g;
  });
  const ref = budget ? [svg('line', { x1: L, x2: W - R, y1: y(budget), y2: y(budget), class: 'c-ref' }),
    svg('text', { x: W - R, y: y(budget) - 5, class: 'c-ref-label', 'text-anchor': 'end' }, `Budget ${moneyShort(budget)}`)] : [];
  const plot = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'c-svg', role: 'group', 'aria-label': 'Spending by month' }, grid, bars, ref);
  const wrap = h('div', { class: 'chart-wrap' }, plot);
  wrapRef.el = wrap;
  const table = h('div', { class: 'table-wrap' }, h('table', { class: 'chart-table' },
    h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Month'), h('th', { scope: 'col', class: 'num' }, 'Spent'), h('th', { scope: 'col', class: 'num' }, 'vs budget'))),
    h('tbody', {}, months.map((m) => h('tr', {}, h('td', {}, monthLabel(m.key) + (m.key === now ? ' (so far)' : '')), h('td', { class: 'num' }, money(m.total)),
      h('td', { class: 'num ' + (budget && m.total > budget ? 'neg' : '') }, budget ? (m.total > budget ? '+' : '−') + money(Math.abs(m.total - budget)).replace('-', '') : '–'))))));
  return h('section', { class: 'card', id: 'card-trend' }, head,
    h('div', { class: 'pad' }, chartFrame('trend', wrap, table),
      overs.length ? h('p', { class: 'small trend-note' }, h('strong', {}, 'Over budget most often: '),
        dots(overs.map((o) => `${o.s.name} (${o.n} of ${done} month${done === 1 ? '' : 's'})`))) : done ? h('p', { class: 'small muted trend-note' }, 'None of your budget sections went over in these months.') : null));
}

// ---- shares: history (weekly closes + dividends), value chart, dividend suggestions

const SH = { hist: {}, busy: false, at: 0, range: '1y' }; // code -> { closes, divs } | { error }
async function loadShareHistory(force = false) {
  const codes = [...new Set(S.data.shares.map((x) => x.code).filter(Boolean))];
  if (!codes.length || SH.busy || (!force && Date.now() - SH.at < 6 * 60 * 60 * 1000 && codes.every((c) => SH.hist[c]))) return;
  SH.busy = true;
  try {
    await Promise.all(codes.map(async (c) => {
      try { SH.hist[c] = await api('GET', '/price-history?code=' + encodeURIComponent(c)); } catch (e) { SH.hist[c] = { error: errorText(e) }; }
    }));
    SH.at = Date.now();
  } finally { SH.busy = false; }
  if (S.data) render();
}

const dayMs = 86400000;
const isoOf = (ms) => isoDate(new Date(ms));
/** Units of a holding held at the end of a date (ISO). */
const unitsOn = (x, iso) => tradesInOrder(x).filter((t) => t.date <= iso).reduce((u, t) => Math.max(0, u + (t.kind === 'buy' ? 1 : -1) * Math.max(0, t.units)), 0);

/** Dividends Yahoo reports that you were holding for, and haven't recorded or dismissed. */
function dividendSuggestions() {
  const out = [];
  for (const x of S.data.shares) {
    const divs = SH.hist[x.code]?.divs;
    if (!divs?.length) continue;
    const firstBuy = tradesInOrder(x).find((t) => t.kind === 'buy')?.date;
    if (!firstBuy) continue;
    const used = new Set();
    for (const [ms, per] of divs) {
      const ex = isoOf(ms);
      if (ex <= firstBuy || (x.skipDivs || []).includes(ex)) continue;
      // Shares bought on or after the ex-date don't get that dividend.
      const units = unitsOn(x, isoOf(ms - dayMs));
      if (!(units > 0)) continue;
      // Already recorded: a dividend dated from a week before the ex-date to 75 days after.
      const lo = isoOf(ms - 7 * dayMs), hi = isoOf(ms + 75 * dayMs);
      const match = x.divs.find((v) => !used.has(v.id) && v.date >= lo && v.date <= hi);
      if (match) { used.add(match.id); continue; }
      out.push({ x, ex, per, units, amount: Math.round(per * units * 100) / 100 });
    }
  }
  return out.sort((a, b) => b.ex.localeCompare(a.ex));
}

const perShare = (p) => '$' + p.toLocaleString('en-AU', { minimumFractionDigits: 2, maximumFractionDigits: 4 });
const addSuggestedDiv = (d) => d.x.divs.push({ id: uid(), date: d.ex, amount: d.amount, note: `${fmtUnits(d.units)} × ${perShare(d.per)} (ex-dividend date)`, ...(d.x.franked != null ? { franked: d.x.franked } : {}) });

function dividendCard() {
  const list = dividendSuggestions();
  if (!list.length) return null;
  return h('section', { class: 'card', id: 'card-divs' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Dividends to add'),
      h('span', { class: 'muted small' }, 'Paid while you held the shares, from the ASX via Yahoo. Check the amount against your statement.'),
      h('div', { class: 'spacer' }),
      list.length > 1 ? h('button', { onclick: () => {
        if (!confirm(`Add all ${list.length} dividends (${money(list.reduce((t, d) => t + d.amount, 0))})?`)) return;
        for (const d of list) addSuggestedDiv(d);
        changed(); render();
      } }, `Add all ${list.length}`) : null),
    h('div', { class: 'div-list' }, list.slice(0, 12).map((d) => h('div', { class: 'div-row' },
      h('div', { class: 'div-text' },
        h('strong', {}, d.x.code), ' ',
        h('span', {}, `${money(d.amount)}`),
        h('span', { class: 'muted small' }, ` · ${fmtUnits(d.units)} shares × ${perShare(d.per)} · ex-dividend ${fmtYmd(d.ex)}`)),
      h('div', { class: 'btn-row' },
        h('button', { class: 'primary', onclick: () => { addSuggestedDiv(d); changed(); render(); } }, 'Add'),
        h('button', { onclick: () => { d.x.skipDivs = [...(d.x.skipDivs || []), d.ex]; changed(); render(); } }, 'Not this one'))))),
    list.length > 12 ? h('p', { class: 'muted small pad' }, `and ${list.length - 12} older ones.`) : null);
}

/** Weekly value of everything you held, and what those shares cost you. */
function valueSeries() {
  const holdings = S.data.shares.filter((x) => x.trades.length && SH.hist[x.code]?.closes?.length);
  if (!holdings.length) return null;
  const first = holdings.map((x) => tradesInOrder(x)[0].date).sort()[0];
  const from = { '1y': shiftMonth(today().slice(0, 7), -12) + '-01', '3y': shiftMonth(today().slice(0, 7), -36) + '-01', all: first }[SH.range] || first;
  const start = Date.parse((from > first ? from : first) + 'T00:00:00');
  const weeks = [];
  for (let t = start; t <= Date.now(); t += 7 * dayMs) weeks.push(t);
  weeks.push(Date.now());
  const closeAt = (x, t) => { const c = SH.hist[x.code].closes; let v = null; for (const [ct, p] of c) { if (ct > t) break; v = p; } return v ?? c[0]?.[1] ?? null; };
  const pts = weeks.map((t) => {
    const iso = isoOf(t);
    let value = 0, cost = 0;
    for (const x of holdings) {
      const part = { ...x, trades: x.trades.filter((tr) => tr.date <= iso), divs: [] };
      if (!part.trades.length) continue;
      const st = holdingStats(part, null);
      if (!st.units) continue;
      const last = t === weeks.at(-1) ? (quoteOf(x)?.price ?? closeAt(x, t)) : closeAt(x, t);
      value += st.units * (last || 0);
      cost += st.cost;
    }
    return { t, value, cost };
  });
  return pts;
}

function valueCard() {
  if (!S.data.shares.length) return null;
  loadShareHistory();
  const pts = valueSeries();
  const head = h('div', { class: 'card-head' }, h('h2', {}, 'Value over time'),
    h('div', { class: 'spacer' }),
    h('div', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, [['1y', '1 year'], ['3y', '3 years'], ['all', 'All']].map(([k, l]) =>
      h('button', { class: SH.range === k ? 'on' : '', 'aria-pressed': String(SH.range === k), onclick: () => { SH.range = k; render(); } }, l))));
  if (!pts) {
    return h('section', { class: 'card', id: 'card-value' }, head,
      h('p', { class: 'muted small pad' }, SH.busy || !Object.keys(SH.hist).length ? 'Loading price history…' : 'No price history for your shares yet.'));
  }
  const W = isPhone ? 360 : 760, H = 230, L = 52, R = 70, T = 14, B = 26;
  const { max, step } = niceMax(Math.max(...pts.map((p) => Math.max(p.value, p.cost))) * 1.05);
  const t0 = pts[0].t, t1 = pts.at(-1).t;
  const X = (t) => L + (W - L - R) * ((t - t0) / Math.max(1, t1 - t0));
  const Y = (v) => T + (H - T - B) * (1 - v / max);
  const path = (key, stepped) => pts.map((p, i) => {
    const cmd = i ? 'L' : 'M';
    if (stepped && i) return `H${X(p.t).toFixed(1)}V${Y(p[key]).toFixed(1)}`;
    return `${cmd}${X(p.t).toFixed(1)},${Y(p[key]).toFixed(1)}`;
  }).join('');
  const grid = [];
  for (let v = 0; v <= max + 1e-9; v += step) {
    grid.push(svg('line', { x1: L, x2: W - R, y1: Y(v), y2: Y(v), class: v ? 'c-grid' : 'c-base' }),
      svg('text', { x: L - 6, y: Y(v) + 4, class: 'c-axis', 'text-anchor': 'end' }, moneyShort(v)));
  }
  const span = t1 - t0;
  const ticks = [];
  const d0 = new Date(t0);
  for (let m = 0; m < 200; m += span > 2.5 * 365 * dayMs ? 12 : span > 400 * dayMs ? 3 : 1) {
    const d = new Date(d0.getFullYear(), d0.getMonth() + m + 1, 1);
    if (d.getTime() > t1) break;
    ticks.push(svg('text', { x: X(d.getTime()), y: H - 8, class: 'c-axis', 'text-anchor': 'middle' },
      d.toLocaleDateString('en-AU', span > 2.5 * 365 * dayMs ? { year: 'numeric' } : { month: 'short', year: '2-digit' })));
  }
  const last = pts.at(-1);
  const endLabels = [
    svg('text', { x: W - R + 6, y: Y(last.value) + 4, class: 'c-end' }, 'Worth'),
    svg('text', { x: W - R + 6, y: Y(last.cost) + 4 + (Math.abs(Y(last.cost) - Y(last.value)) < 14 ? (last.cost < last.value ? 10 : -10) : 0), class: 'c-end muted-fill' }, 'You paid'),
  ];
  const cross = svg('line', { x1: 0, x2: 0, y1: T, y2: H - B, class: 'c-cross', visibility: 'hidden' });
  const dot = svg('circle', { r: 4, class: 'c-dot', visibility: 'hidden' });
  const hit = svg('rect', { x: L, y: T, width: W - L - R, height: H - T - B, class: 'c-hit' });
  const plot = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'c-svg', role: 'img', 'aria-label': `Value of your shares over time: now ${money(last.value)}, you paid ${money(last.cost)}` },
    grid, ticks, svg('path', { d: path('cost', true), class: 'c-ref-line' }), svg('path', { d: path('value'), class: 'c-line' }), endLabels, cross, dot, hit);
  const wrap = h('div', { class: 'chart-wrap' }, plot);
  const move = (e) => {
    const rr = plot.getBoundingClientRect();
    const sx = ((e.clientX - rr.left) / rr.width) * W;
    const t = t0 + ((sx - L) / (W - L - R)) * (t1 - t0);
    let p = pts[0];
    for (const q of pts) if (Math.abs(q.t - t) < Math.abs(p.t - t)) p = q;
    for (const el of [cross]) { el.setAttribute('x1', X(p.t)); el.setAttribute('x2', X(p.t)); el.setAttribute('visibility', 'visible'); }
    dot.setAttribute('cx', X(p.t)); dot.setAttribute('cy', Y(p.value)); dot.setAttribute('visibility', 'visible');
    const g = p.value - p.cost;
    showTip(wrap, (X(p.t) / W) * rr.width, (Y(p.value) / H) * rr.height, [
      new Date(p.t).toLocaleDateString('en-AU', { day: 'numeric', month: 'short', year: 'numeric' }),
      `Worth ${money(p.value)}`, `You paid ${money(p.cost)}`, `${g >= 0 ? 'Up' : 'Down'} ${money(Math.abs(g))}`]);
  };
  hit.addEventListener('mousemove', move);
  hit.addEventListener('mouseleave', () => { cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); hideTip(wrap); });
  // Table view: month ends.
  const monthly = pts.filter((p, i) => i === pts.length - 1 || new Date(pts[i + 1].t).getMonth() !== new Date(p.t).getMonth());
  const table = h('div', { class: 'table-wrap' }, h('table', { class: 'chart-table' },
    h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Date'), h('th', { scope: 'col', class: 'num' }, 'Worth'), h('th', { scope: 'col', class: 'num' }, 'You paid'), h('th', { scope: 'col', class: 'num' }, 'Up / down'))),
    h('tbody', {}, [...monthly].reverse().map((p) => h('tr', {}, h('td', {}, new Date(p.t).toLocaleDateString('en-AU', { day: 'numeric', month: 'short', year: 'numeric' })),
      h('td', { class: 'num' }, money(p.value)), h('td', { class: 'num' }, money(p.cost)), h('td', { class: 'num' }, gainEl(p.value - p.cost, null)))))));
  return h('section', { class: 'card', id: 'card-value' }, head,
    h('div', { class: 'pad' }, chartFrame('value', wrap, table),
      h('p', { class: 'small muted trend-note' }, 'Weekly closing prices. "You paid" is what the shares you held at the time cost you (average cost, with brokerage).')));
}

/** Shares totals on the Overview, when there are any holdings. */
const sharesHeadButtons = () => [
  h('button', { class: 'icon-btn', title: 'Update prices', 'aria-label': 'Update prices', disabled: QS.busy, onclick: () => refreshQuotes(true) }, '↻'),
  h('button', { class: 'primary', onclick: () => openTrade() }, '+ Add trade')];

const sharesEmpty = () => h('p', { class: 'muted small pad' },
  'Track your ASX shares: add each purchase (and any sales or dividends), and FinanceVault works out what they\'re worth now and how much you\'re up or down. Prices update by themselves.');

/** Holdings to list: ones you still have first, then sold-out ones. */
const holdingsInOrder = () => {
  const list = S.data.shares.map((x) => ({ x, st: statsOf(x) }));
  return [...list.filter((r) => r.st.units > 0), ...list.filter((r) => !r.st.units)];
};

function sharesCard() {
  const rows = holdingsInOrder();
  const t = sharesTotals();
  return h('section', { class: 'card', id: 'card-shares' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Shares'), h('span', { class: 'muted small' }, quotesLine()), h('div', { class: 'spacer' }), ...sharesHeadButtons()),
    rows.length ? [
      h('div', { class: 'pad' }, sharesKpis()),
      h('div', { class: 'table-wrap' }, h('table', { class: 'shares-table' },
        h('thead', {}, h('tr', {}, ['Code', 'Units', 'Avg cost', 'Price', 'Today', 'Worth', 'Gain', 'Sold + dividends'].map((c, i) => h('th', { class: i ? 'num' : '' }, c)))),
        h('tbody', {}, rows.map(({ x, st }) => h('tr', { class: 'sh-row' + (st.units ? '' : ' sold-out'), tabindex: '0', onclick: () => openSheet(holdingSheet(x.id)), onkeydown: (e) => { if (e.key === 'Enter') openSheet(holdingSheet(x.id)); } },
          h('td', {}, h('strong', {}, x.code || '?'), h('span', { class: 'muted small sh-name' }, (x.name || quotes[x.code]?.error || ''))),
          h('td', { class: 'num' }, st.units ? fmtUnits(st.units) : 'sold'),
          h('td', { class: 'num' }, st.units ? sharePrice(st.avg) : '–'),
          h('td', { class: 'num' }, sharePrice(st.price)),
          h('td', { class: 'num' }, st.units ? gainEl(st.day, st.dayPct) : '–'),
          h('td', { class: 'num' }, st.units ? money(st.value ?? 0) : '–'),
          h('td', { class: 'num' }, st.units ? gainEl(st.gain, st.gainPct) : '–'),
          h('td', { class: 'num' }, h('span', { class: gainCls(st.banked) }, st.banked ? signed(st.banked) : '–'))))),
        h('tfoot', {}, h('tr', { class: 'total' },
          h('td', {}, 'Total'), h('td'), h('td', { class: 'num' }, money(t.cost)), h('td'),
          h('td', { class: 'num' }, gainEl(t.day, t.dayPct)), h('td', { class: 'num' }, money(t.value)),
          h('td', { class: 'num' }, gainEl(t.gain, t.gainPct)), h('td', { class: 'num' }, h('span', { class: gainCls(t.banked) }, signed(t.banked)))))))]
      : sharesEmpty());
}

function sharesPhone() {
  const rows = holdingsInOrder();
  return [
    h('section', { class: 'card', id: 'card-shares' },
      h('div', { class: 'card-head' }, h('h2', {}, 'Shares'), h('div', { class: 'spacer' }), ...sharesHeadButtons()),
      rows.length ? [
        h('div', { class: 'pad' }, sharesKpis()),
        h('div', { class: 'plist' }, rows.map(({ x, st }) => h('button', { class: 'pitem' + (st.units ? '' : ' sold-out'), onclick: () => openSheet(holdingSheet(x.id)) },
          h('span', { class: 'pi-main' },
            h('span', { class: 'pi-name' }, x.code || '?', h('span', { class: 'muted small' }, st.price != null ? `  ${sharePrice(st.price)}` : '')),
            h('span', { class: 'pi-sub' }, st.units ? `${fmtUnits(st.units)} units · paid ${sharePrice(st.avg)}` : 'Sold', x.name ? ` · ${x.name}` : '')),
          h('span', { class: 'pi-fig' },
            h('span', { class: 'pi-amt' }, st.units ? money(st.value ?? st.cost) : (st.banked ? signed(st.banked) : '–')),
            h('span', { class: 'pi-sub' }, st.units ? gainEl(st.gain, st.gainPct) : 'sold + dividends', st.units && st.dayPct != null ? h('span', { class: 'muted' }, ` · today ${pctText(st.dayPct)}`) : null)))))]
        : sharesEmpty(),
      h('p', { class: 'muted small pad' }, quotesLine())),
  ];
}

// The add-a-trade form keeps what's typed here, so a refresh mid-typing doesn't lose it.
const tradeDraft = (code = '') => ({ code, kind: 'buy', date: today(), units: '', price: '', fee: '', error: '' });
let draft = tradeDraft();
let divDraft = { date: today(), amount: '', franked: '', note: '', error: '' };
const draftIn = (k, obj, key, attrs = {}) => h('input', {
  type: 'text', ...attrs, dataset: { k }, value: obj[key] ?? '', oninput: (e) => { obj[key] = e.target.value; },
});

function openTrade(code = '') {
  draft = tradeDraft(code);
  const q = quotes[code];
  if (q?.price) draft.price = String(q.price);
  openSheet(tradeSheet());
}

function tradeFields(fixedCode) {
  const q = quotes[cleanCode(draft.code)];
  return [
    fixedCode ? null : field('ASX code', draftIn('tr-code', draft, 'code', { placeholder: 'e.g. VAS', autocomplete: 'off', autocapitalize: 'characters', list: 'share-codes' }),
      q?.name ? q.name : 'The code on the ASX, without ".AX".'),
    fixedCode ? null : h('datalist', { id: 'share-codes' }, S.data.shares.map((x) => h('option', { value: x.code }, x.name))),
    h('div', { class: 'f-row' },
      field('Bought or sold', h('select', { dataset: { k: 'tr-kind' }, value: draft.kind, onchange: (e) => { draft.kind = e.target.value; } },
        h('option', { value: 'buy' }, 'Bought'), h('option', { value: 'sell' }, 'Sold'))),
      field('Date', h('input', { type: 'date', dataset: { k: 'tr-date' }, value: draft.date, max: today(), oninput: (e) => { draft.date = e.target.value; } }))),
    h('div', { class: 'f-row' },
      field('Units', draftIn('tr-units', draft, 'units', { inputmode: 'decimal', placeholder: '0' })),
      field('Price per unit', draftIn('tr-price', draft, 'price', { inputmode: 'decimal', placeholder: '0.00' }))),
    field('Brokerage fee', draftIn('tr-fee', draft, 'fee', { inputmode: 'decimal', placeholder: '0.00' }), 'What the broker charged for this trade, if anything.'),
    draft.error ? h('p', { class: 'neg small' }, draft.error) : null,
  ];
}

const num = (v) => { const n = parseFloat(String(v).replace(/[^0-9.]/g, '')); return Number.isFinite(n) ? n : 0; };

/** Adds the drafted trade to the holding with its code (made if new). Returns the holding, or null with draft.error set. */
function saveDraft() {
  const code = cleanCode(draft.code);
  const units = num(draft.units), price = num(draft.price), fee = num(draft.fee);
  draft.error = !code ? 'Enter the ASX code.' : !(units > 0) ? 'Enter how many units.' : !(price > 0) ? 'Enter the price per unit.'
    : !/^\d{4}-\d{2}-\d{2}$/.test(draft.date) ? 'Enter the date.' : '';
  let x = S.data.shares.find((s) => s.code === code);
  if (!draft.error && draft.kind === 'sell') {
    const held = x ? holdingStats({ ...x, trades: x.trades.filter((t) => t.date <= draft.date) }, null).units : 0;
    if (units > held + 1e-9) draft.error = held ? `You only held ${fmtUnits(held)} ${code} units on that date.` : `You didn't hold any ${code} on that date.`;
  }
  if (draft.error) { renderSheet(); return null; }
  if (!x) { x = newHolding(code); S.data.shares.push(x); }
  x.trades.push({ id: uid(), date: draft.date, kind: draft.kind, units, price, fee });
  changed();
  draft = tradeDraft(code);
  refreshQuotes(true);
  render();
  return x;
}

function tradeSheet() {
  return {
    title: () => 'Add a trade',
    build: () => h('div', { class: 'sheet-form' }, ...tradeFields(false),
      h('button', { type: 'button', class: 'primary sheet-done', onclick: () => { const x = saveDraft(); if (x) openSheet(holdingSheet(x.id)); } }, 'Save trade')),
  };
}

function holdingSheet(id) {
  let adding = '';
  return {
    title: () => { const x = holdingById(id); return x ? `${x.code}${x.name ? ' · ' + x.name : ''}` : 'Shares'; },
    build: () => {
      const x = holdingById(id);
      if (!x) return null;
      const st = statsOf(x);
      const q = quotes[x.code];
      const line = (label, value) => h('div', { class: 'sh-stat' }, h('span', { class: 'muted' }, label), h('span', {}, value));
      const trades = tradesInOrder(x).reverse();
      const divs = [...x.divs].sort((a, b) => b.date.localeCompare(a.date));
      const del = (list, item, what) => () => { if (confirm(`Remove this ${what}?`)) { list.splice(list.indexOf(item), 1); changed(); render(); } };
      return h('div', { class: 'sheet-form' },
        h('div', { class: 'sh-stats' },
          line('Price now', h('span', {}, sharePrice(st.price), st.dayPct != null ? h('span', { class: gainCls(st.dayPct) }, '  ' + pctText(st.dayPct) + ' today') : null)),
          q?.error && st.price == null ? line('', h('span', { class: 'neg' }, q.error)) : null,
          line('You hold', st.units ? `${fmtUnits(st.units)} units at ${sharePrice(st.avg)} average` : 'None'),
          st.units ? line('You paid', money(st.cost)) : null,
          st.units ? line('Worth now', money(st.value ?? 0)) : null,
          st.units ? line('Gain', gainEl(st.gain, st.gainPct)) : null,
          st.units ? line('Today', gainEl(st.day, null)) : null,
          st.realised ? line('From sales', h('span', { class: gainCls(st.realised) }, signed(st.realised))) : null,
          st.divs ? line('Dividends', money(st.divs)) : null,
          line('All up', gainEl(st.total, st.invested > 0 ? (st.total / st.invested) * 100 : null)),
          st.oversold ? h('p', { class: 'neg small' }, 'More units are sold than were bought. Check the trades below.') : null),
        h('div', { class: 'history' },
          h('div', { class: 'label' }, 'Trades'),
          trades.length ? h('ul', { class: 'sh-list' }, trades.map((t) => h('li', {},
            h('span', {}, `${fmtYmd(t.date)} · ${t.kind === 'buy' ? 'Bought' : 'Sold'} ${fmtUnits(t.units)} at ${sharePrice(t.price)}`, t.fee ? h('span', { class: 'muted' }, ` + ${money(t.fee)} fee`) : null),
            h('button', { class: 'icon', 'aria-label': 'Remove trade', onclick: del(x.trades, t, 'trade') }, '✕')))) : h('p', { class: 'muted small' }, 'No trades yet.'),
          adding === 'trade'
            ? h('div', { class: 'sh-add' }, ...tradeFields(true), h('div', { class: 'sheet-actions' },
              h('button', { type: 'button', class: 'primary', onclick: () => { draft.code = x.code; if (saveDraft()) { adding = ''; renderSheet(); } } }, 'Save trade'),
              h('button', { type: 'button', onclick: () => { adding = ''; renderSheet(); } }, 'Cancel')))
            : h('button', { type: 'button', class: 'link', onclick: () => { draft = tradeDraft(x.code); if (q?.price) draft.price = String(q.price); adding = 'trade'; renderSheet(); } }, '+ Add a trade')),
        h('div', { class: 'history' },
          h('div', { class: 'label' }, 'Dividends'),
          divs.length ? h('ul', { class: 'sh-list' }, divs.map((v) => h('li', {},
            h('span', {}, `${fmtYmd(v.date)} · ${money(v.amount)}`, v.franked != null ? h('span', { class: 'muted' }, ` · ${v.franked}% franked`) : null, v.note ? h('span', { class: 'muted' }, ` · ${v.note}`) : null),
            h('button', { class: 'icon', 'aria-label': 'Remove dividend', onclick: del(x.divs, v, 'dividend') }, '✕')))) : null,
          adding === 'div'
            ? h('div', { class: 'sh-add' },
              h('div', { class: 'f-row' },
                field('Paid on', h('input', { type: 'date', dataset: { k: 'dv-date' }, value: divDraft.date, max: today(), oninput: (e) => { divDraft.date = e.target.value; } })),
                field('Amount', draftIn('dv-amt', divDraft, 'amount', { inputmode: 'decimal', placeholder: '0.00' }))),
              h('div', { class: 'f-row' },
                field('Franked %', draftIn('dv-frank', divDraft, 'franked', { inputmode: 'numeric', placeholder: x.franked != null ? String(x.franked) : 'e.g. 100' }), 'On your dividend statement'),
                field('Note', draftIn('dv-note', divDraft, 'note', { placeholder: 'e.g. reinvested', autocomplete: 'off' }))),
              divDraft.error ? h('p', { class: 'neg small' }, divDraft.error) : null,
              h('div', { class: 'sheet-actions' },
                h('button', {
                  type: 'button', class: 'primary', onclick: () => {
                    const amount = num(divDraft.amount);
                    divDraft.error = amount > 0 ? '' : 'Enter the amount paid.';
                    if (divDraft.error) { renderSheet(); return; }
                    const fr = String(divDraft.franked ?? '').trim() === '' ? x.franked : Math.min(100, num(divDraft.franked));
                    x.divs.push({ id: uid(), date: divDraft.date || today(), amount: Math.round(amount * 100) / 100, note: divDraft.note.trim(), ...(fr != null ? { franked: fr } : {}) });
                    if (fr != null) x.franked = fr;
                    divDraft = { date: today(), amount: '', franked: '', note: '', error: '' };
                    adding = ''; changed(); render();
                  },
                }, 'Save dividend'),
                h('button', { type: 'button', onclick: () => { adding = ''; renderSheet(); } }, 'Cancel')))
            : h('button', { type: 'button', class: 'link', onclick: () => { adding = 'div'; renderSheet(); } }, '+ Add a dividend')),
        field('Name', sheetIn(`sh-n-${id}`, x.name, (v) => (x.name = v), { autocomplete: 'off' })),
        field('Notes', h('textarea', { rows: '2', dataset: { k: `sh-notes-${id}` }, value: x.notes || '', placeholder: 'Broker, account, reinvestment plan…', onchange: commit((v) => (x.notes = v)) })),
        h('div', { class: 'sheet-actions' },
          h('button', {
            type: 'button', class: 'danger', onclick: () => {
              if (!confirm(`Remove ${x.code} and all its trades and dividends?`)) return;
              S.data.shares.splice(S.data.shares.indexOf(x), 1); changed(); render();
            },
          }, `Remove ${x.code}`)),
        h('button', { type: 'button', class: 'primary sheet-done', onclick: () => $('sheet').close() }, 'Done'));
    },
  };
}

// ------------------------------------------------------- spending log

const amt = (e) => Number(e.amount) || 0;
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const statsFor = (it) => actualStats(S.data.entries, it);
function trendText(st) {
  return `Actual average ${money(st.avg)} per ${PERIOD_WORD[st.per]} over ${plural(st.n, PERIOD_WORD[st.per])} `
    + (st.budget > 0 ? `vs budget ${money(st.budget)}` : '(no budget set)') + ' · last 12 months';
}
/** ▲ red = running over budget, ▼ green = under, ● = within 3%. */
function trendBadge(st) {
  if (!st || st.pct == null) return null;
  const flat = Math.abs(st.pct) < 3;
  const dir = flat ? 'flat' : st.pct > 0 ? 'up' : 'down';
  return h('span', { class: 'trend ' + dir, title: trendText(st) },
    flat ? '● on budget' : `${st.pct > 0 ? '▲' : '▼'} ${Math.abs(st.pct).toFixed(0)}%`);
}
function itemLoc(id) {
  if (!id) return null;
  for (const s of S.data.sections) { const it = s.items.find((x) => x.id === id); if (it) return { s, it }; }
  return null;
}
function entryLoc(e) {
  const loc = itemLoc(e.item);
  return { s: loc?.s || S.data.sections.find((x) => x.id === e.section) || null, it: loc?.it || null };
}
const userName = (id) => S.users.find((u) => u.id === id)?.name || '';
const monthLabel = (key) => new Date(+key.slice(0, 4), +key.slice(5, 7) - 1, 1).toLocaleDateString('en-AU', { month: 'long', year: 'numeric' });
const shiftMonth = (key, d) => isoDate(new Date(+key.slice(0, 4), +key.slice(5, 7) - 1 + d, 1)).slice(0, 7);
const fmtShort = (iso) => fmtDay(new Date(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)));
const itemLabel = (s, it) => [s.groups.find((g) => g.id === it.group)?.name, it.name || 'Untitled'].filter(Boolean).join(' › ');
const bar = (spent, budget) => {
  const over = budget > 0 ? spent > budget + 0.005 : spent > 0;
  const pct = budget > 0 ? Math.min(100, (spent / budget) * 100) : (spent > 0 ? 100 : 0);
  return h('div', { class: 'bar' + (over ? ' over' : '') }, h('i', { style: { '--w': pct.toFixed(1) + '%' } }));
};

function entryRow(e, { showItem = true } = {}) {
  const { s, it } = entryLoc(e);
  const what = it ? itemLabel(s, it) : s ? `Other (${s.name})` : 'Other';
  const who = userName(e.by);
  return h('button', { class: 'entry', onclick: () => openLog({ id: e.id }), title: 'Edit' },
    h('span', { class: 'e-date' }, fmtShort(e.date)),
    h('span', { class: 'e-what' }, showItem ? what : null, e.split ? h('span', { class: 'split-tag', title: 'Part of a split payment' }, 'split') : null, e.note ? h('span', { class: 'muted' }, (showItem ? ' · ' : '') + e.note) : null,
      who && S.users.length > 1 ? h('span', { class: 'muted' }, ` · ${who}`) : null),
    h('span', { class: 'e-amt' }, money(amt(e))));
}

function spendDetails() {
  const key = S.month;
  const list = S.data.entries.filter((e) => e.date.startsWith(key))
    .sort((a, b) => b.date.localeCompare(a.date));
  const bySec = new Map();
  const add = (s, it, v) => {
    const k = s?.id || '';
    if (!bySec.has(k)) bySec.set(k, { spent: 0, items: new Map() });
    const b = bySec.get(k);
    b.spent += v;
    const ik = it?.id || '';
    b.items.set(ik, (b.items.get(ik) || 0) + v);
  };
  for (const e of list) { const { s, it } = entryLoc(e); add(s, it, amt(e)); }
  // Fixed-price items count automatically, unless something was logged for them this month.
  const logged = new Set(list.map((e) => e.item).filter(Boolean));
  const autos = [];
  for (const s of S.data.sections) for (const it of s.items) {
    const v = logged.has(it.id) || excludedBy(it) ? 0 : fixedMonthly(it, key);
    if (v > 0) { autos.push({ s, it, v }); add(s, it, v); }
  }
  const autoIds = new Set(autos.map((a) => a.it.id));
  const rows = [];
  let totBudget = 0;
  for (const s of S.data.sections) {
    const budget = sectionYearly(s) / 12;
    totBudget += budget;
    const b = bySec.get(s.id);
    if (!b) continue; // only sections with something spent this month
    const spent = b?.spent || 0;
    rows.push(h('div', { class: 'sp-row' },
      h('div', { class: 'sp-line' }, h('strong', {}, s.name),
        h('span', { class: 'sp-fig' }, money(spent), h('span', { class: 'muted' }, budget ? ` of ${money(budget)}` : ' · no budget'))),
      bar(spent, budget)));
    if (b) for (const [ik, v] of b.items) {
      const it = ik ? s.items.find((x) => x.id === ik) : null;
      const ib = it ? countedYearly(it) / 12 : 0;
      const infrequent = it && ['quarterly', 'halfyearly', 'yearly'].includes(it.freq);
      const auto = it && autoIds.has(it.id);
      rows.push(h('div', { class: 'sp-row sub' },
        h('div', { class: 'sp-line' }, h('span', {}, it ? itemLabel(s, it) : 'Other'),
          h('span', { class: 'sp-fig' }, money(v), it ? h('span', { class: 'muted' },
            !ib ? ' · no budget' : auto ? '' : infrequent ? ` · bill ${money(it.amount)} ${FREQ[it.freq].label.toLowerCase()}` : ` of ${money(ib)}`) : null,
            it && !it.fixed ? trendBadge(statsFor(it)) : null,
            auto ? h('span', { class: 'auto-tag', title: 'Fixed price, added automatically' }, 'fixed') : null))));
    }
  }
  const orphan = bySec.get('');
  if (orphan) rows.push(h('div', { class: 'sp-row' }, h('div', { class: 'sp-line' }, h('strong', {}, 'Other'), h('span', { class: 'sp-fig' }, money(orphan.spent)))));
  const total = list.reduce((t, e) => t + amt(e), 0) + autos.reduce((t, a) => t + a.v, 0);
  const isNow = key === today().slice(0, 7);
  return h('div', { class: 'spend-body' },
      h('div', { class: 'sp-row total' },
        h('div', { class: 'sp-line' }, h('strong', {}, 'Total'),
          h('span', { class: 'sp-fig' }, money(total), h('span', { class: 'muted' }, ` of ${money(totBudget)} budgeted`))),
        bar(total, totBudget)),
      rows.length ? rows : h('p', { class: 'muted small' }, `Nothing logged for ${monthLabel(key)}.`),
      list.length ? h('div', { class: 'entries' }, h('div', { class: 'label' }, `Entries (${list.length})`), list.map((e) => entryRow(e))) : null,
      autos.length ? h('details', { class: 'entries autos' },
        h('summary', { class: 'label' }, `Fixed, added automatically (${autos.length}) · ${money(autos.reduce((t, a) => t + a.v, 0))}`),
        autos.map(({ s, it, v }) => h('div', { class: 'entry auto' },
          h('span', { class: 'e-date' }, 'Monthly'),
          h('span', { class: 'e-what' }, itemLabel(s, it), h('span', { class: 'muted' }, ` · ${s.name}`)),
          h('span', { class: 'e-amt' }, money(v))))) : null);
}

function loggedList(it) {
  const list = S.data.entries.filter((e) => e.item === it.id).sort((a, b) => b.date.localeCompare(a.date));
  return h('div', { class: 'history logged' },
    h('div', { class: 'label' }, 'Logged spending'),
    (() => {
      const st = statsFor(it);
      if (!st) return null;
      const target = amountFromAverage(st.avg, st.per, it.freq);
      return h('div', { class: 'avg-line' },
        h('span', {}, `Average ${money(st.avg)} per ${PERIOD_WORD[st.per]} (${plural(st.n, PERIOD_WORD[st.per])})`), ' ', trendBadge(st),
        Math.abs(target - (Number(it.amount) || 0)) >= 0.01 ? h('button', {
          class: 'link', title: `Set the budget to ${money(target)} ${FREQ[it.freq].label.toLowerCase()}`,
          onclick: () => { setAmount(it, target); changed(); render(); },
        }, `Use as budget (${money(target)} ${FREQ[it.freq].label.toLowerCase()})`) : null);
    })(),
    list.length ? h('div', { class: 'entries' }, list.slice(0, 12).map((e) => entryRow(e, { showItem: false }))) : h('p', { class: 'muted small' }, 'Nothing logged yet.'),
    list.length > 12 ? h('p', { class: 'muted small' }, `and ${list.length - 12} earlier`) : null,
    h('button', { class: 'link', onclick: () => openLog({ item: it.id }) }, '+ Log spending for this'));
}

/**
 * Open the log dialog: openLog() for a new entry, openLog({ item }) prefilled, openLog({ id }) to edit, and
 * openLog({ split: true, amount, date, note, onDone }) to split one payment between items (e.g. from a bank
 * statement). A split payment is several entries sharing the same `split` id; editing one edits them all.
 */
function openLog(init = {}) {
  const existing = init.id ? S.data.entries.find((e) => e.id === init.id) : null;
  const group = existing?.split ? S.data.entries.filter((e) => e.split === existing.split) : existing ? [existing] : [];
  let splitting = Boolean(init.split) || group.length > 1;
  const recent = [];
  for (const e of [...S.data.entries].reverse()) {
    if (e.item && itemLoc(e.item) && !isCancelled(itemLoc(e.item).it) && !recent.includes(e.item)) recent.push(e.item);
    if (recent.length >= 6) break;
  }
  const locVal = (e) => (itemLoc(e.item) ? 'i:' + e.item : e.section ? 's:' + e.section : '');
  const start = existing ? locVal(existing) : init.item ? 'i:' + init.item : recent[0] ? 'i:' + recent[0] : '';
  const keepIds = new Set(group.map((e) => e.item));
  const makeSel = (value, attrs = {}) => {
    const s = h('select', attrs,
      h('option', { value: '' }, 'Choose…'),
      recent.length ? h('optgroup', { label: 'Recent' }, recent.map((id) => { const { s: sec, it } = itemLoc(id); return h('option', { value: 'i:' + id }, `${itemLabel(sec, it)} (${sec.name})`); })) : null,
      S.data.sections.map((sec) => h('optgroup', { label: sec.name },
        sec.items.filter((it) => !isCancelled(it) || keepIds.has(it.id)).map((it) => h('option', { value: 'i:' + it.id }, itemLabel(sec, it))),
        h('option', { value: 's:' + sec.id }, `Other (${sec.name})`))));
    s.value = value;
    return s;
  };
  const round2 = (n) => Math.round(n * 100) / 100;

  const sel = makeSel(start, { id: 'log-item', 'aria-label': 'What for' });
  const startAmount = existing ? group.reduce((t, e) => t + amt(e), 0) : init.amount > 0 ? init.amount : 0;
  const amount = h('input', { id: 'log-amount', type: 'text', inputmode: 'decimal', placeholder: '0.00', autocomplete: 'off', value: startAmount ? startAmount.toFixed(2) : '' });
  const date = h('input', { id: 'log-date', type: 'date', value: existing?.date || init.date || today() });
  const note = h('input', { id: 'log-note', type: 'text', placeholder: 'e.g. Woolworths, Dec quarter', maxlength: '200', value: existing?.note ?? init.note ?? '' });
  const info = h('p', { class: 'muted small', id: 'log-info' });
  const upd = h('input', { type: 'checkbox', id: 'log-update' });
  const updRow = h('label', { class: 'inline', hidden: true }, upd, h('span', {}, "Also make this the item's budgeted amount"));
  const err = h('p', { class: 'error', role: 'alert' });
  const showInfo = () => {
    const v = sel.value;
    const loc = v.startsWith('i:') ? itemLoc(v.slice(2)) : null;
    updRow.hidden = !loc;
    if (!loc) { info.textContent = ''; return; }
    const prev = S.data.entries.filter((e) => e.item === loc.it.id && e.id !== existing?.id).sort((a, b) => b.date.localeCompare(a.date))[0];
    info.textContent = (loc.it.fixed ? 'Fixed price, counted automatically each month. Logging an amount replaces it for that month. ' : '') + (Number(loc.it.amount) > 0 ? `Budgeted ${money(Number(loc.it.amount))} ${FREQ[loc.it.freq].label.toLowerCase()}` : 'No budgeted amount yet')
      + (prev ? ` · last logged ${money(amt(prev))} on ${fmtShort(prev.date)}` : '');
  };
  sel.addEventListener('change', showInfo);
  showInfo();

  // ---- the parts of a split payment
  const parts = group.length > 1
    ? group.map((e) => ({ id: e.id, value: locVal(e), amount: amt(e).toFixed(2) }))
    : [{ value: start, amount: '' }, { value: '', amount: '' }];
  const partsBox = h('div', { class: 'split-parts' });
  const leftEl = h('p', { class: 'small split-left', 'aria-live': 'polite' });
  const total = () => parseAmount(amount.value) || 0;
  const showLeft = () => {
    const given = parts.reduce((t, p) => t + (parseAmount(p.amount) > 0 ? parseAmount(p.amount) : 0), 0);
    const blanks = parts.filter((p) => p.value && !(parseAmount(p.amount) > 0)).length;
    const left = round2(total() - given);
    const bad = left < -0.005 || (left > 0.005 && !blanks);
    leftEl.className = 'small split-left ' + (bad ? 'error' : 'muted');
    leftEl.textContent = !total() ? 'Enter the total first.'
      : left < -0.005 ? `The parts add up to ${money(-left)} more than the total.`
        : Math.abs(left) < 0.005 ? 'All of it is split.'
          : blanks ? `${money(left)} goes to the part left blank.` : `${money(left)} still to split.`;
  };
  const drawParts = () => {
    partsBox.replaceChildren(...parts.map((p, i) => h('div', { class: 'split-row' },
      (() => { const s = makeSel(p.value, { 'aria-label': `Part ${i + 1}: what for` }); s.addEventListener('change', () => { p.value = s.value; showLeft(); }); return s; })(),
      h('input', { type: 'text', inputmode: 'decimal', class: 'split-amt', placeholder: 'the rest', autocomplete: 'off', 'aria-label': `Part ${i + 1}: amount`, value: p.amount, oninput: (e) => { p.amount = e.target.value; showLeft(); } }),
      parts.length > 2 ? h('button', { type: 'button', class: 'icon', 'aria-label': `Remove part ${i + 1}`, onclick: () => { parts.splice(i, 1); drawParts(); } }, '✕') : h('span', { class: 'split-x' }))),
    h('button', { type: 'button', class: 'link small', onclick: () => { parts.push({ value: '', amount: '' }); drawParts(); partsBox.querySelectorAll('select')[parts.length - 1]?.focus(); } }, '+ Add another part'));
    showLeft();
  };
  amount.addEventListener('input', () => { if (splitting) showLeft(); });

  const finish = () => {
    S.month = date.value.slice(0, 7);
    changed();
    $('logdlg').close();
    render();
    init.onDone?.();
  };
  const save = (ev) => {
    ev.preventDefault();
    err.textContent = '';
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date.value)) return (err.textContent = 'Choose a date.');
    const base = { date: date.value, note: note.value.trim() };
    const where = (v) => { const loc = v.startsWith('i:') ? itemLoc(v.slice(2)) : null; return { loc, item: loc ? loc.it.id : '', section: loc ? loc.s.id : v.slice(2) }; };
    if (!splitting) {
      const v = sel.value;
      if (!v) return (err.textContent = 'Choose what it was for.');
      const n = parseAmount(amount.value);
      if (!(n > 0)) return (err.textContent = 'Enter the amount.');
      const { loc, item, section } = where(v);
      const fields = { ...base, amount: n, item, section };
      if (existing) {
        for (const e of group) if (e !== existing) S.data.entries.splice(S.data.entries.indexOf(e), 1);
        Object.assign(existing, fields);
        delete existing.split;
      } else S.data.entries.push({ id: uid(), ...fields, by: S.me.id });
      if (loc && upd.checked) setAmount(loc.it, n);
      return finish();
    }
    const T = round2(total());
    if (!(T > 0)) return (err.textContent = 'Enter the total.');
    if (parts.some((p) => !p.value && parseAmount(p.amount) > 0)) return (err.textContent = 'Choose what each part was for.');
    const chosen = parts.filter((p) => p.value);
    if (chosen.length < 2) return (err.textContent = 'Choose at least two things to split it between.');
    const blanks = chosen.filter((p) => !(parseAmount(p.amount) > 0));
    if (blanks.length > 1) return (err.textContent = 'Give every part an amount, except at most one for the rest.');
    const given = round2(chosen.reduce((t, p) => t + (parseAmount(p.amount) > 0 ? parseAmount(p.amount) : 0), 0));
    if (given - T > 0.005) return (err.textContent = `The parts add up to ${money(given)}, more than the total of ${money(T)}.`);
    if (!blanks.length && Math.abs(given - T) > 0.005) return (err.textContent = `The parts add up to ${money(given)}, not ${money(T)}.`);
    if (blanks.length && T - given < 0.005) return (err.textContent = 'Nothing is left for the part with no amount.');
    const sid = existing?.split || uid();
    const reuse = new Set(chosen.map((p) => p.id).filter(Boolean));
    for (const e of group) if (!reuse.has(e.id)) S.data.entries.splice(S.data.entries.indexOf(e), 1);
    // A single entry being split keeps its id for the first part.
    if (existing && group.length === 1 && !chosen.some((p) => p.id)) chosen[0].id = existing.id;
    for (const p of chosen) {
      const n = parseAmount(p.amount) > 0 ? round2(parseAmount(p.amount)) : round2(T - given);
      const { item, section } = where(p.value);
      const fields = { ...base, amount: n, item, section, split: sid };
      const e = p.id ? S.data.entries.find((x) => x.id === p.id) : null;
      if (e) Object.assign(e, fields);
      else S.data.entries.push({ id: uid(), ...fields, by: existing?.by || S.me.id });
    }
    return finish();
  };

  const draw = () => {
    $('logdlg-title').textContent = existing ? (splitting ? 'Edit split payment' : 'Edit spending') : splitting ? 'Split a payment' : 'Log spending';
    const toggle = h('button', {
      type: 'button', class: 'link small split-toggle',
      onclick: () => {
        splitting = !splitting;
        if (splitting) { parts[0].value = parts[0].value || sel.value; if (!parts[0].amount && parts.length === 2 && !parts[1].value) parts[0].amount = ''; }
        else sel.value = parts.find((p) => p.value)?.value || sel.value;
        draw();
      },
    }, splitting ? 'Don\'t split it' : 'Split between items');
    $('logdlg-body').replaceChildren(h('form', { class: 'stack log-form' + (splitting ? ' splitting' : ''), onsubmit: save },
      splitting
        ? [h('label', {}, 'Total', amount), h('div', { class: 'split-head' }, h('span', {}, 'Split between'), toggle), partsBox, leftEl]
        : [h('label', {}, 'What for', sel), h('div', { class: 'split-head' }, info, toggle), h('label', {}, 'Amount', amount)],
      h('label', {}, 'Date', date),
      h('label', {}, 'Note (optional)', note),
      splitting ? null : updRow,
      err,
      h('div', { class: 'inline log-actions' },
        h('button', { type: 'submit', class: 'primary' }, existing ? 'Save' : splitting ? 'Log the parts' : 'Log it'),
        existing ? h('button', {
          type: 'button', class: 'danger',
          onclick: () => {
            if (!confirm(group.length > 1 ? `Delete this payment (all ${group.length} parts)?` : 'Delete this entry?')) return;
            for (const e of group) S.data.entries.splice(S.data.entries.indexOf(e), 1);
            changed(); $('logdlg').close(); render();
          },
        }, 'Delete') : null,
        h('button', { type: 'button', onclick: () => $('logdlg').close() }, 'Cancel'))));
    if (splitting) drawParts();
  };
  draw();
  if (!$('logdlg').open) $('logdlg').showModal();
  (splitting && !startAmount ? amount : splitting ? partsBox.querySelector('.split-amt') : amount)?.focus();
}

const findItem = (id) => {
  for (const s of S.data.sections) for (const it of s.items) if (it.id === id) return it;
  return null;
};

const tagButton = (it, tags) => h('button', {
  class: 'tagbtn', 'aria-haspopup': 'dialog', 'aria-expanded': String(S.tagPicker === it.id),
  title: tags.length ? 'Tags: ' + tags.map((t) => t.name).join(', ') : 'Add tags', 'aria-label': 'Tags',
  dataset: { k: `it-t-${it.id}`, tagpick: it.id },
  onclick: (e) => { e.stopPropagation(); S.tagPicker = S.tagPicker === it.id ? null : it.id; render(); },
}, tags.length ? tags.map((t) => h('i', { style: { '--tag': t.color } })) : h('span', {}, '+'));

function tagPickerEl() {
  const it = findItem(S.tagPicker);
  if (!it) { S.tagPicker = null; return null; }
  const close = () => { S.tagPicker = null; render(); };
  return h('div', { class: 'tag-picker', role: 'dialog', 'aria-label': `Tags for ${it.name || 'item'}`, onclick: (e) => e.stopPropagation() },
    h('div', { class: 'small muted' }, it.name || 'Item'),
    S.data.tags.length
      ? S.data.tags.map((t) => h('label', { class: 'tag-opt', style: { '--tag': t.color } },
        h('input', {
          type: 'checkbox', checked: (it.tags || []).includes(t.id), dataset: { k: `tp-${it.id}-${t.id}` },
          onchange: (e) => {
            const on = new Set(it.tags || []);
            if (e.target.checked) on.add(t.id); else on.delete(t.id);
            it.tags = S.data.tags.map((x) => x.id).filter((id) => on.has(id)); // keep legend order
            changed(); render();
          },
        }), h('i'), t.name))
      : h('p', { class: 'muted small' }, 'No tags yet. Add them in Settings.'),
    h('button', { class: 'link', onclick: close }, 'Done'));
}

function positionTagPicker() {
  const p = document.querySelector('.tag-picker');
  const b = S.tagPicker && document.querySelector(`[data-tagpick="${CSS.escape(S.tagPicker)}"]`);
  if (!p || !b) return;
  const z = textZoom, br = b.getBoundingClientRect();
  const r = { left: br.left / z, top: br.top / z, bottom: br.bottom / z }, vw = innerWidth / z, vh = innerHeight / z;
  p.style.setProperty('left', Math.max(8, Math.min(r.left, vw - p.offsetWidth - 8)) + 'px');
  const below = r.bottom + 4;
  p.style.setProperty('top', (below + p.offsetHeight > vh - 8 ? Math.max(8, r.top - p.offsetHeight - 4) : below) + 'px');
}

function closeTagPicker() {
  if (!S.tagPicker) return;
  S.tagPicker = null;
  document.querySelector('.tag-picker')?.remove();
  document.querySelectorAll('.tagbtn[aria-expanded="true"]').forEach((b) => b.setAttribute('aria-expanded', 'false'));
}
document.addEventListener('click', closeTagPicker);
addEventListener('scroll', closeTagPicker, { passive: true });
addEventListener('resize', closeTagPicker);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeTagPicker(); });

function addSectionBar() {
  return h('div', { class: 'add-section' }, h('button', {
    onclick: () => {
      const s = { id: uid(), name: 'New section', account: '', transfer: { amount: 0, freq: 'weekly' }, items: [], groups: [] };
      S.data.sections.push(s); changed(); render();
      document.querySelector(`[data-k="s-n-${s.id}"]`)?.select();
    },
  }, '+ Add section'));
}

function byTagCard() {
  if (!S.data.tags.length) return null;
  const totals = new Map([['', 0], ...S.data.tags.map((t) => [t.id, 0])]);
  for (const s of S.data.sections) for (const it of s.items) {
    const ids = (it.tags || []).filter((id) => id && totals.has(id));
    for (const k of ids.length ? ids : ['']) totals.set(k, totals.get(k) + toYearly(it.amount, it.freq));
  }
  const multi = S.data.sections.some((s) => s.items.some((it) => (it.tags || []).length > 1));
  const row = (name, color, y) => h('tr', { class: color ? 'tagged' : '', style: color ? { '--tag': color } : null },
    h('td', { class: 'tagcell' }), h('td', {}, name), ...periodCells(y));
  return h('section', { class: 'card', id: 'card-tags' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Spending by tag'),
      multi ? h('span', { class: 'muted small' }, 'Items with several tags count under each, so these can add up to more than total spending.') : null),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { class: 'tagcell' }), h('th', {}, 'Tag'), PERIOD_LABELS.map((p) => h('th', { class: 'num' }, p)))),
      h('tbody', {},
        S.data.tags.map((t) => row(t.name, t.color, totals.get(t.id))),
        row('Untagged', null, totals.get(''))))));
}

// ---------------------------------------------------------------- settings

const THEME_KEY = 'financevault:theme';
const THEMES = [['system', 'Same as this device'], ['light', 'Light'], ['dark', 'Dark']];
function applyTheme(t = localStorage.getItem(THEME_KEY) || 'system') {
  if (t === 'system') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t;
}
applyTheme();

// Text size scales the whole page with CSS zoom, chosen per computer (not used on the phone layout). Screen
// measurements (getBoundingClientRect, innerWidth, scroll) come back zoomed, while
// offsetWidth and style px are not, so code that mixes them divides by textZoom.
const TEXT_SIZE_KEY = 'financevault:textSize';
const TEXT_SIZES = [['1', 'Normal', '100%'], ['1.15', 'Large', '115%'], ['1.3', 'Extra large', '130%']];
let textZoom = 1;
function applyTextSize(z = localStorage.getItem(TEXT_SIZE_KEY) || '1') {
  if (!TEXT_SIZES.some(([k]) => k === z)) z = '1';
  textZoom = isPhone ? 1 : Number(z); // the phone layout is already sized for reading
  document.documentElement.style.setProperty('--zoom', String(textZoom));
}
applyTextSize();

// ---- backup health (Settings → Backups & history). The server reports only times and counts.
const LAST_DOWNLOAD_KEY = 'financevault:lastDownload';
let BH = null;
let BHat = 0;
const loadBackupHealth = () => {
  BHat = Date.now();
  return api('GET', '/backup-health').then((b) => {
    const was = backupProblem();
    BH = b;
    if (S.dek && (!b.restoreCheck || Date.now() - b.restoreCheck.at > RESTORE_EVERY)) runRestoreCheck();
    if (S.data && was !== backupProblem()) render();
    if ($('settings').open && setPane === 'backups') renderSettings();
  }).catch(() => {});
};
/** Something is wrong with the off-server copy (not merely "not set up"). */
const backupProblem = () => Boolean((BH?.mirror?.enabled && (BH.mirror.error || (!BH.mirror.upToDate && BH.saved - BH.mirror.last > 10 * 60 * 1000)))
  || (BH?.restoreCheck && !BH.restoreCheck.ok));

// ---- Restore check: once a week this browser opens the newest server backup and the off-server
// copy with the data key, to prove they would restore. Nothing is changed; the server keeps the result.
const RESTORE_EVERY = 7 * 86400000;
let restoreBusy = false;
async function runRestoreCheck() {
  if (restoreBusy || !S.dek) return;
  restoreBusy = true;
  try {
    let f;
    try { f = await api('GET', '/restore-check'); } catch { return; } // offline: try again later
    let ok = true;
    const parts = [];
    const open = async (label, x) => {
      if (!x) return;
      if (x.error) { ok = false; parts.push(`${label}: ${x.error}`); return; }
      try {
        const d = migrateData(await decryptJSON(S.dek, x));
        if (!Array.isArray(d.sections) || !Array.isArray(d.entries)) throw new Error('the budget is missing from it');
        const items = d.sections.reduce((n, sec) => n + (sec.items?.length || 0), 0);
        parts.push(`${label} (v${x.version}) opens: ${plural(items, 'item')}, ${d.entries.length} spending ${d.entries.length === 1 ? 'entry' : 'entries'}`);
      } catch (e) { ok = false; parts.push(`${label} (v${x.version}) could not be opened: ${e.message || e.name}`); }
    };
    await open('Newest server backup', f.history);
    await open('Off-server copy', f.mirror);
    if (!parts.length) parts.push('No backups to check yet');
    try { BH = await api('POST', '/restore-check', { ok, detail: parts.join('. ') + '.' }); } catch { /* next time */ }
  } finally { restoreBusy = false; }
  if (S.data) render();
  if ($('settings').open && setPane === 'backups') renderSettings();
}
const ago = (ms) => {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 90) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400 * 1.5) return plural(Math.round(s / 3600), 'hour') + ' ago';
  return plural(Math.round(s / 86400), 'day') + ' ago';
};
const fmtBytes = (n) => (n == null ? '' : n >= 1e12 ? `${(n / 1e12).toFixed(1)} TB` : n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.round(n / 1e6)} MB`);
const LOW_SPACE = 500e6;

function backupHealthCard(card) {
  if (!BH) return card('Backup health', null, h('p', { class: 'set-desc' }, 'Checking…'));
  const m = BH.mirror;
  const line = (state, title, text, action) => h('div', { class: 'bh-row ' + state },
    h('span', { class: 'bh-mark', 'aria-hidden': 'true' }, state === 'ok' ? '✓' : state === 'bad' ? '!' : 'i'),
    h('div', { class: 'bh-text' },
      h('div', { class: 'set-row-title' }, title, h('span', { class: 'sr-only' }, state === 'ok' ? ' (fine)' : state === 'bad' ? ' (needs attention)' : '')),
      h('div', { class: 'set-desc' }, text)),
    action || null);
  const retry = h('button', {
    onclick: async (e) => {
      e.target.disabled = true;
      try { BH = await api('POST', '/backup-health/mirror'); } catch { /* shown on the next check */ }
      render(); renderSettings();
    },
  }, 'Copy now');
  const join = (parts) => dots(parts).join('');
  let mirror;
  if (!m.enabled) {
    mirror = line('info', 'Off-server copy', 'Not set up. Map a folder that is synced somewhere else to /mirror and set MIRROR_DIR=/mirror, so a copy survives if this server fails.');
  } else if (m.error) {
    mirror = line('bad', 'Off-server copy', `Couldn't write to ${m.dir}${m.errorAt ? ` (since ${fmtDateTime(new Date(m.errorAt).toISOString())})` : ''}: ${m.error}`, retry);
  } else if (!m.upToDate) {
    mirror = line('bad', 'Off-server copy', m.last ? `Behind: the last copy was ${ago(m.last)} and changes since then aren't in it.` : 'No copy has been written yet.', retry);
  } else {
    mirror = line(m.free != null && m.free < LOW_SPACE ? 'bad' : 'ok', 'Off-server copy', join([`Up to date, copied ${ago(m.last)}`,
      `${m.days} daily ${m.days === 1 ? 'copy' : 'copies'}${m.oldest ? ` back to ${fmtYmd(m.oldest)}` : ''}`,
      m.free != null ? `${fmtBytes(m.free)} free` : null]));
  }
  const hs = BH.history;
  const server = line(hs.free != null && hs.free < LOW_SPACE ? 'bad' : hs.count ? 'ok' : 'info', 'On the server',
    join([`${plural(hs.count, 'earlier version')} kept (up to ${hs.keep})`, hs.newest ? `newest ${ago(hs.newest)}` : null, hs.free != null ? `${fmtBytes(hs.free)} free` : null]));
  const last = Number(localStorage.getItem(LAST_DOWNLOAD_KEY)) || 0;
  const dl = line(last && Date.now() - last < 90 * 86400000 ? 'ok' : 'info', 'Downloaded to this device',
    last ? `Last ${ago(last)}.` : 'Not from this device yet. Download one now and then and keep it somewhere safe.');
  const rc = BH.restoreCheck;
  const checkNow = h('button', { onclick: (e) => { e.target.disabled = true; e.target.textContent = 'Checking…'; runRestoreCheck(); } }, 'Check now');
  const restore = line(!rc ? 'info' : rc.ok ? 'ok' : 'bad', 'Restore check',
    rc ? `${rc.ok ? 'Fine' : 'Problem'}, checked ${ago(rc.at)}. ${rc.detail}` : 'Not checked yet. Once a week FinanceVault opens your backups to prove they would restore.', checkNow);
  return card('Backup health', 'Checked when you open this page. Once a week this browser also opens the newest backups to prove they would restore; nothing is changed.', server, mirror, restore, dl);
}

// ---- Tax time: a July–June summary of dividends (with franking), capital gains and spending.
// Not tax advice: first in, first out decides which shares were sold, and franking credits use the 30% company rate.

const COMPANY_TAX = 0.3;
/** The financial year a date falls in, named by the year it ends: 2026-03-01 → 2026 (2025–26). */
const fyOf = (iso) => +iso.slice(0, 4) + (+iso.slice(5, 7) >= 7 ? 1 : 0);
const fyLabel = (y) => `${y - 1}–${String(y).slice(2)}`;
const fyRange = (y) => [`${y - 1}-07-01`, `${y}-06-30`];
const creditOf = (v) => (v.franked > 0 ? v.amount * (Math.min(100, v.franked) / 100) * (COMPANY_TAX / (1 - COMPANY_TAX)) : 0);

/** Sales matched to the parcels they came from, oldest parcel first. */
function cgtEvents(x) {
  const parcels = [];
  const out = [];
  for (const t of tradesInOrder(x)) {
    const u = Math.max(0, t.units);
    if (!u) continue;
    if (t.kind === 'buy') { parcels.push({ date: t.date, units: u, per: (u * t.price + t.fee) / u }); continue; }
    let left = u;
    const per = (u * t.price - t.fee) / u;
    while (left > 1e-9 && parcels.length) {
      const p = parcels[0];
      const n = Math.min(left, p.units);
      const year = new Date(+p.date.slice(0, 4) + 1, +p.date.slice(5, 7) - 1, +p.date.slice(8, 10));
      const discount = t.date > isoDate(year); // held for at least 12 months (not counting the days bought and sold)
      out.push({ x, sold: t.date, bought: p.date, units: n, proceeds: n * per, cost: n * p.per, gain: n * per - n * p.per, discount });
      p.units -= n; left -= n;
      if (p.units < 1e-9) parcels.shift();
    }
  }
  return out;
}

function taxYear(y) {
  const [from, to] = fyRange(y);
  const inYear = (d) => d >= from && d <= to;
  const divs = S.data.shares.flatMap((x) => x.divs.filter((v) => inYear(v.date)).map((v) => ({ x, v })))
    .sort((a, b) => a.v.date.localeCompare(b.v.date));
  const d = { cash: 0, franked: 0, unfranked: 0, credits: 0, unknown: 0 };
  for (const { v } of divs) {
    const f = v.franked == null ? null : Math.min(100, Math.max(0, v.franked)) / 100;
    d.cash += v.amount;
    if (f == null) d.unknown++;
    d.franked += v.amount * (f ?? 0);
    d.unfranked += v.amount * (1 - (f ?? 0));
    d.credits += creditOf(v);
  }
  const sales = S.data.shares.flatMap(cgtEvents).filter((e) => inYear(e.sold)).sort((a, b) => a.sold.localeCompare(b.sold));
  const disc = sales.filter((e) => e.gain > 0 && e.discount).reduce((t, e) => t + e.gain, 0);
  const other = sales.filter((e) => e.gain > 0 && !e.discount).reduce((t, e) => t + e.gain, 0);
  const losses = sales.filter((e) => e.gain < 0).reduce((t, e) => t - e.gain, 0);
  // Losses come off gains that get no discount first, then the discount applies to what's left.
  const otherNet = Math.max(0, other - losses);
  const lossLeft = Math.max(0, losses - other);
  const discNet = Math.max(0, disc - lossLeft);
  const cg = { gross: disc + other, disc, other, losses, net: otherNet + discNet / 2, carried: Math.max(0, lossLeft - disc) };
  // Spending in the year, by section and by tag.
  const months = [];
  for (let k = from.slice(0, 7); k <= to.slice(0, 7); k = shiftMonth(k, 1)) months.push(k);
  const bySec = new Map();
  let spent = 0;
  for (const k of months) { const m = monthSpend(k); spent += m.total; for (const [sid, v] of m.bySec) bySec.set(sid, (bySec.get(sid) || 0) + v); }
  const byTag = new Map();
  for (const e of S.data.entries) {
    if (!inYear(e.date)) continue;
    const { it } = entryLoc(e);
    for (const tid of it?.tags || []) byTag.set(tid, (byTag.get(tid) || 0) + amt(e));
  }
  return { y, from, to, divs, d, sales, cg, spent, bySec, byTag, partial: to > today() };
}

const taxYears = () => {
  const ys = new Set([fyOf(today())]);
  for (const x of S.data.shares) { for (const t of x.trades) ys.add(fyOf(t.date)); for (const v of x.divs) ys.add(fyOf(v.date)); }
  for (const e of S.data.entries) ys.add(fyOf(e.date));
  return [...ys].sort((a, b) => b - a);
};
let taxY = null;

function taxDialog() {
  let d = $('taxdlg');
  if (!d) {
    d = h('dialog', { id: 'taxdlg', class: 'wide-dlg' },
      h('form', { method: 'dialog', class: 'dialog-head' }, h('h2', {}, 'Tax time'), h('button', { class: 'icon', 'aria-label': 'Close' }, '✕')),
      h('div', { id: 'tax-body' }));
    document.body.append(d);
  }
  return d;
}
/** The year just finished until October (return time), then the current one. */
const defaultTaxYear = () => { const now = today(); return +now.slice(5, 7) >= 7 && +now.slice(5, 7) <= 10 ? fyOf(now) - 1 : fyOf(now); };
function openTaxReport() {
  taxY ??= defaultTaxYear();
  renderTax();
  taxDialog().showModal();
}

function taxCsv(r) {
  const q = (v) => (/[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
  const n = (v) => (Math.round(v * 100) / 100).toFixed(2);
  const rows = [[`FinanceVault tax summary ${fyLabel(r.y)} (${r.from} to ${r.to})`], [],
    ['Dividends'], ['Paid', 'Code', 'Cash', 'Franked %', 'Franking credit', 'Note'],
    ...r.divs.map(({ x, v }) => [v.date, x.code, n(v.amount), v.franked ?? '', n(creditOf(v)), v.note]),
    ['Unfranked amount (11S)', '', n(r.d.unfranked)], ['Franked amount (11T)', '', n(r.d.franked)], ['Franking credits (11U)', '', n(r.d.credits)], [],
    ['Capital gains (first in, first out)'], ['Sold', 'Code', 'Bought', 'Units', 'Proceeds', 'Cost base', 'Gain', 'Held 12 months+'],
    ...r.sales.map((e) => [e.sold, e.x.code, e.bought, e.units, n(e.proceeds), n(e.cost), n(e.gain), e.discount ? 'yes' : 'no']),
    ['Total capital gains (18H)', '', n(r.cg.gross)], ['Capital losses', '', n(r.cg.losses)], ['Net capital gain (18A)', '', n(r.cg.net)], ['Losses carried forward (18V)', '', n(r.cg.carried)], [],
    ['Spending by section'], ...S.data.sections.map((s) => [s.name, n(r.bySec.get(s.id) || 0)]), ['Total', n(r.spent)], [],
    ['Logged spending by tag'], ...S.data.tags.filter((t) => r.byTag.get(t.id)).map((t) => [t.name, n(r.byTag.get(t.id))])];
  return rows.map((row) => row.map(q).join(',')).join('\n');
}

function renderTax() {
  const body = $('tax-body') || (taxDialog(), $('tax-body'));
  const r = taxYear(taxY);
  const row = (label, value, hint) => h('div', { class: 'tax-sum-row' }, h('span', {}, label, hint ? h('span', { class: 'muted small' }, ` ${hint}`) : null), h('strong', {}, value));
  const frankIn = (x, v) => h('input', {
    type: 'number', min: '0', max: '100', step: '1', class: 'narrow', 'aria-label': `Franked % for ${x.code} on ${fmtYmd(v.date)}`,
    value: v.franked ?? '', placeholder: '?',
    onchange: (e) => {
      const f = e.target.value === '' ? null : Math.min(100, Math.max(0, Number(e.target.value) || 0));
      if (f == null) delete v.franked; else { v.franked = f; x.franked = f; }
      changed(); render(); renderTax();
    },
  });
  body.replaceChildren(
    h('div', { class: 'bank-bar' },
      h('label', { class: 'inline' }, 'Financial year ', h('select', { 'aria-label': 'Financial year', value: String(taxY), onchange: (e) => { taxY = +e.target.value; renderTax(); } },
        taxYears().map((y) => h('option', { value: String(y) }, `${fyLabel(y)}${y === fyOf(today()) ? ' (so far)' : ''}`)))),
      h('span', { class: 'muted small' }, `1 Jul ${r.y - 1} to 30 Jun ${r.y}`),
      h('div', { class: 'spacer' }),
      h('button', { onclick: () => download(`financevault-tax-${fyLabel(r.y)}.csv`, taxCsv(r), 'text/csv') }, 'Download CSV')),
    h('div', { class: 'tax-body-scroll' },
      h('p', { class: 'muted small tax-note' }, 'A summary to help with your return, not tax advice. Shares sold are matched to the ones bought first, and franking credits use the 30% company tax rate. Check it with your accountant or the ATO.'),

      h('section', { class: 'tax-sec' },
        h('h3', {}, 'Dividends'),
        r.divs.length ? [
          h('div', { class: 'tax-sums' },
            row('Unfranked amount', money(r.d.unfranked), '(item 11, label S)'),
            row('Franked amount', money(r.d.franked), '(11T)'),
            row('Franking credits', money(r.d.credits), '(11U)'),
            row('Cash received', money(r.d.cash))),
          r.d.unknown ? h('p', { class: 'small tax-warn' }, `${plural(r.d.unknown, 'dividend')} without a franked % (counted as unfranked). Your dividend statements show it; fill it in below.`) : null,
          h('div', { class: 'table-wrap' }, h('table', { class: 'tax-table' },
            h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Paid'), h('th', { scope: 'col' }, 'Code'), h('th', { scope: 'col', class: 'num' }, 'Cash'),
              h('th', { scope: 'col', class: 'num' }, 'Franked %'), h('th', { scope: 'col', class: 'num' }, 'Credit'), h('th', { scope: 'col' }, 'Note'))),
            h('tbody', {}, r.divs.map(({ x, v }) => h('tr', { class: v.franked == null ? 'unknown' : '' },
              h('td', { class: 'nowrap' }, fmtYmd(v.date)), h('td', {}, x.code), h('td', { class: 'num' }, money(v.amount)),
              h('td', { class: 'num' }, frankIn(x, v)), h('td', { class: 'num' }, money(creditOf(v))), h('td', { class: 'muted small' }, v.note)))))),
          h('p', { class: 'muted small' }, 'Dividends added from the suggestions are dated at the ex-dividend date; the payment can land a few weeks later, sometimes in the next year.'),
        ] : h('p', { class: 'muted small' }, 'No dividends recorded in this year.')),

      h('section', { class: 'tax-sec' },
        h('h3', {}, 'Capital gains'),
        r.sales.length ? [
          h('div', { class: 'tax-sums' },
            row('Total capital gains', money(r.cg.gross), '(item 18, label H)'),
            row('Capital losses', money(r.cg.losses)),
            row('Net capital gain', money(r.cg.net), '(18A)'),
            r.cg.carried ? row('Losses to carry forward', money(r.cg.carried), '(18V)') : null),
          h('p', { class: 'muted small' }, 'Losses come off gains first; then gains on shares held at least 12 months are halved. Losses from earlier years aren\'t included.'),
          h('div', { class: 'table-wrap' }, h('table', { class: 'tax-table' },
            h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Sold'), h('th', { scope: 'col' }, 'Code'), h('th', { scope: 'col' }, 'Bought'), h('th', { scope: 'col', class: 'num' }, 'Units'),
              h('th', { scope: 'col', class: 'num' }, 'Proceeds'), h('th', { scope: 'col', class: 'num' }, 'Cost base'), h('th', { scope: 'col', class: 'num' }, 'Gain'), h('th', { scope: 'col' }, '12 months+'))),
            h('tbody', {}, r.sales.map((e) => h('tr', {},
              h('td', { class: 'nowrap' }, fmtYmd(e.sold)), h('td', {}, e.x.code), h('td', { class: 'nowrap' }, fmtYmd(e.bought)), h('td', { class: 'num' }, fmtUnits(e.units)),
              h('td', { class: 'num' }, money(e.proceeds)), h('td', { class: 'num' }, money(e.cost)),
              h('td', { class: 'num ' + gainCls(e.gain) }, signed(e.gain)), h('td', {}, e.discount ? 'Yes, discount' : 'No')))))),
        ] : h('p', { class: 'muted small' }, 'No shares sold in this year.')),

      h('section', { class: 'tax-sec' },
        h('h3', {}, `Spending${r.partial ? ' so far' : ''}`),
        h('div', { class: 'tax-cols' },
          h('div', { class: 'tax-sums' }, S.data.sections.filter((s) => (r.bySec.get(s.id) || 0) > 0.005).map((s) => row(s.name || 'Untitled', money(r.bySec.get(s.id)))),
            row('Total', money(r.spent))),
          S.data.tags.some((t) => r.byTag.get(t.id))
            ? h('div', { class: 'tax-sums' }, h('div', { class: 'muted small' }, 'Logged spending by tag, e.g. a "Work" or "Tax deductible" tag'),
              S.data.tags.filter((t) => r.byTag.get(t.id)).map((t) => row(t.name, money(r.byTag.get(t.id)))))
            : h('p', { class: 'muted small' }, 'Tip: tag items such as work expenses or donations, and their logged spending is totalled here.')))));
}

function taxCard() {
  if (!S.data.shares.length) return null;
  const r = taxYear(taxY ?? defaultTaxYear());
  return h('section', { class: 'card', id: 'card-tax' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Tax time'), h('span', { class: 'muted small' }, fyLabel(r.y) + (r.partial ? ' so far' : '')),
      h('div', { class: 'spacer' }), h('button', { onclick: openTaxReport }, 'Open tax report')),
    h('p', { class: 'pad small' }, dots([`Dividends ${r.d.cash ? money(r.d.cash) : '$0'}`, `franking credits ${r.d.credits ? money(r.d.credits) : '$0'}`, r.sales.length ? `net capital gain ${money(r.cg.net)}` : 'no shares sold']).join(''),
      r.d.unknown ? h('span', { class: 'tax-warn' }, ` · ${plural(r.d.unknown, 'dividend')} without a franked %`) : null));
}

// ---- Review your budget: items whose real average (last 12 months) is more than 10% off the budget.

const REVIEW_PCT = 10;
const REVIEW_MIN_LOGS = 3;
/** Each item worth a look: { s, it, st, logs, target (in the item's own frequency), diffYear, over }. */
function reviewList() {
  const from = isoDate(new Date(new Date().getFullYear() - 1, new Date().getMonth(), new Date().getDate() + 1));
  const counts = new Map();
  for (const e of S.data.entries) if (e.item && e.date >= from) counts.set(e.item, (counts.get(e.item) || 0) + 1);
  const out = [];
  for (const s of S.data.sections) for (const it of s.items) {
    if (it.fixed || excludedBy(it) || (counts.get(it.id) || 0) < REVIEW_MIN_LOGS) continue;
    const st = statsFor(it);
    if (!st || !(st.avg > 0)) continue;
    const off = st.budget > 0 ? Math.abs(st.avg - st.budget) / st.budget * 100 : Infinity;
    if (off <= REVIEW_PCT) continue;
    // "Keep" hides it until the average moves another 10%.
    const k = it.reviewKeep;
    if (k && k.per === st.per && k.avg > 0 && Math.abs(st.avg - k.avg) / k.avg * 100 <= REVIEW_PCT) continue;
    const target = amountFromAverage(st.avg, st.per, it.freq);
    out.push({ s, it, st, logs: counts.get(it.id), target, over: st.avg > st.budget,
      diffYear: (st.avg - st.budget) * FREQ[st.per].per, change: toYearly(target, it.freq) - toYearly(Number(it.amount) || 0, it.freq) });
  }
  return out.sort((a, b) => Math.abs(b.diffYear) - Math.abs(a.diffYear));
}

const RV = { filter: 'all', ticked: new Set() };
function reviewDialog() {
  let d = $('reviewdlg');
  if (!d) {
    d = h('dialog', { id: 'reviewdlg', class: 'wide-dlg' },
      h('form', { method: 'dialog', class: 'dialog-head' }, h('h2', {}, 'Review your budget'),
        h('span', { class: 'muted small rv-sub' }, 'Against the last 12 months of logged spending'),
        h('button', { class: 'icon', 'aria-label': 'Close' }, '✕')),
      h('div', { id: 'review-body' }));
    document.body.append(d);
  }
  return d;
}
function openReview() {
  RV.filter = 'all';
  RV.ticked = new Set(reviewList().filter((r) => r.over).map((r) => r.it.id));
  renderReview();
  reviewDialog().showModal();
}
const PER_SHORT = { weekly: 'wk', fortnightly: 'fn', monthly: 'mo', quarterly: 'qtr', halfyearly: '6mo', yearly: 'yr', daily: 'day' };
const perAmt = (n, freq) => `${money(n)} / ${PER_SHORT[freq] || freq}`;

function useAverage(rows) {
  for (const r of rows) { setAmount(r.it, r.target); delete r.it.reviewKeep; }
  changed(); render(); renderReview();
  setStatus(rows.length === 1 ? `${rows[0].it.name || 'Item'} now budgets ${perAmt(rows[0].target, rows[0].it.freq)}` : `Updated ${plural(rows.length, 'budget')}`, 'ok');
}
function keepBudget(r) {
  r.it.reviewKeep = { avg: Math.round(r.st.avg * 100) / 100, per: r.st.per };
  RV.ticked.delete(r.it.id);
  changed(); render(); renderReview();
}

function renderReview() {
  const body = $('review-body') || (reviewDialog(), $('review-body'));
  const all = reviewList();
  const list = all.filter((r) => RV.filter === 'all' || (RV.filter === 'over' ? r.over : !r.over));
  const ticked = all.filter((r) => RV.ticked.has(r.it.id));
  const now = spendYearly() / 12;
  const next = now + ticked.reduce((t, r) => t + r.change, 0) / 12;
  const delta = next - now;
  if (!all.length) {
    body.replaceChildren(h('div', { class: 'bank-start' },
      h('p', {}, 'Nothing to review: every item you log is within 10% of its budget.'),
      h('p', { class: 'muted small' }, `Items need at least ${REVIEW_MIN_LOGS} logs in the last 12 months. Fixed-price items aren't included.`)));
    return;
  }
  const chip = (k, label) => h('button', { class: 'chip-btn' + (RV.filter === k ? ' on' : ''), 'aria-pressed': String(RV.filter === k), onclick: () => { RV.filter = k; renderReview(); } }, label);
  const nOver = all.filter((r) => r.over).length;
  const tick = (r) => h('input', {
    type: 'checkbox', 'aria-label': `Update ${r.it.name || 'item'}`, checked: RV.ticked.has(r.it.id),
    onchange: (e) => { if (e.target.checked) RV.ticked.add(r.it.id); else RV.ticked.delete(r.it.id); renderReview(); },
  });
  const pctOf = (r) => (r.st.budget > 0 ? ` (${Math.round(Math.abs(r.st.pct))}%)` : '');
  const diffEl = (r) => h('span', { class: r.over ? 'rv-over' : 'pos' }, `${r.over ? '▲' : '▼'} ${money(Math.abs(r.diffYear)).replace('.00', '')}`, h('span', { class: 'small' }, pctOf(r)));
  const useBtn = (r) => h('button', { class: r.over ? 'primary' : 'outline', onclick: () => useAverage([r]) }, `Use ${money(r.target)}`);
  const keepBtn = (r) => h('button', { onclick: () => keepBudget(r) }, 'Keep');
  const where = (r) => `${r.s.name || 'Untitled'} · logged ${plural(r.logs, 'time')}`;
  const rows = isPhone
    ? h('div', { class: 'rv-cards' }, list.map((r) => h('div', { class: 'rv-card' },
      h('label', { class: 'rv-card-head' }, tick(r), h('span', { class: 'rv-name' }, h('strong', {}, r.it.name || 'Untitled'), h('span', { class: 'muted small' }, where(r))),
        h('span', { class: (r.over ? 'rv-over' : 'pos') + ' rv-pct' }, r.st.budget > 0 ? `${r.over ? '▲' : '▼'} ${Math.round(Math.abs(r.st.pct))}%` : 'No budget')),
      h('div', { class: 'rv-line' }, h('span', { class: 'muted' }, Number(r.it.amount) > 0 ? `Budget ${perAmt(Number(r.it.amount), r.it.freq)}` : 'No budget yet'), h('span', {}, 'Average ', h('strong', {}, perAmt(r.target, r.it.freq)))),
      h('div', { class: 'muted small' }, `${money(Math.abs(r.diffYear))} a year ${r.over ? 'more' : 'less'} than budgeted`),
      h('div', { class: 'rv-btns' }, useBtn(r), keepBtn(r)))))
    : h('div', { class: 'table-wrap rv-wrap' }, h('table', { class: 'rv-table' },
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Update')), h('th', { scope: 'col' }, 'Item'), h('th', { scope: 'col', class: 'num' }, 'Budget'),
        h('th', { scope: 'col', class: 'num' }, 'Your average'), h('th', { scope: 'col', class: 'num' }, 'Difference a year'), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Action')))),
      h('tbody', {}, list.map((r) => h('tr', {},
        h('td', {}, tick(r)),
        h('td', {}, h('div', {}, r.it.name || 'Untitled'), h('div', { class: 'muted small' }, where(r))),
        h('td', { class: 'num' }, Number(r.it.amount) > 0 ? perAmt(Number(r.it.amount), r.it.freq) : 'None'),
        h('td', { class: 'num' }, h('strong', {}, money(r.target)), ` / ${PER_SHORT[r.it.freq]}`),
        h('td', { class: 'num' }, diffEl(r)),
        h('td', { class: 'rv-act' }, useBtn(r), keepBtn(r)))))));
  body.replaceChildren(
    h('div', { class: 'bank-bar rv-bar' },
      h('p', { class: 'rv-sum' }, h('strong', {}, plural(all.length, 'item')), ` ${all.length === 1 ? 'is' : 'are'} more than ${REVIEW_PCT}% off ${all.length === 1 ? 'its' : 'their'} budget. `,
        ticked.length ? ['Using the averages for the ticked ones would take your monthly budget from ', h('strong', {}, money(now)), ' to ', h('strong', {}, money(next)), ' ',
          h('span', { class: delta > 0 ? 'rv-over' : 'pos' }, `(${delta > 0 ? '+' : '−'}${money(Math.abs(delta)).replace('−', '')} a month)`), '.'] : 'Tick the ones to update.'),
      h('div', { class: 'rv-chips', role: 'group', 'aria-label': 'Show' }, chip('all', `All ${all.length}`), chip('over', `Over budget ${nOver}`), chip('under', `Under budget ${all.length - nOver}`))),
    list.length ? rows : h('p', { class: 'muted small pad' }, 'None in this group.'),
    h('div', { class: 'bank-foot' },
      h('p', { class: 'muted small' }, `Fixed-price items, and items logged fewer than ${REVIEW_MIN_LOGS} times, aren't listed. You can undo any change.`),
      h('div', { class: 'spacer' }),
      h('button', { class: 'primary', disabled: !ticked.length, onclick: () => useAverage(ticked) }, ticked.length ? `Use averages for ${ticked.length} ticked` : 'Nothing ticked')));
}

/** "6 items are more than 10% off their budget · Review", or nothing. */
function reviewNudge(cls = '') {
  const n = reviewList().length;
  if (!n) return null;
  return h('p', { class: 'small rv-nudge ' + cls }, `${plural(n, 'item')} ${n === 1 ? 'is' : 'are'} more than ${REVIEW_PCT}% off ${n === 1 ? 'its' : 'their'} budget · `,
    h('button', { class: 'link small', onclick: openReview }, 'Review'));
}

// ---- Android app download: upload the APK here; anyone on your network can then get it from /app.apk.
let APK = null; // { available, version, size, uploadedAt } once loaded
function loadApk() {
  api('GET', '/app-info').then((a) => { APK = a; if ($('settings')?.open) renderSettings(); }).catch(() => {});
}
async function uploadApk(file) {
  const m = $('apk-msg');
  if (!/\.apk$/i.test(file.name)) { m.className = 'error small'; m.textContent = 'Pick the .apk file.'; return; }
  m.className = 'muted small'; m.textContent = 'Uploading…';
  try {
    const r = await fetch('/api/app-file', {
      method: 'PUT', body: file, cache: 'no-store', credentials: 'omit',
      headers: { Authorization: 'Bearer ' + S.auth, 'Content-Type': 'application/vnd.android.package-archive',
        'X-App-Version': (/(\d+\.\d+(?:\.\d+)*)/.exec(file.name) || [])[1] || '' },
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    APK = j;
    renderSettings();
    setStatus('Android app added', 'ok');
  } catch (e) { m.className = 'error small'; m.textContent = errorText(e); }
}
async function removeApk() {
  if (!confirm('Remove the Android app from this server? The download link will stop working.')) return;
  try { APK = await api('DELETE', '/app-file'); renderSettings(); } catch (e) { setStatus(errorText(e), 'error'); }
}
function apkCard(card) {
  if (APK === null) loadApk();
  const link = location.origin + '/app.apk';
  const pick = h('input', { type: 'file', accept: '.apk,application/vnd.android.package-archive', hidden: true, onchange: (e) => e.target.files[0] && uploadApk(e.target.files[0]) });
  const copy = (e) => {
    const b = e.currentTarget;
    navigator.clipboard?.writeText(link).then(() => { b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy link'; }, 1500); }, () => prompt('Copy this link:', link));
  };
  const a = APK?.available ? APK : null;
  return card('Android app download', 'Share this link with the people you add here. It works on your home network and over Tailscale; people sign in with their own name and password.',
    a ? h('div', { class: 'apk-link' }, h('a', { href: '/app.apk', download: '' }, link), h('button', { onclick: copy }, 'Copy link')) : null,
    h('p', { class: 'muted small' }, a
      ? `${a.version ? 'v' + a.version : 'Android app'} · ${a.size < 1e6 ? Math.round(a.size / 1e3) + ' KB' : (a.size / 1e6).toFixed(1) + ' MB'} · added ${fmtDateTime(a.uploadedAt)}`
      : APK ? 'No app here yet. Download FinanceVault-x.y.z.apk from the GitHub release, then add it here.' : 'Checking…'),
    h('div', { class: 'btn-row' }, pick,
      h('button', { class: a ? '' : 'primary', onclick: () => pick.click() }, a ? 'Replace with a newer version' : 'Add the .apk file'),
      a ? h('button', { onclick: removeApk }, 'Remove') : null,
      h('a', { href: 'https://github.com/rusty1256/FinanceVaultAndroid/releases/latest', target: '_blank', rel: 'noopener', class: 'small' }, 'Latest release on GitHub')),
    h('p', { id: 'apk-msg', class: 'muted small', role: 'status' }));
}

const SET_PANES = [['signin', 'Sign-in & people'], ['prefs', 'Preferences'], ['tags', 'Tags'], ['backups', 'Backups & history'], ['data', 'Import & export'], ['about', 'About']];
let setPane = 'signin';
/** This server's build (from /api/about): version, commit, built, sharePrices. */
let SERVER = {};
/** The newer build the server knows of, if there is one. */
const newerBuild = () => {
  const n = (v) => parseInt(String(v || '').split('.')[1], 10);
  return SERVER.latest && n(SERVER.latest.version) > n(SERVER.version) ? SERVER.latest : null;
};
const loadAbout = () => api('GET', '/about').then((a) => { SERVER = a; if (S.data) render(); if ($('settings').open) renderSettings(); }).catch(() => {});

function openSettings() {
  renderSettings();
  $('settings').showModal();
}

function renderSettings() {
  const d = S.data;
  const msg = (id) => h('p', { class: 'small', id, role: 'status' });
  const say = (id, text, kind = '') => { const el = $(id); if (el) { el.textContent = text; el.className = 'small ' + kind; } };
  const pw = (ac, extra = {}) => h('input', { type: 'password', autocomplete: ac, ...extra });

  // --- people
  const people = h('div', { class: 'people' }, S.users.map((u) => h('div', { class: 'person' },
    h('span', {}, u.name, u.id === S.me.id ? h('span', { class: 'muted small' }, ' (you)') : null),
    h('span', { class: 'muted small' }, 'added ' + new Date(u.createdAt).toLocaleDateString('en-AU', { dateStyle: 'medium' })),
    u.id === S.me.id ? null : h('button', {
      class: 'icon', title: 'Remove', 'aria-label': `Remove ${u.name}`,
      onclick: async () => {
        if (!confirm(`Remove ${u.name}? They will no longer be able to sign in.`)) return;
        try {
          const r = await api('DELETE', `/users/${u.id}`);
          S.users = await decryptUsers(r.users);
          renderSettings();
        } catch (ex) { say('people-msg', errorText(ex), 'error'); }
      },
    }, '✕'))));
  const addName = h('input', { type: 'text', autocomplete: 'off', maxlength: '40' });
  const addPw = pw('new-password');
  const addPw2 = pw('new-password');
  const addPerson = async (e) => {
    e.preventDefault();
    const btn = e.submitter;
    const name = addName.value.trim();
    if (!name) return say('people-msg', 'Enter their name.', 'error');
    const problem = passwordProblem(addPw.value, addPw2.value);
    if (problem) return say('people-msg', problem, 'error');
    btn.disabled = true;
    say('people-msg', 'Adding…');
    try {
      const { cred } = await makeCredential(name, addPw.value, S.dek);
      const r = await api('POST', '/users', cred);
      S.users = await decryptUsers(r.users);
      renderSettings();
      say('people-msg', `${name} can now sign in. Ask them to change their password in Settings.`, 'ok');
    } catch (ex) {
      say('people-msg', errorText(ex), 'error');
    } finally { btn.disabled = false; }
  };

  // --- my sign-in
  const meName = h('input', { type: 'text', autocomplete: 'username', value: myName(), maxlength: '40' });
  const pwCur = pw('current-password');
  const pwNew = pw('new-password', { placeholder: 'Leave blank to keep your password' });
  const pwNew2 = pw('new-password');
  const changeMe = async (e) => {
    e.preventDefault();
    const btn = e.submitter;
    const name = meName.value.trim();
    if (!name) return say('pw-msg', 'Enter your name.', 'error');
    const keep = !pwNew.value && !pwNew2.value;
    if (!keep) {
      const problem = passwordProblem(pwNew.value, pwNew2.value);
      if (problem) return say('pw-msg', problem, 'error');
    }
    btn.disabled = true;
    say('pw-msg', 'Checking…');
    try {
      const cur = await deriveKeys(pwCur.value, S.me.salt, S.me.iterations);
      if (cur.auth !== S.auth) throw new Error('Current password is wrong.');
      const { cred, auth } = await makeCredential(name, keep ? pwCur.value : pwNew.value, S.dek);
      const r = await api('PUT', '/users/me', cred);
      S.auth = auth;
      S.me = { ...S.me, salt: cred.salt, iterations: ITERATIONS, wrap: cred.wrap };
      S.users = await decryptUsers(r.users);
      render();
      renderSettings();
      say('pw-msg', keep ? 'Saved.' : 'Password changed. Backups you downloaded before still open with the old password.', 'ok');
    } catch (ex) {
      say('pw-msg', errorText(ex), 'error');
    } finally { btn.disabled = false; }
  };

  // --- history
  const historyBox = h('div', { class: 'history-list' });
  const loadHistory = async () => {
    if (historyBox.dataset.loading) return;
    historyBox.dataset.loading = '1';
    historyBox.replaceChildren(h('p', { class: 'muted small' }, 'Loading…'));
    try {
      const { history } = await api('GET', '/history');
      historyBox.replaceChildren(history.length
        ? h('ul', {}, history.map((x) => h('li', {},
          h('span', {}, fmtDateTime(x.updatedAt)), h('span', { class: 'muted small' }, ` v${x.version}`),
          h('button', {
            class: 'link', onclick: async () => {
              try {
                const v = await api('GET', `/history/${encodeURIComponent(x.file)}`);
                const data = migrateData(await decryptJSON(S.dek, v));
                if (!confirm(`Go back to the version saved ${fmtDateTime(x.updatedAt)}? (You can undo this.)`)) return;
                applyWholeData(data);
                say('history-msg', 'Restored. Use Undo if that was the wrong one.', 'ok');
              } catch (ex) { say('history-msg', errorText(ex), 'error'); }
            },
          }, 'Restore'))))
        : h('p', { class: 'muted small' }, 'No earlier versions yet.'));
    } catch (ex) {
      historyBox.replaceChildren(h('p', { class: 'small error' }, errorText(ex)));
    }
  };

  // --- tags
  const tagRows = d.tags.map((t, idx) => h('div', { class: 'tag-row' + (t.cancel ? ' is-cancel' : '') },
    h('input', { type: 'color', value: t.color, 'aria-label': 'Colour', onchange: (e) => { t.color = e.target.value; changed(); render(); } }),
    h('input', { type: 'text', value: t.name, 'aria-label': 'Tag name', onchange: (e) => { t.name = e.target.value.trim() || 'Tag'; changed(); render(); } }),
    h('label', { class: 'tag-excl', title: 'Items with this tag still show in their section, but are not added to any totals or budgets.' },
      h('input', { type: 'checkbox', checked: t.exclude || t.cancel, disabled: t.cancel, onchange: (e) => { t.exclude = e.target.checked; changed(); render(); } }), h('span', { class: 'm-only' }, 'Leave out of totals')),
    h('label', { class: 'tag-excl', title: 'Cancelled: items keep their values but are left out of the totals and hidden, unless "Show cancelled items" is ticked.' },
      h('input', { type: 'checkbox', checked: t.cancel, onchange: (e) => { t.cancel = e.target.checked; changed(); render(); renderSettings(); } }), h('span', { class: 'm-only' }, 'Cancelled')),
    h('button', {
      class: 'icon', title: 'Delete tag', 'aria-label': 'Delete tag',
      onclick: () => {
        d.tags.splice(idx, 1);
        for (const s of d.sections) for (const it of s.items) it.tags = (it.tags || []).filter((x) => x !== t.id);
        changed(); render(); renderSettings();
      },
    }, '✕')));

  // --- backup / restore / import / export
  const restoreFile = h('input', { type: 'file', accept: '.json,application/json' });
  const restorePw = h('input', { type: 'password', autocomplete: 'off' });
  const paste = h('textarea', { rows: '5', spellcheck: 'false', placeholder: 'Paste spreadsheet cells here' });

  const backup = async () => {
    const enc = await encryptJSON(S.dek, S.data);
    download(`financevault-backup-${today()}.json`,
      JSON.stringify({ app: 'financevault', format: 2, salt: S.me.salt, iterations: S.me.iterations, wrap: S.me.wrap, ...enc }), 'application/json');
    localStorage.setItem(LAST_DOWNLOAD_KEY, String(Date.now()));
    renderSettings();
  };

  const restore = async () => {
    try {
      const file = restoreFile.files[0];
      if (!file) return say('restore-msg', 'Choose a backup file first.', 'error');
      const b = JSON.parse(await file.text());
      if (!b.iv || !b.ct) throw new Error('That is not a FinanceVault backup.');
      say('restore-msg', 'Decrypting…');
      const data = migrateData(await openBackup(b, restorePw.value));
      if (!Array.isArray(data.sections)) throw new Error('Backup contents are not valid.');
      if (!confirm('Replace all current data with this backup? (You can undo this.)')) return say('restore-msg', '');
      applyWholeData(data);
      say('restore-msg', 'Restored. Use Undo to go back.', 'ok');
    } catch (ex) {
      say('restore-msg', errorText(ex), 'error');
    }
  };

  const importPaste = () => {
    try {
      const data = importSheet(paste.value);
      if (!confirm(`Replace all current data with ${data.sections.length} imported sections? (You can undo this.)`)) return;
      data.settings = d.settings;
      data.entries = d.entries; // keep logged spending (it shows under "Other" if its item is gone)
      applyWholeData(data);
      say('import-msg', 'Imported.', 'ok');
    } catch (ex) {
      say('import-msg', ex.message, 'error');
    }
  };

  // ---- layout: a list of sections on the left, the chosen one on the right.
  const card = (title, desc, ...kids) => h('section', { class: 'set-card' },
    title ? h('h3', {}, title) : null, desc ? h('p', { class: 'set-desc' }, desc) : null, ...kids);
  const row = (title, desc, control) => h('div', { class: 'set-row' },
    h('div', { class: 'set-row-text' }, h('div', { class: 'set-row-title' }, title), desc ? h('div', { class: 'set-desc' }, desc) : null),
    h('div', { class: 'set-row-control' }, control));
  const field = (label, input) => h('label', { class: 'set-field' }, h('span', {}, label), input);

  const panes = {
    signin: () => [
      card('Your sign-in', 'Change your name or password. Your current password is needed for either.',
        h('form', { onsubmit: changeMe, class: 'set-form' },
          h('div', { class: 'set-grid' },
            field('Name', meName), field('Current password', pwCur),
            field('New password', pwNew), field('Confirm new password', pwNew2)),
          h('div', { class: 'btn-row' }, h('button', { type: 'submit', class: 'primary' }, 'Save')),
          msg('pw-msg'))),
      card('People', 'Everyone signs in with their own name and password. All passwords open the same encrypted data.',
        people,
        h('form', { onsubmit: addPerson, class: 'set-form' },
          h('div', { class: 'set-subtitle' }, 'Add a person'),
          h('div', { class: 'set-grid three' },
            field('Name', addName), field('Their password', addPw), field('Confirm their password', addPw2)),
          h('div', { class: 'btn-row' }, h('button', { type: 'submit' }, 'Add person'))),
        msg('people-msg')),
      apkCard(card)],

    prefs: () => [
      card('Security', null,
        row('Auto-lock', 'Locks FinanceVault after this many minutes without use. Applies to everyone.',
          h('label', { class: 'inline' },
            h('input', {
              type: 'number', min: '1', max: '240', class: 'narrow', 'aria-label': 'Minutes', value: d.settings.idleMinutes,
              onchange: (e) => { d.settings.idleMinutes = Math.min(240, Math.max(1, parseInt(e.target.value, 10) || 10)); e.target.value = d.settings.idleMinutes; changed(); },
            }), 'minutes')),
        bioRow(row)),
      card('This device', 'These only change the device you are using now.',
        row('Theme', 'Light or dark. "Same as this device" follows your computer or phone.',
          h('select', {
            'aria-label': 'Theme', value: localStorage.getItem(THEME_KEY) || 'system',
            onchange: (e) => { localStorage.setItem(THEME_KEY, e.target.value); applyTheme(e.target.value); },
          }, THEMES.map(([k, label]) => h('option', { value: k }, label)))),
        isPhone ? null : row('Text size', 'Makes everything bigger, for reading from further away. Your browser zoom (Ctrl and +) works too.',
          h('div', { class: 'seg text-size', role: 'radiogroup', 'aria-label': 'Text size' },
            TEXT_SIZES.map(([k, label, pct]) => {
              const on = String(textZoom) === String(Number(k));
              return h('button', {
                type: 'button', role: 'radio', 'aria-checked': String(on), class: on ? 'on' : '',
                onclick: () => { localStorage.setItem(TEXT_SIZE_KEY, k); applyTextSize(k); render(); renderSettings(); },
              }, label, h('span', { class: 'ts-pct' }, pct));
            }))),
        row('Start screen', 'What opens after unlocking, e.g. straight into Log spending on a phone.',
          h('select', {
            id: 'start-screen', 'aria-label': 'Start screen', value: startScreen(),
            onchange: (e) => localStorage.setItem(START_KEY, e.target.value),
          }, START_OPTIONS.map(([k, label]) => h('option', { value: k }, label)))),
        row('Show cancelled items', 'Show items with a Cancelled tag in the budget. They are never counted in totals.',
          h('input', { type: 'checkbox', class: 'switch', id: 'show-cancelled', 'aria-label': 'Show cancelled items', checked: showCancelled, onchange: (e) => { setShowCancelled(e.target.checked); render(); } }))),
      remindCard(card, row)],

    tags: () => [
      card(null, 'Colour-code items. "Leave out of totals" keeps an item visible but stops it counting. "Cancelled" also hides it.',
        d.tags.length ? h('div', { class: 'tag-table' },
          h('div', { class: 'tag-head' }, h('span', {}, 'Colour'), h('span', {}, 'Name'), h('span', {}, 'Leave out of totals'), h('span', {}, 'Cancelled'), h('span')),
          tagRows) : h('p', { class: 'set-desc' }, 'No tags yet.'),
        h('div', { class: 'btn-row' }, h('button', {
          onclick: () => { d.tags.push({ id: uid(), name: 'New tag', color: TAG_COLORS[d.tags.length % TAG_COLORS.length] }); changed(); render(); renderSettings(); },
        }, '+ Add tag')))],

    backups: () => {
      loadHistory();
      if (Date.now() - BHat > 5000) loadBackupHealth();
      return [
        backupHealthCard(card),
        card('Download a backup', 'Saves an encrypted copy to this device. It opens with the password you have when you make it.',
          h('div', { class: 'btn-row' }, h('button', { class: 'primary', onclick: backup }, 'Download encrypted backup'))),
        card('Restore a backup', 'Replaces everything with a backup file. Also takes files from the server\'s backups folder. You can undo it.',
          h('div', { class: 'set-grid' }, field('Backup file', restoreFile), field('Password it was made with', restorePw)),
          h('div', { class: 'btn-row' }, h('button', { onclick: restore }, 'Restore')),
          msg('restore-msg')),
        card('Earlier versions', 'The server keeps recent versions, encrypted. Going back to one is a normal change, so you can undo it.',
          historyBox, msg('history-msg'))];
    },

    data: () => [
      card('Import a bank statement', 'Log spending from your bank\'s CSV export. Payments are matched to your budget items, and you check them before anything is logged.',
        h('div', { class: 'btn-row' }, h('button', { class: 'primary', onclick: () => { $('settings').close(); openBankImport(); } }, 'Import a statement'))),
      card('Import from a spreadsheet', 'Copy cells from Excel or Google Sheets and paste them here. This replaces your budget; logged spending is kept.',
        paste, h('div', { class: 'btn-row' }, h('button', { onclick: importPaste }, 'Import and replace')), msg('import-msg')),
      card('Tax time', 'A July–June summary of dividends and franking credits, capital gains and spending, for your tax return.',
        h('div', { class: 'btn-row' }, h('button', { onclick: () => { $('settings').close(); openTaxReport(); } }, 'Open tax report'))),
      card('Export', 'A spreadsheet file of every item and its amounts. The file is not encrypted.',
        h('div', { class: 'btn-row' }, h('button', { onclick: exportCsv }, 'Export CSV')))],

    about: () => [
      card('FinanceVault', null,
        row('Version', SERVER.version === 'dev' ? 'Running from source, not a built image.' : SERVER.built ? 'Built ' + fmtDateTime(SERVER.built) : null,
          h('strong', { class: 'set-value' }, SERVER.version ? (SERVER.version === 'dev' ? 'dev' : 'v' + SERVER.version) : '…')),
        SERVER.commit ? row('Change', 'The exact code this server is running.',
          h('a', { href: `https://github.com/rusty1256/FinanceVault/commit/${SERVER.commit}`, target: '_blank', rel: 'noopener' }, SERVER.commit)) : null,
        SERVER.tsCert ? row('Tailscale certificate', `For ${SERVER.tsCert.names[0]}. Lets the Android app skip Tailscale on your home Wi-Fi.`,
          h('span', { class: 'set-value' }, 'Until ' + new Date(SERVER.tsCert.validTo).toLocaleDateString('en-AU', { dateStyle: 'medium' }))) : null,
        row('Share prices', SERVER.sharePrices === false ? 'Turned off on this server (SHARE_PRICES=off).' : 'From the ASX via Yahoo Finance, about 20 minutes delayed.',
          h('span', { class: 'set-value' }, SERVER.sharePrices === false ? 'Off' : 'On')),
        newerBuild()
          ? h('div', { class: 'set-row update-row' },
            h('div', { class: 'set-row-text' },
              h('div', { class: 'set-row-title' }, `v${newerBuild().version} is available`),
              h('div', { class: 'set-desc' }, 'On your server: Docker → Check for Updates → update FinanceVault. Your data is kept.')),
            h('div', { class: 'set-row-control' }, h('a', { href: `https://github.com/rusty1256/FinanceVault/compare/${SERVER.commit}...main`, target: '_blank', rel: 'noopener' }, 'What\'s new')))
          : row('Updates', SERVER.updateCheck === false ? 'Update checks are off on this server (UPDATE_CHECK=off).'
            : SERVER.latest ? 'You have the newest version. To update later: Docker → Check for Updates on your server.' : 'Update the container on your server (Docker → Check for Updates) to get new versions.',
          h('a', { href: 'https://github.com/rusty1256/FinanceVault/commits/main', target: '_blank', rel: 'noopener' }, 'What\'s new'))),
      // Only inside the Android app, which provides window.FinanceVaultApp.
      APP?.openConnectionSettings ? card('Android app', null,
        row('App version', null, h('strong', { class: 'set-value' }, APP_VERSION ? 'v' + APP_VERSION : 'unknown')),
        h('div', { class: 'btn-row' },
          typeof APP.checkForUpdates === 'function' ? h('button', { class: 'primary', onclick: () => APP.checkForUpdates() }, 'Check for updates') : null,
          h('button', { onclick: () => APP.openConnectionSettings() }, 'Connection settings')),
        h('p', { class: 'set-desc' }, 'Connection settings change the server address or sign this phone out of Tailscale.')) : null],
  };
  if (!panes[setPane]) setPane = 'signin';
  const pick = (k) => { setPane = k; renderSettings(); $('settings-body').querySelector('.set-pane').scrollTop = 0; $('settings-body').querySelector('.set-tab.on')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }); };

  $('settings-body').replaceChildren(
    h('nav', { class: 'set-nav', 'aria-label': 'Settings sections' }, SET_PANES.map(([k, label]) =>
      h('button', { class: 'set-tab' + (setPane === k ? ' on' : ''), 'aria-current': setPane === k ? 'page' : null, onclick: () => pick(k) },
        navIcon(k), h('span', {}, label)))),
    h('div', { class: 'set-pane' }, h('h2', { class: 'set-pane-title' }, SET_PANES.find(([k]) => k === setPane)[1]), panes[setPane]()));
}

// ------------------------------------------------------------ bank statement import
// A CSV from the bank is read in this browser only. Each payment is matched to a
// budget item (a remembered match, else the item's provider or name in the
// description), payments already logged are left unticked, and the ticked ones
// are logged as spending. Picking an item for a payment remembers it for next time.

/** Split CSV text into rows of cells (quotes, commas inside quotes, CRLF). */
function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c;
    } else if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.some((x) => x.trim())) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((x) => x.trim())) rows.push(row);
  return rows.map((r) => r.map((x) => x.trim()));
}

const MONTHS3 = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
/** A bank date (31/12/2026, 2026-12-31, 31 Dec 2026, 31-Dec-26) as YYYY-MM-DD, or ''. */
function bankDate(v) {
  const s = String(v || '').trim();
  let m = /^(\d{4})-(\d{1,2})-(\d{1,2})/.exec(s);
  if (m) return `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
  m = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})$/.exec(s);
  if (m) { const y = m[3].length === 2 ? '20' + m[3] : m[3]; return `${y}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`; }
  m = /^(\d{1,2})[\s-]([A-Za-z]{3})[A-Za-z]*[\s-](\d{2,4})$/.exec(s);
  if (m && MONTHS3.includes(m[2].toLowerCase())) {
    const y = m[3].length === 2 ? '20' + m[3] : m[3];
    return `${y}-${String(MONTHS3.indexOf(m[2].toLowerCase()) + 1).padStart(2, '0')}-${m[1].padStart(2, '0')}`;
  }
  return '';
}
const bankNum = (v) => {
  const s = String(v || '').replace(/[$,\s]/g, '');
  if (!s) return null;
  const neg = /^\(.*\)$/.test(s) || /DR$/i.test(s);
  const n = parseFloat(s.replace(/[()]/g, '').replace(/(CR|DR)$/i, ''));
  return Number.isFinite(n) ? (neg ? -Math.abs(n) : n) : null;
};

/** Find the date, description and amount (or debit/credit) columns. */
function bankColumns(rows) {
  const head = rows[0].map((x) => x.toLowerCase());
  const find = (...words) => head.findIndex((x) => words.some((w) => x.includes(w)));
  const hasHeader = head.some((x) => /date|description|narrative|details|amount|debit|credit|transaction/.test(x)) && !bankDate(rows[0][0]);
  if (hasHeader) {
    const c = {
      date: find('date'), desc: find('description', 'narrative', 'details', 'transaction', 'payee', 'memo', 'particulars'),
      amount: find('amount', 'value'), debit: find('debit', 'withdraw', 'money out', 'paid out'), credit: find('credit', 'deposit', 'money in', 'paid in'),
    };
    if (c.date >= 0 && c.desc >= 0 && (c.amount >= 0 || c.debit >= 0)) return { ...c, skip: 1 };
  }
  // No header (e.g. CommBank: date, amount, description, balance): guess from the cells.
  const sample = rows.slice(0, 20);
  const width = Math.max(...sample.map((r) => r.length));
  const score = (i, fn) => sample.filter((r) => fn(r[i])).length;
  const cols = [...Array(width).keys()];
  const date = cols.find((i) => score(i, bankDate) >= sample.length * 0.8);
  const nums = cols.filter((i) => i !== date && score(i, (v) => bankNum(v) != null) >= sample.length * 0.8);
  const texts = cols.filter((i) => i !== date && !nums.includes(i));
  const desc = texts.sort((a, b) => sample.reduce((t, r) => t + (r[b] || '').length, 0) - sample.reduce((t, r) => t + (r[a] || '').length, 0))[0];
  if (date == null || desc == null || !nums.length) return null;
  return { date, desc, amount: nums[0], debit: -1, credit: -1, skip: 0 };
}

/** The part of a description that names the payee: letters only, first two words. */
const bankKey = (desc) => String(desc).toUpperCase().replace(/[^A-Z&' ]+/g, ' ').replace(/\b(VISA|EFTPOS|DEBIT|PURCHASE|CARD|PAYMENT|DIRECT|TRANSFER|POS|AUS|AU|PTY|LTD|VALUE DATE)\b/g, ' ')
  .trim().split(/\s+/).filter((w) => w.length > 1).slice(0, 2).join(' ');

function bankMatch(desc) {
  const up = desc.toUpperCase();
  const rule = (S.data.bankRules || []).find((r) => r.match && up.includes(r.match));
  if (rule && itemLoc(rule.item)) return { id: rule.item, how: 'remembered' };
  let best = null;
  for (const s of S.data.sections) for (const it of s.items) {
    if (isCancelled(it)) continue;
    for (const w of [it.provider, it.name]) {
      const k = String(w || '').trim().toUpperCase();
      if (k.length >= 3 && up.includes(k) && (!best || k.length > best.len)) best = { id: it.id, how: 'by name', len: k.length };
    }
  }
  return best;
}

// ---- Regular payments: payees paid about the same amount at a steady interval that aren't in the
// budget yet (subscriptions, bills). Unmatched payments from each statement are kept (encrypted, 400 days).
const titleCase = (k) => k.toLowerCase().replace(/\b[a-z]/g, (c) => c.toUpperCase());
const REG_FREQS = [['weekly', 6, 8, 3], ['fortnightly', 13, 16, 2], ['monthly', 26, 35, 2], ['quarterly', 85, 97, 2], ['yearly', 350, 380, 2]];
const unmatchedLines = () => bank.lines.filter((l) => l.out && !l.item && !l.done).map((l) => ({ k: bankKey(l.desc), d: l.date, a: Math.round(l.amount * 100) / 100 })).filter((x) => x.k.length >= 3);
function rememberSeen() {
  const keyOf = (x) => `${x.k}|${x.d}|${x.a}`;
  const have = new Set((S.data.bankSeen || []).map(keyOf));
  const fresh = unmatchedLines().filter((x) => !have.has(keyOf(x)));
  if (!fresh.length) return;
  const cutoff = isoDate(new Date(Date.now() - 400 * DAY_MS));
  S.data.bankSeen = [...(S.data.bankSeen || []), ...fresh].filter((x) => x.d >= cutoff).slice(-1500);
  changed();
}
function regularPayments() {
  if (!bank) return [];
  const ignore = new Set(S.data.bankIgnore || []);
  const ruled = new Set((S.data.bankRules || []).map((r) => r.match));
  const pool = new Map();
  const add = (x) => {
    if (!x.k || x.k.length < 3 || ignore.has(x.k) || ruled.has(x.k)) return;
    const g = pool.get(x.k) || new Map();
    g.set(`${x.d}|${x.a}`, x);
    pool.set(x.k, g);
  };
  (S.data.bankSeen || []).forEach(add);
  unmatchedLines().forEach(add);
  const out = [];
  for (const [k, g] of pool) {
    const list = [...g.values()].sort((a, b) => a.d.localeCompare(b.d));
    if (list.length < 2) continue;
    const gaps = list.slice(1).map((x, i) => (Date.parse(x.d) - Date.parse(list[i].d)) / DAY_MS).sort((a, b) => a - b);
    const gap = gaps[Math.floor(gaps.length / 2)];
    const f = REG_FREQS.find(([, lo, hi, min]) => gap >= lo && gap <= hi && list.length >= min);
    if (!f) continue;
    const amounts = list.map((x) => x.a).sort((a, b) => a - b);
    const mid = amounts[Math.floor(amounts.length / 2)];
    if (amounts.some((a) => Math.abs(a - mid) > mid * 0.15 + 0.01)) continue;
    const last = list.at(-1);
    out.push({ k, name: titleCase(k), freq: f[0], amount: last.a, n: list.length, last: last.d });
  }
  return out.sort((a, b) => b.n - a.n || a.name.localeCompare(b.name));
}
function addRegular(r, sectionId) {
  const sec = S.data.sections.find((x) => x.id === sectionId) || S.data.sections[0];
  if (!sec) return;
  const it = newItem();
  const next = nextOccurrence(r.last, r.freq);
  Object.assign(it, { name: r.name, amount: r.amount, freq: r.freq, nextDue: next ? isoDate(next) : '' });
  sec.items.push(it);
  S.data.bankRules = [...(S.data.bankRules || []).filter((x) => x.match !== r.k), { id: uid(), match: r.k, item: it.id }];
  for (const l of bank.lines) if (l.out && !l.item && !l.done && bankKey(l.desc) === r.k) { l.item = it.id; l.on = !l.dup; l.how = 'new item'; }
  changed(); render(); renderBank();
  setStatus(`Added ${r.name} to ${sec.name || 'the budget'}`, 'ok');
}
function regularBox() {
  const regs = regularPayments();
  if (!regs.length) return null;
  const def = (S.data.sections.find((x) => /subscri|bill/i.test(x.name)) || S.data.sections[0])?.id || '';
  return h('div', { class: 'reg-box' },
    h('h3', {}, 'Regular payments not in your budget'),
    h('p', { class: 'muted small' }, 'These look like subscriptions or bills: about the same amount, paid at a steady interval. Add one and its payments here are logged to it.'),
    regs.map((r) => {
      const sel = h('select', { 'aria-label': `Section for ${r.name}`, value: def }, S.data.sections.map((x) => h('option', { value: x.id }, x.name || 'Untitled')));
      return h('div', { class: 'reg-row' },
        h('div', { class: 'reg-text' }, h('strong', {}, r.name),
          h('span', { class: 'muted small' }, `${money(r.amount)} ${FREQ[r.freq].label.toLowerCase()} · seen ${plural(r.n, 'time')}, last ${fmtShort(r.last)}`)),
        sel,
        h('button', { onclick: () => addRegular(r, sel.value) }, 'Add to budget'),
        h('button', { class: 'link', onclick: () => { S.data.bankIgnore = [...(S.data.bankIgnore || []), r.k]; changed(); renderBank(); } }, 'Not a bill'));
    }));
}

function readStatement(text) {
  const rows = parseCsv(text);
  if (rows.length < 1) throw new Error('That file has no rows.');
  const c = bankColumns(rows);
  if (!c) throw new Error('Could not find the date, description and amount columns. Is this a CSV export of transactions?');
  const out = [];
  for (const r of rows.slice(c.skip)) {
    const date = bankDate(r[c.date]);
    if (!date) continue;
    let amount = c.amount >= 0 ? bankNum(r[c.amount]) : null;
    if (c.debit >= 0) {
      const d = bankNum(r[c.debit]), cr = c.credit >= 0 ? bankNum(r[c.credit]) : null;
      if (d) amount = -Math.abs(d); else if (cr) amount = Math.abs(cr);
    }
    if (amount == null || amount === 0) continue;
    out.push({ date, desc: r[c.desc] || '', amount });
  }
  if (!out.length) throw new Error('No transactions found in that file.');
  return out;
}

let bank = null; // { lines: [{ date, desc, amount, item, how, dup, on }], file, showIn }

function bankDialog() {
  let d = $('bankdlg');
  if (!d) {
    d = h('dialog', { id: 'bankdlg', class: 'wide-dlg' },
      h('form', { method: 'dialog', class: 'dialog-head' }, h('h2', {}, 'Import a bank statement'), h('button', { class: 'icon', 'aria-label': 'Close' }, '✕')),
      h('div', { id: 'bank-body' }));
    document.body.append(d);
  }
  return d;
}

function openBankImport() {
  bank = null;
  renderBank();
  bankDialog().showModal();
}

/** Split payments: one { date, total } per split, for spotting a statement line already logged. */
const splitTotals = () => { const m = new Map(); for (const e of S.data.entries) if (e.split) { const g = m.get(e.split) || { date: e.date, total: 0 }; g.total += amt(e); m.set(e.split, g); } return [...m.values()]; };
function prepareLines(list) {
  return list.map((l) => {
    const m = l.amount < 0 ? bankMatch(l.desc) : null;
    const amount = Math.abs(l.amount);
    const dup = m && S.data.entries.some((e) => e.item === m.id && Math.abs(amt(e) - amount) < 0.005
      && Math.abs(Date.parse(e.date) - Date.parse(l.date)) <= 3 * 86400000);
    // A payment you split before: its parts add up to this amount, on about the same date.
    const near = (e) => Math.abs(Date.parse(e.date) - Date.parse(l.date)) <= 3 * 86400000;
    const splitDup = l.amount < 0 && splitTotals().some((g) => Math.abs(g.total - amount) < 0.005 && near(g));
    if (splitDup) return { ...l, amount, out: true, item: '', how: '', dup: true, done: true, on: false };
    return { ...l, amount, out: l.amount < 0, item: m?.id || '', how: m?.how || '', dup: Boolean(dup), on: Boolean(m) && !dup };
  });
}

function renderBank() {
  const body = $('bank-body') || (bankDialog(), $('bank-body'));
  const err = h('p', { class: 'error small', role: 'alert' });
  if (!bank) {
    const file = h('input', { type: 'file', accept: '.csv,text/csv', 'aria-label': 'Statement file' });
    file.addEventListener('change', async () => {
      try {
        const f = file.files[0];
        if (!f) return;
        bank = { file: f.name, showIn: false, lines: prepareLines(readStatement(await f.text())) };
        rememberSeen();
        renderBank();
      } catch (e) { err.textContent = e.message; }
    });
    const rules = S.data.bankRules || [];
    body.replaceChildren(h('div', { class: 'bank-start' },
      h('p', {}, 'Download your transactions from internet banking as a CSV file, then choose it here. FinanceVault finds the payments that match your budget items and logs them as spending.'),
      h('p', { class: 'muted small' }, 'The file is read in this browser only; it is never sent anywhere. Payments already logged (same item, amount and date within 3 days) are left out.'),
      h('label', { class: 'set-field' }, h('span', {}, 'Statement (CSV)'), file),
      err,
      rules.length ? h('p', { class: 'muted small' }, `${plural(rules.length, 'remembered match', )}. `,
        h('button', { class: 'link small', onclick: () => { if (confirm('Forget all remembered matches?')) { S.data.bankRules = []; changed(); renderBank(); } } }, 'Forget them')) : null));
    return;
  }
  const lines = bank.lines.filter((l) => l.out || bank.showIn);
  const chosen = bank.lines.filter((l) => l.on && l.item);
  const total = chosen.reduce((t, l) => t + l.amount, 0);
  const options = [h('option', { value: '' }, '— skip —'), h('option', { value: '__split' }, 'Split between items…'), ...S.data.sections.map((s) => h('optgroup', { label: s.name || 'Untitled' },
    s.items.filter((it) => !isCancelled(it)).map((it) => h('option', { value: it.id }, itemLabel(s, it)))))];
  const rowEl = (l) => h('tr', { class: (l.on && l.item ? 'on' : '') + (l.dup ? ' dup' : '') },
    h('td', {}, h('input', { type: 'checkbox', 'aria-label': 'Log this payment', checked: l.on && Boolean(l.item), disabled: !l.item || l.done,
      onchange: (e) => { l.on = e.target.checked; renderBank(); } })),
    h('td', { class: 'nowrap' }, fmtYmd(l.date)),
    h('td', { class: 'bank-desc' }, l.desc),
    h('td', { class: 'num nowrap' + (l.out ? '' : ' pos') }, (l.out ? '' : '+') + money(l.amount)),
    h('td', {}, l.done ? h('span', { class: 'muted small' }, 'Split and logged') : h('select', {
      'aria-label': 'Log as', value: l.item,
      onchange: (e) => {
        if (e.target.value === '__split') {
          e.target.value = l.item;
          openLog({ split: true, amount: l.amount, date: l.date, note: l.desc.slice(0, 80), onDone: () => { l.item = ''; l.on = false; l.done = true; l.how = ''; renderBank(); } });
          return;
        }
        l.item = e.target.value; l.on = Boolean(l.item); l.how = l.item ? 'you chose' : '';
        // Remember it, and apply it to other payments from the same payee in this file.
        const key = bankKey(l.desc);
        if (key.length >= 3) {
          S.data.bankRules = (S.data.bankRules || []).filter((r) => r.match !== key);
          if (l.item) S.data.bankRules.push({ id: uid(), match: key, item: l.item });
          changed();
          for (const o of bank.lines) if (o !== l && o.out && !o.item && bankKey(o.desc) === key) { o.item = l.item; o.on = !o.dup && Boolean(l.item); o.how = 'remembered'; }
        }
        renderBank();
      },
    }, options.map((o) => o.cloneNode(true)))),
    h('td', { class: 'muted small nowrap' }, l.dup ? 'already logged' : l.how));
  body.replaceChildren(
    h('div', { class: 'bank-bar' },
      h('span', {}, h('strong', {}, bank.file), h('span', { class: 'muted' }, ` · ${plural(bank.lines.filter((l) => l.out).length, 'payment')}, ${chosen.length} to log (${money(total)})`)),
      h('div', { class: 'spacer' }),
      h('label', { class: 'inline small' }, h('input', { type: 'checkbox', checked: bank.showIn, onchange: (e) => { bank.showIn = e.target.checked; renderBank(); } }), 'Show money in'),
      h('button', { onclick: () => { bank = null; renderBank(); } }, 'Choose another file')),
    regularBox(),
    h('div', { class: 'table-wrap bank-table-wrap' }, h('table', { class: 'bank-table' },
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Log')), h('th', { scope: 'col' }, 'Date'), h('th', { scope: 'col' }, 'Description'),
        h('th', { scope: 'col', class: 'num' }, 'Amount'), h('th', { scope: 'col' }, 'Log as'), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Match')))),
      h('tbody', {}, lines.map(rowEl)))),
    h('div', { class: 'bank-foot' },
      h('p', { class: 'muted small' }, 'Pick an item for a payment and FinanceVault remembers it for that payee next time.'),
      h('div', { class: 'spacer' }),
      h('button', { class: 'primary', disabled: !chosen.length, onclick: () => {
        for (const l of chosen) {
          const loc = itemLoc(l.item);
          if (!loc) continue;
          S.data.entries.push({ id: uid(), date: l.date, amount: Math.round(l.amount * 100) / 100, note: l.desc.slice(0, 80), item: loc.it.id, section: loc.s.id, by: S.me.id });
        }
        changed(); render();
        const n = chosen.length;
        bank = null;
        $('bankdlg').close();
        setStatus(`Logged ${plural(n, 'payment')} from the statement`, 'ok');
      } }, chosen.length ? `Log ${plural(chosen.length, 'payment')}` : 'Nothing to log')));
}

function applyWholeData(data) {
  reconcile(S.data, data);
  changed();
  render();
}

/** Decrypt a backup file: a downloaded backup, a server backup (any person's password), or the old format. */
async function openBackup(b, password) {
  if (b.wrap) {
    const { kek } = await deriveKeys(password, b.salt, b.iterations);
    return decryptJSON(await unwrapDataKey(kek, b.wrap), b);
  }
  if (Array.isArray(b.users)) {
    for (const u of b.users) {
      try {
        const { kek } = await deriveKeys(password, u.salt, u.iterations);
        return await decryptJSON(await unwrapDataKey(kek, u.wrap), b);
      } catch { /* try the next person */ }
    }
    throw Object.assign(new Error('Could not decrypt. Wrong password?'), { name: 'OperationError' });
  }
  const { kek } = await deriveKeys(password, b.salt, b.iterations); // old single-password format
  return decryptJSON(kek, b);
}

function exportCsv() {
  if (!confirm('The CSV file is NOT encrypted. Anyone who gets the file can read it. Continue?')) return;
  const safe = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // stop spreadsheet formula injection
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const NUMERIC = new Set([8, 10, 11, 12, 13]);
  const lines = [['Section', 'Account', 'Group', 'Item', 'Provider', 'Next due', 'Tag', 'Notes', 'Amount', 'Frequency', 'Week', 'Month', 'Quarter', 'Year']];
  for (const s of S.data.sections) for (const it of s.items) {
    const p = periods(toYearly(it.amount, it.freq)).map((n) => n.toFixed(2));
    const next = nextOccurrence(it.nextDue, it.freq);
    lines.push([s.name, s.account, s.groups.find((g) => g.id === it.group)?.name || '', it.name, it.provider,
      next ? isoDate(next) : '', (it.tags || []).map((id) => tagById(id)?.name).filter(Boolean).join('; '), it.notes || '', Number(it.amount || 0).toFixed(2), FREQ[it.freq].label, ...p]);
  }
  for (const i of S.data.income) {
    const p = periods(toYearly(i.amount, i.freq)).map((n) => n.toFixed(2));
    lines.push(['Income', '', '', i.name, '', '', '', '', Number(i.amount || 0).toFixed(2), FREQ[i.freq].label, ...p]);
  }
  download('financevault-export.csv', lines.map((r) => r.map((c, idx) => (NUMERIC.has(idx) && r !== lines[0] ? c : safe(c))).join(',')).join('\r\n'), 'text/csv');
}

boot();
