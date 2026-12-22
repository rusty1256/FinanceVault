'use strict';
/*
 * FinanceVault server: zero-knowledge storage for an encrypted budget.
 *
 * The server never sees a password, a name or any figure. The data is
 * encrypted in the browser with a random data key (DEK). Each person has
 * their own password; the browser derives from it (PBKDF2 -> HKDF) a key
 * that wraps the DEK, plus an "auth key" sent as a bearer token. The server
 * stores SHA-256(authKey), the wrapped DEK and the ciphertext.
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const tls = require('tls');

const PORT = parseInt(process.env.PORT || '8443', 10);
const DATA_DIR = process.env.DATA_DIR || '/data';
const TLS_MODE = (process.env.TLS || 'self-signed').toLowerCase(); // self-signed | custom | off
const TLS_CERT = process.env.TLS_CERT || path.join(DATA_DIR, 'tls', 'cert.pem');
const TLS_KEY = process.env.TLS_KEY || path.join(DATA_DIR, 'tls', 'key.pem');
// Optional: the server's Tailscale (ts.net) certificate. When present, it is shown to
// anyone asking for that name, so the app can use the home address directly.
const TS_CERT = path.join(DATA_DIR, 'tls', 'tailscale.crt');
const TS_KEY = path.join(DATA_DIR, 'tls', 'tailscale.key');
const TRUST_PROXY = (process.env.TRUST_PROXY || 'false').toLowerCase() === 'true';
const KEEP_BACKUPS = Math.max(1, parseInt(process.env.KEEP_BACKUPS || '30', 10));
const MIRROR_DIR = process.env.MIRROR_DIR || '';
const MIRROR_DAYS = Math.max(1, parseInt(process.env.MIRROR_DAYS || '30', 10));
// Share prices for the Shares view, from Yahoo Finance. Set SHARE_PRICES=off to never
// contact it (prices then can't update).
const SHARE_PRICES = (process.env.SHARE_PRICES || 'on').toLowerCase() !== 'off';
// Ask GitHub now and then whether a newer image has been built (Settings → About).
// Set UPDATE_CHECK=off to never contact it.
const UPDATE_CHECK = (process.env.UPDATE_CHECK || 'on').toLowerCase() !== 'off';

// Build details, set by the image build (see Dockerfile); "dev" when run from source.
const BUILD = {
  version: process.env.FV_VERSION || 'dev',
  commit: (process.env.FV_COMMIT || '').slice(0, 7),
  built: process.env.FV_BUILT || '',
};

const VAULT_FILE = path.join(DATA_DIR, 'vault.json');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
// The result of the last restore check (a browser decrypts the backups and reports back).
const RESTORE_CHECK_FILE = path.join(DATA_DIR, 'restore-check.json');

// The Android app, uploaded in Settings, so people on your network can download it from /app.apk.
const APK_DIR = path.join(DATA_DIR, 'app');
const APK_FILE = path.join(APK_DIR, 'FinanceVault.apk');
const APK_INFO = path.join(APK_DIR, 'app.json');
const MAX_APK = 64 * 1024 * 1024;
function apkInfo() {
  try {
    const st = fs.statSync(APK_FILE);
    let meta = {};
    try { meta = JSON.parse(fs.readFileSync(APK_INFO, 'utf8')); } catch { /* none */ }
    return { version: meta.version || '', size: st.size, uploadedAt: meta.uploadedAt || st.mtime.toISOString() };
  } catch { return null; }
}
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY = 8 * 1024 * 1024;
const MAX_USERS = 10;
const DEFAULT_ITERATIONS = 600000;

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/crypto.js': ['crypto.js', 'text/javascript; charset=utf-8'],
  '/model.js': ['model.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/favicon.svg': ['favicon.svg', 'image/svg+xml'],
  '/manifest.webmanifest': ['manifest.webmanifest', 'application/manifest+json'],
};
const staticCache = {};
for (const [, [file]] of Object.entries(STATIC)) {
  staticCache[file] = fs.readFileSync(path.join(PUBLIC_DIR, file));
}

// ---------------------------------------------------------------- storage
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BACKUP_DIR, { recursive: true });
// The mirror folder may be missing or unwritable (an unmounted share): report it rather than stop.
const mirrorState = { error: '', errorAt: 0 };
if (MIRROR_DIR) {
  try { fs.mkdirSync(MIRROR_DIR, { recursive: true }); } catch (e) { mirrorState.error = e.message; mirrorState.errorAt = Date.now(); console.error('[mirror] folder unusable:', e.message); }
}

let vault = null;
if (fs.existsSync(VAULT_FILE)) vault = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8'));
const isLegacy = () => vault && vault.format === 1;

function writeAtomic(file, text) {
  const tmp = file + '.' + crypto.randomBytes(6).toString('hex') + '.tmp';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

function prune(dir, pattern, keep) {
  const files = fs.readdirSync(dir).filter((f) => pattern.test(f)).sort();
  for (const f of files.slice(0, Math.max(0, files.length - keep))) fs.unlinkSync(path.join(dir, f));
}

function persist(next) {
  if (vault) {
    // Keep the previous version as an encrypted backup (this is the in-app history).
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    writeAtomic(path.join(BACKUP_DIR, `vault-${stamp}-v${vault.version}.json`), JSON.stringify(vault));
    prune(BACKUP_DIR, /^vault-.*\.json$/, KEEP_BACKUPS);
  }
  const text = JSON.stringify(next);
  writeAtomic(VAULT_FILE, text);
  vault = next;
  copyToMirror(text);
}

/** Write the off-server copy. Returns true when it worked. */
function copyToMirror(text) {
  if (!MIRROR_DIR) return false;
  try {
    fs.mkdirSync(MIRROR_DIR, { recursive: true });
    writeAtomic(path.join(MIRROR_DIR, 'vault.json'), text);
    writeAtomic(path.join(MIRROR_DIR, `vault-${new Date().toISOString().slice(0, 10)}.json`), text);
    prune(MIRROR_DIR, /^vault-\d{4}-\d{2}-\d{2}\.json$/, MIRROR_DAYS);
    mirrorState.error = ''; mirrorState.errorAt = 0;
    return true;
  } catch (e) {
    mirrorState.error = e.message; mirrorState.errorAt = Date.now();
    console.error('[mirror] write failed:', e.message);
    return false;
  }
}

const mtime = (f) => { try { return fs.statSync(f).mtimeMs; } catch { return 0; } };
const freeBytes = (dir) => { try { const st = fs.statfsSync(dir); return st.bavail * st.bsize; } catch { return null; } };
const readRestoreCheck = () => { try { return JSON.parse(fs.readFileSync(RESTORE_CHECK_FILE, 'utf8')); } catch { return null; } };
/** The encrypted backups a restore check opens: the newest server backup and the off-server copy, read fresh from disk. */
function restoreFiles() {
  const pick = (v) => ({ version: v.version, updatedAt: v.updatedAt, iv: v.iv, ct: v.ct });
  const out = { history: null, mirror: null, mirrorEnabled: Boolean(MIRROR_DIR) };
  const files = fs.readdirSync(BACKUP_DIR).filter((x) => HISTORY_FILE.test(x)).sort().reverse();
  for (const name of files) {
    try {
      const v = JSON.parse(fs.readFileSync(path.join(BACKUP_DIR, name), 'utf8'));
      if (v.format === 2) { out.history = { file: name, ...pick(v) }; break; }
    } catch (e) { out.history = { file: name, error: 'unreadable: ' + e.message }; break; }
  }
  if (MIRROR_DIR) {
    try { out.mirror = pick(JSON.parse(fs.readFileSync(path.join(MIRROR_DIR, 'vault.json'), 'utf8'))); } catch (e) { out.mirror = { error: e.code === 'ENOENT' ? 'no copy yet' : 'unreadable: ' + e.message }; }
  }
  return out;
}

/** How the backups are doing, for Settings → Backups & history. No contents, only times and counts. */
function backupHealth() {
  const saved = mtime(VAULT_FILE);
  const hist = fs.readdirSync(BACKUP_DIR).filter((f) => /^vault-.*\.json$/.test(f));
  const out = {
    saved, version: vault?.version ?? 0,
    history: { count: hist.length, keep: KEEP_BACKUPS, newest: Math.max(0, ...hist.map((f) => mtime(path.join(BACKUP_DIR, f)))), free: freeBytes(DATA_DIR) },
    mirror: { enabled: Boolean(MIRROR_DIR) },
    restoreCheck: readRestoreCheck(),
  };
  if (MIRROR_DIR) {
    let days = [];
    try { days = fs.readdirSync(MIRROR_DIR).filter((f) => /^vault-\d{4}-\d{2}-\d{2}\.json$/.test(f)).sort(); } catch { /* reported below */ }
    let mirrorVersion = null;
    try { mirrorVersion = JSON.parse(fs.readFileSync(path.join(MIRROR_DIR, 'vault.json'), 'utf8')).version ?? null; } catch { /* none yet */ }
    out.mirror = {
      enabled: true, dir: MIRROR_DIR, last: mtime(path.join(MIRROR_DIR, 'vault.json')), version: mirrorVersion,
      upToDate: mirrorVersion != null && mirrorVersion === (vault?.version ?? null),
      days: days.length, keepDays: MIRROR_DAYS, oldest: days[0]?.slice(6, 16) || '', newest: days.at(-1)?.slice(6, 16) || '',
      error: mirrorState.error, errorAt: mirrorState.errorAt, free: freeBytes(MIRROR_DIR),
    };
  }
  return out;
}

// ------------------------------------------------------------ setup code
let setupCode = null;
function announceSetupCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(12);
  let s = '';
  for (let i = 0; i < 12; i++) s += alphabet[bytes[i] % alphabet.length];
  setupCode = `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`;
  console.log('');
  console.log('==================================================');
  console.log('  FinanceVault is not set up yet.');
  console.log(`  One-time setup code:  ${setupCode}`);
  console.log('==================================================');
  console.log('');
}
if (!vault) announceSetupCode();

// ---------------------------------------------------------- rate limiting
const failures = new Map(); // ip -> { count, until, last }
let globalFailures = [];
let globalLockUntil = 0;

function clientIp(req) {
  if (TRUST_PROXY) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) return String(xff).split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function lockRemaining(ip) {
  const now = Date.now();
  const f = failures.get(ip);
  return Math.max(f ? f.until - now : 0, globalLockUntil - now, 0);
}

function recordFailure(ip) {
  const now = Date.now();
  const f = failures.get(ip) || { count: 0, until: 0, last: 0 };
  f.count += 1;
  f.last = now;
  if (f.count >= 5) f.until = now + Math.min(60 * 60e3, 30e3 * 2 ** (f.count - 5));
  failures.set(ip, f);
  globalFailures = globalFailures.filter((t) => now - t < 15 * 60e3);
  globalFailures.push(now);
  if (globalFailures.length >= 50) globalLockUntil = now + 5 * 60e3;
  console.warn(`[auth] failed attempt from ${ip} (${f.count})`);
}

setInterval(() => {
  const cutoff = Date.now() - 24 * 3600e3;
  for (const [ip, f] of failures) if (f.last < cutoff && f.until < Date.now()) failures.delete(ip);
}, 3600e3).unref();

// ------------------------------------------------------------- validation
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
function b64(v, minBytes, maxBytes) {
  if (typeof v !== 'string' || !B64.test(v)) return null;
  const buf = Buffer.from(v, 'base64');
  if (buf.length < minBytes || buf.length > maxBytes) return null;
  return buf;
}
const validIterations = (n) => Number.isInteger(n) && n >= 100000 && n <= 10000000;
const hashAuth = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const sealed = (o, max) => o && typeof o === 'object' && b64(o.iv, 12, 12) && b64(o.ct, 16, max) ? { iv: o.iv, ct: o.ct } : null;
const isUserKey = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);

/** Validates a new/updated credential record from the client. */
function parseUser(body) {
  if (!body || !isUserKey(body.userKey) || !b64(body.salt, 16, 64) || !validIterations(body.iterations)) return null;
  const auth = b64(body.auth, 32, 32);
  const wrap = sealed(body.wrap, 128);
  const name = sealed(body.name, 1024);
  if (!auth || !wrap || !name) return null;
  return { userKey: body.userKey, salt: body.salt, iterations: body.iterations, authHash: hashAuth(auth), wrap, name };
}

const isHex = (v, len) => typeof v === 'string' && v.length === len && /^[0-9a-f]+$/.test(v);
const isStamp = (v) => typeof v === 'string' && v.length <= 40 && !Number.isNaN(Date.parse(v));
const validVersion = (n) => Number.isInteger(n) && n >= 1 && n < 1e12;

/** Validates a whole vault file for restore and rebuilds it from known fields only. */
function parseVaultFile(v) {
  if (!v || typeof v !== 'object') return null;
  const data = sealed(v, MAX_BODY);
  if (!data || !validVersion(v.version)) return null;
  const updatedAt = isStamp(v.updatedAt) ? v.updatedAt : now();
  if (v.format === 1) {
    if (!b64(v.salt, 16, 64) || !validIterations(v.iterations) || !isHex(v.authHash, 64)) return null;
    return { format: 1, salt: v.salt, iterations: v.iterations, authHash: v.authHash, version: v.version, ...data, updatedAt };
  }
  if (v.format !== 2 || !isHex(v.pepper, 64) || !Array.isArray(v.users) || v.users.length < 1 || v.users.length > MAX_USERS) return null;
  const users = [];
  for (const u of v.users) {
    const wrap = u && sealed(u.wrap, 128);
    const name = u && sealed(u.name, 1024);
    if (!wrap || !name || !isHex(u.id, 16) || !isUserKey(u.userKey) || !b64(u.salt, 16, 64)
      || !validIterations(u.iterations) || !isHex(u.authHash, 64)) return null;
    users.push({ id: u.id, userKey: u.userKey, salt: u.salt, iterations: u.iterations, authHash: u.authHash,
      wrap, name, createdAt: isStamp(u.createdAt) ? u.createdAt : now() });
  }
  if (new Set(users.map((u) => u.id)).size !== users.length || new Set(users.map((u) => u.userKey)).size !== users.length) return null;
  return { format: 2, pepper: v.pepper, version: v.version, ...data, updatedAt, users };
}

/** Returns the user record (or {legacy:true}) for a valid bearer token, else null. */
function authenticate(req) {
  if (!vault) return null;
  const m = /^Bearer ([A-Za-z0-9+/=]+)$/.exec(req.headers.authorization || '');
  const key = m && b64(m[1], 32, 32);
  if (!key) return null;
  const got = Buffer.from(hashAuth(key), 'hex');
  const eq = (hex) => crypto.timingSafeEqual(got, Buffer.from(hex, 'hex'));
  if (isLegacy()) return eq(vault.authHash) ? { legacy: true } : null;
  let found = null;
  for (const u of vault.users) if (eq(u.authHash)) found = u; // no early exit: constant work
  return found;
}

// ------------------------------------------------------------------- http
function securityHeaders(res) {
  res.setHeader('Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
    "connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-store');
  // No Strict-Transport-Security: the server has no plain-http side, and HSTS would stop
  // the Android app accepting the server's own certificate at its home address.
}

function send(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

function readRaw(req, max) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > max) {
        reject(Object.assign(new Error('That file is too big'), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (!/^application\/json/i.test(req.headers['content-type'] || '')) {
      return reject(Object.assign(new Error('Content-Type must be application/json'), { status: 415 }));
    }
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

const now = () => new Date().toISOString();
const newId = () => crypto.randomBytes(8).toString('hex');
const publicUsers = () => vault.users.map((u) => ({ id: u.id, name: u.name, createdAt: u.createdAt }));
const HISTORY_FILE = /^vault-[0-9TZ-]+-v\d+\.json$/;

// ------------------------------------------------------------ share prices
// The page sends only ASX codes (never units or amounts: those stay encrypted), and
// the server asks Yahoo Finance for each, keeping answers for 15 minutes. If Yahoo
// can't be reached, the last price is returned marked stale. Codes are not logged.
const QUOTE_TTL = 15 * 60e3;
const quoteCache = new Map(); // code -> { at, q }

async function fetchQuote(code) {
  const r = await fetch(`https://query1.finance.yahoo.com/v8/finance/chart/${code}.AX?range=1d&interval=1d`, {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; FinanceVault)', Accept: 'application/json' },
    signal: AbortSignal.timeout(8000),
  });
  if (r.status === 404) return { error: 'Not found on the ASX' };
  if (!r.ok) throw new Error(`Yahoo answered ${r.status}`);
  const m = (await r.json())?.chart?.result?.[0]?.meta;
  if (!m || typeof m.regularMarketPrice !== 'number') return { error: 'Not found on the ASX' };
  const prev = m.chartPreviousClose ?? m.previousClose;
  return {
    price: m.regularMarketPrice,
    prevClose: typeof prev === 'number' ? prev : null,
    time: (m.regularMarketTime || 0) * 1000,
    name: String(m.longName || m.shortName || '').slice(0, 120),
  };
}

// Weekly closes and dividends for a share, for the value chart and dividend suggestions.
const historyCache = new Map(); // code -> { at, h }
const HISTORY_TTL = 12 * 60 * 60 * 1000;
async function fetchHistory(code) {
  const r = await fetch(`https://query1.finance.yahoo.com/v8/finance/chart/${code}.AX?range=10y&interval=1wk&events=div`, {
    headers: { 'User-Agent': 'Mozilla/5.0 (compatible; FinanceVault)', Accept: 'application/json' },
    signal: AbortSignal.timeout(10000),
  });
  if (r.status === 404) return { error: 'Not found on the ASX' };
  if (!r.ok) throw new Error(`Yahoo answered ${r.status}`);
  const res = (await r.json())?.chart?.result?.[0];
  if (!res) return { error: 'Not found on the ASX' };
  const ts = res.timestamp || [];
  const close = res.indicators?.quote?.[0]?.close || [];
  const closes = [];
  ts.forEach((t, i) => { if (typeof close[i] === 'number') closes.push([t * 1000, Math.round(close[i] * 10000) / 10000]); });
  const divs = Object.values(res.events?.dividends || {})
    .filter((d) => typeof d.amount === 'number' && typeof d.date === 'number')
    .map((d) => [d.date * 1000, d.amount]).sort((a, b) => a[0] - b[0]);
  return { closes, divs };
}
async function historyFor(code) {
  const c = historyCache.get(code);
  if (c && Date.now() - c.at < HISTORY_TTL) return c.h;
  try {
    const h = await fetchHistory(code);
    historyCache.set(code, { at: Date.now(), h });
    return h;
  } catch {
    if (c) return c.h;
    return { error: 'History not available right now' };
  }
}

// The newest image built from the main branch, from GitHub's list of workflow runs.
let latestBuild = { at: 0, v: null };
async function latestVersion() {
  if (!UPDATE_CHECK || BUILD.version === 'dev') return null;
  if (Date.now() - latestBuild.at < 6 * 60 * 60 * 1000) return latestBuild.v;
  latestBuild.at = Date.now();
  try {
    const r = await fetch('https://api.github.com/repos/rusty1256/FinanceVault/actions/workflows/docker.yml/runs?branch=main&status=success&per_page=1', {
      headers: { 'User-Agent': 'FinanceVault-server', Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(8000),
    });
    const run = r.ok ? (await r.json())?.workflow_runs?.[0] : null;
    if (run?.run_number) latestBuild.v = { version: `1.${run.run_number}`, commit: String(run.head_sha || '').slice(0, 7), built: run.updated_at || run.created_at || '' };
  } catch { /* try again later */ }
  return latestBuild.v;
}

async function quoteFor(code) {
  const c = quoteCache.get(code);
  if (c && Date.now() - c.at < QUOTE_TTL) return c.q;
  try {
    const q = await fetchQuote(code);
    quoteCache.set(code, { at: Date.now(), q });
    return q;
  } catch (e) {
    if (c && c.q.price != null) return { ...c.q, stale: true };
    return { error: 'Price not available right now', retry: true };
  }
}

async function api(req, res, url) {
  const route = url.pathname;
  const ip = clientIp(req);
  const method = req.method;

  // ---- public ----
  if (route === '/api/app-info' && method === 'GET') {
    const a = apkInfo();
    return send(res, 200, a ? { available: true, ...a } : { available: false });
  }

  if (route === '/api/meta' && method === 'GET') {
    if (!vault) return send(res, 200, { initialized: false });
    if (isLegacy()) return send(res, 200, { initialized: true, legacy: true, salt: vault.salt, iterations: vault.iterations });
    const u = url.searchParams.get('u') || '';
    if (!isUserKey(u)) return send(res, 400, { error: 'Bad request' });
    const user = vault.users.find((x) => x.userKey === u);
    if (user) return send(res, 200, { initialized: true, salt: user.salt, iterations: user.iterations });
    // Unknown name: answer with a stable fake salt so names can't be probed.
    const fake = crypto.createHmac('sha256', Buffer.from(vault.pepper, 'hex')).update(u).digest().subarray(0, 16);
    return send(res, 200, { initialized: true, salt: fake.toString('base64'), iterations: DEFAULT_ITERATIONS });
  }

  if (route === '/api/setup' && method === 'POST') {
    if (vault) return send(res, 409, { error: 'Already set up' });
    const wait = lockRemaining(ip);
    if (wait) return send(res, 429, { error: 'Too many attempts', retryAfter: Math.ceil(wait / 1000) });
    const body = await readJson(req);
    const code = String(body.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const want = setupCode.replace(/-/g, '');
    if (code.length !== want.length || !crypto.timingSafeEqual(Buffer.from(code), Buffer.from(want))) {
      recordFailure(ip);
      return send(res, 403, { error: 'Wrong setup code' });
    }
    const user = parseUser(body.user);
    const data = sealed(body, MAX_BODY);
    if (!user || !data) return send(res, 400, { error: 'Invalid setup payload' });
    persist({
      format: 2, pepper: crypto.randomBytes(32).toString('hex'), version: 1, ...data, updatedAt: now(),
      users: [{ id: newId(), ...user, createdAt: now() }],
    });
    setupCode = null;
    console.log('[setup] vault created');
    return send(res, 200, { version: 1 });
  }

  if (route === '/api/restore' && method === 'POST') {
    // Install a whole vault file (vault.json or a file from backups/) as-is, keeping everyone's sign-ins.
    if (vault) return send(res, 409, { error: 'Already set up' });
    const wait = lockRemaining(ip);
    if (wait) return send(res, 429, { error: 'Too many attempts', retryAfter: Math.ceil(wait / 1000) });
    const body = await readJson(req);
    const code = String(body.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const want = setupCode.replace(/-/g, '');
    if (code.length !== want.length || !crypto.timingSafeEqual(Buffer.from(code), Buffer.from(want))) {
      recordFailure(ip);
      return send(res, 403, { error: 'Wrong setup code' });
    }
    const next = parseVaultFile(body.vault);
    if (!next) return send(res, 400, { error: 'That file is not a complete FinanceVault vault file' });
    persist(next);
    setupCode = null;
    console.log(`[setup] vault restored from file (version ${next.version}${next.format === 2 ? `, ${next.users.length} people` : ', old format'})`);
    return send(res, 200, { version: next.version, format: next.format });
  }

  // ---- authenticated ----
  if (!vault) return send(res, 409, { error: 'Not set up' });
  const wait = lockRemaining(ip);
  if (wait) return send(res, 429, { error: 'Too many attempts', retryAfter: Math.ceil(wait / 1000) });
  const me = authenticate(req);
  if (!me) {
    recordFailure(ip);
    return send(res, 401, { error: 'Wrong name or password' });
  }
  failures.delete(ip);

  if (me.legacy) {
    if (route === '/api/vault' && method === 'GET') {
      return send(res, 200, { legacy: true, version: vault.version, iv: vault.iv, ct: vault.ct });
    }
    if (route === '/api/migrate' && method === 'POST') {
      const body = await readJson(req);
      const user = parseUser(body.user);
      const data = sealed(body, MAX_BODY);
      if (!user || !data) return send(res, 400, { error: 'Invalid payload' });
      persist({
        format: 2, pepper: crypto.randomBytes(32).toString('hex'), version: vault.version + 1, ...data, updatedAt: now(),
        users: [{ id: newId(), ...user, createdAt: now() }],
      });
      console.log('[setup] vault upgraded to per-person passwords');
      return send(res, 200, { version: vault.version });
    }
    return send(res, 409, { error: 'Vault needs upgrading' });
  }

  if (route === '/api/quotes' && method === 'GET') {
    if (!SHARE_PRICES) return send(res, 503, { error: 'Share prices are turned off on this server (SHARE_PRICES=off)' });
    const codes = [...new Set((url.searchParams.get('codes') || '').toUpperCase().split(',').filter(Boolean))];
    if (codes.length > 60 || !codes.every((c) => /^[A-Z0-9]{1,6}$/.test(c))) return send(res, 400, { error: 'Bad share codes' });
    const quotes = {};
    await Promise.all(codes.map(async (c) => { quotes[c] = await quoteFor(c); }));
    return send(res, 200, { quotes });
  }

  if (route === '/api/about' && method === 'GET') {
    return send(res, 200, { ...BUILD, sharePrices: SHARE_PRICES, updateCheck: UPDATE_CHECK, latest: await latestVersion(),
      tsCert: tsCert.ctx ? { names: tsCert.names, validTo: tsCert.validTo } : null });
  }

  if (route === '/api/price-history' && method === 'GET') {
    if (!SHARE_PRICES) return send(res, 503, { error: 'Share prices are turned off on this server (SHARE_PRICES=off)' });
    const code = (url.searchParams.get('code') || '').toUpperCase();
    if (!/^[A-Z0-9]{1,6}$/.test(code)) return send(res, 400, { error: 'Bad share code' });
    return send(res, 200, await historyFor(code));
  }

  if (route === '/api/version' && method === 'GET') {
    return send(res, 200, { version: vault.version, updatedAt: vault.updatedAt });
  }

  if (route === '/api/vault' && method === 'GET') {
    return send(res, 200, {
      version: vault.version, iv: vault.iv, ct: vault.ct, updatedAt: vault.updatedAt,
      me: { id: me.id, salt: me.salt, iterations: me.iterations, wrap: me.wrap },
      users: publicUsers(),
    });
  }

  if (route === '/api/vault' && method === 'PUT') {
    const body = await readJson(req);
    const data = sealed(body, MAX_BODY);
    if (!data) return send(res, 400, { error: 'Invalid payload' });
    if (body.version !== vault.version) return send(res, 409, { error: 'Changed elsewhere', version: vault.version });
    const version = vault.version + 1;
    persist({ ...vault, version, ...data, updatedAt: now() });
    return send(res, 200, { version });
  }

  if (route === '/api/users' && method === 'POST') {
    const user = parseUser(await readJson(req));
    if (!user) return send(res, 400, { error: 'Invalid payload' });
    if (vault.users.some((u) => u.userKey === user.userKey)) return send(res, 409, { error: 'That name is already used' });
    if (vault.users.length >= MAX_USERS) return send(res, 400, { error: 'Too many people' });
    persist({ ...vault, users: [...vault.users, { id: newId(), ...user, createdAt: now() }] });
    console.log('[auth] person added');
    return send(res, 200, { users: publicUsers() });
  }

  if (route === '/api/users/me' && method === 'PUT') {
    const user = parseUser(await readJson(req));
    if (!user) return send(res, 400, { error: 'Invalid payload' });
    if (vault.users.some((u) => u.id !== me.id && u.userKey === user.userKey)) return send(res, 409, { error: 'That name is already used' });
    persist({ ...vault, users: vault.users.map((u) => (u.id === me.id ? { ...u, ...user } : u)) });
    console.log('[auth] password changed');
    return send(res, 200, { users: publicUsers() });
  }

  const del = /^\/api\/users\/([0-9a-f]{16})$/.exec(route);
  if (del && method === 'DELETE') {
    if (del[1] === me.id) return send(res, 400, { error: 'You cannot remove yourself' });
    if (!vault.users.some((u) => u.id === del[1])) return send(res, 404, { error: 'Not found' });
    persist({ ...vault, users: vault.users.filter((u) => u.id !== del[1]) });
    console.log('[auth] person removed');
    return send(res, 200, { users: publicUsers() });
  }

  if (route === '/api/app-file' && method === 'PUT') {
    const buf = await readRaw(req, MAX_APK);
    // An APK is a zip file: it starts with "PK".
    if (buf.length < 1024 || buf[0] !== 0x50 || buf[1] !== 0x4b) return send(res, 400, { error: 'That is not an Android app (.apk) file' });
    const v = String(req.headers['x-app-version'] || '');
    fs.mkdirSync(APK_DIR, { recursive: true });
    fs.writeFileSync(APK_FILE + '.tmp', buf);
    fs.renameSync(APK_FILE + '.tmp', APK_FILE);
    fs.writeFileSync(APK_INFO, JSON.stringify({ version: /^[0-9A-Za-z.+-]{1,24}$/.test(v) ? v : '', uploadedAt: now() }));
    console.log(`[app] Android app uploaded (${Math.round(buf.length / 1024)} KB)`);
    return send(res, 200, { available: true, ...apkInfo() });
  }
  if (route === '/api/app-file' && method === 'DELETE') {
    fs.rmSync(APK_FILE, { force: true });
    fs.rmSync(APK_INFO, { force: true });
    return send(res, 200, { available: false });
  }

  if (route === '/api/backup-health' && method === 'GET') {
    return send(res, 200, backupHealth());
  }
  if (route === '/api/backup-health/mirror' && method === 'POST') {
    if (!MIRROR_DIR) return send(res, 400, { error: 'No mirror folder is set (MIRROR_DIR)' });
    copyToMirror(JSON.stringify(vault));
    return send(res, 200, backupHealth());
  }

  if (route === '/api/restore-check' && method === 'GET') {
    return send(res, 200, restoreFiles());
  }
  if (route === '/api/restore-check' && method === 'POST') {
    const body = await readJson(req);
    const rec = { at: Date.now(), ok: body.ok === true, detail: String(body.detail || '').slice(0, 400) };
    writeAtomic(RESTORE_CHECK_FILE, JSON.stringify(rec));
    return send(res, 200, backupHealth());
  }

  if (route === '/api/history' && method === 'GET') {
    const list = [];
    for (const f of fs.readdirSync(BACKUP_DIR).filter((x) => HISTORY_FILE.test(x)).sort().reverse()) {
      try {
        const v = JSON.parse(fs.readFileSync(path.join(BACKUP_DIR, f), 'utf8'));
        if (v.format === 2) list.push({ file: f, version: v.version, updatedAt: v.updatedAt });
      } catch { /* skip unreadable */ }
    }
    // Several backups can share a data version (e.g. a password change); keep the newest of each.
    const seen = new Set();
    return send(res, 200, { history: list.filter((x) => !seen.has(x.version) && seen.add(x.version)) });
  }

  const hist = /^\/api\/history\/(vault-[0-9TZ-]+-v\d+\.json)$/.exec(route);
  if (hist && method === 'GET') {
    const file = path.join(BACKUP_DIR, hist[1]);
    if (!fs.existsSync(file)) return send(res, 404, { error: 'Not found' });
    const v = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (v.format !== 2) return send(res, 410, { error: 'Old format' });
    return send(res, 200, { version: v.version, iv: v.iv, ct: v.ct, updatedAt: v.updatedAt });
  }

  return send(res, 404, { error: 'Not found' });
}

function handler(req, res) {
  securityHeaders(res);
  const url = new URL(req.url, 'http://local');

  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('ok');
  }

  if (url.pathname.startsWith('/api/')) {
    return api(req, res, url).catch((e) => {
      if (!e.status) console.error(e);
      if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'Server error' });
    });
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });
  if (url.pathname === '/app.apk' && (req.method === 'GET' || req.method === 'HEAD')) {
    const a = apkInfo();
    if (!a) return send(res, 404, { error: 'The Android app has not been added to this server yet' });
    res.writeHead(200, {
      'Content-Type': 'application/vnd.android.package-archive', 'Content-Length': a.size,
      'Content-Disposition': `attachment; filename="FinanceVault${a.version ? '-' + a.version : ''}.apk"`,
    });
    if (req.method === 'HEAD') return res.end();
    return fs.createReadStream(APK_FILE).pipe(res);
  }
  const entry = STATIC[url.pathname];
  if (!entry) return send(res, 404, { error: 'Not found' });
  res.writeHead(200, { 'Content-Type': entry[1] });
  res.end(req.method === 'HEAD' ? undefined : staticCache[entry[0]]);
}

// The ts.net certificate is renewed every couple of months; pick up new files by itself.
const tsCert = { ctx: null, names: [], validTo: '', stamp: '' };
function loadTsCert() {
  let stamp = '';
  try { stamp = fs.statSync(TS_CERT).mtimeMs + ':' + fs.statSync(TS_KEY).mtimeMs; } catch { /* not there */ }
  if (stamp === tsCert.stamp) return;
  tsCert.stamp = stamp;
  if (!stamp) { if (tsCert.ctx) console.log('[tls] Tailscale certificate removed'); Object.assign(tsCert, { ctx: null, names: [], validTo: '' }); return; }
  try {
    const cert = fs.readFileSync(TS_CERT), key = fs.readFileSync(TS_KEY);
    const x = new crypto.X509Certificate(cert);
    const names = (x.subjectAltName || '').split(',').map((s) => s.trim()).filter((s) => s.startsWith('DNS:')).map((s) => s.slice(4).toLowerCase());
    Object.assign(tsCert, { ctx: tls.createSecureContext({ cert, key, minVersion: 'TLSv1.2' }), names, validTo: new Date(x.validTo).toISOString() });
    console.log(`[tls] Tailscale certificate for ${names.join(', ')} (valid until ${tsCert.validTo.slice(0, 10)})`);
  } catch (e) {
    Object.assign(tsCert, { ctx: null, names: [], validTo: '' });
    console.error('[tls] could not use the Tailscale certificate:', e.message);
  }
}

let server;
if (TLS_MODE === 'off') {
  server = http.createServer(handler);
  console.warn('[tls] TLS is OFF. Only do this behind an HTTPS reverse proxy (or for localhost testing).');
} else {
  loadTsCert();
  setInterval(loadTsCert, 10 * 60 * 1000).unref();
  server = https.createServer({
    cert: fs.readFileSync(TLS_CERT), key: fs.readFileSync(TLS_KEY), minVersion: 'TLSv1.2',
    // Asked for by its ts.net name: the Tailscale certificate. Otherwise (an IP address) the usual one.
    SNICallback: (name, cb) => cb(null, tsCert.ctx && tsCert.names.includes(String(name).toLowerCase()) ? tsCert.ctx : undefined),
  }, handler);
}
server.headersTimeout = 20e3;
server.requestTimeout = 60e3;
server.listen(PORT, () => {
  console.log(`[http] FinanceVault listening on ${TLS_MODE === 'off' ? 'http' : 'https'}://0.0.0.0:${PORT}`);
  if (MIRROR_DIR) console.log(`[mirror] copying encrypted vault to ${MIRROR_DIR}`);
});

for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
