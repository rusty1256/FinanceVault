// Data model, period maths and spreadsheet-paste import.

export const FREQ = {
  daily: { label: 'Daily', short: 'day', per: 365 },
  weekly: { label: 'Weekly', short: 'wk', per: 52 },
  fortnightly: { label: 'Fortnightly', short: 'fn', per: 26 },
  monthly: { label: 'Monthly', short: 'mo', per: 12 },
  quarterly: { label: 'Quarterly', short: 'qtr', per: 4 },
  halfyearly: { label: 'Half-yearly', short: '6mo', per: 2 },
  yearly: { label: 'Yearly', short: 'yr', per: 1 },
};

export const TAG_COLORS = ['#4f8cff', '#2bb673', '#f5a524', '#e5484d', '#a855f7', '#14b8a6', '#ec4899', '#84cc16', '#f97316', '#64748b'];

export const uid = () => crypto.randomUUID().slice(0, 8);

export const toYearly = (amount, freq) => (Number(amount) || 0) * (FREQ[freq]?.per || 0);
/** [week, month, quarter, year] */
export const periods = (yearly) => [yearly / 52, yearly / 12, yearly / 4, yearly];

export function blankData() {
  return {
    schema: 1,
    settings: { idleMinutes: 10 },
    tags: [
      { id: uid(), name: 'Core expenditure', color: TAG_COLORS[1] },
      { id: uid(), name: 'Want', color: TAG_COLORS[2] },
      { id: uid(), name: 'Re-visit', color: TAG_COLORS[3] },
      { id: uid(), name: 'Cancelled', color: '#6b7280', cancel: true },
    ],
    income: [],
    entries: [],
    sections: ['Everyday', 'Bills', 'Transport', 'Housing', 'Savings'].map((name) => ({
      id: uid(), name, account: '', transfer: { amount: 0, freq: 'weekly' }, items: [], groups: [],
    })),
  };
}

export const newItem = (group = '') =>
  ({ id: uid(), name: '', provider: '', nextDue: '', amount: 0, freq: 'monthly', tags: [], group, notes: '', history: [] });

/** Bring data saved by older versions up to the current shape. */
export function migrateData(d) {
  d.settings ??= { idleMinutes: 10 };
  d.tags ??= [];
  for (const t of d.tags) {
    t.exclude = Boolean(t.exclude); // tag that leaves its items out of the totals
    t.cancel = Boolean(t.cancel); // cancelled: out of the totals and hidden unless "Show cancelled items" is on
  }
  // Give older vaults a Cancelled tag once (not again if it is deleted later). A fixed id
  // means two devices upgrading at the same time merge into one tag, not two.
  if (!d.settings.cancelSeeded) {
    if (!d.tags.some((t) => t.cancel)) d.tags.push({ id: 'cancelled', name: 'Cancelled', color: '#6b7280', exclude: false, cancel: true });
    d.settings.cancelSeeded = true;
  }
  d.income ??= [];
  d.sections ??= [];
  migrateShares(d);
  // Logged actual spending: { id, date: 'YYYY-MM-DD', section, item, amount, note, by }
  d.entries = Array.isArray(d.entries) ? d.entries.filter((e) => e && typeof e.id === 'string') : [];
  // Bank statement matches you picked: { id, match (payee words), item }
  d.bankRules = Array.isArray(d.bankRules) ? d.bankRules.filter((r) => r && typeof r.id === 'string' && typeof r.match === 'string' && typeof r.item === 'string') : [];
  for (const e of d.entries) {
    e.amount = Number(e.amount) || 0;
    e.date = /^\d{4}-\d{2}-\d{2}$/.test(e.date) ? e.date : today();
    e.section ??= '';
    e.item ??= '';
    e.note ??= '';
  }
  for (const s of d.sections) {
    s.groups ??= [];
    for (const g of s.groups) delete g.collapsed; // folding is now remembered per device
    s.transfer ??= { amount: 0, freq: 'weekly' };
    s.items ??= [];
    for (const it of s.items) {
      it.notes ??= '';
      it.history ??= [];
      it.group ??= '';
      it.nextDue ??= '';
      it.fixed = Boolean(it.fixed); // fixed price: counted in Spending automatically each month
      it.fixedSince ??= '';
      if (!Array.isArray(it.tags)) it.tags = it.tag ? [it.tag] : [];
      delete it.tag;
      if (it.due) {
        it.notes = (it.notes ? it.notes + '\n' : '') + `Due (from spreadsheet): ${it.due}`;
      }
      delete it.due;
    }
  }
  return d;
}

// ------------------------------------------------------------ due dates

const pad = (n) => String(n).padStart(2, '0');
export const isoDate = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
export const today = () => isoDate(new Date());

export function addPeriod(d, freq, anchorDay) {
  const months = { monthly: 1, quarterly: 3, halfyearly: 6, yearly: 12 }[freq];
  if (!months) return new Date(d.getFullYear(), d.getMonth(), d.getDate() + ({ daily: 1, fortnightly: 14 }[freq] || 7));
  const y = d.getFullYear();
  const m = d.getMonth() + months;
  const last = new Date(y, m + 1, 0).getDate(); // clamp e.g. 31 Jan -> 28 Feb
  return new Date(y, m, Math.min(anchorDay, last));
}

/** The next occurrence of a recurring due date that is today or later. */
export function nextOccurrence(iso, freq) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(iso || '')) return null;
  const [y, m, dd] = iso.split('-').map(Number);
  let d = new Date(y, m - 1, dd);
  const t = new Date();
  t.setHours(0, 0, 0, 0);
  for (let i = 0; d < t && i < 2000; i++) d = addPeriod(d, freq, dd);
  return d;
}

export const daysUntil = (d) => {
  const t = new Date();
  t.setHours(0, 0, 0, 0);
  return Math.round((d - t) / 86400000);
};

// ------------------------------------------------------------- merging

const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
const isIdList = (a) => Array.isArray(a) && a.every((x) => isObj(x) && typeof x.id === 'string');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/**
 * Three-way merge of my unsaved edits with a newer version saved elsewhere.
 * Lists of {id} objects are merged per id; for single values, whoever changed
 * it from the common base wins (mine if both did).
 */
export function merge3(base, mine, theirs) {
  if (isIdList(mine) && isIdList(theirs)) {
    const b = new Map((isIdList(base) ? base : []).map((x) => [x.id, x]));
    const m = new Map(mine.map((x) => [x.id, x]));
    const t = new Set(theirs.map((x) => x.id));
    const out = [];
    for (const x of theirs) {
      if (b.has(x.id) && !m.has(x.id)) continue; // I deleted it
      out.push(m.has(x.id) ? merge3(b.get(x.id), m.get(x.id), x) : x);
    }
    mine.forEach((x, i) => {
      if (b.has(x.id) || t.has(x.id)) return; // not new on my side, or they deleted it
      let pos = 0;
      for (let j = i - 1; j >= 0; j--) {
        const k = out.findIndex((o) => o.id === mine[j].id);
        if (k >= 0) { pos = k + 1; break; }
      }
      out.splice(pos, 0, x);
    });
    return out;
  }
  if (isObj(mine) && isObj(theirs)) {
    const out = {};
    for (const k of new Set([...Object.keys(theirs), ...Object.keys(mine)])) {
      const bv = isObj(base) ? base[k] : undefined;
      if (!(k in mine)) { if (bv === undefined) out[k] = theirs[k]; continue; }
      if (!(k in theirs)) { if (bv === undefined || !same(bv, mine[k])) out[k] = mine[k]; continue; }
      out[k] = merge3(bv, mine[k], theirs[k]);
    }
    return out;
  }
  return same(mine, base) ? theirs : mine;
}

/**
 * Make `target` equal to `source` while keeping object identity for things
 * that still exist (matched by id), so open editors stay attached to them.
 */
export function reconcile(target, source) {
  if (isIdList(target) && isIdList(source)) {
    const byId = new Map(target.map((x) => [x.id, x]));
    const next = source.map((s) => (byId.has(s.id) ? reconcile(byId.get(s.id), s) : s));
    target.splice(0, target.length, ...next);
    return target;
  }
  if (isObj(target) && isObj(source)) {
    for (const k of Object.keys(target)) if (!(k in source)) delete target[k];
    for (const [k, v] of Object.entries(source)) {
      target[k] = (isObj(v) && isObj(target[k])) || (isIdList(v) && isIdList(target[k])) ? reconcile(target[k], v) : v;
    }
    return target;
  }
  return source;
}

// ----------------------------------------------------------------- import

function money(s) {
  const t = (s || '').trim();
  if (!t) return null;
  const compact = t.replace(/\s/g, '');
  if (/^\$?-$/.test(compact)) return 0;
  const neg = /^\(.*\)$/.test(compact) || /^-|^\$-\d|^-\$/.test(compact);
  const n = parseFloat(compact.replace(/[^0-9.]/g, ''));
  if (Number.isNaN(n)) return null;
  return neg ? -n : n;
}

const PERIOD_KEYS = ['weekly', 'monthly', 'quarterly', 'yearly'];
const round2 = (n) => Math.round(n * 100) / 100;
const decimals = (n) => {
  const s = String(round2(Math.abs(n)));
  return s.includes('.') ? s.split('.')[1].length : 0;
};

/**
 * Work out what was typed in from the Week/Monthly/Quarterly/Yearly columns.
 * In the spreadsheet, the input column is blank until a value is typed, and
 * the other three are formulas. So: a single blank column is the input
 * frequency; otherwise pick the "cleanest" value (totals are equal anyway).
 */
function pickAmount(vals) {
  const present = PERIOD_KEYS.filter((k) => vals[k] !== null);
  if (!present.length) return null;
  const yearly =
    vals.yearly ?? (vals.quarterly !== null ? vals.quarterly * 4 : vals.monthly !== null ? vals.monthly * 12 : vals.weekly * 52);
  const blanks = PERIOD_KEYS.filter((k) => vals[k] === null);
  if (blanks.length === 1) return { freq: blanks[0], amount: round2(yearly / FREQ[blanks[0]].per) };
  if (!yearly) return { freq: 'monthly', amount: 0 };
  let best = null;
  for (const k of PERIOD_KEYS) {
    if (vals[k] === null || !vals[k]) continue;
    const d = decimals(vals[k]);
    if (!best || d < best.d) best = { k, d };
  }
  return { freq: best.k, amount: round2(vals[best.k]) };
}

function splitName(raw) {
  const m = /^(.*?)\s*\(([^)]*)\)\s*$/.exec(raw.trim());
  return m ? { name: m[1].trim(), account: m[2].trim() } : { name: raw.trim(), account: '' };
}

const clean = (s) => (s || '').replace(/~+/g, '').replace(/\s+/g, ' ').trim();

export function importSheet(text) {
  const rows = text.replace(/\r/g, '').split('\n').map((l) => l.split('\t'));
  const data = blankData();
  data.tags = [];
  data.sections = [];
  const offsetRows = [];
  const tagNames = [];
  let mode = 'pre';
  let cols = null;
  let section = null;

  const header = (cells) => {
    const lc = cells.map((c) => c.trim().toLowerCase());
    const idx = (pred) => lc.findIndex(pred);
    return {
      weekly: idx((c) => c === 'week' || c === 'weekly'),
      monthly: idx((c) => c === 'monthly' || c === 'month'),
      quarterly: idx((c) => c === 'quarterly' || c === 'quarter'),
      yearly: idx((c) => c === 'yearly' || c === 'year'),
      provider: idx((c) => c.startsWith('provider')),
      due: idx((c) => c.includes('due')),
      actual: idx((c) => c.includes('actual')),
    };
  };
  const vals = (cells) => Object.fromEntries(PERIOD_KEYS.map((k) => [k, cols[k] >= 0 ? money(cells[cols[k]]) : null]));

  for (const cells of rows) {
    const first = (cells[0] || '').trim();
    const empty = cells.every((c) => !c.trim());
    const isHeader = cells.some((c) => /^week(ly)?$/i.test(c.trim()));

    if (isHeader) {
      cols = header(cells);
      if (/^offset$/i.test(first)) {
        mode = 'offset';
      } else {
        mode = 'section';
        const { name, account } = splitName(first || 'Section');
        section = { id: uid(), name, account, transfer: { amount: 0, freq: 'weekly' }, items: [] };
        data.sections.push(section);
      }
      continue;
    }
    if (empty) {
      if (mode !== 'pre') mode = 'none';
      continue;
    }
    if (mode === 'pre') {
      for (const c of cells) if (c.trim() && !tagNames.includes(c.trim())) tagNames.push(c.trim());
      continue;
    }
    if (/^(s-?total|totals?|net earn)$/i.test(first)) continue;
    if (mode === 'offset') {
      offsetRows.push({ name: first, cells, cols });
      continue;
    }
    if (mode === 'section' && first) {
      const v = pickAmount(vals(cells)) || { freq: 'monthly', amount: 0 };
      const due = cols.due >= 0 ? clean(cells[cols.due]) : '';
      section.items.push({
        id: uid(),
        name: clean(first),
        provider: cols.provider >= 0 ? clean(cells[cols.provider]) : '',
        nextDue: '',
        amount: v.amount,
        freq: v.freq,
        tags: [],
        group: '',
        notes: due ? `Due (from spreadsheet): ${due}` : '',
        history: [],
      });
    }
  }

  data.tags = tagNames.map((name, i) => ({ id: uid(), name, color: TAG_COLORS[i % TAG_COLORS.length] }));

  // The Offset block: rows named like a section are transfers, the rest is income.
  for (const r of offsetRows) {
    cols = r.cols;
    const sec = data.sections.find((s) => s.name.toLowerCase() === splitName(r.name).name.toLowerCase());
    if (sec) {
      const a = cols.actual >= 0 ? money(r.cells[cols.actual]) : null;
      sec.transfer = { amount: a || 0, freq: 'weekly' };
    } else {
      const v = pickAmount(vals(r.cells));
      let amount = v ? v.amount : 0;
      let freq = v ? v.freq : 'weekly';
      if (!amount) {
        const used = new Set(PERIOD_KEYS.map((k) => cols[k]));
        const extra = r.cells.findIndex((c, i) => i > 0 && !used.has(i) && money(c));
        if (extra > 0) { amount = money(r.cells[extra]); freq = 'weekly'; }
      }
      data.income.push({ id: uid(), name: clean(r.name), amount, freq });
    }
  }

  if (!data.sections.length) throw new Error('No sections found. Paste the cells including the header rows (with "Week", "Monthly"...).');
  return migrateData(data);
}

// ------------------------------------------------------- actual vs budget

// Logged amounts are totalled per billing period of the item (a daily-priced
// item like internet is usually paid monthly, so it is compared per month).
const BUCKET = { daily: 'monthly', weekly: 'weekly', fortnightly: 'fortnightly', monthly: 'monthly', quarterly: 'quarterly', halfyearly: 'halfyearly', yearly: 'yearly' };
export const PERIOD_WORD = { weekly: 'week', fortnightly: 'fortnight', monthly: 'month', quarterly: 'quarter', halfyearly: 'half-year', yearly: 'year' };

function bucketKey(iso, per) {
  const y = +iso.slice(0, 4), m = +iso.slice(5, 7), d = +iso.slice(8, 10);
  if (per === 'weekly' || per === 'fortnightly') {
    const week = Math.floor((Date.UTC(y, m - 1, d) / 864e5 + 3) / 7); // weeks start on Monday
    return per === 'weekly' ? 'w' + week : 'f' + Math.floor(week / 2);
  }
  if (per === 'monthly') return iso.slice(0, 7);
  if (per === 'quarterly') return `${y}q${Math.floor((m - 1) / 3)}`;
  if (per === 'halfyearly') return `${y}h${m > 6 ? 1 : 0}`;
  return String(y);
}

/**
 * How an item's logged spending compares with its budget over the last 12 months:
 * { per, n (periods with entries), avg (per period), budget (per period), pct (+ over / - under), latest }
 * or null when nothing is logged.
 */
export function actualStats(entries, it, todayIso = today()) {
  const from = isoDate(new Date(+todayIso.slice(0, 4) - 1, +todayIso.slice(5, 7) - 1, +todayIso.slice(8, 10) + 1));
  const list = entries.filter((e) => e.item === it.id && e.date >= from && e.date <= todayIso);
  if (!list.length) return null;
  const per = BUCKET[it.freq] || 'monthly';
  const sums = new Map();
  for (const e of list) { const k = bucketKey(e.date, per); sums.set(k, (sums.get(k) || 0) + (Number(e.amount) || 0)); }
  const vals = [...sums.values()];
  const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
  const budget = toYearly(it.amount, it.freq) / FREQ[per].per;
  const latestDate = list.reduce((a, e) => (e.date > a ? e.date : a), '');
  return {
    per, n: vals.length, avg, budget,
    pct: budget > 0 ? ((avg - budget) / budget) * 100 : null,
    latest: { key: bucketKey(latestDate, per), total: sums.get(bucketKey(latestDate, per)) },
  };
}

/** The item's amount (in its own frequency) that matches an average per period. */
export const amountFromAverage = (avg, per, freq) => Math.round(((avg * FREQ[per].per) / FREQ[freq].per) * 100) / 100;

// ---------------------------------------------------------- fixed items

/** The item's { amount, freq } in effect on a date, using its price history ("was X until date"). */
export function priceAt(it, iso) {
  const hist = [...(it.history || [])].sort((a, b) => a.date.localeCompare(b.date));
  const h = hist.find((p) => p.date > iso);
  return h ? { amount: h.amount, freq: h.freq } : { amount: it.amount, freq: it.freq };
}

/**
 * What a fixed-price item adds to a month automatically: its monthly amount (at the month's
 * closing price), from the month
 * it was marked fixed up to the current month. 0 for variable items and future months.
 */
export function fixedMonthly(it, monthKey, nowMonth = today().slice(0, 7)) {
  if (!it.fixed || !it.fixedSince || monthKey < it.fixedSince || monthKey > nowMonth) return 0;
  // The price at the end of the month (or today, for the current month).
  const p = priceAt(it, monthKey === nowMonth ? today() : monthKey + '-31');
  return Math.round((toYearly(p.amount, p.freq) / 12) * 100) / 100;
}

// ----------------------------------------------------------------- shares

const okDate = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v) ? v : today());
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const idList = (a) => (Array.isArray(a) ? a.filter((x) => x && typeof x === 'object' && typeof x.id === 'string') : []);

export const cleanCode = (v) => String(v || '').toUpperCase().replace(/\.AX$/, '').replace(/[^A-Z0-9]/g, '').slice(0, 6);

/** A share holding: { id, code (ASX), name, notes, trades, divs }. */
export const newHolding = (code = '') => ({ id: uid(), code: cleanCode(code), name: '', notes: '', trades: [], divs: [] });

/** Trades: { id, date, kind: 'buy'|'sell', units, price, fee }. Dividends: { id, date, amount, note }. */
function migrateShares(d) {
  d.shares = idList(d.shares);
  for (const x of d.shares) {
    x.code = cleanCode(x.code);
    x.name ??= '';
    x.notes ??= '';
    x.trades = idList(x.trades);
    for (const t of x.trades) {
      t.kind = t.kind === 'sell' ? 'sell' : 'buy';
      t.date = okDate(t.date);
      t.units = num(t.units);
      t.price = num(t.price);
      t.fee = num(t.fee);
    }
    x.divs = idList(x.divs);
    // Ex-dividend dates of suggested dividends you chose not to add.
    x.skipDivs = Array.isArray(x.skipDivs) ? x.skipDivs.filter((v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v)) : [];
    for (const v of x.divs) {
      v.date = okDate(v.date);
      v.amount = num(v.amount);
      v.note ??= '';
      if (v.franked != null) { const f = Number(v.franked); if (Number.isFinite(f)) v.franked = Math.min(100, Math.max(0, f)); else delete v.franked; }
    }
    // The franked % last used for this holding's dividends (most are the same every time).
    if (x.franked != null) { const f = Number(x.franked); if (Number.isFinite(f)) x.franked = Math.min(100, Math.max(0, f)); else delete x.franked; }
  }
}

/** Trades oldest first (same-day buys before sells, so selling what you bought that day works). */
export const tradesInOrder = (x) => [...x.trades].sort((a, b) => a.date.localeCompare(b.date) || (a.kind === b.kind ? 0 : a.kind === 'buy' ? -1 : 1));

/**
 * Where a holding stands, using the average cost of the units held (fees included).
 * quote: { price, prevClose } or null. Figures needing a price are null without one.
 *   units, cost (of the units still held), avg, invested (all money put in),
 *   realised (gain on units sold), divs, banked (realised + divs),
 *   price, value, gain, gainPct (on units held), day, dayPct, total (gain + banked).
 */
export function holdingStats(x, quote) {
  let units = 0, cost = 0, invested = 0, realised = 0, oversold = false;
  for (const t of tradesInOrder(x)) {
    const u = Math.max(0, t.units);
    if (t.kind === 'buy') {
      units += u;
      cost += u * t.price + t.fee;
      invested += u * t.price + t.fee;
    } else {
      const n = Math.min(u, units);
      if (u > units + 1e-9) oversold = true;
      const avg = units > 0 ? cost / units : 0;
      realised += n * t.price - t.fee - avg * n;
      cost -= avg * n;
      units -= n;
    }
    if (units < 1e-9) { units = 0; cost = 0; }
  }
  const divs = x.divs.reduce((s, v) => s + v.amount, 0);
  const price = typeof quote?.price === 'number' ? quote.price : null;
  const prev = typeof quote?.prevClose === 'number' && quote.prevClose > 0 ? quote.prevClose : null;
  const value = price == null ? null : units * price;
  const gain = value == null ? null : value - cost;
  return {
    units, cost, avg: units ? cost / units : 0, invested, realised, divs, banked: realised + divs, oversold,
    price, value, gain,
    gainPct: gain != null && cost > 0 ? (gain / cost) * 100 : null,
    day: price != null && prev != null ? units * (price - prev) : null,
    dayPct: price != null && prev != null ? ((price - prev) / prev) * 100 : null,
    total: (gain ?? 0) + realised + divs,
  };
}
