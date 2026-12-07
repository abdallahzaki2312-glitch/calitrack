const express = require('express'), crypto = require('crypto'), path = require('path'), { Pool } = require('pg');
const SECRET = process.env.SESSION_SECRET, CID = process.env.GOOGLE_CLIENT_ID || '';
const OWNER = (process.env.OWNER_EMAIL || 'abdallahzaki2312@gmail.com').toLowerCase();
if (!SECRET || SECRET.length < 16) { console.error('SESSION_SECRET (16+ characters) is required'); process.exit(1); }
const DB = process.env.DATABASE_URL || '';
const pool = new Pool({ connectionString: DB, ssl: /railway\.internal|localhost|127\.0\.0\.1/.test(DB) ? false : { rejectUnauthorized: false } });
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'X-Frame-Options': 'DENY' }); next(); });

const rid = (n = 12) => crypto.randomBytes(n * 2).toString('base64url').replace(/[-_]/g, '').slice(0, n);
const sign = v => { const p = Buffer.from(JSON.stringify(v)).toString('base64url'); return p + '.' + crypto.createHmac('sha256', SECRET).update(p).digest('base64url'); };
const unsign = s => {
  if (!s || typeof s !== 'string') return null;
  const [p, m] = s.split('.'); if (!p || !m) return null;
  const e = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  if (m.length !== e.length || !crypto.timingSafeEqual(Buffer.from(m), Buffer.from(e))) return null;
  try { const v = JSON.parse(Buffer.from(p, 'base64url').toString()); return v.exp > Date.now() ? v : null; } catch { return null; }
};
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(x => x.trim().split('=')).filter(x => x[0]).map(([k, ...v]) => [k, decodeURIComponent(v.join('='))]));
const startSession = (res, id) => res.setHeader('Set-Cookie', `ct=${sign({ id, exp: Date.now() + 30 * 864e5 })}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${30 * 86400}`);
const W = f => (req, res, next) => f(req, res, next).catch(e => { console.error(e); res.status(500).json({ error: 'server' }); });
const hits = new Map();
const limit = n => (req, res, next) => { const k = req.ip + req.path, now = Date.now(), a = (hits.get(k) || []).filter(t => now - t < 6e4); if (a.length >= n) return res.status(429).json({ error: 'many' }); a.push(now); hits.set(k, a); next(); };

const q = (s, p) => pool.query(s, p);
const L = async c => (await q('select data from items where col=$1', [c])).rows.map(r => r.data);
const G = async (c, id) => (await q('select data from items where col=$1 and id=$2', [c, id])).rows[0]?.data;
const P = (c, d) => q('insert into items(col,id,data,updated) values($1,$2,$3,$4) on conflict(col,id) do update set data=excluded.data,updated=excluded.updated', [c, d.id, d, Date.now()]);
const KV = async k => (await q('select data from kv where k=$1', [k])).rows[0]?.data || {};
const byEmail = async e => (await q(`select data from items where col='accounts' and lower(data->>'email')=$1`, [e])).rows[0]?.data;
async function init() {
  await q(`create table if not exists items(col text not null,id text not null,data jsonb not null,updated bigint not null,primary key(col,id));
create table if not exists kv(k text primary key,data jsonb not null);
create unique index if not exists u_email on items(lower(data->>'email')) where col='accounts' and coalesce(data->>'email','')<>'';
create unique index if not exists u_phone on items((data->>'phone_normalized')) where col='accounts' and data->>'role'='solo' and coalesce(data->>'phone_normalized','')<>''`);
}

async function gverify(cred) {
  if (!CID || typeof cred !== 'string' || cred.length > 4000) return null;
  try {
    const r = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(cred));
    if (!r.ok) return null;
    const j = await r.json();
    if (j.aud !== CID || String(j.email_verified) !== 'true' || !j.email) return null;
    return { email: String(j.email).toLowerCase(), name: j.name || '' };
  } catch { return null; }
}
const normPh = (x, intl) => {
  x = String(x || '').replace(/[٠-٩]/g, c => c.charCodeAt(0) - 1632).replace(/[\s-]/g, '');
  if (x.startsWith('0020')) x = '+20' + x.slice(4);
  if (/^01[0125]\d{8}$/.test(x)) return '+20' + x.slice(1);
  if (/^\+201[0125]\d{8}$/.test(x)) return x;
  return intl && /^\+\d{8,15}$/.test(x) ? x : null;
};
const blocked = a => {
  if (a.role === 'owner') return null;
  if (a.status !== 'active') return a.status || 'pending';
  return a.end_date && a.end_date < new Date().toISOString().slice(0, 10) ? 'expired' : null;
};
const auth = W(async (req, res, next) => {
  const s = unsign(cookies(req).ct);
  if (!s) return res.status(401).json({ error: 'auth' });
  const a = await G('accounts', s.id);
  if (!a) return res.status(401).json({ error: 'auth' });
  const b = blocked(a);
  if (b) return res.status(403).json({ error: b });
  req.me = a; next();
});

app.get('/health', (req, res) => res.send('ok'));
app.get('/api/config', W(async (req, res) => {
  const s = await KV('set');
  res.json({ clientId: CID, solo_open: s.solo_open !== false });
}));
app.post('/api/auth/google', limit(20), W(async (req, res) => {
  const g = await gverify(req.body.credential);
  if (!g) return res.status(401).json({ error: 'bad_token' });
  let a = await byEmail(g.email);
  if (!a && g.email === OWNER) {
    a = { id: rid(), role: 'owner', name: g.name || 'Owner', display_name: g.name || 'Owner', email: g.email, status: 'active', terms_version_accepted: '', terms_accepted_at: '', created_at: new Date().toISOString() };
    await P('accounts', a);
  }
  if (!a) return res.status(404).json({ error: 'no_account', email: g.email, name: g.name });
  const b = blocked(a);
  if (b) return res.status(403).json({ error: b });
  startSession(res, a.id); res.json({ ok: true });
}));
app.post('/api/signup/:kind', limit(10), W(async (req, res) => {
  const k = req.params.kind;
  if (!['coach', 'solo'].includes(k)) return res.status(404).json({ error: 'kind' });
  const g = await gverify(req.body.credential);
  if (!g) return res.status(401).json({ error: 'bad_token' });
  const name = String(req.body.name || '').trim().slice(0, 60);
  if (name.length < 2) return res.status(400).json({ error: 'name' });
  if (await byEmail(g.email)) return res.status(409).json({ error: 'email_taken' });
  const set = await KV('set');
  const a = { id: rid(), name, display_name: name, email: g.email, terms_version_accepted: '', terms_accepted_at: '', created_at: new Date().toISOString() };
  if (k === 'coach') { a.role = 'coach'; a.status = 'pending'; }
  else {
    if (set.solo_open === false) return res.status(403).json({ error: 'closed' });
    const ph = normPh(req.body.phone, set.intl);
    if (!ph) return res.status(400).json({ error: 'phone' });
    const free = !!req.body.free;
    Object.assign(a, { role: 'solo', phone: String(req.body.phone).slice(0, 20), phone_normalized: ph, athlete_id: rid(8), status: free ? 'active' : 'pending', free_only: free, free_plan_used: free });
  }
  try { await P('accounts', a); } catch (e) { if (e.code === '23505') return res.status(409).json({ error: /phone/.test(e.constraint) ? 'phone_taken' : 'email_taken' }); throw e; }
  if (a.status === 'active') startSession(res, a.id);
  res.json({ ok: true, status: a.status });
}));
app.post('/api/logout', (req, res) => { res.setHeader('Set-Cookie', 'ct=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'); res.json({ ok: true }); });

app.get('/api/state', auth, W(async (req, res) => {
  const me = req.me, [acc, prg, ses, mea] = await Promise.all(['accounts', 'programs', 'sessions', 'meas'].map(L));
  const set = await KV('set'), tpl = await KV('tpl');
  let R;
  if (me.role === 'owner') {
    const [pay, audit, delreq] = await Promise.all(['pay', 'audit', 'delreq'].map(L));
    R = { accounts: acc, programs: prg, sessions: ses, meas: mea, pay, audit, delreq, set, tpl };
  } else {
    const mine = new Set(me.role === 'coach' ? acc.filter(a => a.coach_id === me.id && a.role === 'athlete').map(a => a.id) : [me.id]);
    const coach = me.coach_id && acc.find(a => a.id === me.coach_id);
    const pub = ['plans', 'wa', 'solo_open', 'instr_ar', 'instr_en', 'lvl', 'intl', 'grace'];
    R = {
      accounts: [...acc.filter(a => a.id === me.id || (me.role === 'coach' && mine.has(a.id))), ...(coach ? [{ id: coach.id, role: 'coach', name: coach.name, display_name: coach.display_name }] : [])],
      programs: prg.filter(p => p.is_template ? p.published : (p.athlete_id && mine.has(p.athlete_id)) || p.coach_id === me.id),
      sessions: ses.filter(s => mine.has(s.athlete_id)), meas: mea.filter(m => mine.has(m.athlete_id)),
      pay: [], audit: [], delreq: [], set: Object.fromEntries(pub.filter(k => k in set).map(k => [k, set[k]])), tpl: {}
    };
  }
  res.json({ me, ...R });
}));

const COLS = ['accounts', 'programs', 'sessions', 'meas', 'pay', 'audit', 'delreq'];
const WL = ['display_name', 'terms_version_accepted', 'terms_accepted_at', 'birth_year', 'height_cm', 'weight_kg', 'goal', 'level', 'note_to_coach', 'active_prog', 'team'];
function allow(me, col, it, old, c) {
  if (me.role === 'owner') return col === 'accounts' && old && old.role === 'owner' ? { ...it, role: 'owner', email: old.email } : it;
  const mine = id => c.mine.has(id);
  if (col === 'accounts') {
    if (it.id === me.id) { const o = { ...me }; WL.forEach(k => { if (k in it) o[k] = it[k]; }); return o; }
    if (me.role !== 'coach') return null;
    if (old) return old.role === 'athlete' && old.coach_id === me.id ? { ...it, id: old.id, role: 'athlete', coach_id: me.id, email: old.email, athlete_id: old.athlete_id } : null;
    if (c.count >= c.lim || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(it.email || '')) return null;
    c.count++;
    return { ...it, role: 'athlete', coach_id: me.id, status: 'active', email: it.email.toLowerCase(), athlete_id: rid(8) };
  }
  if (col === 'programs') {
    if (it.is_template || (old && old.is_template)) return null;
    if (me.role === 'coach') {
      const ok = a => a && (a.coach_id === me.id || mine(a.athlete_id));
      if ((old && !ok(old)) || !(it.coach_id === me.id || mine(it.athlete_id))) return null;
      return { ...it, coach_id: me.id };
    }
    if (me.role === 'solo') return it.athlete_id === me.id && (!old || old.athlete_id === me.id) ? { ...it, coach_id: null } : null;
    return null;
  }
  if (col === 'sessions' || col === 'meas') {
    if (!mine(it.athlete_id) || (old && !mine(old.athlete_id))) return null;
    return me.role !== 'coach' && it.athlete_id !== me.id ? null : it;
  }
  if (col === 'delreq') return !old && it.acc === me.id ? { ...it, status: 'pending' } : null;
  return null;
}
app.post('/api/sync', auth, W(async (req, res) => {
  const me = req.me, { put = {}, del = {}, set, tpl } = req.body || {}, denied = [], conflicts = [];
  const acc = await L('accounts'), s0 = await KV('set');
  const mine = new Set(me.role === 'coach' ? acc.filter(a => a.coach_id === me.id && a.role === 'athlete').map(a => a.id) : [me.id]);
  const c = { mine, count: mine.size, lim: ((s0.plans || []).find(p => p.k === me.plan) || {}).l || 5 };
  for (const col of Object.keys(put)) {
    if (!COLS.includes(col) || !Array.isArray(put[col])) continue;
    for (const it of put[col].slice(0, 500)) {
      if (!it || typeof it.id !== 'string' || it.id.length > 64) continue;
      const old = await G(col, it.id), out = allow(me, col, it, old, c);
      if (!out) { denied.push(col + ':' + it.id); continue; }
      out.id = it.id;
      try { await P(col, out); } catch (e) { if (e.code === '23505') conflicts.push({ col, id: it.id, error: /phone/.test(e.constraint) ? 'phone_taken' : 'email_taken' }); else throw e; }
    }
  }
  for (const col of Object.keys(del)) {
    if (!COLS.includes(col) || !Array.isArray(del[col]) || (col === 'accounts' && me.role !== 'owner')) continue;
    for (const id of del[col].slice(0, 500)) {
      const old = await G(col, id);
      if (!old || (old.role === 'owner') || !allow(me, col, old, old, c)) { denied.push(col + ':' + id); continue; }
      await q('delete from items where col=$1 and id=$2', [col, id]);
    }
  }
  if (me.role === 'owner') {
    if (set && typeof set === 'object') await q(`insert into kv(k,data) values('set',$1) on conflict(k) do update set data=excluded.data`, [set]);
    if (tpl && typeof tpl === 'object') await q(`insert into kv(k,data) values('tpl',$1) on conflict(k) do update set data=excluded.data`, [tpl]);
  }
  res.json({ ok: true, denied, conflicts });
}));

app.use('/api', (req, res) => res.status(404).json({ error: 'not_found' }));
app.use(express.static(path.join(__dirname, 'public'), { setHeaders: (res, f) => { if (f.endsWith('.html')) res.set('Cache-Control', 'no-cache'); } }));
init().then(() => app.listen(process.env.PORT || 3000, '0.0.0.0', () => console.log('CaliTrack server running'))).catch(e => { console.error('DB init failed', e); process.exit(1); });
