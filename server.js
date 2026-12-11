require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { promisify } = require('util');
const { Pool } = require('pg');
const path = require('path');

const scrypt = promisify(crypto.scrypt);

const app = express();
const PORT = process.env.PORT || 3000;

// Render (and most hosts) sit behind a proxy; needed so req.ip is the real client IP
app.set('trust proxy', 1);
app.disable('x-powered-by');

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // staff sessions last 12 hours
const MIN_PASSWORD_LEN = 8;
const LEGACY_DEFAULT_ADMIN_PASS = 'QRHR2026'; // was hard-coded in the old index.html (public)
// Test length the server enforces (the frontend timer is 20 minutes). A short grace period
// covers slow networks / save retries; anything later is marked "late" for HR.
const TEST_LIMIT_MS = (Number(process.env.TEST_LIMIT_MIN) || 20) * 60 * 1000;
const SUBMIT_GRACE_MS = (Number(process.env.SUBMIT_GRACE_SEC) || 120) * 1000;
const START_TOKEN_TTL_MS = 3 * 60 * 60 * 1000;

let AUTH_SECRET = process.env.AUTH_SECRET;
if (!AUTH_SECRET || AUTH_SECRET.length < 16) {
  AUTH_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn(
    '[security] AUTH_SECRET is not set (or too short). Using a random one for this run: ' +
      'staff will be logged out on every restart. Set AUTH_SECRET to a long random string.'
  );
}

// Extra browser origins allowed to call the API (comma-separated). The portal itself is
// same-origin and needs nothing here.
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(s => s.trim().replace(/\/$/, ''))
  .filter(Boolean);
if (process.env.RENDER_EXTERNAL_URL) ALLOWED_ORIGINS.push(process.env.RENDER_EXTERNAL_URL.replace(/\/$/, ''));

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
// /health is public and harmless, so the standalone loading page (hosted on another
// origin) can call it. It is registered BEFORE the restricted CORS policy below.
let dbReady = false;
app.get('/health', cors({ origin: '*', methods: ['GET'] }), (req, res) => {
  res.set('Cache-Control', 'no-store');
  // 503 until the database + credentials are initialised, so the loading page keeps waiting.
  res.status(dbReady ? 200 : 503).json({ ok: dbReady, service: 'qr-assessment-portal' });
});

// Staff sign-in uses Bearer tokens (never cookies), so another website cannot act as a logged-in
// user just by calling this API. That makes it safe to accept browser calls from any origin,
// which lets the same page work from Render, Netlify, previews or a custom domain without config.
// ALLOWED_ORIGINS is no longer required (kept only for reference / logging).
app.use(cors({ origin: true, credentials: false }));

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  });
  next();
});

app.use(express.json({ limit: '2mb' }));

// Prefer public/ (correct layout). Never expose project root files (server.js, .env, answer-key...).
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'ignore' }));

// Fallback: some deploys still put index.html at the repo root.
// Only the HTML entry is served — not the rest of the project.
const fs = require('fs');
app.get('/', (req, res) => {
  const fromPublic = path.join(__dirname, 'public', 'index.html');
  const fromRoot = path.join(__dirname, 'index.html');
  if (fs.existsSync(fromPublic)) return res.sendFile(fromPublic);
  if (fs.existsSync(fromRoot)) return res.sendFile(fromRoot);
  res.status(404).type('text').send('Frontend not found. Put index.html in public/ or at the project root.');
});

// ---------------------------------------------------------------------------
// Tiny in-memory rate limiter (no extra dependency)
// ---------------------------------------------------------------------------
function makeLimiter({ windowMs, max }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  }, windowMs).unref();
  return {
    // returns true if this call is over the limit
    hit(key) {
      const now = Date.now();
      let e = hits.get(key);
      if (!e || e.reset <= now) e = { count: 0, reset: now + windowMs };
      e.count++;
      hits.set(key, e);
      return e.count > max;
    },
    isBlocked(key) {
      const e = hits.get(key);
      return !!e && e.reset > Date.now() && e.count > max;
    },
    clear(key) {
      hits.delete(key);
    },
  };
}
const loginFailLimiter = makeLimiter({ windowMs: 15 * 60 * 1000, max: 10 });
// Walk-in candidates often share one office IP, so keep this generous.
const publicWriteLimiter = makeLimiter({ windowMs: 60 * 1000, max: 300 });

// ---------------------------------------------------------------------------
// Database (Neon / any Postgres via DATABASE_URL)
// ---------------------------------------------------------------------------
const pool = new Pool(
  process.env.DATABASE_URL
    ? {
        connectionString: process.env.DATABASE_URL,
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 10000,
        // Verify the server certificate (Neon uses publicly trusted certs).
        // Escape hatch only if your provider uses a self-signed cert:
        //   DATABASE_SSL_INSECURE=true
        ssl: { rejectUnauthorized: process.env.DATABASE_SSL_INSECURE !== 'true' },
      }
    : {
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 10000,
        host: process.env.PGHOST || 'localhost',
        port: process.env.PGPORT || 5432,
        user: process.env.PGUSER || 'postgres',
        password: process.env.PGPASSWORD,
        database: process.env.PGDATABASE || 'postgres',
      }
);

// Neon (and most hosts) drop idle connections. Without this listener the 'error' event is
// unhandled and crashes the whole process.
pool.on('error', err => console.error('[pg] idle client error:', err.message || err));

async function kvGet(key, shared = true) {
  const { rows } = await pool.query('SELECT value FROM kv_store WHERE store_key = $1 AND shared = $2', [key, shared]);
  return rows.length ? rows[0].value : null;
}
async function kvUpsert(key, value, shared = true) {
  await pool.query(
    `INSERT INTO kv_store (store_key, shared, value) VALUES ($1, $2, $3)
     ON CONFLICT (store_key, shared) DO UPDATE SET value = EXCLUDED.value, updated_at = CURRENT_TIMESTAMP`,
    [key, shared, value]
  );
}
async function kvInsertOnly(key, value, shared = true) {
  await pool.query(
    `INSERT INTO kv_store (store_key, shared, value) VALUES ($1, $2, $3)
     ON CONFLICT (store_key, shared) DO NOTHING`,
    [key, shared, value]
  );
}
const escapeLike = s => s.replace(/[\\%_]/g, c => '\\' + c);

// ---------------------------------------------------------------------------
// Passwords & credentials
// ---------------------------------------------------------------------------
const CREDS_KEY = 'app:credentials';

async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(pw, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}
async function verifyPassword(pw, stored) {
  try {
    const [alg, saltHex, hashHex] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(hashHex, 'hex');
    const actual = await scrypt(pw, Buffer.from(saltHex, 'hex'), expected.length);
    return crypto.timingSafeEqual(actual, expected);
  } catch (_) {
    return false;
  }
}
// Used to keep response time similar when the login ID does not exist
let DUMMY_HASH = null;

async function loadCreds() {
  const raw = await kvGet(CREDS_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (_) {
    return null;
  }
}
async function saveCreds(creds) {
  await kvUpsert(CREDS_KEY, JSON.stringify(creds));
}

// Seeds credentials on first run and upgrades the old plaintext format in place.
async function initCredentials() {
  DUMMY_HASH = await hashPassword(crypto.randomBytes(8).toString('hex'));
  let creds = await loadCreds();
  const envId = process.env.ADMIN_ID || 'admin';
  const envPass = process.env.ADMIN_PASS;

  if (!creds || !creds.admin) {
    let pass = envPass;
    if (!pass) {
      pass = crypto.randomBytes(9).toString('base64url');
      console.warn('='.repeat(70));
      console.warn(`[security] No ADMIN_PASS set. Generated first-run admin login:`);
      console.warn(`           ID: ${envId}    Password: ${pass}`);
      console.warn('           Log in and change it, or set ADMIN_PASS and redeploy.');
      console.warn('='.repeat(70));
    }
    creds = { admin: { id: envId, hash: await hashPassword(pass) }, coordinators: [] };
    await saveCreds(creds);
    console.log('Admin account created.');
    return;
  }

  let changed = false;
  if (!creds.coordinators) {
    creds.coordinators = [];
    changed = true;
  }

  // Legacy plaintext -> hashed
  if (creds.admin.pass !== undefined) {
    const wasDefault = creds.admin.pass === LEGACY_DEFAULT_ADMIN_PASS;
    if (wasDefault && envPass) {
      creds.admin.hash = await hashPassword(envPass); // replace the publicly known default
      console.log('Admin password replaced with ADMIN_PASS (old one was the public default).');
    } else {
      creds.admin.hash = await hashPassword(String(creds.admin.pass));
      if (wasDefault) {
        console.warn(
          '[security] Admin password is still the old public default. ' +
            'Log in and change it now, or set ADMIN_PASS and redeploy to replace it.'
        );
      }
    }
    delete creds.admin.pass;
    changed = true;
  }
  for (const c of creds.coordinators) {
    if (c.pass !== undefined) {
      c.hash = await hashPassword(String(c.pass));
      delete c.pass;
      changed = true;
    }
  }
  if (changed) {
    await saveCreds(creds);
    console.log('Credentials upgraded to hashed format.');
  }
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS kv_store (
      store_key VARCHAR(255) NOT NULL,
      shared BOOLEAN NOT NULL,
      value TEXT,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (store_key, shared)
    )
  `);
  await initCredentials();
  console.log('Database ready.');
}
(async function initDbWithRetry() {
  for (let attempt = 1; ; attempt++) {
    try {
      await initDb();
      dbReady = true;
      return;
    } catch (err) {
      console.error(`DB init failed (attempt ${attempt}):`, err.message || err);
      await new Promise(r => setTimeout(r, Math.min(30000, attempt * 2000)));
    }
  }
})();

// ---------------------------------------------------------------------------
// Session tokens (stateless, HMAC-signed)
// ---------------------------------------------------------------------------
function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verifyToken(token) {
  if (typeof token !== 'string') return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

// Attaches req.user = { role: 'admin'|'coordinator', sub, name } or null.
// Accounts are re-checked against the DB so "Remove access" and password changes take effect immediately.
async function authenticate(req, res, next) {
  req.user = null;
  const m = /^Bearer (.+)$/.exec(req.get('Authorization') || '');
  if (m) {
    const p = verifyToken(m[1]);
    if (p) {
      try {
        // Tokens carry a version; changing a password bumps it, which signs out old sessions.
        if (p.role === 'admin') {
          const creds = await loadCreds();
          if (creds && (creds.admin.tokenVersion || 0) === (p.ver || 0))
            req.user = { role: 'admin', sub: 'admin', name: 'Admin' };
        } else if (p.role === 'coordinator') {
          const creds = await loadCreds();
          const c = creds && creds.coordinators.find(x => x.id === p.sub);
          if (c && (c.tokenVersion || 0) === (p.ver || 0)) req.user = { role: 'coordinator', sub: c.id, name: c.name };
        }
      } catch (err) {
        console.error(err);
      }
    }
  }
  next();
}
app.use('/api', (req, res, next) =>
  dbReady ? next() : res.status(503).json({ error: 'Server is starting, please retry in a few seconds.' })
);
app.use('/api', authenticate);

const requireStaff = (req, res, next) =>
  req.user ? next() : res.status(401).json({ error: 'Login required' });
const requireAdmin = (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: 'Login required' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
};

// ---------------------------------------------------------------------------
// Auth endpoints
// ---------------------------------------------------------------------------
app.post('/api/login', async (req, res) => {
  const ip = req.ip;
  if (loginFailLimiter.isBlocked(ip)) {
    return res.status(429).json({ error: 'Too many failed attempts. Try again in a few minutes.' });
  }
  try {
    const id = String((req.body && req.body.id) || '').trim();
    const pass = String((req.body && req.body.pass) || '').trim();
    const creds = await loadCreds();
    if (!creds || !id || !pass) {
      loginFailLimiter.hit(ip);
      return res.status(401).json({ error: 'Incorrect ID or password.' });
    }

    let role = null;
    let name = null;
    let sub = null;
    let ver = 0;
    let hash = DUMMY_HASH;
    if (id === creds.admin.id) {
      hash = creds.admin.hash;
      role = 'admin';
      name = 'Admin';
      sub = 'admin';
      ver = creds.admin.tokenVersion || 0;
    } else {
      const c = creds.coordinators.find(x => x.id === id);
      if (c) {
        hash = c.hash;
        role = 'coordinator';
        name = c.name;
        sub = c.id;
        ver = c.tokenVersion || 0;
      }
    }
    const ok = await verifyPassword(pass, hash);
    if (!ok || !role) {
      loginFailLimiter.hit(ip);
      return res.status(401).json({ error: 'Incorrect ID or password.' });
    }
    loginFailLimiter.clear(ip);
    const token = signToken({ role, sub, name, ver, exp: Date.now() + TOKEN_TTL_MS });
    res.json({ token, role, name });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Admin: list accounts (never returns passwords or hashes)
app.get('/api/admin/accounts', requireAdmin, async (req, res) => {
  try {
    const creds = await loadCreds();
    res.json({
      admin: { id: creds.admin.id },
      coordinators: creds.coordinators.map(c => ({ id: c.id, name: c.name })),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/admin/coordinators', requireAdmin, async (req, res) => {
  try {
    const name = String((req.body && req.body.name) || '').trim().slice(0, 100);
    const id = String((req.body && req.body.id) || '').trim().slice(0, 64);
    const pass = String((req.body && req.body.pass) || '').trim();
    if (!name || !id || !pass) return res.status(400).json({ error: 'Enter a name, login ID, and password.' });
    if (pass.length < MIN_PASSWORD_LEN)
      return res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LEN} characters.` });
    const creds = await loadCreds();
    if (id === creds.admin.id || creds.coordinators.some(c => c.id === id))
      return res.status(409).json({ error: 'That login ID is already in use — choose a unique one.' });
    creds.coordinators.push({ id, name, hash: await hashPassword(pass) });
    await saveCreds(creds);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/admin/coordinators/:id', requireAdmin, async (req, res) => {
  try {
    const creds = await loadCreds();
    creds.coordinators = creds.coordinators.filter(c => c.id !== req.params.id);
    await saveCreds(creds);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/admin/account', requireAdmin, async (req, res) => {
  try {
    const id = String((req.body && req.body.id) || '').trim().slice(0, 64);
    const pass = String((req.body && req.body.pass) || '').trim();
    if (!id) return res.status(400).json({ error: 'Admin ID cannot be empty.' });
    if (pass && pass.length < MIN_PASSWORD_LEN)
      return res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LEN} characters.` });
    const creds = await loadCreds();
    if (creds.coordinators.some(c => c.id === id))
      return res.status(409).json({ error: 'That ID is already used by a coordinator.' });
    creds.admin.id = id;
    let token;
    if (pass) {
      creds.admin.hash = await hashPassword(pass);
      // Sign out every other admin session; hand this browser a fresh token.
      creds.admin.tokenVersion = (creds.admin.tokenVersion || 0) + 1;
      token = signToken({ role: 'admin', sub: 'admin', name: 'Admin', ver: creds.admin.tokenVersion, exp: Date.now() + TOKEN_TTL_MS });
    }
    await saveCreds(creds);
    res.json(token ? { ok: true, token } : { ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ---------------------------------------------------------------------------
// Candidate-facing endpoints (no login, tightly scoped)
// ---------------------------------------------------------------------------
const RESULT_KEY_RE = /^result:([a-z0-9_-]{1,40}):\d{10,15}_[a-z0-9]{3,10}$/;
const MAX_RESULT_BYTES = 1024 * 1024;

// Names compare case- and spacing-insensitively. Contacts: emails lowercased; phone numbers
// compared on their last 10 digits. Too-short contacts are ignored.
const normName = s => String(s == null ? '' : s).trim().toLowerCase().replace(/\s+/g, ' ');
function normContact(s) {
  s = String(s == null ? '' : s).trim().toLowerCase();
  if (!s) return '';
  if (s.includes('@')) return s.length >= 5 ? s : '';
  const digits = s.replace(/\D/g, '');
  return digits.length >= 7 ? digits.slice(-10) : '';
}

// Issues a signed start ticket when a candidate begins the test. The server's own clock is
// used for timing, so the duration and the time limit no longer depend on the browser.
app.post('/api/start', (req, res) => {
  if (publicWriteLimiter.hit(req.ip)) return res.status(429).json({ error: 'Too many requests' });
  const roleId = String((req.body && req.body.roleId) || '');
  if (!/^[a-z0-9_-]{1,40}$/.test(roleId) || !ANSWER_KEY.roles[roleId]) return res.status(400).json({ error: 'Unknown role' });
  const startedAt = Date.now();
  const nonce = crypto.randomBytes(6).toString('hex').slice(0, 8); // [a-f0-9]{8}, fits the result key format
  const startToken = signToken({ typ: 'start', roleId, startedAt, nonce, exp: startedAt + START_TOKEN_TTL_MS });
  res.set('Cache-Control', 'no-store');
  res.json({ startToken, startedAt, nonce, limitSec: Math.round(TEST_LIMIT_MS / 1000) });
});

// "Has this person already taken this role's test?" without exposing anyone's results.
app.post('/api/check-attempt', async (req, res) => {
  if (publicWriteLimiter.hit(req.ip)) return res.status(429).json({ error: 'Too many requests' });
  try {
    const roleId = String((req.body && req.body.roleId) || '');
    const name = normName(req.body && req.body.name);
    const contact = normContact(req.body && req.body.contact);
    if (!/^[a-z0-9_-]{1,40}$/.test(roleId) || !name) return res.json({ already: false });
    const { rows } = await pool.query(
      `SELECT value FROM kv_store WHERE shared = TRUE AND store_key LIKE $1 ESCAPE '\\'`,
      [escapeLike(`result:${roleId}:`) + '%']
    );
    let already = false;
    for (const r of rows) {
      try {
        const rec = JSON.parse(r.value);
        if (!rec) continue;
        // Same name, or the same email/phone under a differently typed name.
        if (normName(rec.name) === name || (contact && normContact(rec.contact) === contact)) {
          already = true;
          break;
        }
      } catch (_) {}
    }
    res.json({ already });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

// ---------------------------------------------------------------------------
// Key/value storage API
//   - staff (admin + coordinator): read results and settings
//   - admin: everything else (settings, delete, restore backups)
//   - public: may only SUBMIT a result (insert-only)
//   - app:credentials is never reachable through this API
// ---------------------------------------------------------------------------
const isCredKey = k => k === CREDS_KEY;

// Answer key lives ONLY on the server (never in public/).
const ANSWER_KEY = require('./answer-key.json');
const FLAT_ANSWERS = {};
for (const role of Object.values(ANSWER_KEY.roles))
  for (const secs of Object.values(role.sets))
    for (const sec of secs) for (const q of sec.qs) FLAT_ANSWERS[q.id] = q.a;

const END_REASONS = new Set(['manual', 'timeup', 'violation']);
const VIOLATION_TYPES = new Set(['fullscreen', 'tabswitch', 'blur', 'minimize']);
const cleanCount = n => {
  n = Number(n);
  return Number.isFinite(n) ? Math.max(0, Math.min(1000, Math.floor(n))) : 0;
};

// Rebuilds a trusted result record from what the candidate did. Nothing the client says about
// score/percent/roleName/timing is believed; only name, contact, answers and monitoring data are used.
function buildResultRecord(rec, roleId, startedAtFromKey, keySuffix) {
  const role = ANSWER_KEY.roles[roleId];
  if (!role) return null;
  const setId = rec.setId === 'B' ? 'B' : 'A';
  const sections = role.sets[setId];
  if (!sections) return null;

  const given = rec.answers && typeof rec.answers === 'object' ? rec.answers : {};
  const answers = {};
  let correct = 0;
  let total = 0;
  const sectionScores = {};
  for (const sec of sections) {
    let sc = 0;
    for (const q of sec.qs) {
      total++;
      const g = given[q.id];
      if (typeof g === 'string' && /^[a-d]$/.test(g)) {
        answers[q.id] = g;
        if (g === q.a) { correct++; sc++; }
      }
    }
    sectionScores[sec.title] = { correct: sc, total: sec.qs.length };
  }

  const v = rec.violations && typeof rec.violations === 'object' ? rec.violations : {};
  const violations = {
    fullscreen: cleanCount(v.fullscreen),
    tabswitch: cleanCount(v.tabswitch),
    blur: cleanCount(v.blur),
    minimize: cleanCount(v.minimize),
  };
  const violationLog = (Array.isArray(rec.violationLog) ? rec.violationLog : [])
    .slice(0, 50)
    .filter(e => e && typeof e === 'object')
    .map(e => ({
      type: VIOLATION_TYPES.has(e.type) ? e.type : 'blur',
      label: String(e.label || '').slice(0, 120),
      at: Number.isFinite(Number(e.at)) ? Number(e.at) : 0,
    }));

  const endReason = END_REASONS.has(rec.endReason) ? rec.endReason : 'manual';
  const now = Date.now();

  // Trust the start time only if it comes from a valid start ticket issued for this exact
  // role and result key. Otherwise fall back to the (client-supplied) key time, marked unverified.
  let startVerified = false;
  let startedAt;
  const st = verifyToken(rec.startToken);
  if (st && st.typ === 'start' && st.roleId === roleId && st.startedAt === startedAtFromKey && st.nonce === keySuffix) {
    startVerified = true;
    startedAt = st.startedAt;
  } else {
    startedAt = startedAtFromKey > now - 24 * 3600 * 1000 && startedAtFromKey <= now ? startedAtFromKey : now;
  }
  const late = startVerified && now - startedAt > TEST_LIMIT_MS + SUBMIT_GRACE_MS;
  const flagCount = violations.fullscreen + violations.tabswitch + violations.blur + violations.minimize;

  return {
    name: rec.name.trim().slice(0, 200),
    contact: String(rec.contact == null ? '' : rec.contact).slice(0, 200),
    roleId,
    roleName: role.name,
    setId,
    score: correct,
    total,
    unanswered: total - Object.keys(answers).length,
    percent: total ? Math.round((correct / total) * 100) : 0,
    sectionScores,
    answers,
    violations,
    violationLog,
    flagged: !!rec.flagged || flagCount > 0 || endReason === 'violation' || late,
    late,
    startVerified,
    endReason,
    startedAt,
    submittedAt: now,
    durationSec: Math.round((now - startedAt) / 1000),
  };
}

// Staff only: lets the dashboard show which answer was correct.
app.get('/api/answer-key', requireStaff, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ answers: FLAT_ANSWERS });
});

app.get('/api/storage/:key', requireStaff, async (req, res) => {
  try {
    if (isCredKey(req.params.key)) return res.status(403).json({ error: 'Forbidden' });
    const shared = req.query.shared === 'true';
    const value = await kvGet(req.params.key, shared);
    if (value === null) return res.json(null);
    res.json({ key: req.params.key, value, shared });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

app.post('/api/storage', async (req, res) => {
  try {
    const { key, value, shared } = req.body || {};
    if (typeof key !== 'string' || !key || key.length > 255) return res.status(400).json({ error: 'key required' });
    if (typeof value !== 'string') return res.status(400).json({ error: 'value must be a string' });
    if (isCredKey(key)) return res.status(403).json({ error: 'Forbidden' });
    const isShared = !!shared;

    // Admin: full write access (settings, restoring backups)
    if (req.user && req.user.role === 'admin') {
      await kvUpsert(key, value, isShared);
      return res.json({ key, value, shared: isShared });
    }
    if (req.user) return res.status(403).json({ error: 'Admin only' });

    // Public: only candidate submissions
    if (publicWriteLimiter.hit(req.ip)) return res.status(429).json({ error: 'Too many requests' });
    const rm = RESULT_KEY_RE.exec(key);
    if (rm && isShared) {
      if (Buffer.byteLength(value) > MAX_RESULT_BYTES) return res.status(413).json({ error: 'Too large' });
      let rec;
      try {
        rec = JSON.parse(value);
      } catch (_) {
        return res.status(400).json({ error: 'Invalid result' });
      }
      if (!rec || typeof rec !== 'object' || typeof rec.name !== 'string' || !rec.name.trim() || rec.name.length > 200)
        return res.status(400).json({ error: 'Invalid result' });
      const km = /:(\d{10,15})_([a-z0-9]{3,10})$/.exec(key);
      const trusted = buildResultRecord(rec, rm[1], Number(km[1]), km[2]);
      if (!trusted) return res.status(400).json({ error: 'Invalid result' });
      await kvInsertOnly(key, JSON.stringify(trusted), true); // a submitted result can never be overwritten
      // Never echo the score back: anonymous callers could use it to reverse-engineer the answer key.
      return res.json({ ok: true, key });
    }
    return res.status(401).json({ error: 'Login required' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

app.delete('/api/storage/:key', requireAdmin, async (req, res) => {
  try {
    if (isCredKey(req.params.key)) return res.status(403).json({ error: 'Forbidden' });
    const shared = req.query.shared === 'true';
    await pool.query('DELETE FROM kv_store WHERE store_key = $1 AND shared = $2', [req.params.key, shared]);
    res.json({ key: req.params.key, deleted: true, shared });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

app.get('/api/storage-list', requireStaff, async (req, res) => {
  try {
    const shared = req.query.shared === 'true';
    const prefix = String(req.query.prefix || '');
    const { rows } = await pool.query(
      `SELECT store_key FROM kv_store WHERE shared = $1 AND store_key LIKE $2 ESCAPE '\\' AND store_key <> $3`,
      [shared, escapeLike(prefix) + '%', CREDS_KEY]
    );
    res.json({ keys: rows.map(r => r.store_key), prefix, shared });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

// Unknown API routes -> JSON 404 (express.static already serves public/index.html at "/")
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

app.listen(PORT, () => {
  console.log(`QR Assessment Portal running on port ${PORT}`);
});
