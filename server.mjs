import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import dns from 'node:dns/promises';
import net from 'node:net';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT || 3456);
// SECURITY (12 Dec 2026): no hard-coded fallbacks. Without AUTH_SECRET a random per-boot secret is used
// (sessions then end on every restart). Without a strong ADMIN_PASSWORD the admin login is disabled.
const AUTH_SECRET = process.env.AUTH_SECRET && process.env.AUTH_SECRET.length >= 16
  ? process.env.AUTH_SECRET
  : crypto.randomBytes(32).toString('hex');
if (!process.env.AUTH_SECRET || process.env.AUTH_SECRET.length < 16) {
  console.warn('WARNING: AUTH_SECRET missing/short - using a random per-boot secret. Set AUTH_SECRET in Render.');
}
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@hancreative.in').toLowerCase();
const WEAK_PASSWORDS = new Set(['admin123', 'demo123', 'flow1234', 'password', '12345678', 'admin@123']);
const ADMIN_PASSWORD = (() => {
  const p = String(process.env.ADMIN_PASSWORD || '');
  if (p.length < 10 || WEAK_PASSWORDS.has(p.toLowerCase())) {
    console.warn('WARNING: ADMIN_PASSWORD missing or weak - admin password login disabled until a strong one (10+ chars) is set in Render.');
    return '';
  }
  return p;
})();
const META_APP_ID = process.env.META_APP_ID || process.env.IG_APP_ID || '';
const META_APP_SECRET = process.env.META_APP_SECRET || process.env.IG_APP_SECRET || '';
const SESSION_DAYS = 14;
const SECURITY_MIGRATION_ID = 'sec-2026-12-12';
const ACCOUNT_PAUSE_MIGRATION_ID = 'acct-pause-2026-12-12';
const IG_LOGIN_URL = process.env.IG_LOGIN_URL || '';
const APP_BASE_URL = process.env.APP_BASE_URL || 'https://flow.hancreative.in';
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || '';
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
const DATABASE_URL = process.env.DATABASE_URL || '';

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// Salted scrypt password hashes: "scrypt$<salt hex>$<hash hex>". Legacy unsalted SHA-256 hashes
// (exposed publicly before 12 Dec 2026) are NEVER accepted for login.
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(pw), salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(pw, stored) {
  if (!stored || typeof stored !== 'string' || !stored.startsWith('scrypt$')) return false;
  const [, saltHex, hashHex] = stored.split('$');
  if (!saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(String(pw), Buffer.from(saltHex, 'hex'), expected.length, { N: 16384, r: 8, p: 1 });
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y);
}

function randomPassword() {
  return crypto.randomBytes(9).toString('base64url');
}

// Simple in-memory rate limiter (per key, sliding window)
const rateBuckets = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const arr = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= max) { rateBuckets.set(key, arr); return true; }
  arr.push(now);
  rateBuckets.set(key, arr);
  if (rateBuckets.size > 5000) rateBuckets.clear();
  return false;
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80') || v.startsWith('::ffff:');
}

async function isPublicHost(hostname) {
  if (!hostname || /^localhost$/i.test(hostname) || hostname.endsWith('.internal') || hostname.endsWith('.local')) return false;
  try {
    const addrs = await dns.lookup(hostname, { all: true });
    return addrs.length > 0 && addrs.every((a) => !isPrivateIp(a.address));
  } catch {
    return false;
  }
}

function clientIp(req) {
  return String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
    .split(',')[0].trim();
}

const PLAN_PRICES = {
  free: 0,
  owner_free: 0,
  creator: 399,
  pro: 799,
  agency: 2499
};

const DEFAULT_DB = {
  users: [
    {
      id: 'usr_admin',
      name: 'Pradeep (Owner)',
      email: ADMIN_EMAIL,
      passwordHash: ADMIN_PASSWORD ? hashPassword(ADMIN_PASSWORD) : '',
      role: 'admin',
      plan: 'owner_free',
      priceInr: 0,
      igConnected: false,
      createdAt: new Date(Date.now() - 86400000 * 3).toISOString()
    },
    {
      id: 'usr_demo1',
      name: 'Aarav Creators',
      email: 'aarav@example.com',
      passwordHash: '',
      disabled: true,
      role: 'user',
      plan: 'pro',
      priceInr: 499,
      igConnected: true,
      createdAt: new Date(Date.now() - 86400000 * 2).toISOString()
    },
    {
      id: 'usr_demo2',
      name: 'Growth Agency IN',
      email: 'team@growthagency.in',
      passwordHash: '',
      disabled: true,
      role: 'user',
      plan: 'agency',
      priceInr: 1999,
      igConnected: true,
      createdAt: new Date(Date.now() - 86400000).toISOString()
    }
  ],
  settings: {
    brandName: 'Flow',
    verifyToken: 'flow_verify_2026',
    igAccessToken: '',
    igBusinessAccountId: '',
    igUsername: '',
    mode: 'simulation',
    automationPaused: true,
    dmAutomationEnabled: false,
    planPriceInr: 399,
    heroTitle: 'Turn Instagram Comments into Instant DMs & Followers',
    heroSubtitle: 'Connect your Instagram once. Automatically reply to Reel comments, verify followers with Follow-Gate, and send your link 24/7.',
    creatorPriceInr: 399,
    creatorStrikeInr: 699,
    proPriceInr: 799,
    proStrikeInr: 1299,
    agencyPriceInr: 2499,
    agencyStrikeInr: 3999,
    supportEmail: 'flow@hancreative.in',
    announcementBanner: '',
    demoVideoUrl: '',
    razorpayKeyId: '',
    razorpayKeySecret: '',
    geminiApiKey: '',
    antiBanDelaySec: 3,
    maxDmsPerHour: 45,
    uiTexts: {},
    features: {
      followGate: true,
      pdfHosting: true,
      dmBot: true,
      storyTriggers: true,
      coupons: true,
      freeWatermark: true,
      smartFuzzy: true,
      leadCapture: true,
      flowTemplates: true,
      bioLink: true,
      antiBanQueue: true,
      webhookPush: true,
      qrAndCaption: true,
      freeTrial14d: true
    }
  },
  rules: [],
  logs: [],
  leads: [],
  payments: [],
  tickets: [],
  coupons: [],
  trialUsedIgIds: []
};

let pgPool = null;
let dbCache = null;

// Ensure collections exist and apply one-time security migration (12 Dec 2026).
function prepareDb(db) {
  db.settings = {
    ...structuredClone(DEFAULT_DB.settings),
    ...(db.settings || {}),
    features: { ...DEFAULT_DB.settings.features, ...(db.settings?.features || {}) },
    uiTexts: { ...(db.settings?.uiTexts || {}) }
  };
  for (const k of ['users', 'rules', 'logs', 'leads', 'payments', 'tickets', 'coupons', 'trialUsedIgIds', 'pendingFollowUps', 'migrations', 'webhookRejects']) {
    if (!Array.isArray(db[k])) db[k] = [];
  }
  if (!Array.isArray(db.deletionRequests)) db.deletionRequests = [];
  for (const k of ['processedEvents', 'sendLedger', 'dmMemories', 'otpCodes', 'pendingOrders']) {
    if (!db[k] || typeof db[k] !== 'object' || Array.isArray(db[k])) db[k] = {};
  }
  if (!db.users.length) db.users = structuredClone(DEFAULT_DB.users);

  if (!db.migrations.includes(SECURITY_MIGRATION_ID)) {
    // Treat every password hash that existed before this date as compromised.
    for (const u of db.users) {
      if (!String(u.passwordHash || '').startsWith('scrypt$')) {
        u.passwordHash = '';
        u.mustResetPassword = true;
      }
      if (u.id === 'usr_demo1' || u.id === 'usr_demo2' || /@example\.com$/i.test(u.email || '')) {
        u.disabled = true;
      }
    }
    db.settings.automationPaused = true;      // live sending stays OFF until the owner re-activates it
    db.settings.dmAutomationEnabled = false;   // inbound DM automation stays OFF until separately approved
    db.settings.sessionEpoch = Date.now();     // invalidates every session issued before the fix
    db.otpCodes = {};
    db.migrations.push(SECURITY_MIGRATION_ID);
  }
  if (!db.migrations.includes(ACCOUNT_PAUSE_MIGRATION_ID)) {
    // Every account connected before the fix keeps its automation paused until its owner reconnects
    // Instagram (new token) and the admin re-activates it. Accounts connected after the fix are unaffected.
    for (const u of db.users) if (u.igAccessToken || u.igBusinessAccountId) u.automationPaused = true;
    db.migrations.push(ACCOUNT_PAUSE_MIGRATION_ID);
  }
  if (typeof db.settings.automationPaused !== 'boolean') db.settings.automationPaused = true;
  if (typeof db.settings.dmAutomationEnabled !== 'boolean') db.settings.dmAutomationEnabled = false;
  if (!db.settings.sessionEpoch) db.settings.sessionEpoch = Date.now();

  // Admin account follows the ADMIN_EMAIL / ADMIN_PASSWORD env vars (no weak default).
  let adminUser = db.users.find((u) => u.email === ADMIN_EMAIL);
  if (!adminUser) {
    adminUser = structuredClone(DEFAULT_DB.users[0]);
    db.users.unshift(adminUser);
  }
  adminUser.role = 'admin';
  adminUser.disabled = false;
  adminUser.mustResetPassword = false;
  adminUser.passwordHash = ADMIN_PASSWORD ? hashPassword(ADMIN_PASSWORD) : '';
  db.rules.forEach((r) => { if (!r.userId) r.userId = adminUser.id; });
  return db;
}

let storageMode = 'json';
async function initDb() {
  if (DATABASE_URL) {
    try {
      const { default: pg } = await import('pg');
      pgPool = new pg.Pool({
        connectionString: DATABASE_URL,
        ssl: DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }
      });
      await pgPool.query(
        'CREATE TABLE IF NOT EXISTS flow_store (id TEXT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ DEFAULT NOW())'
      );
      // Keep a dated backup row before the security migration touches anything.
      const res = await pgPool.query("SELECT data FROM flow_store WHERE id = 'main'");
      if (res.rows.length && res.rows[0].data) {
        const raw = res.rows[0].data;
        if (!(raw.migrations || []).includes(SECURITY_MIGRATION_ID)) {
          await pgPool.query(
            "INSERT INTO flow_store (id, data) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO NOTHING",
            [`backup-pre-${SECURITY_MIGRATION_ID}`, JSON.stringify(raw)]
          );
        }
        dbCache = prepareDb(raw);
      } else {
        const initial = fs.existsSync(DB_PATH)
          ? JSON.parse(fs.readFileSync(DB_PATH, 'utf8'))
          : structuredClone(DEFAULT_DB);
        dbCache = prepareDb(initial);
      }
      storageMode = 'postgres';
      // The old code mirrored the whole DB to data/db.json (publicly served). Remove that copy.
      try { if (fs.existsSync(DB_PATH)) fs.unlinkSync(DB_PATH); } catch {}
      saveDb(dbCache);
      await flushDb();
      console.log('Database: PostgreSQL connected & loaded.');
      return;
    } catch (err) {
      console.error('PostgreSQL init error, falling back to local JSON:', err.message);
      pgPool = null;
    }
  }
  let parsed = null;
  try { if (fs.existsSync(DB_PATH)) parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8')); } catch {}
  dbCache = prepareDb(parsed || structuredClone(DEFAULT_DB));
  saveDb(dbCache);
  console.log('Database: Local JSON mode (data is lost on Render restarts - set DATABASE_URL).');
}

function loadDb() {
  if (!dbCache) dbCache = prepareDb(structuredClone(DEFAULT_DB));
  return dbCache;
}

// Serialised writes: at most one PostgreSQL write in flight, always the latest snapshot.
let pgWriting = null;
let pgDirty = false;
function saveDb(db) {
  dbCache = db;
  if (pgPool) {
    pgDirty = true;
    if (!pgWriting) pgWriting = pgWriteLoop();
    return;
  }
  try {
    const tmp = `${DB_PATH}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db), { mode: 0o600 });
    fs.renameSync(tmp, DB_PATH);
  } catch (err) {
    console.error('JSON save error:', err.message);
  }
}

async function pgWriteLoop() {
  try {
    while (pgDirty) {
      pgDirty = false;
      const snapshot = JSON.stringify(dbCache);
      try {
        await pgPool.query(
          "INSERT INTO flow_store (id, data) VALUES ('main', $1::jsonb) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()",
          [snapshot]
        );
      } catch (err) {
        console.error('PostgreSQL save error:', err.message);
        pgDirty = true;
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
  } finally {
    pgWriting = null;
  }
}

async function flushDb() {
  while (pgWriting) await pgWriting;
}

function signToken(payload) {
  const now = Date.now();
  const data = Buffer.from(JSON.stringify({ ...payload, iat: now, exp: now + SESSION_DAYS * 86400000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  if (!safeEqual(sig, expected)) return null;
  try {
    const p = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!p.exp || p.exp < Date.now()) return null;
    return p;
  } catch {
    return null;
  }
}

function sessionCookie(token) {
  return `flow_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}

function enforcePlanAndQuota(db, user) {
  if (!user) return;
  let changed = false;
  const now = new Date();
  const monthKey = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
  if (user.dmsMonthKey !== monthKey) {
    user.dmsMonthKey = monthKey;
    user.dmsThisMonth = 0;
    changed = true;
  }
  if (
    user.plan &&
    user.plan !== 'free' &&
    user.plan !== 'owner_free' &&
    user.role !== 'admin' &&
    user.planEndDate &&
    new Date(user.planEndDate).getTime() < now.getTime()
  ) {
    user.plan = 'free';
    user.priceInr = 0;
    user.planEndDate = '';
    changed = true;
  }
  if (changed) saveDb(db);
}

function getSessionUser(req, db) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/(?:^|;\s*)flow_session=([^;]+)/);
  if (!match) return null;
  const payload = verifyToken(decodeURIComponent(match[1]));
  if (!payload?.id) return null;
  if ((payload.iat || 0) < Number(db.settings.sessionEpoch || 0)) return null;
  const u = db.users.find((u) => u.id === payload.id) || null;
  if (!u || u.disabled) return null;
  if ((payload.iat || 0) < Number(u.sessionsValidAfter || 0)) return null;
  enforcePlanAndQuota(db, u);
  return u;
}

function sanitizeUser(u) {
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    phone: u.phone || '',
    role: u.role,
    plan: u.plan,
    priceInr: u.priceInr ?? PLAN_PRICES[u.plan] ?? 0,
    planStartDate: u.planStartDate || u.createdAt || '',
    planEndDate: u.planEndDate || '',
    bioProfile: u.bioProfile || { bioTitle: '', bioTagline: '', whatsapp: '', youtubeUrl: '', products: [] },
    igConnected: Boolean(u.igConnected),
    igUsername: u.igUsername || '',
    loginCount: u.loginCount || 0,
    lastLoginAt: u.lastLoginAt || u.createdAt || '',
    mustResetPassword: Boolean(u.mustResetPassword),
    disabled: Boolean(u.disabled),
    igTokenStatus: u.igTokenStatus || '',
    igTokenError: u.igTokenError || '',
    createdAt: u.createdAt
  };
}

// saveDb handled above

function sendJson(res, status, data) {
  // Same-origin app: no wildcard CORS.
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(data));
}

function readRawBody(req, limit = 8e6) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) { reject(new Error('Request too large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readBody(req, limit) {
  const raw = await readRawBody(req, limit);
  if (!raw.length) return {};
  try {
    const parsed = JSON.parse(raw.toString('utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    throw new Error('Invalid JSON');
  }
}

// Meta signs every webhook POST with the App Secret: X-Hub-Signature-256: sha256=<hex HMAC of raw body>.
function verifyMetaSignature(rawBody, header) {
  if (!META_APP_SECRET || !header || !String(header).startsWith('sha256=')) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', META_APP_SECRET).update(rawBody).digest('hex');
  return safeEqual(header, expected);
}

function levenshtein1(a, b) {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0, j = 0, diffs = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { i++; j++; continue; }
    diffs++;
    if (diffs > 1) return false;
    if (a.length > b.length) i++;
    else if (b.length > a.length) j++;
    else { i++; j++; }
  }
  return diffs + (a.length - i) + (b.length - j) <= 1;
}

const SYNONYM_GROUPS = [
  ['link', 'lnk', 'bhejo', 'send', 'dm'],
  ['price', 'kitna', 'cost', 'fee', 'rate'],
  ['details', 'info', 'batao', 'explain'],
  ['guide', 'pdf', 'ebook', 'free', 'notes']
];

function fuzzyContainsKeyword(normalized, keyword) {
  if (normalized.includes(keyword)) return true;
  const words = normalized.split(/[^a-z0-9]+/).filter(Boolean);
  if (keyword.length >= 4 && words.some((w) => levenshtein1(w, keyword))) return true;
  const grp = SYNONYM_GROUPS.find((g) => g.includes(keyword));
  if (grp && words.some((w) => grp.includes(w))) return true;
  return false;
}

function matchRule(rules, commentText, mediaId, triggerType = 'comment', smartFuzzyEnabled = true) {
  const normalized = String(commentText || '').trim().toLowerCase();
  if (!normalized) return null;
  for (const rule of rules) {
    if (!rule.active) continue;
    const rType = rule.triggerType || 'comment';
    if (rType !== triggerType) continue;
    if (rType === 'comment' && rule.postId && rule.postId !== 'ALL' && mediaId && rule.postId !== String(mediaId)) {
      continue;
    }
    const keywords = (rule.keywords || []).map((k) => k.trim().toLowerCase()).filter(Boolean);
    if (keywords.includes('*')) return rule;
    const useFuzzy = smartFuzzyEnabled && rule.smartFuzzyEnabled !== false;
    const matched =
      rule.matchType === 'exact'
        ? keywords.some((k) => normalized === k)
        : keywords.some((k) => (useFuzzy ? fuzzyContainsKeyword(normalized, k) : normalized.includes(k)));
    if (matched) return rule;
  }
  return null;
}

function renderTemplate(str, username) {
  return String(str || '').replaceAll('{{username}}', username);
}

async function sendInstagramGraphReply({ accessToken, commentId, recipientId, igAccountId, text, buttons, isPrivateReply }) {
  if (!accessToken) return { ok: false, simulated: true, error: 'No access token' };
  const host = String(accessToken).startsWith('IG') ? 'graph.instagram.com' : 'graph.facebook.com';
  const endpoint = isPrivateReply || !commentId
    ? `https://${host}/v21.0/${encodeURIComponent(igAccountId || 'me')}/messages`
    : `https://${host}/v21.0/${encodeURIComponent(commentId)}/replies`;

  let finalText = String(text || '');
  if (Array.isArray(buttons) && buttons.length) {
    const urlLines = buttons
      .filter((b) => b.type === 'web_url' && b.url)
      .map((b) => `👉 ${b.title || 'Open'}: ${b.url}`);
    if (urlLines.length && !urlLines.some((u) => finalText.includes(u))) {
      finalText += `\n\n${urlLines.join('\n')}`;
    }
    const hasPostback = buttons.some((b) => b.type === 'postback');
    if (hasPostback && !/followed/i.test(finalText.split('\n').pop())) {
      finalText += `\n(On laptop/web, reply "FOLLOWED" after following to unlock!)`;
    }
  }

  const messageObj = Array.isArray(buttons) && buttons.length
    ? {
        attachment: {
          type: 'template',
          payload: {
            template_type: 'button',
            text: finalText,
            buttons
          }
        }
      }
    : { text: finalText };

  const payload = isPrivateReply
    ? { recipient: { comment_id: commentId }, message: messageObj }
    : commentId
    ? { message: finalText }
    : { recipient: { id: recipientId }, message: messageObj };

  const callMeta = async (body) => {
    try {
      const r = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}` },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(15000)
      });
      const data = await r.json().catch(() => ({}));
      return {
        ok: r.ok && !data.error,
        status: r.status,
        messageId: data.message_id || data.id || '',
        errorCode: data.error?.code || null,
        errorSubcode: data.error?.error_subcode || null,
        error: data.error ? String(data.error.message || 'Meta error').slice(0, 300) : (r.ok ? '' : `HTTP ${r.status}`)
      };
    } catch (err) {
      return { ok: false, status: 0, error: `Network: ${String(err.message || err).slice(0, 200)}` };
    }
  };
  let result = await callMeta(payload);
  if (!result.ok) {
    console.error('Meta API error:', commentId && !isPrivateReply ? 'comment_reply' : 'message', result.status, result.errorCode, result.error);
    // Fallback to plain text DM if Meta rejects button template on this thread
    if (result.errorCode !== 190 && Array.isArray(buttons) && buttons.length && (!commentId || isPrivateReply)) {
      const fallbackPayload = isPrivateReply
        ? { recipient: { comment_id: commentId }, message: { text: finalText } }
        : { recipient: { id: recipientId }, message: { text: finalText } };
      const second = await callMeta(fallbackPayload);
      result = second.ok ? { ...second, fallbackPlainText: true } : { ...second, firstError: result.error };
    }
  }
  return { ...result, simulated: false };
}

// Mark an account's token as invalid when Meta says so (code 190), so the owner sees "Reconnect Instagram".
function noteTokenResult(db, account, result) {
  if (!account || !result || result.simulated) return;
  if (result.ok) {
    if (account.igTokenStatus !== 'ok') { account.igTokenStatus = 'ok'; account.igTokenError = ''; }
    return;
  }
  if (result.errorCode === 190 || result.errorCode === 102) {
    account.igTokenStatus = 'invalid';
    account.igTokenError = `Instagram token rejected by Meta (${result.errorCode}). Reconnect Instagram.`;
    account.igTokenCheckedAt = new Date().toISOString();
  }
}


function grantIgTrialIfEligible(db, user, igAccountId) {
  if (!user || !igAccountId || user.role === 'admin') return false;
  if (db.settings.features?.freeTrial14d === false) return false;
  if (user.plan && user.plan !== 'free') return false;
  db.trialUsedIgIds = db.trialUsedIgIds || [];
  const key = String(igAccountId).trim();
  if (!key || db.trialUsedIgIds.includes(key)) return false;
  db.trialUsedIgIds.push(key);
  user.plan = 'pro';
  user.priceInr = 0;
  const now = new Date();
  user.planStartDate = now.toISOString();
  user.planEndDate = new Date(now.getTime() + 14 * 86400000).toISOString();
  return true;
}

async function generateSalesBotReply({ apiKey, businessBrief, customerMessage, username, history = [], fallbackReply }) {
  const cleanMsg = String(customerMessage || '').trim();
  const brief = String(businessBrief || '').trim();
  if (!brief) return fallbackReply;
  const historyText = Array.isArray(history) && history.length
    ? history.slice(-6).map((h) => `${h.role === 'customer' ? username : 'You'}: ${h.text}`).join('\n')
    : '';
  const key = apiKey || process.env.GEMINI_API_KEY || '';
  if (key) {
    try {
      const prompt = `You are a sharp, warm human sales closer on Instagram DM representing this business:\n${brief}\n\n${historyText ? `Previous conversation with ${username}:\n${historyText}\n\n` : ''}${username} just replied: "${cleanMsg}"\n\nInstructions:\n- Reply in 2-3 natural, human sentences (no markdown, no bullet lists, never repeat what you already said in previous turns).\n- Remember context from earlier messages, answer their exact question or objection using the business info & motto, build trust, and guide them toward the closing goal (book call, share WhatsApp/Email, or open link).`;
      const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(key)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] })
      });
      const data = await resp.json();
      const aiText = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
      if (aiText) return aiText;
    } catch {}
  }
  // Smart brief-based human response with memory awareness when no Gemini API key is configured
  const lower = cleanMsg.toLowerCase();
  const lines = brief.split(/\n+/).map((s) => s.trim()).filter(Boolean);
  const msgWords = lower.split(/[^a-z0-9]+/).filter((w) => w.length >= 3);
  let bestLine = '';
  let bestScore = 0;
  for (const line of lines) {
    const lLower = line.toLowerCase();
    const score = msgWords.reduce((acc, w) => acc + (lLower.includes(w) ? 1 : 0), 0);
    if (score > bestScore) { bestScore = score; bestLine = line; }
  }
  const priceLine = lines.find((l) => /price|cost|fee|₹|\$|plan|offer/i.test(l));
  const goalLine = lines.find((l) => /goal|book|link|whatsapp|call/i.test(l));
  const isReturning = history.length > 0;
  if (/price|cost|kitna|fee|rate|charge|plan/i.test(lower) && priceLine) {
    return `${isReturning ? 'Good question' : `Hey ${username}! 👋`} — ${priceLine}. Want me to share the quick link or should our team connect on WhatsApp?`;
  }
  if (/how|work|detail|tell|more|what|service|product/i.test(lower) && bestLine) {
    return `${isReturning ? '' : `Hey ${username}! 👋 `}${bestLine}${goalLine ? ' ' + goalLine.replace(/^Closing Goal:\s*/i, '') : ''}. Drop your WhatsApp or tap below if you'd like to get started!`.trim();
  }
  if (bestLine && bestScore > 0) {
    return `${isReturning ? '' : `Hey ${username}! 👋 `}${bestLine}${priceLine && bestLine !== priceLine ? ' • ' + priceLine : ''}. Share your WhatsApp or Email and we'll help you right away!`.trim();
  }
  const summary = lines.slice(0, 2).join(' • ');
  return isReturning
    ? `Got it ${username}! Based on what you're looking for (${summary}), would you like to book a quick call or share your WhatsApp so we can set this up for you?`
    : `Hey ${username}! 👋 Thanks for reaching out! ${summary}. Tell me what you're looking for or drop your WhatsApp/Email so we can help!`;
}

const LOG_CAP = 1000;
const DUPLICATE_WINDOW_MS = 24 * 3600 * 1000;
const NOT_SENT_STATUSES = new Set(['paused_not_sent', 'duplicate_skipped', 'send_failed', 'simulated']);

// Persistent "already handled" store for webhook events (survives restarts via the DB).
function alreadyProcessed(db, key) {
  if (!key) return false;
  return Boolean(db.processedEvents[key]);
}
function markProcessed(db, key) {
  if (!key) return;
  db.processedEvents[key] = Date.now();
  const keys = Object.keys(db.processedEvents);
  if (keys.length > 6000) {
    const cutoff = Date.now() - 14 * 86400000;
    for (const k of keys) if (db.processedEvents[k] < cutoff) delete db.processedEvents[k];
    const left = Object.entries(db.processedEvents).sort((a, b) => b[1] - a[1]).slice(0, 5000);
    db.processedEvents = Object.fromEntries(left);
  }
}

function pushLog(db, entry) {
  db.logs.unshift(entry);
  if (db.logs.length > LOG_CAP) db.logs = db.logs.slice(0, LOG_CAP);
}

async function processAutomation(db, { username, commentText, isFollower = null, ruleId, commentId, senderId, mediaId, targetUserId, targetAccount, triggerType = 'comment', isSimulation = false }) {
  const cleanUser = username.startsWith('@') ? username : `@${username}`;
  const features = db.settings.features || {};

  // Inbound DM automation stays OFF until the owner separately approves its conversation behaviour.
  if (triggerType === 'dm' && (!db.settings.dmAutomationEnabled || features.dmBot === false)) {
    return { matched: false, message: 'Inbound DM automation is disabled.' };
  }
  if (triggerType === 'story' && features.storyTriggers === false) {
    return { matched: false, message: 'Story Reply Triggers are currently paused by the platform admin.' };
  }

  // Capture Email or Phone if present in inbound text (Lead Capture feature) - never during simulations
  let capturedNewLead = false;
  if (!isSimulation && features.leadCapture !== false && commentText) {
    const emailMatch = String(commentText).match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    const phoneMatch = String(commentText).match(/(?:\+91[\s-]?)?[6-9]\d{9}/);
    if (emailMatch || phoneMatch) {
      db.leads.unshift({
        id: `lead_${crypto.randomUUID().slice(0, 8)}`,
        userId: targetUserId || 'public',
        igHandle: cleanUser,
        email: emailMatch ? emailMatch[0] : '',
        phone: phoneMatch ? phoneMatch[0] : '',
        sourceText: String(commentText).slice(0, 120),
        ruleId: ruleId || '',
        createdAt: new Date().toISOString()
      });
      if (db.leads.length > 2000) db.leads = db.leads.slice(0, 2000);
      saveDb(db);
      capturedNewLead = true;
    }
  }

  const scopedRules = db.rules.filter((r) => r.userId === targetUserId);
  const rule = ruleId
    ? scopedRules.find((r) => r.id === ruleId)
    : matchRule(scopedRules, commentText, mediaId, triggerType, features.smartFuzzy !== false);

  if (!rule) {
    if (capturedNewLead && triggerType === 'dm' && !db.settings.automationPaused && !db.users.find((u) => u.id === targetUserId)?.automationPaused) {
      const ackText = `Thank you ${cleanUser}! ✅ We've saved your contact details — our team will reach out shortly!`;
      const activeToken = targetAccount?.igAccessToken;
      if (activeToken && senderId) {
        const r = await sendInstagramGraphReply({
          accessToken: activeToken,
          recipientId: senderId,
          igAccountId: targetAccount?.igBusinessAccountId,
          text: ackText
        });
        noteTokenResult(db, targetAccount, r);
      }
      return { matched: true, leadCaptured: true, log: { username: cleanUser, commentText, status: 'lead_captured' } };
    }
    return { matched: false, message: 'No active automation rule matched this comment.' };
  }

  const owner = db.users.find((u) => u.id === rule.userId);
  if (owner) enforcePlanAndQuota(db, owner);
  const ownerPlan = owner?.plan || 'free';
  const monthlyDms = owner?.dmsThisMonth || 0;
  if (ownerPlan === 'free' && monthlyDms >= 100 && !isSimulation) {
    return { matched: false, message: 'Free plan monthly limit (100 DMs) reached.' };
  }

  // Anti-Ban Hourly Safety Cap (counts only real send attempts)
  if (features.antiBanQueue !== false && !isSimulation) {
    const oneHourAgo = Date.now() - 3600 * 1000;
    const recentCount = db.logs.filter(
      (l) => l.userId === rule.userId && !NOT_SENT_STATUSES.has(l.status) && new Date(l.timestamp).getTime() >= oneHourAgo
    ).length;
    const maxPerHour = Number(db.settings.maxDmsPerHour || 45);
    if (recentCount >= maxPerHour) {
      return { matched: false, queued: true, message: `Anti-Ban Safety Cap (${maxPerHour} DMs/hr) reached to protect your Instagram account.` };
    }
  }

  const replies = rule.publicReplies?.length ? rule.publicReplies : ['Sent you a DM!'];
  const publicReply = rule.publicReplyEnabled
    ? replies[Math.floor(Math.random() * replies.length)]
    : null;

  // Follower status: true / false when Meta told us, null when Meta could not say (common for commenters).
  const followerStatus = isFollower === true ? 'follower' : isFollower === false ? 'not_follower' : 'unknown';
  const needsFollowGate = ownerPlan !== 'free' && (features.followGate !== false) && rule.followGateEnabled && isFollower !== true;
  let dmText = needsFollowGate
    ? renderTemplate(rule.nonFollowerMessage, cleanUser)
    : renderTemplate(rule.dmMessage, cleanUser);

  const canUseSmartCloser = ['pro', 'agency', 'owner_free'].includes(ownerPlan);
  if (!needsFollowGate && canUseSmartCloser && rule.businessBrief && String(rule.businessBrief).trim()) {
    const memKey = `${rule.userId}:${cleanUser.toLowerCase()}`;
    const history = Array.isArray(db.dmMemories[memKey]) ? db.dmMemories[memKey] : [];
    dmText = await generateSalesBotReply({
      apiKey: db.settings.geminiApiKey,
      businessBrief: rule.businessBrief,
      customerMessage: commentText,
      username: cleanUser,
      history,
      fallbackReply: dmText
    });
    if (!isSimulation) {
      history.push({ role: 'customer', text: String(commentText || '').slice(0, 300) });
      history.push({ role: 'bot', text: String(dmText || '').slice(0, 400) });
      db.dmMemories[memKey] = history.slice(-8);
    }
  }

  if (!needsFollowGate && features.leadCapture !== false && rule.leadCaptureEnabled) {
    dmText += `\n\n${rule.leadCapturePrompt || '📩 Reply with your Email or WhatsApp number to receive free updates!'}`;
  }

  if (ownerPlan === 'free' && features.freeWatermark !== false) {
    dmText += '\n\n⚡ Sent via Flow (flow.hancreative.in)';
  }

  const logEntry = {
    id: `log_${crypto.randomUUID().slice(0, 8)}`,
    userId: rule.userId,
    timestamp: new Date().toISOString(),
    ruleId: rule.id,
    ruleName: rule.name,
    triggerType,
    username: cleanUser,
    senderId: senderId ? String(senderId) : '',
    commentId: commentId ? String(commentId) : '',
    commentText,
    isFollower: isFollower === true,
    followerStatus,
    status: needsFollowGate ? 'follow_gate_sent' : 'link_delivered',
    publicReply,
    dmSent: dmText,
    ctaLabel: needsFollowGate ? 'I Followed — Send Link' : rule.ctaLabel,
    ctaUrl: needsFollowGate ? null : rule.ctaUrl,
    delivery: null
  };

  if (isSimulation) {
    return { matched: true, rule, log: { ...logEntry, status: 'simulated' } };
  }

  // Duplicate prevention: the same rule never DMs the same person twice within 24 hours.
  const ledgerKey = senderId ? `${rule.id}:${senderId}` : '';
  if (ledgerKey && db.sendLedger[ledgerKey] && Date.now() - db.sendLedger[ledgerKey] < DUPLICATE_WINDOW_MS) {
    logEntry.status = 'duplicate_skipped';
    logEntry.dmSent = '';
    logEntry.publicReply = null;
    pushLog(db, logEntry);
    saveDb(db);
    return { matched: true, duplicate: true, rule, log: logEntry };
  }

  // Safety switches (global or this account): while paused, events are recorded but nothing is sent.
  if (db.settings.automationPaused || owner?.automationPaused) {
    logEntry.status = 'paused_not_sent';
    pushLog(db, logEntry);
    saveDb(db);
    return { matched: true, paused: true, rule, log: logEntry };
  }

  const activeToken = targetAccount?.igAccessToken;
  const activeIgId = targetAccount?.igBusinessAccountId;
  const activeIgUser = targetAccount?.igUsername;
  const delivery = { publicReply: null, dm: null };
  rule.triggersCount = (rule.triggersCount || 0) + 1;

  if (activeToken && (commentId || senderId) && targetAccount?.igTokenStatus !== 'invalid') {
    if (publicReply && commentId) {
      const r = await sendInstagramGraphReply({ accessToken: activeToken, commentId, text: publicReply });
      delivery.publicReply = { ok: r.ok, error: r.error || '', errorCode: r.errorCode || null };
      noteTokenResult(db, targetAccount, r);
    }
    const profileUrl = activeIgUser ? `https://www.instagram.com/${activeIgUser}/` : 'https://www.instagram.com/';
    const trackedUrl = `${APP_BASE_URL}/r/${rule.id}`;
    const dmButtons = needsFollowGate
      ? [
          { type: 'web_url', url: profileUrl, title: 'Visit Profile' },
          { type: 'postback', title: 'I Followed — Send Link', payload: `CHECK_FOLLOW_${rule.id}` }
        ]
      : [{ type: 'web_url', url: trackedUrl, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }];
    const r = await sendInstagramGraphReply({
      accessToken: activeToken,
      commentId,
      recipientId: senderId,
      igAccountId: activeIgId,
      isPrivateReply: Boolean(commentId),
      text: dmText,
      buttons: dmButtons
    });
    delivery.dm = { ok: r.ok, messageId: r.messageId || '', error: r.error || '', errorCode: r.errorCode || null, fallbackPlainText: Boolean(r.fallbackPlainText) };
    noteTokenResult(db, targetAccount, r);

    // Persistent follow-up reminder (survives restarts; processed by the scheduler below)
    if (r.ok && !needsFollowGate && rule.followUpEnabled && senderId && rule.followUpMessage) {
      const delayMs = Math.min(120, Math.max(1, Number(rule.followUpDelayMin || 10))) * 60 * 1000;
      db.pendingFollowUps.push({
        id: `fu_${crypto.randomUUID().slice(0, 8)}`,
        ownerId: rule.userId,
        ruleId: rule.id,
        recipientId: String(senderId),
        text: renderTemplate(rule.followUpMessage, cleanUser),
        dueAt: Date.now() + delayMs,
        createdAt: Date.now()
      });
    }
  } else {
    delivery.dm = { ok: false, error: targetAccount?.igTokenStatus === 'invalid' ? 'Instagram token invalid - reconnect' : 'No Instagram token/recipient' };
  }

  logEntry.delivery = delivery;
  if (!delivery.dm?.ok) {
    logEntry.status = 'send_failed';
  } else {
    rule.dmsSentCount = (rule.dmsSentCount || 0) + 1;
    if (owner) owner.dmsThisMonth = (owner.dmsThisMonth || 0) + 1;
    if (ledgerKey) db.sendLedger[ledgerKey] = Date.now();
  }
  pushLog(db, logEntry);
  saveDb(db);

  if (features.webhookPush !== false && rule.webhookUrl && /^https:\/\//i.test(rule.webhookUrl)) {
    fetch(rule.webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(8000),
      body: JSON.stringify({
        event: 'flow_triggered',
        ruleId: rule.id,
        ruleName: rule.name,
        triggerType,
        username: cleanUser,
        commentText,
        status: logEntry.status,
        ctaUrl: rule.ctaUrl,
        timestamp: logEntry.timestamp
      })
    }).catch(() => {});
  }

  return { matched: true, rule, log: logEntry };
}

// Follow-up reminders stored in the DB. Instagram only allows messages within 24 h of the person's
// last message, so overdue reminders older than 23 h are dropped instead of sent.
async function runFollowUps() {
  const db = loadDb();
  if (!db.pendingFollowUps.length || db.settings.automationPaused) return;
  const now = Date.now();
  const due = db.pendingFollowUps.filter((f) => f.dueAt <= now);
  if (!due.length) return;
  db.pendingFollowUps = db.pendingFollowUps.filter((f) => f.dueAt > now);
  for (const f of due) {
    if (now - f.createdAt > 23 * 3600 * 1000) continue;
    const owner = db.users.find((u) => u.id === f.ownerId);
    if (!owner?.igAccessToken || owner.igTokenStatus === 'invalid' || owner.automationPaused) continue;
    const rule = db.rules.find((r) => r.id === f.ruleId && r.userId === f.ownerId);
    const r = await sendInstagramGraphReply({
      accessToken: owner.igAccessToken,
      recipientId: f.recipientId,
      igAccountId: owner.igBusinessAccountId,
      text: f.text,
      buttons: rule ? [{ type: 'web_url', url: `${APP_BASE_URL}/r/${rule.id}`, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }] : undefined
    });
    noteTokenResult(db, owner, r);
    pushLog(db, {
      id: `log_${crypto.randomUUID().slice(0, 8)}`,
      userId: f.ownerId,
      timestamp: new Date().toISOString(),
      ruleId: f.ruleId,
      ruleName: rule?.name || '',
      triggerType: 'follow_up',
      username: '',
      senderId: f.recipientId,
      status: r.ok ? 'follow_up_sent' : 'send_failed',
      dmSent: f.text,
      delivery: { dm: { ok: r.ok, messageId: r.messageId || '', error: r.error || '', errorCode: r.errorCode || null } }
    });
  }
  saveDb(db);
}


// Ask Meta whether an Instagram user follows the business. Returns true / false, or null when Meta
// cannot tell (it only answers for people who have messaged the account; usually not for commenters).
async function lookupIgUser(account, igsid) {
  const out = { isFollower: null, username: '' };
  if (!account?.igAccessToken || !igsid) return out;
  try {
    const host = String(account.igAccessToken).startsWith('IG') ? 'graph.instagram.com' : 'graph.facebook.com';
    const resp = await fetch(
      `https://${host}/v21.0/${encodeURIComponent(igsid)}?fields=is_user_follow_business,username&access_token=${encodeURIComponent(account.igAccessToken)}`,
      { signal: AbortSignal.timeout(8000) }
    );
    const data = await resp.json().catch(() => ({}));
    if (typeof data.is_user_follow_business === 'boolean') out.isFollower = data.is_user_follow_business;
    if (data.username) out.username = data.username;
  } catch {}
  return out;
}

function recordWebhookReject(db, reason) {
  db.webhookRejects.unshift({ at: new Date().toISOString(), reason });
  if (db.webhookRejects.length > 50) db.webhookRejects = db.webhookRejects.slice(0, 50);
  saveDb(db);
}

// Follow-gate second step: the person tapped "I Followed" (or typed FOLLOWED) for a specific rule.
async function handleFollowCheck(db, { owner, account, rule, senderId, source }) {
  const lookup = await lookupIgUser(account, senderId);
  // If Meta cannot confirm either way we give the benefit of the doubt (same as before), but record it.
  const isFollowing = lookup.isFollower !== false;
  const logEntry = {
    id: `log_${crypto.randomUUID().slice(0, 8)}`,
    userId: owner.id,
    timestamp: new Date().toISOString(),
    ruleId: rule.id,
    ruleName: rule.name,
    triggerType: source,
    username: lookup.username ? `@${lookup.username}` : '',
    senderId: String(senderId),
    followerStatus: lookup.isFollower === true ? 'follower' : lookup.isFollower === false ? 'not_follower' : 'unknown',
    status: isFollowing ? 'link_after_follow' : 'follow_gate_resent',
    dmSent: '',
    ctaUrl: isFollowing ? rule.ctaUrl : null,
    delivery: null
  };
  const ledgerKey = `${rule.id}:${senderId}:link`;
  if (isFollowing && db.sendLedger[ledgerKey] && Date.now() - db.sendLedger[ledgerKey] < DUPLICATE_WINDOW_MS) {
    logEntry.status = 'duplicate_skipped';
    pushLog(db, logEntry);
    saveDb(db);
    return logEntry;
  }
  if (db.settings.automationPaused || owner.automationPaused) {
    logEntry.status = 'paused_not_sent';
    pushLog(db, logEntry);
    saveDb(db);
    return logEntry;
  }
  if (!account.igAccessToken || account.igTokenStatus === 'invalid') {
    logEntry.status = 'send_failed';
    logEntry.delivery = { dm: { ok: false, error: 'Instagram token missing/invalid' } };
    pushLog(db, logEntry);
    saveDb(db);
    return logEntry;
  }
  let r;
  if (isFollowing) {
    rule.followsGainedCount = (rule.followsGainedCount || 0) + 1;
    logEntry.dmSent = renderTemplate(rule.dmMessage, lookup.username ? `@${lookup.username}` : 'there');
    r = await sendInstagramGraphReply({
      accessToken: account.igAccessToken,
      recipientId: senderId,
      igAccountId: account.igBusinessAccountId,
      text: logEntry.dmSent,
      buttons: [{ type: 'web_url', url: `${APP_BASE_URL}/r/${rule.id}`, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }]
    });
  } else {
    const profileUrl = account.igUsername ? `https://www.instagram.com/${account.igUsername}/` : 'https://www.instagram.com/';
    logEntry.dmSent = 'Looks like you haven’t followed yet! Tap Visit Profile, hit Follow, then tap below:';
    r = await sendInstagramGraphReply({
      accessToken: account.igAccessToken,
      recipientId: senderId,
      igAccountId: account.igBusinessAccountId,
      text: logEntry.dmSent,
      buttons: [
        { type: 'web_url', url: profileUrl, title: 'Visit Profile' },
        { type: 'postback', title: 'I Followed — Send Link', payload: `CHECK_FOLLOW_${rule.id}` }
      ]
    });
  }
  noteTokenResult(db, account, r);
  logEntry.delivery = { dm: { ok: r.ok, messageId: r.messageId || '', error: r.error || '', errorCode: r.errorCode || null } };
  if (!r.ok) logEntry.status = 'send_failed';
  else if (isFollowing) db.sendLedger[ledgerKey] = Date.now();
  pushLog(db, logEntry);
  saveDb(db);
  return logEntry;
}

async function processWebhookPayload(payload) {
  const db = loadDb();
  const results = [];
  for (const entry of payload.entry || []) {
    const entryIgId = String(entry.id || '');
    if (!entryIgId) continue;
    // Only accounts that are actually connected to Flow are served - no fallback to another account's token.
    const owner = db.users
      .filter((u) => !u.disabled && u.igBusinessAccountId && u.igAccessToken && String(u.igBusinessAccountId) === entryIgId)
      .sort((a, b) => new Date(b.igConnectedAt || 0) - new Date(a.igConnectedAt || 0))[0];
    if (!owner) continue;
    const account = owner;

    for (const msgEvent of entry.messaging || []) {
      const senderId = msgEvent.sender?.id ? String(msgEvent.sender.id) : '';
      if (!senderId || msgEvent.message?.is_echo || senderId === entryIgId) continue;
      const eventKey = msgEvent.message?.mid
        ? `m:${msgEvent.message.mid}`
        : msgEvent.postback?.mid
        ? `p:${msgEvent.postback.mid}`
        : `t:${senderId}:${msgEvent.timestamp || ''}:${msgEvent.postback?.payload || ''}`;
      if (alreadyProcessed(db, eventKey)) continue;
      markProcessed(db, eventKey);
      saveDb(db);

      const postbackPayload = String(msgEvent.postback?.payload || '');
      const rawMsgText = String(msgEvent.message?.text || '').trim().toLowerCase();
      const isTextFollowCheck = !postbackPayload && /^(followed|i followed|done)$/i.test(rawMsgText);

      if (postbackPayload.startsWith('CHECK_FOLLOW_')) {
        const ruleId = postbackPayload.slice('CHECK_FOLLOW_'.length);
        const rule = db.rules.find((r) => r.id === ruleId && r.userId === owner.id);
        if (rule) results.push(await handleFollowCheck(db, { owner, account, rule, senderId, source: 'follow_button' }));
        continue;
      }
      if (isTextFollowCheck) {
        // Only for a person who was actually sent a follow-gate message by this account in the last 24 h.
        const since = Date.now() - DUPLICATE_WINDOW_MS;
        const gateLog = db.logs.find(
          (l) => l.userId === owner.id && l.senderId === senderId && l.status === 'follow_gate_sent' && new Date(l.timestamp).getTime() >= since
        );
        const rule = gateLog ? db.rules.find((r) => r.id === gateLog.ruleId && r.userId === owner.id) : null;
        if (rule) {
          results.push(await handleFollowCheck(db, { owner, account, rule, senderId, source: 'followed_text' }));
          continue;
        }
        // Otherwise treat it as an ordinary DM (disabled unless approved).
      }

      if (msgEvent.message?.text) {
        const isStory = Boolean(msgEvent.message?.reply_to?.story);
        const triggerType = isStory ? 'story' : 'dm';
        if (triggerType === 'dm' && !db.settings.dmAutomationEnabled) continue; // no lookup, no storage
        const lookup = await lookupIgUser(account, senderId);
        results.push(await processAutomation(db, {
          username: lookup.username || 'there',
          commentText: msgEvent.message.text,
          isFollower: lookup.isFollower,
          senderId,
          mediaId: isStory ? msgEvent.message.reply_to.story.id : undefined,
          targetUserId: owner.id,
          targetAccount: account,
          triggerType
        }));
      }
    }

    for (const change of entry.changes || []) {
      if (change.field !== 'comments' || !change.value) continue;
      const val = change.value;
      if (!val.id || val.parent_id) continue;
      const fromUser = (val.from?.username || '').toLowerCase();
      if (account.igUsername && fromUser === account.igUsername.toLowerCase()) continue;
      if (String(val.from?.id || '') === entryIgId) continue;
      const eventKey = `c:${val.id}`;
      if (alreadyProcessed(db, eventKey)) continue;
      markProcessed(db, eventKey);
      saveDb(db);
      const lookup = await lookupIgUser(account, val.from?.id);
      results.push(await processAutomation(db, {
        username: val.from?.username || 'instagram_user',
        commentText: val.text || '',
        isFollower: lookup.isFollower,
        commentId: val.id,
        senderId: val.from?.id,
        mediaId: val.media?.id,
        targetUserId: owner.id,
        targetAccount: account
      }));
    }
  }
  return results;
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Frame-Options': 'SAMEORIGIN'
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  // Meta Instagram Webhook Verification
  if (pathname === '/api/webhook/instagram' && req.method === 'GET') {
    const db = loadDb();
    const mode = url.searchParams.get('hub.mode');
    const token = url.searchParams.get('hub.verify_token');
    const challenge = url.searchParams.get('hub.challenge');
    const expected = process.env.META_VERIFY_TOKEN || db.settings.verifyToken;
    if (mode === 'subscribe' && safeEqual(token, expected)) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end(String(challenge || 'OK').slice(0, 200));
    }
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Verification failed');
  }

  // Meta Instagram Webhook Event Receiver (signature-verified, deduplicated, processed after the 200 reply)
  if (pathname === '/api/webhook/instagram' && req.method === 'POST') {
    let raw;
    try {
      raw = await readRawBody(req, 2e6);
    } catch {
      return sendJson(res, 413, { error: 'Payload too large' });
    }
    const db = loadDb();
    if (!META_APP_SECRET) {
      recordWebhookReject(db, 'META_APP_SECRET not configured');
      return sendJson(res, 503, { error: 'Webhook not configured' });
    }
    if (!verifyMetaSignature(raw, req.headers['x-hub-signature-256'])) {
      recordWebhookReject(db, req.headers['x-hub-signature-256'] ? 'bad signature' : 'missing signature');
      return sendJson(res, 401, { error: 'Invalid signature' });
    }
    let payload;
    try {
      payload = JSON.parse(raw.toString('utf8'));
    } catch {
      return sendJson(res, 400, { error: 'Invalid JSON' });
    }
    sendJson(res, 200, { received: true });
    processWebhookPayload(payload).catch((err) => console.error('Webhook processing error:', err.message));
    return;
  }

  if (pathname === '/api/auth/me' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    return sendJson(res, 200, { user: user ? sanitizeUser(user) : null });
  }

  if (pathname === '/api/auth/send-otp' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const purpose = body.purpose === 'reset' ? 'reset' : 'register';
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return sendJson(res, 400, { error: 'Please enter a valid email address.' });
      }
      if (rateLimited(`otp:${clientIp(req)}`, 5, 15 * 60000) || rateLimited(`otp:${email}`, 3, 15 * 60000)) {
        return sendJson(res, 429, { error: 'Too many code requests. Please wait 15 minutes.' });
      }
      const db = loadDb();
      if (purpose === 'reset' && !db.users.some((u) => u.email === email && !u.disabled)) {
        // Do not reveal whether the email exists.
        return sendJson(res, 200, { ok: true, sent: true });
      }
      const brevoKey = db.settings.brevoApiKey || process.env.BREVO_API_KEY || '';
      const resendKey = db.settings.resendApiKey || process.env.RESEND_API_KEY || '';
      if (!brevoKey && !resendKey) {
        return sendJson(res, 200, { ok: true, sent: false, otpNotConfigured: true });
      }
      const code = String(crypto.randomInt(100000, 1000000));
      db.otpCodes[`${purpose}:${email}`] = { code, expiresAt: Date.now() + 10 * 60 * 1000, attempts: 0 };
      saveDb(db);
      const fromEmail = db.settings.otpFromEmail || process.env.OTP_FROM_EMAIL || 'flow@hancreative.in';
      const subject = `Your Flow Verification Code: ${code}`;
      const htmlContent = `<div style="font-family:sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px"><h2 style="margin:0 0 12px;color:#0f172a">Verify your Flow account</h2><p style="color:#475569;font-size:15px">Enter this 6-digit code to finish creating your Flow account:</p><div style="font-size:32px;font-weight:800;letter-spacing:6px;color:#4f46e5;margin:18px 0">${code}</div><p style="color:#94a3b8;font-size:12px">Expires in 10 minutes. If you didn&rsquo;t request this, ignore this email.</p></div>`;
      let sentOk = false;
      if (brevoKey) {
        const r = await fetch('https://api.brevo.com/v3/smtp/email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'api-key': brevoKey },
          body: JSON.stringify({
            sender: { name: 'Flow by HanCreative', email: fromEmail },
            to: [{ email }],
            subject,
            htmlContent
          })
        });
        sentOk = r.ok;
      } else if (resendKey) {
        const r = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${resendKey}` },
          body: JSON.stringify({
            from: `Flow <${fromEmail}>`,
            to: [email],
            subject,
            html: htmlContent
          })
        });
        sentOk = r.ok;
      }
      if (!sentOk) return sendJson(res, 400, { error: 'Could not send OTP email. Check your free Brevo/Resend key in Admin.' });
      return sendJson(res, 200, { ok: true, sent: true });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/auth/register' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const name = String(body.name || 'Creator').trim();
      const phone = String(body.phone || '').trim();
      const password = String(body.password || '');
      const otp = String(body.otp || '').trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
        return sendJson(res, 400, { error: 'Valid email and password (min 8 characters) required.' });
      }
      if (rateLimited(`reg:${clientIp(req)}`, 5, 60 * 60000)) {
        return sendJson(res, 429, { error: 'Too many sign-ups from this network. Try again later.' });
      }
      const db = loadDb();
      const otpActive = Boolean(db.settings.brevoApiKey || process.env.BREVO_API_KEY || db.settings.resendApiKey || process.env.RESEND_API_KEY);
      if (otpActive) {
        const entry = db.otpCodes?.[`register:${email}`];
        if (!entry || Date.now() > entry.expiresAt) {
          return sendJson(res, 400, { error: 'Please click "Send OTP" and enter the 6-digit code sent to your email.' });
        }
        entry.attempts = (entry.attempts || 0) + 1;
        if (entry.attempts > 5) {
          delete db.otpCodes[`register:${email}`];
          saveDb(db);
          return sendJson(res, 400, { error: 'Too many invalid OTP attempts. Request a new code.' });
        }
        if (!safeEqual(entry.code, otp)) {
          saveDb(db);
          return sendJson(res, 400, { error: 'Incorrect 6-digit OTP code.' });
        }
        delete db.otpCodes[`register:${email}`];
      }
      if (db.users.some((u) => u.email === email)) {
        return sendJson(res, 409, { error: 'Email already registered. Please sign in.' });
      }
      const newUser = {
        id: `usr_${crypto.randomUUID().slice(0, 8)}`,
        name,
        email,
        phone,
        passwordHash: hashPassword(password),
        role: 'user',
        plan: 'free',
        priceInr: 0,
        igConnected: false,
        loginCount: 1,
        lastLoginAt: new Date().toISOString(),
        createdAt: new Date().toISOString()
      };
      db.users.push(newUser);
      saveDb(db);
      const token = signToken({ id: newUser.id, role: newUser.role });
      res.setHeader('Set-Cookie', sessionCookie(token));
      return sendJson(res, 201, { user: sanitizeUser(newUser) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/auth/login' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (rateLimited(`login:${clientIp(req)}`, 20, 15 * 60000) || rateLimited(`login:${email}`, 10, 15 * 60000)) {
        return sendJson(res, 429, { error: 'Too many sign-in attempts. Please wait 15 minutes.' });
      }
      const db = loadDb();
      const candidate = db.users.find((u) => u.email === email);
      if (candidate && !candidate.disabled && candidate.mustResetPassword && !candidate.passwordHash) {
        return sendJson(res, 401, { error: 'For security, this password was reset on 12 Dec 2026. Use "Reset Password" or contact flow@hancreative.in.' });
      }
      const user = candidate && !candidate.disabled && verifyPassword(password, candidate.passwordHash) ? candidate : null;
      if (!user) return sendJson(res, 401, { error: 'Invalid email or password.' });
      user.loginCount = (user.loginCount || 0) + 1;
      user.lastLoginAt = new Date().toISOString();
      saveDb(db);
      const token = signToken({ id: user.id, role: user.role });
      res.setHeader('Set-Cookie', sessionCookie(token));
      return sendJson(res, 200, { user: sanitizeUser(user) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/auth/logout' && req.method === 'POST') {
    res.setHeader('Set-Cookie', 'flow_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax');
    return sendJson(res, 200, { ok: true });
  }

  // Self-service Password Reset: requires the 6-digit code emailed to the account address.
  if (pathname === '/api/auth/reset-password' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const otp = String(body.otp || '').trim();
      const newPassword = String(body.newPassword || '');
      const db = loadDb();
      const otpActive = Boolean(db.settings.brevoApiKey || process.env.BREVO_API_KEY || db.settings.resendApiKey || process.env.RESEND_API_KEY);
      if (!otpActive) {
        return sendJson(res, 400, { error: 'Self-service reset is not available yet. Email flow@hancreative.in from your registered email and we will reset it for you.' });
      }
      if (!email || !/^\d{6}$/.test(otp) || newPassword.length < 8) {
        return sendJson(res, 400, { error: 'Enter your email, the 6-digit code we emailed you, and a new password (min 8 characters).' });
      }
      if (rateLimited(`reset:${clientIp(req)}`, 10, 15 * 60000)) {
        return sendJson(res, 429, { error: 'Too many attempts. Please wait 15 minutes.' });
      }
      const key = `reset:${email}`;
      const entry = db.otpCodes[key];
      const user = db.users.find((u) => u.email === email && !u.disabled);
      if (!entry || Date.now() > entry.expiresAt || !user || user.role === 'admin') {
        return sendJson(res, 400, { error: 'Code expired or invalid. Request a new code.' });
      }
      entry.attempts = (entry.attempts || 0) + 1;
      if (entry.attempts > 5 || !safeEqual(entry.code, otp)) {
        if (entry.attempts > 5) delete db.otpCodes[key];
        saveDb(db);
        return sendJson(res, 400, { error: 'Incorrect code.' });
      }
      delete db.otpCodes[key];
      user.passwordHash = hashPassword(newPassword);
      user.mustResetPassword = false;
      user.sessionsValidAfter = Date.now();
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/admin/users/') && pathname.endsWith('/reset-password') && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
      const userId = pathname.split('/')[4];
      const newPassword = randomPassword();
      const target = db.users.find((u) => u.id === userId);
      if (!target) return sendJson(res, 404, { error: 'User not found.' });
      if (target.role === 'admin') return sendJson(res, 400, { error: 'The admin password is set via ADMIN_PASSWORD in Render.' });
      target.passwordHash = hashPassword(newPassword);
      target.mustResetPassword = false;
      target.disabled = false;
      target.sessionsValidAfter = Date.now();
      saveDb(db);
      return sendJson(res, 200, { ok: true, tempPassword: newPassword });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Disconnect / Switch Instagram Account
  if (pathname === '/api/auth/instagram/disconnect' && req.method === 'POST') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
    user.igConnected = false;
    user.igAccessToken = '';
    user.igUsername = '';
    user.igBusinessAccountId = '';
    user.igConnectedAt = '';
    if (user.role === 'admin') {
      db.settings.igAccessToken = '';
      db.settings.igUsername = '';
      db.settings.igBusinessAccountId = '';
    }
    saveDb(db);
    return sendJson(res, 200, { ok: true });
  }

  // 1-Click Instagram Connect (Requires logged-in Flow user first)
  if (pathname === '/api/auth/instagram' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user) {
      res.writeHead(302, { Location: '/?signin_required=1' });
      return res.end();
    }
    if (IG_LOGIN_URL) {
      res.writeHead(302, { Location: IG_LOGIN_URL });
      return res.end();
    }
    if (!META_APP_ID) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(`<!DOCTYPE html><html><body style="font-family:system-ui;max-width:560px;margin:60px auto;padding:20px"><h2>1-Click Instagram Connect Not Configured Yet</h2><p>As the Flow owner, add <code>IG_LOGIN_URL</code> (or <code>META_APP_ID</code> &amp; <code>META_APP_SECRET</code>) in Render &rarr; Environment Variables once.</p><a href="/">Back to Flow</a></body></html>`);
    }
    const redirectUri = `${APP_BASE_URL}/api/auth/instagram/callback`;
    const scope = 'instagram_basic,instagram_manage_comments,instagram_manage_messages,pages_show_list,pages_read_engagement,business_management';
    const state = crypto.randomBytes(16).toString('hex');
    const oauthUrl = `https://www.facebook.com/v21.0/dialog/oauth?client_id=${encodeURIComponent(META_APP_ID)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(scope)}&response_type=code&auth_type=rerequest&state=${state}`;
    res.writeHead(302, {
      Location: oauthUrl,
      'Set-Cookie': `flow_oauth_state=${state}; Path=/api/auth/instagram; HttpOnly; Secure; SameSite=Lax; Max-Age=900`
    });
    return res.end();
  }

  if (pathname === '/api/auth/instagram/callback' && req.method === 'GET') {
    const code = url.searchParams.get('code');
    const stateParam = url.searchParams.get('state') || '';
    const stateCookie = ((req.headers.cookie || '').match(/(?:^|;\s*)flow_oauth_state=([a-f0-9]+)/) || [])[1] || '';
    const sessionUser = getSessionUser(req, loadDb());
    if (!code || !META_APP_ID || !META_APP_SECRET || !sessionUser || !safeEqual(stateParam, stateCookie)) {
      res.writeHead(302, { Location: '/?ig_error=oauth_failed', 'Set-Cookie': 'flow_oauth_state=; Path=/api/auth/instagram; Max-Age=0' });
      return res.end();
    }
    try {
      const redirectUri = `${APP_BASE_URL}/api/auth/instagram/callback`;
      const tokenUrl = `https://graph.facebook.com/v21.0/oauth/access_token?client_id=${encodeURIComponent(META_APP_ID)}&redirect_uri=${encodeURIComponent(redirectUri)}&client_secret=${encodeURIComponent(META_APP_SECRET)}&code=${encodeURIComponent(code)}`;
      const tokenResp = await fetch(tokenUrl);
      const tokenData = await tokenResp.json();
      if (!tokenData.access_token) {
        res.writeHead(302, { Location: '/?ig_error=token_missing' });
        return res.end();
      }
      const db = loadDb();
      const user = getSessionUser(req, db);
      try {
        const meResp = await fetch(`https://graph.facebook.com/v21.0/me?fields=id&access_token=${encodeURIComponent(tokenData.access_token)}`, { signal: AbortSignal.timeout(8000) });
        const me = await meResp.json();
        if (user && me?.id) user.metaUserId = String(me.id);
      } catch {}
      let igUsername = '';
      let igAccountId = '';
      let activeToken = tokenData.access_token;

      try {
        const pagesResp = await fetch(
          `https://graph.facebook.com/v21.0/me/accounts?fields=name,access_token,instagram_business_account{id,username},connected_instagram_account{id,username}&access_token=${encodeURIComponent(tokenData.access_token)}`
        );
        const pagesData = await pagesResp.json();
        const linkedPage = (pagesData.data || []).find((p) => p.instagram_business_account || p.connected_instagram_account);
        const igObj = linkedPage?.instagram_business_account || linkedPage?.connected_instagram_account;
        if (linkedPage && igObj) {
          igAccountId = igObj.id;
          igUsername = igObj.username || '';
          if (linkedPage.access_token) activeToken = linkedPage.access_token;
        }
      } catch {}

      // Unified Login fallback: read Instagram account ID from debug_token granular_scopes
      if (!igAccountId && META_APP_ID && META_APP_SECRET) {
        try {
          const dbgResp = await fetch(
            `https://graph.facebook.com/v21.0/debug_token?input_token=${encodeURIComponent(activeToken)}&access_token=${encodeURIComponent(META_APP_ID + '|' + META_APP_SECRET)}`
          );
          const dbgData = await dbgResp.json();
          const igScope = (dbgData.data?.granular_scopes || []).find((s) => s.target_ids?.length);
          if (igScope?.target_ids?.[0]) {
            igAccountId = String(igScope.target_ids[0]);
            const igInfoResp = await fetch(
              `https://graph.facebook.com/v21.0/${encodeURIComponent(igAccountId)}?fields=id,username,profile_picture_url&access_token=${encodeURIComponent(activeToken)}`
            );
            const igInfo = await igInfoResp.json();
            if (igInfo.username) igUsername = igInfo.username;
            if (igInfo.profile_picture_url && user) user.igProfilePic = igInfo.profile_picture_url;
          }
        } catch {}
      }

      if (!user) {
        res.writeHead(302, { Location: '/?ig_error=oauth_failed' });
        return res.end();
      }
      user.igConnected = true;
      user.igUsername = igUsername;
      user.igBusinessAccountId = igAccountId;
      user.igAccessToken = activeToken;
      user.igConnectedAt = new Date().toISOString();
      user.igTokenStatus = 'ok';
      user.igTokenError = '';
      // Only one Flow account may hold a given Instagram account: older connections to it are cleared.
      for (const other of db.users) {
        if (other !== user && igAccountId && String(other.igBusinessAccountId) === String(igAccountId)) {
          other.igAccessToken = ''; other.igConnected = false; other.igBusinessAccountId = ''; other.igUsername = '';
        }
      }
      if (user.role !== 'admin' && igAccountId && String(db.settings.igBusinessAccountId) === String(igAccountId)) {
        db.settings.igAccessToken = ''; db.settings.igBusinessAccountId = ''; db.settings.igUsername = '';
      }
      grantIgTrialIfEligible(db, user, igAccountId);
      if (user.role === 'admin') {
        db.settings.igAccessToken = activeToken;
        db.settings.igBusinessAccountId = igAccountId;
        db.settings.igUsername = igUsername;
        db.settings.mode = 'live';
      }
      saveDb(db);
      res.writeHead(302, {
        Location: igUsername ? `/?ig_connected=${encodeURIComponent(igUsername)}` : '/?ig_connected=1',
        'Set-Cookie': 'flow_oauth_state=; Path=/api/auth/instagram; Max-Age=0'
      });
      return res.end();
    } catch {
      res.writeHead(302, { Location: '/?ig_error=exchange_failed' });
      return res.end();
    }
  }

  if (pathname === '/api/admin/overview' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user || user.role !== 'admin') {
      return sendJson(res, 403, { error: 'Admin access required.' });
    }
      const users = db.users.map(sanitizeUser);
    const payments = db.payments || [];
    const tickets = db.tickets || [];
    const coupons = db.coupons || [];
    const totalRevenueInr = users.reduce((sum, u) => sum + (u.priceInr || 0), 0);
    const totalCollectedInr = payments.reduce((sum, p) => sum + (p.amountInr || 0), 0);
    const totalLogins = users.reduce((sum, u) => sum + (u.loginCount || 0), 0);
    const paidUsers = users.filter((u) => (u.priceInr || 0) > 0).length;
    const openTickets = tickets.filter((t) => t.status !== 'resolved').length;
    return sendJson(res, 200, {
      metrics: {
        totalUsers: users.length,
        paidUsers,
        freeUsers: users.length - paidUsers,
        monthlyRevenueInr: totalRevenueInr,
        totalCollectedInr,
        totalLogins,
        openTickets
      },
      users,
      payments,
      tickets,
      coupons
    });
  }

  // Influencer Promo / Coupon Codes
  if (pathname === '/api/coupons/apply' && req.method === 'POST') {
    try {
      const db = loadDb();
      const body = await readBody(req);
      const code = String(body.code || '').trim().toUpperCase();
      const plan = body.plan === 'agency' ? 'agency' : 'pro';
      const basePrice = plan === 'agency'
        ? Number(db.settings.agencyPriceInr || PLAN_PRICES.agency)
        : Number(db.settings.proPriceInr || PLAN_PRICES.pro);
      const coupon = (db.coupons || []).find((c) => c.code === code && c.active);
      if (!coupon) return sendJson(res, 404, { error: 'Invalid or expired promo code.' });
      const discount = coupon.type === 'flat'
        ? Math.min(basePrice - 1, Number(coupon.value || 0))
        : Math.round((basePrice * Math.min(95, Number(coupon.value || 0))) / 100);
      return sendJson(res, 200, {
        valid: true,
        code: coupon.code,
        influencer: coupon.influencer,
        discountInr: discount,
        finalPriceInr: Math.max(1, basePrice - discount)
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/admin/coupons' && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
      const body = await readBody(req);
      const code = String(body.code || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
      const influencer = String(body.influencer || 'Partner').trim();
      const type = body.type === 'flat' ? 'flat' : 'percent';
      const value = Math.max(1, Number(body.value || 20));
      if (!code) return sendJson(res, 400, { error: 'Coupon code is required.' });
      db.coupons = (db.coupons || []).filter((c) => c.code !== code);
      const coupon = {
        id: `cpn_${crypto.randomUUID().slice(0, 8)}`,
        code,
        influencer,
        type,
        value,
        uses: 0,
        revenueInr: 0,
        active: true,
        createdAt: new Date().toISOString()
      };
      db.coupons.unshift(coupon);
      saveDb(db);
      return sendJson(res, 201, { coupon });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/admin/coupons/') && req.method === 'DELETE') {
    const db = loadDb();
    const admin = getSessionUser(req, db);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
    const id = pathname.split('/').pop();
    db.coupons = (db.coupons || []).filter((c) => c.id !== id);
    saveDb(db);
    return sendJson(res, 200, { deleted: true });
  }

  // Admin: Grant Free Access for X Days to any Email (Influencers / Testers)
  if (pathname === '/api/admin/grant-access' && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const plan = body.plan === 'agency' ? 'agency' : body.plan === 'creator' ? 'creator' : 'pro';
      const days = Math.max(1, Math.min(3650, Number(body.days || 30)));
      if (!email) return sendJson(res, 400, { error: 'Valid email is required.' });
      const now = new Date();
      const endDate = new Date(now.getTime() + days * 86400000).toISOString();
      let user = db.users.find((u) => u.email === email);
      let created = false;
      if (!user) {
        created = true;
        user = {
          id: `usr_${crypto.randomUUID().slice(0, 8)}`,
          name: email.split('@')[0],
          email,
          phone: '',
          passwordHash: '',
          mustResetPassword: true,
          role: 'user',
          plan,
          priceInr: 0,
          planStartDate: now.toISOString(),
          planEndDate: endDate,
          igConnected: false,
          loginCount: 0,
          createdAt: now.toISOString()
        };
        db.users.push(user);
      } else {
        user.plan = plan;
        user.priceInr = 0;
        user.planStartDate = now.toISOString();
        user.planEndDate = endDate;
      }
      let tempPassword = null;
      if (created) {
        tempPassword = randomPassword();
        user.passwordHash = hashPassword(tempPassword);
        user.mustResetPassword = false;
      }
      saveDb(db);
      return sendJson(res, 200, { ok: true, created, tempPassword, user: sanitizeUser(user) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Admin: WordPress-style No-Code Site, Pricing & Razorpay Editor
  if (pathname === '/api/admin/site-config' && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
      const body = await readBody(req);
      db.settings = {
        ...db.settings,
        brandName: body.brandName ?? db.settings.brandName ?? 'Flow',
        heroTitle: body.heroTitle ?? db.settings.heroTitle,
        heroSubtitle: body.heroSubtitle ?? db.settings.heroSubtitle,
        creatorPriceInr: Number(body.creatorPriceInr || db.settings.creatorPriceInr || 399),
        creatorStrikeInr: Number(body.creatorStrikeInr || db.settings.creatorStrikeInr || 699),
        proPriceInr: Number(body.proPriceInr || db.settings.proPriceInr || 799),
        proStrikeInr: Number(body.proStrikeInr || db.settings.proStrikeInr || 1299),
        agencyPriceInr: Number(body.agencyPriceInr || db.settings.agencyPriceInr || 2499),
        agencyStrikeInr: Number(body.agencyStrikeInr || db.settings.agencyStrikeInr || 3999),
        supportEmail: body.supportEmail ?? db.settings.supportEmail ?? 'flow@hancreative.in',
        announcementBanner: body.announcementBanner ?? db.settings.announcementBanner ?? '',
        demoVideoUrl: body.demoVideoUrl ?? db.settings.demoVideoUrl ?? '',
        razorpayKeyId: body.razorpayKeyId ? String(body.razorpayKeyId).trim() : (db.settings.razorpayKeyId || ''),
        razorpayKeySecret: (body.razorpayKeySecret && body.razorpayKeySecret !== '••••••••')
          ? String(body.razorpayKeySecret).trim()
          : (db.settings.razorpayKeySecret || ''),
        razorpayProPlanId: body.razorpayProPlanId !== undefined ? String(body.razorpayProPlanId).trim() : (db.settings.razorpayProPlanId || ''),
        razorpayAgencyPlanId: body.razorpayAgencyPlanId !== undefined ? String(body.razorpayAgencyPlanId).trim() : (db.settings.razorpayAgencyPlanId || ''),
        geminiApiKey: (body.geminiApiKey && body.geminiApiKey !== '••••••••')
          ? String(body.geminiApiKey).trim()
          : (db.settings.geminiApiKey || ''),
        brevoApiKey: (body.brevoApiKey && body.brevoApiKey !== '••••••••')
          ? String(body.brevoApiKey).trim()
          : (db.settings.brevoApiKey || ''),
        resendApiKey: (body.resendApiKey && body.resendApiKey !== '••••••••')
          ? String(body.resendApiKey).trim()
          : (db.settings.resendApiKey || ''),
        otpFromEmail: body.otpFromEmail !== undefined ? String(body.otpFromEmail).trim() : (db.settings.otpFromEmail || 'flow@hancreative.in'),
        antiBanDelaySec: body.antiBanDelaySec !== undefined ? Number(body.antiBanDelaySec) : (db.settings.antiBanDelaySec ?? 3),
        maxDmsPerHour: body.maxDmsPerHour !== undefined ? Number(body.maxDmsPerHour) : (db.settings.maxDmsPerHour ?? 45),
        uiTexts: body.resetUiTexts
          ? {}
          : (body.uiTexts && typeof body.uiTexts === 'object'
              ? { ...(db.settings.uiTexts || {}), ...body.uiTexts }
              : (db.settings.uiTexts || {})),
        features: body.features ? { ...(db.settings.features || {}), ...body.features } : db.settings.features
      };
      saveDb(db);
      return sendJson(res, 200, { ok: true });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Support Tickets (Consumer raises -> Owner Admin resolves)
  if (pathname === '/api/tickets' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    const tickets = (db.tickets || []).filter((t) => !user || t.userId === user.id || user.role === 'admin');
    return sendJson(res, 200, { tickets: user ? tickets : [] });
  }

  if (pathname === '/api/tickets' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      const body = await readBody(req);
      const subject = String(body.subject || '').trim();
      const message = String(body.message || '').trim();
      if (!subject || !message) {
        return sendJson(res, 400, { error: 'Please enter both a subject and message.' });
      }
      db.tickets = db.tickets || [];
      const ticket = {
        id: `tkt_${crypto.randomUUID().slice(0, 8)}`,
        userId: user?.id || 'guest',
        userName: user?.name || String(body.name || 'Visitor'),
        userEmail: user?.email || String(body.email || ''),
        userPhone: user?.phone || String(body.phone || ''),
        subject,
        message,
        status: 'open',
        adminReply: '',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };
      db.tickets.unshift(ticket);
      saveDb(db);
      return sendJson(res, 201, { ticket });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/admin/tickets/') && pathname.endsWith('/reply') && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
      const ticketId = pathname.split('/')[4];
      const body = await readBody(req);
      const ticket = (db.tickets || []).find((t) => t.id === ticketId);
      if (!ticket) return sendJson(res, 404, { error: 'Ticket not found.' });
      ticket.adminReply = String(body.reply || '').trim();
      ticket.status = body.status === 'open' ? 'open' : 'resolved';
      ticket.updatedAt = new Date().toISOString();
      saveDb(db);
      return sendJson(res, 200, { ticket });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/admin/users/') && pathname.endsWith('/plan') && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') {
        return sendJson(res, 403, { error: 'Admin access required.' });
      }
      const userId = pathname.split('/')[4];
      const body = await readBody(req);
      const plan = String(body.plan || 'free');
      if (!(plan in PLAN_PRICES)) return sendJson(res, 400, { error: 'Invalid plan.' });
      const target = db.users.find((u) => u.id === userId);
      if (!target) return sendJson(res, 404, { error: 'User not found.' });
      target.plan = plan;
      target.priceInr = PLAN_PRICES[plan];
      const now = new Date();
      target.planStartDate = now.toISOString();
      target.planEndDate = plan === 'free' || plan === 'owner_free'
        ? ''
        : new Date(now.getTime() + 30 * 86400000).toISOString();
      saveDb(db);
      return sendJson(res, 200, { user: sanitizeUser(target) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Tracked Link Redirect (/r/:ruleId) for CTR analytics
  if (pathname.startsWith('/r/') && req.method === 'GET') {
    const ruleId = pathname.slice(3).trim();
    const db = loadDb();
    const rule = db.rules.find((r) => r.id === ruleId);
    if (!rule || !rule.ctaUrl) {
      res.writeHead(302, { Location: '/' });
      return res.end();
    }
    rule.clicksCount = (rule.clicksCount || 0) + 1;
    saveDb(db);
    res.writeHead(302, { Location: rule.ctaUrl });
    return res.end();
  }

  // Save Creator Mini Website / Bio-Link Storefront (Paid Plans Only)
  if (pathname === '/api/bio-profile' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
      if (user.plan === 'free' && user.role !== 'admin') {
        return sendJson(res, 403, { error: 'Publishing your Mini Creator Website requires Creator (₹399/mo) or Pro plan. Upgrade in Plans & Connect!' });
      }
      const body = await readBody(req);
      const products = Array.isArray(body.products)
        ? body.products.slice(0, 12).map((p) => ({
            title: String(p.title || '').trim(),
            price: String(p.price || '').trim(),
            url: String(p.url || '').trim()
          })).filter((p) => p.title && p.url)
        : [];
      user.bioProfile = {
        bioTitle: String(body.bioTitle || '').trim(),
        bioTagline: String(body.bioTagline || '').trim(),
        whatsapp: String(body.whatsapp || '').replace(/[^0-9+]/g, '').trim(),
        youtubeUrl: String(body.youtubeUrl || '').trim(),
        theme: ['indigo', 'sunset', 'emerald', 'light'].includes(body.theme) ? body.theme : 'indigo',
        leadFormEnabled: body.leadFormEnabled !== false,
        products
      };
      saveDb(db);
      return sendJson(res, 200, { ok: true, bioProfile: user.bioProfile });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Public Creator Mini Website & Storefront (/u/:handle)
  if (pathname.startsWith('/u/') && req.method === 'GET') {
    const db = loadDb();
    if (db.settings.features?.bioLink === false) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Bio-Link feature is currently disabled.');
    }
    const handle = decodeURIComponent(pathname.slice(3)).replace(/^@/, '').trim().toLowerCase();
    const creator = db.users.find(
      (u) => (u.igUsername || '').toLowerCase() === handle || u.id === handle
    );
    const rules = (creator
      ? db.rules.filter((r) => r.active && r.userId === creator.id && r.ctaUrl)
      : db.rules.filter((r) => r.active && r.ctaUrl).slice(0, 8));
    const escHtml = (s) => String(s || '').replace(/[&<>"']/g, (m) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
    const bp = creator?.bioProfile || {};
    const title = bp.bioTitle || (creator?.igUsername ? `@${creator.igUsername}` : (creator?.name || (db.settings.brandName || 'Flow')));
    const subtitle = bp.bioTagline || 'Official Links, Products & Resources';
    const avatarHtml = creator?.igProfilePic
      ? `<img src="${escHtml(creator.igProfilePic)}" alt="${escHtml(title)}" style="width:84px;height:84px;border-radius:50%;object-fit:cover;border:3px solid #ec4899;margin:0 auto 12px;display:block" />`
      : `<div class="avatar">${escHtml(title.replace('@','').slice(0,1).toUpperCase())}</div>`;
    const socials = [
      bp.whatsapp ? `<a class="chip" href="https://wa.me/${escHtml(bp.whatsapp.replace(/^\+/, ''))}" target="_blank" rel="noopener">WhatsApp</a>` : '',
      bp.youtubeUrl ? `<a class="chip" href="${escHtml(bp.youtubeUrl)}" target="_blank" rel="noopener">YouTube</a>` : '',
      creator?.igUsername ? `<a class="chip" href="https://instagram.com/${escHtml(creator.igUsername)}" target="_blank" rel="noopener">Instagram</a>` : ''
    ].filter(Boolean).join('');
    const productsHtml = (bp.products || []).length
      ? `<div class="sec">Featured Products &amp; Services</div>` + bp.products.map((p) => `<a class="card prod" href="${escHtml(p.url)}" target="_blank" rel="noopener"><span><b>${escHtml(p.title)}</b>${p.price ? `<div style="font-size:12px;color:#a5b4fc;margin-top:2px">${escHtml(p.price)}</div>` : ''}</span><span class="cta">Get Now →</span></a>`).join('')
      : '';
    const linksHtml = rules.length
      ? `<div class="sec">Free Resources &amp; Links</div>` + rules.map((r) => `<a class="card" href="/r/${escHtml(r.id)}" target="_blank" rel="noopener"><span>${escHtml(r.name)}</span><span class="cta">${escHtml(r.ctaLabel || 'Open')} →</span></a>`).join('')
      : (!productsHtml ? '<p style="opacity:.7">No active links yet.</p>' : '');
    const themes = {
      indigo: { bg: 'linear-gradient(160deg,#0f172a,#1e1b4b,#500724)', txt: '#fff', card: 'rgba(255,255,255,.08)', bdr: 'rgba(255,255,255,.15)', cta: '#f9a8d4' },
      sunset: { bg: 'linear-gradient(160deg,#4c0519,#831843,#7c2d12)', txt: '#fff', card: 'rgba(255,255,255,.1)', bdr: 'rgba(255,255,255,.2)', cta: '#fde047' },
      emerald: { bg: 'linear-gradient(160deg,#022c22,#064e3b,#0f172a)', txt: '#fff', card: 'rgba(255,255,255,.09)', bdr: 'rgba(52,211,153,.28)', cta: '#6ee7b7' },
      light: { bg: '#f8fafc', txt: '#0f172a', card: '#ffffff', bdr: '#e2e8f0', cta: '#4f46e5' }
    };
    const th = themes[bp.theme] || themes.indigo;
    const leadFormHtml = (bp.leadFormEnabled !== false)
      ? `<div class="card" style="display:block;margin-top:14px"><div style="font-weight:700;font-size:14px;margin-bottom:8px">Get Updates &amp; Freebies</div><input id="lContact" placeholder="Your WhatsApp or Email" style="width:100%;box-sizing:border-box;padding:10px;border-radius:10px;border:1px solid ${th.bdr};margin-bottom:8px;font-size:13px" /><button onclick="sendBioLead()" style="width:100%;padding:10px;border:none;border-radius:10px;background:linear-gradient(135deg,#4f46e5,#ec4899);color:#fff;font-weight:700;cursor:pointer">Connect With Me →</button><div id="lMsg" style="font-size:12px;margin-top:6px;opacity:.85"></div></div><script>async function sendBioLead(){const v=document.getElementById('lContact').value.trim();if(!v)return;const isEm=v.includes('@');await fetch('/api/leads',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({userId:${JSON.stringify(creator?.id || 'public')},igHandle:${JSON.stringify(title)},email:isEm?v:'',phone:isEm?'':v,sourceText:'Mini Website Form'})});document.getElementById('lContact').value='';document.getElementById('lMsg').textContent='Saved ✓ Thanks for connecting!';}</script>`
      : '';
    const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escHtml(title)}</title><style>body{margin:0;min-height:100vh;background:${th.bg};color:${th.txt};font-family:Inter,system-ui,sans-serif;display:flex;justify-content:center;padding:36px 16px}.wrap{width:100%;max-width:460px;text-align:center}.avatar{width:80px;height:80px;border-radius:50%;background:linear-gradient(135deg,#4f46e5,#ec4899);color:#fff;display:grid;place-items:center;font-size:30px;font-weight:800;margin:0 auto 12px}.chips{display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin:12px 0 22px}.chip{background:${th.card};color:${th.txt};padding:6px 14px;border-radius:999px;font-size:12px;font-weight:600;text-decoration:none;border:1px solid ${th.bdr}}.sec{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.08em;opacity:.7;margin:18px 0 8px;font-weight:700}.card{display:flex;justify-content:space-between;align-items:center;text-align:left;background:${th.card};border:1px solid ${th.bdr};border-radius:14px;padding:15px 18px;margin-bottom:10px;color:${th.txt};text-decoration:none;font-weight:600;transition:.15s}.card.prod{border-color:#818cf8}.card:hover{transform:translateY(-2px);border-color:#ec4899}.cta{color:${th.cta};font-size:13px;white-space:nowrap;margin-left:10px}</style></head><body><div class="wrap">${avatarHtml}<h1 style="margin:0 0 6px;font-size:22px">${escHtml(title)}</h1><p style="margin:0;opacity:.78;font-size:14px">${escHtml(subtitle)}</p>${socials ? `<div class="chips">${socials}</div>` : '<div style="height:18px"></div>'}${productsHtml}${linksHtml}${leadFormHtml}<p style="margin-top:28px;font-size:12px;opacity:.65">Powered by <a href="https://flow.hancreative.in" style="color:${th.cta};text-decoration:none">${escHtml(db.settings.brandName || 'Flow')}</a></p></div></body></html>`;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  // Captured DM Leads (Email / WhatsApp collected from flows)
  if (pathname === '/api/leads' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
    const leads = user.role === 'admin'
      ? (db.leads || [])
      : (db.leads || []).filter((l) => l.userId === user.id);
    return sendJson(res, 200, { leads });
  }

  // Lead submission: signed-in owners, or the public Mini Website form of a real creator (validated + rate limited)
  if (pathname === '/api/leads' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      const body = await readBody(req, 20000);
      const email = String(body.email || '').trim().slice(0, 120);
      const phone = String(body.phone || '').replace(/[^0-9+]/g, '').slice(0, 16);
      const emailOk = !email || /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
      const phoneOk = !phone || /^\+?\d{8,15}$/.test(phone);
      if ((!email && !phone) || !emailOk || !phoneOk) {
        return sendJson(res, 400, { error: 'Please enter a valid WhatsApp number or email.' });
      }
      let ownerId = user?.id;
      if (!ownerId) {
        if (rateLimited(`lead:${clientIp(req)}`, 5, 10 * 60000)) {
          return sendJson(res, 429, { error: 'Too many submissions. Please try again later.' });
        }
        const creator = db.users.find((u) => u.id === String(body.userId || '') && !u.disabled);
        if (!creator || creator.bioProfile?.leadFormEnabled === false || db.settings.features?.bioLink === false) {
          return sendJson(res, 400, { error: 'This form is not accepting submissions.' });
        }
        ownerId = creator.id;
      }
      const lead = {
        id: `lead_${crypto.randomUUID().slice(0, 8)}`,
        userId: ownerId,
        igHandle: String(body.igHandle || '@visitor').slice(0, 60),
        email,
        phone,
        sourceText: user ? String(body.sourceText || 'Manual / Form').slice(0, 120) : 'Mini Website Form',
        ruleId: user ? String(body.ruleId || '').slice(0, 40) : '',
        createdAt: new Date().toISOString()
      };
      db.leads.unshift(lead);
      if (db.leads.length > 2000) db.leads = db.leads.slice(0, 2000);
      saveDb(db);
      return sendJson(res, 201, { ok: true, lead: user ? lead : undefined });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Built-in PDF / Lead Magnet Upload & Hosting
  if (pathname === '/api/upload' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
      if (db.settings.features?.pdfHosting === false) return sendJson(res, 403, { error: 'PDF hosting is disabled.' });
      if (rateLimited(`upload:${user.id}`, 10, 60 * 60000)) return sendJson(res, 429, { error: 'Upload limit reached. Try again later.' });
      const body = await readBody(req, 7.5e6);
      const rawName = String(body.filename || 'lead-magnet.pdf').replace(/[^a-zA-Z0-9._-]/g, '_').slice(-80);
      if (!/\.pdf$/i.test(rawName)) return sendJson(res, 400, { error: 'Only PDF files can be uploaded.' });
      const safeName = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}_${rawName}`;
      const b64 = String(body.dataBase64 || '').split(',').pop();
      if (!b64) return sendJson(res, 400, { error: 'No file data provided.' });
      const buf = Buffer.from(b64, 'base64');
      if (buf.length > 5 * 1024 * 1024) {
        return sendJson(res, 400, { error: 'File must be under 5 MB.' });
      }
      if (buf.subarray(0, 5).toString('latin1') !== '%PDF-') {
        return sendJson(res, 400, { error: 'This file is not a valid PDF.' });
      }
      fs.writeFileSync(path.join(UPLOADS_DIR, safeName), buf);
      return sendJson(res, 201, {
        url: `${APP_BASE_URL}/files/${encodeURIComponent(safeName)}`,
        filename: rawName
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/files/') && req.method === 'GET') {
    const fname = decodeURIComponent(pathname.slice(7));
    const fpath = path.join(UPLOADS_DIR, path.basename(fname));
    if (/\.pdf$/i.test(fpath) && fs.existsSync(fpath) && fs.statSync(fpath).isFile()) {
      res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Security-Policy': "default-src 'none'; sandbox" });
      return fs.createReadStream(fpath).pipe(res);
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('File not found');
  }

  // Smart Closer: 1-Click Website URL Scanner
  if (pathname === '/api/ai/fetch-website' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
      const body = await readBody(req);
      let rawUrl = String(body.url || '').trim();
      if (!rawUrl) return sendJson(res, 400, { error: 'Please enter a website URL.' });
      if (!/^https?:\/\//i.test(rawUrl)) rawUrl = 'https://' + rawUrl;
      const parsed = new URL(rawUrl);
      if (!['http:', 'https:'].includes(parsed.protocol) || (parsed.port && !['80', '443'].includes(parsed.port))) {
        return sendJson(res, 400, { error: 'Only http/https URLs are supported.' });
      }
      if (rateLimited(`scan:${user.id}`, 20, 60 * 60000)) return sendJson(res, 429, { error: 'Too many scans. Try later.' });
      if (!(await isPublicHost(parsed.hostname))) {
        return sendJson(res, 400, { error: 'That address cannot be scanned.' });
      }
      const resp = await fetch(parsed.toString(), {
        headers: { 'User-Agent': 'FlowSmartCloserBot/1.0 (+https://flow.hancreative.in)' },
        redirect: 'error',
        signal: AbortSignal.timeout(8000)
      });
      if (!resp.ok) return sendJson(res, 400, { error: `Could not read website (HTTP ${resp.status}).` });
      const html = await resp.text();
      const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      const descMatch = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([\s\S]*?)["']/i)
        || html.match(/<meta[^>]+content=["']([\s\S]*?)["'][^>]+name=["']description["']/i);
      const cleanBody = html
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 2600);
      const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : parsed.hostname;
      const desc = descMatch ? descMatch[1].replace(/\s+/g, ' ').trim() : '';
      const summary = [
        `Website: ${parsed.toString()}`,
        `Brand Title: ${title}`,
        desc ? `Summary: ${desc}` : '',
        `Key Content: ${cleanBody}`
      ].filter(Boolean).join('\n');
      return sendJson(res, 200, { ok: true, title, summary });
    } catch (err) {
      return sendJson(res, 400, { error: 'Could not scan website: ' + err.message });
    }
  }

  // Razorpay Billing Endpoints (Zero monthly fee)
  if (pathname === '/api/billing/create-order' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Please sign in first to upgrade.' });
      const body = await readBody(req);
      const plan = body.plan === 'agency' ? 'agency' : body.plan === 'creator' ? 'creator' : 'pro';
      const billingCycle = body.billingCycle === 'annual' ? 'annual' : 'monthly';
      let amountInr = plan === 'agency'
        ? Number(db.settings.agencyPriceInr || PLAN_PRICES.agency)
        : plan === 'creator'
        ? Number(db.settings.creatorPriceInr || PLAN_PRICES.creator)
        : Number(db.settings.proPriceInr || PLAN_PRICES.pro);
      if (billingCycle === 'annual') amountInr = amountInr * 10; // 2 months free on annual
      const couponCode = String(body.couponCode || '').trim().toUpperCase();
      let appliedCoupon = '';
      if (couponCode) {
        const coupon = (db.coupons || []).find((c) => c.code === couponCode && c.active);
        if (coupon) {
          const disc = coupon.type === 'flat'
            ? Math.min(amountInr - 1, Number(coupon.value || 0))
            : Math.round((amountInr * Math.min(95, Number(coupon.value || 0))) / 100);
          amountInr = Math.max(1, amountInr - disc);
          appliedCoupon = coupon.code;
        }
      }
      const rzpKey = db.settings.razorpayKeyId || RAZORPAY_KEY_ID;
      const rzpSecret = db.settings.razorpayKeySecret || RAZORPAY_KEY_SECRET;
      if (!rzpKey || !rzpSecret) {
        return sendJson(res, 400, {
          error: 'Razorpay not configured yet. Owner: add Razorpay keys in Admin -> Site & Razorpay Settings.'
        });
      }
      const auth = Buffer.from(`${rzpKey}:${rzpSecret}`).toString('base64');
      const subPlanId = billingCycle === 'monthly'
        ? (plan === 'agency' ? db.settings.razorpayAgencyPlanId : db.settings.razorpayProPlanId)
        : '';
      if (subPlanId && !appliedCoupon) {
        const sResp = await fetch('https://api.razorpay.com/v1/subscriptions', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Basic ${auth}` },
          body: JSON.stringify({
            plan_id: subPlanId,
            total_count: 120,
            customer_notify: 1,
            notes: { userId: user.id, plan }
          })
        });
        const sub = await sResp.json();
        if (sResp.ok && sub.id) {
          db.pendingOrders[sub.id] = { kind: 'subscription', userId: user.id, plan, billingCycle, amountInr, couponCode: '', createdAt: Date.now() };
          saveDb(db);
          return sendJson(res, 200, { keyId: rzpKey, subscriptionId: sub.id, plan, amountInr, couponCode: '' });
        }
      }
      const rResp = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Basic ${auth}` },
        body: JSON.stringify({
          amount: amountInr * 100,
          currency: 'INR',
          receipt: `flow_${user.id}_${Date.now()}`,
          notes: { userId: user.id, plan, couponCode: appliedCoupon }
        })
      });
      const order = await rResp.json();
      if (!rResp.ok) return sendJson(res, 400, { error: order.error?.description || 'Razorpay order failed' });
      // Remember what this order is for: plan and amount are taken from here at verification, never from the browser.
      db.pendingOrders[order.id] = { kind: 'order', userId: user.id, plan, billingCycle, amountInr, couponCode: appliedCoupon, createdAt: Date.now() };
      for (const [k, v] of Object.entries(db.pendingOrders)) if (Date.now() - (v.createdAt || 0) > 7 * 86400000) delete db.pendingOrders[k];
      saveDb(db);
      return sendJson(res, 200, { keyId: rzpKey, order, plan, amountInr, couponCode: appliedCoupon });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/billing/verify' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
      const body = await readBody(req);
      const { razorpay_order_id, razorpay_subscription_id, razorpay_payment_id, razorpay_signature } = body;
      const rzpKey = db.settings.razorpayKeyId || RAZORPAY_KEY_ID;
      const rzpSecret = db.settings.razorpayKeySecret || RAZORPAY_KEY_SECRET;
      if (!rzpSecret || !razorpay_payment_id || !razorpay_signature) return sendJson(res, 400, { error: 'Invalid payment details.' });
      const refId = String(razorpay_subscription_id || razorpay_order_id || '');
      const pending = db.pendingOrders[refId];
      if (!pending || pending.userId !== user.id) return sendJson(res, 400, { error: 'Unknown order. Please contact support.' });
      const signPayload = razorpay_subscription_id
        ? `${razorpay_payment_id}|${razorpay_subscription_id}`
        : `${razorpay_order_id}|${razorpay_payment_id}`;
      const expected = crypto.createHmac('sha256', rzpSecret).update(signPayload).digest('hex');
      if (!safeEqual(expected, razorpay_signature)) {
        return sendJson(res, 400, { error: 'Invalid payment signature.' });
      }
      if (db.payments.some((p) => p.id === razorpay_payment_id)) {
        return sendJson(res, 409, { error: 'This payment was already applied.' });
      }
      // Confirm with Razorpay that the payment really succeeded for this order and amount.
      const auth = Buffer.from(`${rzpKey}:${rzpSecret}`).toString('base64');
      const pResp = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(razorpay_payment_id)}`, {
        headers: { Authorization: `Basic ${auth}` },
        signal: AbortSignal.timeout(15000)
      });
      const payment = await pResp.json().catch(() => ({}));
      const statusOk = ['captured', 'authorized'].includes(payment.status);
      const orderOk = pending.kind === 'subscription' || payment.order_id === razorpay_order_id;
      const amountOk = pending.kind === 'subscription' || Number(payment.amount) === Number(pending.amountInr) * 100;
      if (!pResp.ok || !statusOk || !orderOk || !amountOk) {
        return sendJson(res, 400, { error: 'Payment could not be confirmed with Razorpay. If money was debited, contact support with your payment ID.' });
      }
      const nextPlan = pending.plan;
      const paidAmt = Number(pending.amountInr);
      if (pending.couponCode) {
        const coupon = db.coupons.find((c) => c.code === pending.couponCode);
        if (coupon) {
          coupon.uses = (coupon.uses || 0) + 1;
          coupon.revenueInr = (coupon.revenueInr || 0) + paidAmt;
        }
      }
      const now = Date.now();
      // Renewal of the same plan extends from the current end date.
      const currentEnd = user.plan === nextPlan && user.planEndDate ? new Date(user.planEndDate).getTime() : 0;
      const startFrom = Math.max(now, currentEnd || 0);
      user.plan = nextPlan;
      user.priceInr = paidAmt;
      user.planStartDate = new Date(now).toISOString();
      user.planEndDate = new Date(startFrom + (pending.billingCycle === 'annual' ? 365 : 30) * 86400000).toISOString();
      delete db.pendingOrders[refId];
      db.payments.unshift({
        id: razorpay_payment_id,
        orderId: refId,
        userId: user.id,
        email: user.email,
        plan: nextPlan,
        billingCycle: pending.billingCycle,
        amountInr: paidAmt,
        razorpayStatus: payment.status,
        createdAt: new Date().toISOString()
      });
      saveDb(db);
      return sendJson(res, 200, { ok: true, user: sanitizeUser(user) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/instagram/media' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user) {
      return sendJson(res, 200, { connected: false, media: [] });
    }
    const token = user.igAccessToken || (user.role === 'admin' ? db.settings.igAccessToken : '');
    const igAccountId = user.igBusinessAccountId || (user.role === 'admin' ? db.settings.igBusinessAccountId : '');
    if (!token) {
      return sendJson(res, 200, { connected: false, media: [] });
    }
    try {
      const fields = 'id,caption,media_type,media_url,thumbnail_url,permalink,timestamp';
      if (String(token).startsWith('IG')) {
        const resp = await fetch(
          `https://graph.instagram.com/v21.0/me/media?fields=${fields}&limit=12&access_token=${encodeURIComponent(token)}`
        );
        const data = await resp.json();
        if (!resp.ok || data.error) {
          return sendJson(res, 200, { connected: true, media: [], error: data.error?.message || 'Could not load posts' });
        }
        return sendJson(res, 200, { connected: true, media: data.data || [] });
      }

      if (igAccountId) {
        const igResp = await fetch(
          `https://graph.facebook.com/v21.0/${encodeURIComponent(igAccountId)}?fields=id,username,profile_picture_url,media.limit(12){${fields}}&access_token=${encodeURIComponent(token)}`
        );
        const igData = await igResp.json();
        if (igResp.ok && !igData.error) {
          if (igData.username) {
            if (user) user.igUsername = igData.username;
            if (!user || user.role === 'admin') db.settings.igUsername = igData.username;
          }
          if (igData.profile_picture_url) {
            if (user) user.igProfilePic = igData.profile_picture_url;
            if (!user || user.role === 'admin') db.settings.igProfilePic = igData.profile_picture_url;
          }
          saveDb(db);
          return sendJson(res, 200, { connected: true, media: igData.media?.data || [] });
        }
      }

      const pagesResp = await fetch(
        `https://graph.facebook.com/v21.0/me/accounts?fields=name,access_token,instagram_business_account{id,username,media.limit(12){${fields}}},connected_instagram_account{id,username,media.limit(12){${fields}}}&access_token=${encodeURIComponent(token)}`
      );
      const pagesData = await pagesResp.json();
      const pages = pagesData.data || [];
      const linkedPage = pages.find((p) => p.instagram_business_account || p.connected_instagram_account);
      const ig = linkedPage?.instagram_business_account || linkedPage?.connected_instagram_account;
      if (ig) {
        if (user) {
          user.igBusinessAccountId = ig.id;
          if (ig.username) user.igUsername = ig.username;
        }
        if (!user || user.role === 'admin') {
          db.settings.igBusinessAccountId = ig.id;
          if (ig.username) db.settings.igUsername = ig.username;
        }
        saveDb(db);
        return sendJson(res, 200, { connected: true, media: ig.media?.data || [] });
      }

      // Fallback: if stored token is a Page Access Token, query /me directly for linked IG
      const pageMeResp = await fetch(
        `https://graph.facebook.com/v21.0/me?fields=id,name,instagram_business_account{id,username,media.limit(12){${fields}}},connected_instagram_account{id,username,media.limit(12){${fields}}}&access_token=${encodeURIComponent(token)}`
      );
      const pageMeData = await pageMeResp.json();
      const pageIg = pageMeData.instagram_business_account || pageMeData.connected_instagram_account;
      if (pageIg) {
        if (user) {
          user.igBusinessAccountId = pageIg.id;
          if (pageIg.username) user.igUsername = pageIg.username;
        }
        if (!user || user.role === 'admin') {
          db.settings.igBusinessAccountId = pageIg.id;
          if (pageIg.username) db.settings.igUsername = pageIg.username;
        }
        saveDb(db);
        return sendJson(res, 200, { connected: true, media: pageIg.media?.data || [] });
      }

      // Fallback 2: check Business Manager owned_pages if Page is inside a Business Portfolio
      try {
        const bizResp = await fetch(
          `https://graph.facebook.com/v21.0/me/businesses?fields=name,owned_pages{name,access_token,instagram_business_account{id,username,media.limit(12){${fields}}},connected_instagram_account{id,username,media.limit(12){${fields}}}}&access_token=${encodeURIComponent(token)}`
        );
        const bizData = await bizResp.json();
        for (const biz of bizData.data || []) {
          const bPage = (biz.owned_pages?.data || []).find((p) => p.instagram_business_account || p.connected_instagram_account);
          const bIg = bPage?.instagram_business_account || bPage?.connected_instagram_account;
          if (bIg) {
            if (user) {
              user.igBusinessAccountId = bIg.id;
              if (bIg.username) user.igUsername = bIg.username;
            }
            if (!user || user.role === 'admin') {
              db.settings.igBusinessAccountId = bIg.id;
              if (bIg.username) db.settings.igUsername = bIg.username;
            }
            saveDb(db);
            return sendJson(res, 200, { connected: true, media: bIg.media?.data || [] });
          }
        }
      } catch {}
      let diagInfo = [];
      // Fallback 3: Unified Login (Facebook Login for Business -> Instagram accounts via debug_token granular_scopes)
      if (META_APP_ID && META_APP_SECRET) {
        try {
          const dbgResp = await fetch(
            `https://graph.facebook.com/v21.0/debug_token?input_token=${encodeURIComponent(token)}&access_token=${encodeURIComponent(META_APP_ID + '|' + META_APP_SECRET)}`
          );
          const dbgData = await dbgResp.json();
          const igScope = (dbgData.data?.granular_scopes || []).find((s) => s.target_ids?.length);
          if (igScope?.target_ids?.[0]) {
            const foundIgId = String(igScope.target_ids[0]);
            const igResp = await fetch(
              `https://graph.facebook.com/v21.0/${encodeURIComponent(foundIgId)}?fields=id,username,media.limit(12){${fields}}&access_token=${encodeURIComponent(token)}`
            );
            const igData = await igResp.json();
            if (igResp.ok && !igData.error) {
              if (user) {
                user.igBusinessAccountId = foundIgId;
                if (igData.username) user.igUsername = igData.username;
              }
              if (!user || user.role === 'admin') {
                db.settings.igBusinessAccountId = foundIgId;
                if (igData.username) db.settings.igUsername = igData.username;
              }
              saveDb(db);
              return sendJson(res, 200, { connected: true, media: igData.media?.data || [] });
            }
            if (igData.error) diagInfo.push(`IG(${foundIgId}): ${igData.error.message}`);
          } else if (dbgData.error) {
            diagInfo.push(`debug_token: ${dbgData.error.message}`);
          } else {
            diagInfo.push(`scopes: ${(dbgData.data?.scopes || []).join(',') || 'none'}`);
          }
          // Also try graph.instagram.com/me/media in case token is Unified IG-scoped
          const igMeResp = await fetch(
            `https://graph.instagram.com/v21.0/me/media?fields=${fields}&limit=12&access_token=${encodeURIComponent(token)}`
          );
          const igMeData = await igMeResp.json();
          if (igMeResp.ok && !igMeData.error && Array.isArray(igMeData.data)) {
            return sendJson(res, 200, { connected: true, media: igMeData.data });
          }
          if (igMeData.error) diagInfo.push(`ig_me: ${igMeData.error.message}`);
        } catch (e) {
          diagInfo.push(`unified_err: ${e.message}`);
        }
      } else {
        diagInfo.push('META_APP_ID/SECRET not set on server');
      }

      if (pagesData.error) {
        return sendJson(res, 200, { connected: true, media: [], error: pagesData.error.message });
      }
      const pageNames = pages.map((p) => p.name).filter(Boolean).join(', ');
      const diagSuffix = diagInfo.length ? ` [Detail: ${diagInfo.join(' | ')}]` : '';
      return sendJson(res, 200, {
        connected: true,
        media: [],
        error: (pages.length
          ? `Found Page (${pageNames}), but Meta shows no Instagram Professional (Business/Creator) account linked to it.`
          : 'Meta returned 0 Facebook Pages for this login. Click Switch / Disconnect IG, reconnect, and select your Instagram account in the Meta popup.') + diagSuffix
      });
    } catch (err) {
      return sendJson(res, 200, { connected: true, media: [], error: err.message });
    }
  }

  if (pathname === '/api/state' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    const rules = user
      ? db.rules.filter((r) => r.userId === user.id)
      : db.rules.filter((r) => !r.userId);
    const logs = user
      ? db.logs.filter((l) => l.userId === user.id)
      : db.logs.filter((l) => !l.userId);
    const stats = rules.reduce(
      (acc, r) => {
        acc.totalTriggers += r.triggersCount || 0;
        acc.totalDms += r.dmsSentCount || 0;
        acc.totalFollows += r.followsGainedCount || 0;
        acc.totalClicks += r.clicksCount || 0;
        return acc;
      },
      { totalTriggers: 0, totalDms: 0, totalFollows: 0, totalClicks: 0 }
    );
    const activeToken = user
      ? (user.igAccessToken || (user.role === 'admin' ? db.settings.igAccessToken : ''))
      : '';
    const activeIgUser = user
      ? (user.igUsername || (user.role === 'admin' ? db.settings.igUsername : ''))
      : '';
    const activeIgId = user
      ? (user.igBusinessAccountId || (user.role === 'admin' ? db.settings.igBusinessAccountId : ''))
      : '';
    const activeIgPic = user
      ? (user.igProfilePic || (user.role === 'admin' ? db.settings.igProfilePic : ''))
      : '';
    const publicSettings = { ...db.settings };
    for (const k of ['verifyToken', 'sessionEpoch', 'razorpayKeySecret', 'geminiApiKey', 'brevoApiKey', 'resendApiKey', 'igAccessToken', 'igBusinessAccountId', 'igUsername', 'igProfilePic']) {
      delete publicSettings[k];
    }
    if (user?.role === 'admin') publicSettings.verifyToken = process.env.META_VERIFY_TOKEN ? '(set in Render)' : (db.settings.verifyToken || '');
    return sendJson(res, 200, {
      settings: {
        ...publicSettings,
        igUsername: activeIgUser || '',
        igProfilePic: activeIgPic || '',
        igBusinessAccountId: activeIgId || '',
        mode: activeToken ? 'live' : 'simulation',
        igAccessToken: activeToken ? '••••••••' : '',
        razorpayKeySecret: user?.role === 'admin' && db.settings.razorpayKeySecret ? '••••••••' : '',
        geminiApiKey: user?.role === 'admin' && db.settings.geminiApiKey ? '••••••••' : '',
        brevoApiKey: user?.role === 'admin' && db.settings.brevoApiKey ? '••••••••' : '',
        resendApiKey: user?.role === 'admin' && db.settings.resendApiKey ? '••••••••' : '',
        igTokenStatus: user ? (user.igTokenStatus || '') : '',
        igTokenError: user ? (user.igTokenError || '') : '',
        otpRequired: Boolean(db.settings.brevoApiKey || process.env.BREVO_API_KEY || db.settings.resendApiKey || process.env.RESEND_API_KEY)
      },
      rules,
      logs,
      stats
    });
  }

  if (pathname === '/api/rules/import' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Please sign in first to import flows.' });
      const items = Array.isArray(body.rules) ? body.rules.slice(0, 50) : [];
      if (!items.length) return sendJson(res, 400, { error: 'No flows found to import.' });
      const created = [];
      for (const item of items) {
        const rule = {
          id: `rule_${crypto.randomUUID().slice(0, 8)}`,
          userId: user.id,
          triggerType: ['comment', 'dm', 'story'].includes(item.triggerType) ? item.triggerType : 'comment',
          name: String(item.name || 'Imported Flow').trim(),
          postId: 'ALL',
          postTitle: 'Any Post or Reel',
          keywords: String(item.keywords || 'LINK').split(',').map((s) => s.trim()).filter(Boolean),
          matchType: 'contains',
          active: true,
          publicReplyEnabled: true,
          publicReplies: String(item.publicReply || 'Sent you a DM!').split('|').map((s) => s.trim()).filter(Boolean),
          followGateEnabled: Boolean(item.followGateEnabled),
          nonFollowerMessage: 'Hey {{username}}! Please follow first so I can unlock the link for you.',
          dmMessage: String(item.dmMessage || 'Hey {{username}}! Here is your link:'),
          ctaLabel: String(item.ctaLabel || 'Open Link'),
          ctaUrl: String(item.ctaUrl || 'https://hancreative.in'),
          smartFuzzyEnabled: true,
          leadCaptureEnabled: false,
          triggersCount: 0,
          dmsSentCount: 0,
          followsGainedCount: 0
        };
        db.rules.unshift(rule);
        created.push(rule);
      }
      saveDb(db);
      return sendJson(res, 201, { imported: created.length });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/rules' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Please sign in first to save an automation.' });
      const newRule = {
        id: `rule_${crypto.randomUUID().slice(0, 8)}`,
        userId: user?.id || null,
        triggerType: ['comment', 'dm', 'story'].includes(body.triggerType) ? body.triggerType : 'comment',
        name: String(body.name || 'Untitled Automation').trim(),
        postId: String(body.postId || 'ALL'),
        postTitle: String(body.postTitle || 'Any Reel / Post').trim(),
        keywords: Array.isArray(body.keywords)
          ? body.keywords
          : String(body.keywords || 'LINK')
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
        matchType: body.matchType === 'exact' ? 'exact' : 'contains',
        active: body.active !== false,
        publicReplyEnabled: body.publicReplyEnabled !== false,
        publicReplies: Array.isArray(body.publicReplies) && body.publicReplies.length
          ? body.publicReplies
          : String(body.publicReply || 'Sent you a DM! Check your inbox 🔥')
              .split('|')
              .map((s) => s.trim())
              .filter(Boolean),
        followGateEnabled: Boolean(body.followGateEnabled),
        nonFollowerMessage: String(
          body.nonFollowerMessage ||
            'Hey {{username}}! Please follow first so I can unlock the link for you.'
        ),
        dmMessage: String(
          body.dmMessage || 'Hey {{username}}! Here is the link you requested:'
        ),
        ctaLabel: String(body.ctaLabel || 'Open Link'),
        ctaUrl: String(body.ctaUrl || 'https://example.com'),
        smartFuzzyEnabled: body.smartFuzzyEnabled !== false,
        leadCaptureEnabled: Boolean(body.leadCaptureEnabled),
        leadCapturePrompt: String(
          body.leadCapturePrompt || '📩 Reply with your Email or WhatsApp number to receive free updates!'
        ),
        businessBrief: String(body.businessBrief || '').trim(),
        followUpEnabled: Boolean(body.followUpEnabled),
        followUpDelayMin: Math.min(120, Math.max(1, Number(body.followUpDelayMin || 10))),
        followUpMessage: String(body.followUpMessage || 'Hey {{username}}! 👋 Just checking in — tap below if you still need the link:').trim(),
        webhookUrl: String(body.webhookUrl || '').trim(),
        triggersCount: 0,
        dmsSentCount: 0,
        followsGainedCount: 0
      };
      db.rules.unshift(newRule);
      saveDb(db);
      return sendJson(res, 201, { rule: newRule });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/rules/') && req.method === 'PUT') {
    try {
      const id = pathname.split('/').pop();
      const body = await readBody(req);
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
      const idx = db.rules.findIndex((r) => r.id === id);
      if (idx === -1) return sendJson(res, 404, { error: 'Rule not found' });
      if (db.rules[idx].userId !== user.id && user.role !== 'admin') {
        return sendJson(res, 403, { error: 'You can only edit your own automations.' });
      }
      const EDITABLE = ['triggerType', 'name', 'postId', 'postTitle', 'keywords', 'matchType', 'active', 'publicReplyEnabled',
        'publicReplies', 'followGateEnabled', 'nonFollowerMessage', 'dmMessage', 'ctaLabel', 'ctaUrl', 'smartFuzzyEnabled',
        'leadCaptureEnabled', 'leadCapturePrompt', 'businessBrief', 'followUpEnabled', 'followUpDelayMin', 'followUpMessage', 'webhookUrl'];
      const patch = {};
      for (const k of EDITABLE) if (k in body) patch[k] = body[k];
      if ('triggerType' in patch && !['comment', 'dm', 'story'].includes(patch.triggerType)) delete patch.triggerType;
      if ('keywords' in patch && !Array.isArray(patch.keywords)) patch.keywords = String(patch.keywords || '').split(',').map((x) => x.trim()).filter(Boolean);
      if ('publicReplies' in patch && !Array.isArray(patch.publicReplies)) delete patch.publicReplies;
      for (const k of ['active', 'publicReplyEnabled', 'followGateEnabled', 'smartFuzzyEnabled', 'leadCaptureEnabled', 'followUpEnabled']) {
        if (k in patch) patch[k] = Boolean(patch[k]);
      }
      if ('followUpDelayMin' in patch) patch.followUpDelayMin = Math.min(120, Math.max(1, Number(patch.followUpDelayMin) || 10));
      for (const k of ['name', 'postId', 'postTitle', 'nonFollowerMessage', 'dmMessage', 'ctaLabel', 'ctaUrl', 'leadCapturePrompt', 'businessBrief', 'followUpMessage', 'webhookUrl']) {
        if (k in patch) patch[k] = String(patch[k] ?? '').slice(0, 4000);
      }
      db.rules[idx] = { ...db.rules[idx], ...patch, id, userId: db.rules[idx].userId };
      saveDb(db);
      return sendJson(res, 200, { rule: db.rules[idx] });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/rules/') && req.method === 'DELETE') {
    const id = pathname.split('/').pop();
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
    const target = db.rules.find((r) => r.id === id);
    if (!target) return sendJson(res, 404, { error: 'Rule not found' });
    if (target.userId !== user.id && user.role !== 'admin') {
      return sendJson(res, 403, { error: 'You can only delete your own automations.' });
    }
    db.rules = db.rules.filter((r) => r.id !== id);
    saveDb(db);
    return sendJson(res, 200, { deleted: true });
  }

  if (pathname === '/api/simulate' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in to test your automations.' });
      const result = await processAutomation(db, {
        username: String(body.username || '@demo_user'),
        commentText: String(body.commentText || ''),
        isFollower: Boolean(body.isFollower),
        ruleId: body.ruleId || undefined,
        triggerType: ['comment', 'dm', 'story'].includes(body.triggerType) ? body.triggerType : 'comment',
        targetUserId: user.id,
        isSimulation: true
      });
      return sendJson(res, 200, result);
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/settings' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const db = loadDb();
      const user = getSessionUser(req, db);
      if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
      if (user.role !== 'admin') {
        return sendJson(res, 200, { ok: true, mode: user.igAccessToken ? 'live' : 'simulation', note: 'Connect Instagram with the Connect button.' });
      }
      const nextIgId = body.igBusinessAccountId ?? user.igBusinessAccountId ?? '';
      user.igBusinessAccountId = nextIgId;
      if (body.igAccessToken && body.igAccessToken !== '••••••••') {
        user.igAccessToken = body.igAccessToken;
        user.igTokenStatus = '';
      }
      user.igConnected = Boolean(user.igAccessToken);
      if (user.role === 'admin') {
        const nextToken =
          body.igAccessToken && body.igAccessToken !== '••••••••'
            ? body.igAccessToken
            : db.settings.igAccessToken;
        db.settings = {
          ...db.settings,
          verifyToken: body.verifyToken && body.verifyToken !== '(set in Render)' && String(body.verifyToken).length >= 12 ? body.verifyToken : db.settings.verifyToken,
          igBusinessAccountId: body.igBusinessAccountId ?? db.settings.igBusinessAccountId,
          igAccessToken: nextToken,
          demoVideoUrl: body.demoVideoUrl ?? db.settings.demoVideoUrl ?? '',
          mode: nextToken ? 'live' : 'simulation'
        };
      }
      saveDb(db);
      return sendJson(res, 200, { ok: true, mode: user.igAccessToken ? 'live' : 'simulation' });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Meta-required & Razorpay-required Privacy Policy, Terms & Data Deletion pages
  const legalShell = (title, bodyHtml) => `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} — Flow by HanCreative</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;max-width:760px;margin:48px auto;padding:0 20px;line-height:1.7;color:#0f172a;background:#f8fafc} .card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:32px;box-shadow:0 8px 24px rgba(15,23,42,.05)} h1{margin-top:0;font-size:28px;letter-spacing:-0.02em} h2{margin-top:24px;font-size:18px} a{color:#4f46e5;text-decoration:none;font-weight:600} a:hover{text-decoration:underline} .top{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;font-size:14px;color:#64748b}</style></head><body><div class="card"><div class="top"><strong>Flow by HanCreative</strong><a href="/">&larr; Back to Flow</a></div>${bodyHtml}<hr style="border:none;border-top:1px solid #e2e8f0;margin:28px 0 16px"><p style="font-size:13px;color:#64748b;margin:0"><a href="/privacy">Privacy Policy</a> &bull; <a href="/terms">Terms &amp; Refund Policy</a> &bull; <a href="/data-deletion">Data Deletion</a> &bull; <a href="https://hancreative.in" target="_blank" rel="noopener">HanCreative Agency</a></p></div></body></html>`;

  if (pathname === '/privacy' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(legalShell('Privacy Policy', `<h1>Privacy Policy</h1><p>Flow (<strong>flow.hancreative.in</strong>), operated by <strong>HanCreative</strong>, processes Instagram comment, story, and messaging webhook events solely to deliver automated replies and direct messages configured by the account owner.</p><h2>Data Usage &amp; Security</h2><p>We connect exclusively through official Meta Graph APIs (OAuth). We never ask for or store your Instagram password, and we do not sell, rent, or share user data with third parties.</p><h2>Contact &amp; Deletion</h2><p>For privacy questions, email <a href="mailto:flow@hancreative.in">flow@hancreative.in</a>. To delete your data, visit <a href="/data-deletion">/data-deletion</a>.</p>`));
  }

  // Meta "Data deletion callback": Meta POSTs signed_request when a person removes the app in Facebook settings.
  if (pathname === '/data-deletion' && req.method === 'POST') {
    try {
      const raw = (await readRawBody(req, 20000)).toString('utf8');
      const signed = new URLSearchParams(raw).get('signed_request') || '';
      const [encSig, encPayload] = signed.split('.');
      if (!META_APP_SECRET || !encSig || !encPayload) return sendJson(res, 400, { error: 'Invalid request' });
      const expected = crypto.createHmac('sha256', META_APP_SECRET).update(encPayload).digest('base64url');
      if (!safeEqual(encSig.replace(/=+$/, ''), expected)) return sendJson(res, 400, { error: 'Invalid signature' });
      const data = JSON.parse(Buffer.from(encPayload, 'base64url').toString('utf8'));
      const metaUserId = String(data.user_id || '');
      const db = loadDb();
      const code = `del_${crypto.randomBytes(6).toString('hex')}`;
      let removed = 0;
      for (const u of db.users.filter((x) => metaUserId && x.metaUserId === metaUserId)) {
        // Remove Instagram/Facebook-derived data for this person; the Flow login account itself stays.
        u.igAccessToken = ''; u.igBusinessAccountId = ''; u.igUsername = ''; u.igConnected = false; u.igProfilePic = '';
        db.logs = db.logs.filter((l) => l.userId !== u.id);
        db.leads = db.leads.filter((l) => l.userId !== u.id);
        db.pendingFollowUps = db.pendingFollowUps.filter((f) => f.ownerId !== u.id);
        for (const k of Object.keys(db.dmMemories)) if (k.startsWith(`${u.id}:`)) delete db.dmMemories[k];
        if (u.role === 'admin') { db.settings.igAccessToken = ''; db.settings.igBusinessAccountId = ''; db.settings.igUsername = ''; }
        removed++;
      }
      db.deletionRequests = Array.isArray(db.deletionRequests) ? db.deletionRequests : [];
      db.deletionRequests.unshift({ code, at: new Date().toISOString(), matchedAccounts: removed, status: removed ? 'completed' : 'no_matching_data' });
      db.deletionRequests = db.deletionRequests.slice(0, 500);
      saveDb(db);
      return sendJson(res, 200, { url: `${APP_BASE_URL}/data-deletion?code=${code}`, confirmation_code: code });
    } catch {
      return sendJson(res, 400, { error: 'Invalid request' });
    }
  }

  if (pathname === '/data-deletion' && req.method === 'GET' && url.searchParams.get('code')) {
    const db = loadDb();
    const code = String(url.searchParams.get('code')).slice(0, 40);
    const reqRec = (db.deletionRequests || []).find((d) => d.code === code);
    res.writeHead(reqRec ? 200 : 404, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(legalShell('Data Deletion Status', reqRec
      ? `<h1>Data Deletion Request</h1><p>Confirmation code: <code>${code.replace(/[^a-z0-9_]/gi, '')}</code></p><p>Received: ${reqRec.at.slice(0, 10)}. Status: <strong>${reqRec.status === 'completed' ? 'Completed – Instagram connection data, automation logs and captured leads were deleted.' : 'Completed – no Flow data was linked to this Facebook account.'}</strong></p>`
      : '<h1>Data Deletion Request</h1><p>No request found for this code.</p>'));
  }

  if (pathname === '/data-deletion' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(legalShell('Data Deletion', `<h1>User Data Deletion Instructions</h1><p>You can disconnect your Instagram account and delete your Flow automation rules, leads, and logs at any time from your Flow dashboard under <strong>Plans &amp; Connect</strong>, or by revoking app access in your Instagram/Facebook <strong>Settings &rarr; Apps and Websites</strong>.</p><p>You may also request full account removal by emailing <a href="mailto:flow@hancreative.in">flow@hancreative.in</a> from your registered email address.</p>`));
  }

  if (pathname === '/terms' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(legalShell('Terms & Refund Policy', `<h1>Terms of Service &amp; Refund Policy</h1><p>Flow (<strong>flow.hancreative.in</strong>), a SaaS product by <strong>HanCreative</strong>, provides Instagram comment-to-DM, story reply, Mini Creator Website, and Smart Closer AI automation using official Meta Graph APIs. Users are responsible for complying with Instagram and Meta platform policies.</p><h2>Plans &amp; Billing</h2><p>Flow offers a Free plan (₹0, up to 100 DMs/month), <strong>Creator</strong> (₹399/month or ₹3,990/year), <strong>Pro + Smart Closer</strong> (₹799/month or ₹7,990/year), and <strong>Agency</strong> (₹2,499/month or ₹24,990/year for 5 Instagram accounts). Eligible new Instagram Professional accounts also receive a 14-day trial.</p><h2>Cancellation &amp; Refunds</h2><p>Paid plans can be cancelled anytime before the next billing cycle. If you experience a technical issue connecting your Instagram Professional account within 7 days of purchase that our team cannot resolve, contact <a href="mailto:flow@hancreative.in">flow@hancreative.in</a> for a full refund.</p>`));
  }

  // Admin: global automation switch + health (no secrets returned)
  if (pathname === '/api/admin/automation' && req.method === 'GET') {
    const db = loadDb();
    const admin = getSessionUser(req, db);
    if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
    const recentLogs = db.logs.slice(0, 20).map((l) => ({ at: l.timestamp, rule: l.ruleName, trigger: l.triggerType, status: l.status, followerStatus: l.followerStatus, dmOk: l.delivery?.dm?.ok ?? null, error: l.delivery?.dm?.error || '' }));
    return sendJson(res, 200, {
      automationPaused: db.settings.automationPaused,
      dmAutomationEnabled: db.settings.dmAutomationEnabled,
      storage: storageMode,
      webhookSecretConfigured: Boolean(META_APP_SECRET),
      authSecretConfigured: Boolean(process.env.AUTH_SECRET && process.env.AUTH_SECRET.length >= 16),
      adminPasswordConfigured: Boolean(ADMIN_PASSWORD),
      pendingFollowUps: db.pendingFollowUps.length,
      processedEvents: Object.keys(db.processedEvents).length,
      lastWebhookRejects: db.webhookRejects.slice(0, 5),
      databaseHost: (() => { try { const h = new URL(DATABASE_URL).hostname; return h.split('.').slice(-3).join('.'); } catch { return ''; } })(),
      connectedAccounts: db.users.filter((u) => u.igAccessToken).map((u) => ({ user: u.id, name: u.name, ig: u.igUsername, tokenStatus: u.igTokenStatus || 'unknown', connectedAt: u.igConnectedAt, paused: Boolean(u.automationPaused) })),
      recentLogs
    });
  }

  if (pathname === '/api/admin/automation' && req.method === 'POST') {
    try {
      const db = loadDb();
      const admin = getSessionUser(req, db);
      if (!admin || admin.role !== 'admin') return sendJson(res, 403, { error: 'Admin access required.' });
      const body = await readBody(req);
      if (typeof body.automationPaused === 'boolean' && !body.userId) db.settings.automationPaused = body.automationPaused;
      if (body.userId && typeof body.accountPaused === 'boolean') {
        const target = db.users.find((u) => u.id === String(body.userId));
        if (!target) return sendJson(res, 404, { error: 'User not found.' });
        if (!body.accountPaused && target.igTokenStatus === 'invalid') return sendJson(res, 400, { error: 'Reconnect Instagram first (token invalid).' });
        target.automationPaused = body.accountPaused;
      }
      // Inbound DM automation can only be switched on deliberately with an explicit confirmation phrase.
      if (body.dmAutomationEnabled === false) db.settings.dmAutomationEnabled = false;
      if (body.dmAutomationEnabled === true && body.confirm === 'ENABLE DM AUTOMATION') db.settings.dmAutomationEnabled = true;
      db.settings.automationChangedAt = new Date().toISOString();
      saveDb(db);
      return sendJson(res, 200, { ok: true, automationPaused: db.settings.automationPaused, dmAutomationEnabled: db.settings.dmAutomationEnabled });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Signed-in user: check whether the stored Instagram token is still valid (token never returned)
  if (pathname === '/api/instagram/token-status' && req.method === 'GET') {
    const db = loadDb();
    const user = getSessionUser(req, db);
    if (!user) return sendJson(res, 401, { error: 'Sign in required.' });
    const token = user.igAccessToken || '';
    if (!token) return sendJson(res, 200, { connected: false });
    if (!META_APP_ID || !META_APP_SECRET) return sendJson(res, 200, { connected: true, checked: false, reason: 'App credentials not configured' });
    try {
      const r = await fetch(`https://graph.facebook.com/v21.0/debug_token?input_token=${encodeURIComponent(token)}&access_token=${encodeURIComponent(META_APP_ID + '|' + META_APP_SECRET)}`, { signal: AbortSignal.timeout(10000) });
      const d = (await r.json().catch(() => ({}))).data || {};
      user.igTokenStatus = d.is_valid ? 'ok' : 'invalid';
      user.igTokenError = d.is_valid ? '' : (d.error?.message ? String(d.error.message).slice(0, 200) : 'Token not valid - reconnect Instagram');
      user.igTokenCheckedAt = new Date().toISOString();
      saveDb(db);
      return sendJson(res, 200, {
        connected: true,
        checked: true,
        isValid: Boolean(d.is_valid),
        type: d.type || '',
        appMatches: String(d.app_id || '') === String(META_APP_ID),
        expiresAt: d.expires_at ? new Date(d.expires_at * 1000).toISOString() : 'never',
        dataAccessExpiresAt: d.data_access_expires_at ? new Date(d.data_access_expires_at * 1000).toISOString() : '',
        scopes: d.scopes || [],
        igUsername: user.igUsername || ''
      });
    } catch (err) {
      return sendJson(res, 200, { connected: true, checked: false, reason: err.message });
    }
  }

  // Static files: ONLY the public/ folder (the app folder holds the database and source code).
  let relPath = pathname === '/' ? '/index.html' : pathname;
  try { relPath = decodeURIComponent(relPath); } catch { relPath = '/index.html'; }
  let filePath = path.resolve(PUBLIC_DIR, '.' + path.posix.normalize(relPath));
  // If the deployed repo has no public/ copy, allow ONLY these named root assets.
  const ROOT_ASSETS = /^\/(index\.html|flow-app-icon\.(png|jpg)|avatars\/[a-z0-9_-]+\.(jpg|png|webp))$/i;
  if (!fs.existsSync(filePath) && ROOT_ASSETS.test(path.posix.normalize(relPath))) {
    filePath = path.resolve(__dirname, '.' + path.posix.normalize(relPath));
  }
  const allowedBase = filePath.startsWith(PUBLIC_DIR + path.sep) || (ROOT_ASSETS.test(path.posix.normalize(relPath)) && filePath.startsWith(__dirname + path.sep));
  const isHidden = filePath.split(path.sep).some((seg) => seg.startsWith('.'));
  if (allowedBase && !isHidden && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath).toLowerCase();
    const MIME = {
      '.html': 'text/html; charset=utf-8', '.js': 'application/javascript', '.css': 'text/css', '.jpg': 'image/jpeg',
      '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.gif': 'image/gif',
      '.ico': 'image/x-icon', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain'
    };
    const mime = MIME[ext];
    if (mime) {
      const headers = { 'Content-Type': mime };
      if (['.jpg', '.jpeg', '.png', '.webp', '.svg', '.gif', '.ico'].includes(ext)) {
        headers['Cache-Control'] = 'public, max-age=86400';
      }
      res.writeHead(200, headers);
      return fs.createReadStream(filePath).pipe(res);
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

initDb().finally(() => {
  server.listen(PORT, () => {
    console.log(`Flow running at http://localhost:${PORT}`);
  });
  setInterval(() => { runFollowUps().catch((err) => console.error('Follow-up error:', err.message)); }, 60000).unref();
  runFollowUps().catch(() => {});
});

async function shutdown(signal) {
  console.log(`${signal} received - saving data before exit.`);
  try { await flushDb(); } catch {}
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
