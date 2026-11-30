import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT || 3456);
const AUTH_SECRET = process.env.AUTH_SECRET || 'flow_secret_key_change_in_render';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@hancreative.in').toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const META_APP_ID = process.env.META_APP_ID || process.env.IG_APP_ID || '';
const META_APP_SECRET = process.env.META_APP_SECRET || process.env.IG_APP_SECRET || '';
const IG_LOGIN_URL = process.env.IG_LOGIN_URL || '';
const APP_BASE_URL = process.env.APP_BASE_URL || 'https://flow.hancreative.in';
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || '';
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
const DATABASE_URL = process.env.DATABASE_URL || '';

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

function hashPassword(pw) {
  return crypto.createHash('sha256').update(String(pw)).digest('hex');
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
      passwordHash: hashPassword(ADMIN_PASSWORD),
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
      passwordHash: hashPassword('demo123'),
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
      passwordHash: hashPassword('demo123'),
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
      const res = await pgPool.query("SELECT data FROM flow_store WHERE id = 'main'");
      if (res.rows.length && res.rows[0].data) {
        dbCache = res.rows[0].data;
        dbCache.settings = {
          ...structuredClone(DEFAULT_DB.settings),
          ...(dbCache.settings || {}),
          features: { ...DEFAULT_DB.settings.features, ...(dbCache.settings?.features || {}) },
          uiTexts: { ...(dbCache.settings?.uiTexts || {}) }
        };
        if (!dbCache.settings.optionBPriced) {
          dbCache.settings.creatorPriceInr = 399;
          dbCache.settings.creatorStrikeInr = 699;
          dbCache.settings.proPriceInr = 799;
          dbCache.settings.proStrikeInr = 1299;
          dbCache.settings.agencyPriceInr = 2499;
          dbCache.settings.agencyStrikeInr = 3999;
          dbCache.settings.optionBPriced = true;
        }
        if (!Array.isArray(dbCache.users) || !dbCache.users.length) {
          dbCache.users = structuredClone(DEFAULT_DB.users);
        }
        // Keep admin account synced with current ADMIN_EMAIL / ADMIN_PASSWORD env vars
        let adminUser = dbCache.users.find((u) => u.email === ADMIN_EMAIL);
        if (!adminUser) {
          adminUser = structuredClone(DEFAULT_DB.users[0]);
          dbCache.users.unshift(adminUser);
        }
        adminUser.role = 'admin';
        adminUser.passwordHash = hashPassword(ADMIN_PASSWORD);
        if (Array.isArray(dbCache.rules)) {
          dbCache.rules.forEach((r) => { if (!r.userId) r.userId = adminUser.id; });
        }
        saveDb(dbCache);
        console.log('Database: PostgreSQL connected & loaded.');
        return;
      }
      // Seed PostgreSQL from local db.json or DEFAULT_DB
      const initial = fs.existsSync(DB_PATH)
        ? JSON.parse(fs.readFileSync(DB_PATH, 'utf8'))
        : structuredClone(DEFAULT_DB);
      dbCache = initial;
      await pgPool.query(
        "INSERT INTO flow_store (id, data) VALUES ('main', $1::jsonb) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()",
        [JSON.stringify(dbCache)]
      );
      console.log('Database: PostgreSQL initialized.');
      return;
    } catch (err) {
      console.error('PostgreSQL init error, falling back to local JSON:', err.message);
      pgPool = null;
    }
  }
  console.log('Database: Local JSON mode (set DATABASE_URL for permanent PostgreSQL).');
}

function loadDb() {
  if (dbCache) return dbCache;
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(DB_PATH, JSON.stringify(DEFAULT_DB, null, 2));
    dbCache = structuredClone(DEFAULT_DB);
    return dbCache;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    if (!Array.isArray(parsed.users) || !parsed.users.length) {
      parsed.users = structuredClone(DEFAULT_DB.users);
    }
    dbCache = parsed;
    return dbCache;
  } catch {
    dbCache = structuredClone(DEFAULT_DB);
    return dbCache;
  }
}

function saveDb(db) {
  dbCache = db;
  try {
    fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
  } catch {}
  if (pgPool) {
    pgPool
      .query(
        "INSERT INTO flow_store (id, data) VALUES ('main', $1::jsonb) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()",
        [JSON.stringify(db)]
      )
      .catch((err) => console.error('PostgreSQL save error:', err.message));
  }
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(data).digest('base64url');
  if (sig !== expected) return null;
  try {
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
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
  const u = db.users.find((u) => u.id === payload.id) || null;
  if (u) enforcePlanAndQuota(db, u);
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
    createdAt: u.createdAt
  };
}

// saveDb handled above

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*'
  });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 8e6) req.destroy();
    });
    req.on('end', () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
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
  if (!accessToken) return { ok: true, simulated: true };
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

  let resp = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${accessToken}`
    },
    body: JSON.stringify(payload)
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    console.error('Meta API error:', endpoint, resp.status, errText);
    // Fallback to plain text DM if Meta rejects button template on this thread
    if (Array.isArray(buttons) && buttons.length && (!commentId || isPrivateReply)) {
      const fallbackPayload = isPrivateReply
        ? { recipient: { comment_id: commentId }, message: { text: finalText } }
        : { recipient: { id: recipientId }, message: { text: finalText } };
      resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}` },
        body: JSON.stringify(fallbackPayload)
      }).catch(() => resp);
    }
  }
  return { ok: resp.ok, status: resp.status, simulated: false };
}

const processedCommentIds = new Set();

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

async function processAutomation(db, { username, commentText, isFollower, ruleId, commentId, senderId, mediaId, targetUserId, targetAccount, triggerType = 'comment', isSimulation = false }) {
  const cleanUser = username.startsWith('@') ? username : `@${username}`;
  const features = db.settings.features || {};

  // Respect feature kill-switches for DM Bot & Story Triggers
  if (triggerType === 'dm' && features.dmBot === false) {
    return { matched: false, message: 'Inbound DM Bot is currently paused by the platform admin.' };
  }
  if (triggerType === 'story' && features.storyTriggers === false) {
    return { matched: false, message: 'Story Reply Triggers are currently paused by the platform admin.' };
  }

  // Capture Email or Phone if present in inbound text (Lead Capture feature)
  let capturedNewLead = false;
  if (features.leadCapture !== false && commentText) {
    const emailMatch = String(commentText).match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    const phoneMatch = String(commentText).match(/(?:\+91[\s-]?)?[6-9]\d{9}/);
    if (emailMatch || phoneMatch) {
      db.leads = db.leads || [];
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
      if (db.leads.length > 500) db.leads = db.leads.slice(0, 500);
      saveDb(db);
      capturedNewLead = true;
    }
  }

  const scopedRules = targetUserId
    ? db.rules.filter((r) => !r.userId || r.userId === targetUserId)
    : db.rules;
  const rule = ruleId
    ? scopedRules.find((r) => r.id === ruleId)
    : matchRule(scopedRules, commentText, mediaId, triggerType, features.smartFuzzy !== false);

  if (!rule) {
    if (capturedNewLead && triggerType === 'dm') {
      const ackText = `Thank you ${cleanUser}! ✅ We've saved your contact details — our team will reach out shortly!`;
      const activeToken = targetAccount?.igAccessToken || db.settings.igAccessToken;
      const activeIgId = targetAccount?.igBusinessAccountId || db.settings.igBusinessAccountId;
      if (activeToken && senderId) {
        await sendInstagramGraphReply({
          accessToken: activeToken,
          recipientId: senderId,
          igAccountId: activeIgId,
          text: ackText
        }).catch(() => {});
      }
      return {
        matched: true,
        leadCaptured: true,
        log: { username: cleanUser, commentText, status: 'lead_captured', dmSent: ackText, ctaLabel: 'Saved ✓' }
      };
    }
    return { matched: false, message: 'No active automation rule matched this comment.' };
  }

  const owner = db.users.find((u) => u.id === (rule.userId || targetUserId));
  if (owner) enforcePlanAndQuota(db, owner);
  const ownerPlan = owner?.plan || 'free';
  const monthlyDms = owner?.dmsThisMonth || 0;
  if (ownerPlan === 'free' && monthlyDms >= 100 && !ruleId) {
    return { matched: false, message: 'Free plan monthly limit (100 DMs) reached.' };
  }

  // Anti-Ban Hourly Safety Cap
  if (features.antiBanQueue !== false && !ruleId) {
    const oneHourAgo = Date.now() - 3600 * 1000;
    const ownerKey = rule.userId || targetUserId || 'public';
    const recentCount = (db.logs || []).filter(
      (l) => l.userId === ownerKey && new Date(l.timestamp).getTime() >= oneHourAgo
    ).length;
    const maxPerHour = Number(db.settings.maxDmsPerHour || 45);
    if (recentCount >= maxPerHour) {
      return { matched: false, queued: true, message: `Anti-Ban Safety Cap (${maxPerHour} DMs/hr) reached to protect your Instagram account.` };
    }
  }

  if (!isSimulation) {
    rule.triggersCount += 1;
  }
  const replies = rule.publicReplies?.length ? rule.publicReplies : ['Sent you a DM!'];
  const publicReply = rule.publicReplyEnabled
    ? replies[Math.floor(Math.random() * replies.length)]
    : null;

  const needsFollowGate = ownerPlan !== 'free' && (features.followGate !== false) && rule.followGateEnabled && !isFollower;
  let dmText = needsFollowGate
    ? renderTemplate(rule.nonFollowerMessage, cleanUser)
    : renderTemplate(rule.dmMessage, cleanUser);

  const canUseSmartCloser = ['pro', 'agency', 'owner_free'].includes(ownerPlan);
  if (!needsFollowGate && canUseSmartCloser && rule.businessBrief && String(rule.businessBrief).trim()) {
    db.dmMemories = db.dmMemories || {};
    const memKey = `${rule.userId || targetUserId || 'public'}:${cleanUser.toLowerCase()}`;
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

  if (!isSimulation) {
    rule.dmsSentCount += 1;
    if (owner) owner.dmsThisMonth = (owner.dmsThisMonth || 0) + 1;
  }

  const logEntry = {
    id: `log_${crypto.randomUUID().slice(0, 8)}`,
    userId: rule.userId || targetUserId || 'public',
    timestamp: new Date().toISOString(),
    ruleId: rule.id,
    ruleName: rule.name,
    username: cleanUser,
    commentText,
    isFollower: Boolean(isFollower),
    status: needsFollowGate ? 'follow_gate_sent' : 'link_delivered',
    publicReply,
    dmSent: dmText,
    ctaLabel: needsFollowGate ? 'I Followed — Send Link' : rule.ctaLabel,
    ctaUrl: needsFollowGate ? null : rule.ctaUrl
  };

  db.logs.unshift(logEntry);
  if (db.logs.length > 200) db.logs = db.logs.slice(0, 200);
  saveDb(db);

  const activeToken = targetAccount?.igAccessToken || owner?.igAccessToken || db.settings.igAccessToken;
  const activeIgId = targetAccount?.igBusinessAccountId || owner?.igBusinessAccountId || db.settings.igBusinessAccountId;
  const activeIgUser = targetAccount?.igUsername || owner?.igUsername || db.settings.igUsername;

  if (activeToken && (commentId || senderId)) {
    if (publicReply && commentId) {
      await sendInstagramGraphReply({
        accessToken: activeToken,
        commentId,
        text: publicReply
      }).catch(() => {});
    }
    if (commentId || senderId) {
      const profileUrl = activeIgUser
        ? `https://www.instagram.com/${activeIgUser}/`
        : 'https://www.instagram.com/';
      const trackedUrl = `${APP_BASE_URL}/r/${rule.id}`;
      const dmButtons = needsFollowGate
        ? [
            { type: 'web_url', url: profileUrl, title: 'Visit Profile' },
            { type: 'postback', title: 'I Followed — Send Link', payload: `CHECK_FOLLOW_${rule.id}` }
          ]
        : [
            { type: 'web_url', url: trackedUrl, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }
          ];
      await sendInstagramGraphReply({
        accessToken: activeToken,
        commentId,
        recipientId: senderId,
        igAccountId: activeIgId,
        isPrivateReply: Boolean(commentId),
        text: dmText,
        buttons: dmButtons
      }).catch(() => {});

      // Multi-Step Delayed Follow-Up Reminder (when enabled and not follow-gated)
      if (!needsFollowGate && rule.followUpEnabled && senderId && rule.followUpMessage) {
        const delayMs = Math.min(120, Math.max(1, Number(rule.followUpDelayMin || 10))) * 60 * 1000;
        const followUpText = renderTemplate(rule.followUpMessage, cleanUser);
        setTimeout(() => {
          sendInstagramGraphReply({
            accessToken: activeToken,
            recipientId: senderId,
            igAccountId: activeIgId,
            text: followUpText,
            buttons: [{ type: 'web_url', url: trackedUrl, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }]
          }).catch(() => {});
        }, delayMs);
      }
    }
  }

  if (features.webhookPush !== false && rule.webhookUrl && /^https?:\/\//i.test(rule.webhookUrl)) {
    fetch(rule.webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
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

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    return res.end();
  }

  // Meta Instagram Webhook Verification
  if (pathname === '/api/webhook/instagram' && req.method === 'GET') {
    const db = loadDb();
    const mode = url.searchParams.get('hub.mode');
    const token = url.searchParams.get('hub.verify_token');
    const challenge = url.searchParams.get('hub.challenge');
    if (mode === 'subscribe' && token === db.settings.verifyToken) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end(challenge || 'OK');
    }
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Verification failed');
  }

  // Meta Instagram Webhook Event Receiver
  if (pathname === '/api/webhook/instagram' && req.method === 'POST') {
    try {
      const payload = await readBody(req);
      const db = loadDb();
      const results = [];
      for (const entry of payload.entry || []) {
        const entryIgId = String(entry.id || '');
        const matchedOwner = db.users
          .filter((u) => u.igBusinessAccountId && u.igAccessToken && String(u.igBusinessAccountId) === entryIgId)
          .sort((a, b) => new Date(b.igConnectedAt || 0) - new Date(a.igConnectedAt || 0))[0];
        const activeAccount = matchedOwner || db.settings;

        // Handle "I Followed — Send Link" button taps (messaging_postbacks)
        for (const msgEvent of entry.messaging || []) {
          const postbackPayload = msgEvent.postback?.payload || '';
          const rawMsgText = String(msgEvent.message?.text || '').trim().toLowerCase();
          const isTextFollowCheck = !postbackPayload && /^(followed|i followed|done)$/i.test(rawMsgText) && !msgEvent.message?.is_echo;
          const senderId = msgEvent.sender?.id;
          if ((postbackPayload.startsWith('CHECK_FOLLOW_') || isTextFollowCheck) && senderId) {
            let ruleId = postbackPayload.startsWith('CHECK_FOLLOW_') ? postbackPayload.replace('CHECK_FOLLOW_', '') : '';
            if (!ruleId && isTextFollowCheck) {
              const recentFg = (db.logs || []).find((l) => l.status === 'follow_gate_sent' && (!matchedOwner || l.userId === matchedOwner.id));
              ruleId = recentFg?.ruleId || (db.rules.find((r) => r.followGateEnabled && r.active && (!matchedOwner || r.userId === matchedOwner.id))?.id || '');
            }
            const rule = db.rules.find((r) => r.id === ruleId) || db.rules[0];
            if (rule && activeAccount.igAccessToken) {
              let isFollowing = true;
              try {
                const host = String(activeAccount.igAccessToken).startsWith('IG') ? 'graph.instagram.com' : 'graph.facebook.com';
                const uResp = await fetch(`https://${host}/v21.0/${encodeURIComponent(senderId)}?fields=is_user_follow_business,username&access_token=${encodeURIComponent(activeAccount.igAccessToken)}`);
                const uData = await uResp.json();
                if (typeof uData.is_user_follow_business === 'boolean') {
                  isFollowing = uData.is_user_follow_business;
                }
              } catch {}

              if (isFollowing) {
                rule.followsGainedCount = (rule.followsGainedCount || 0) + 1;
                saveDb(db);
                const trackedUrl = `${APP_BASE_URL}/r/${rule.id}`;
                await sendInstagramGraphReply({
                  accessToken: activeAccount.igAccessToken,
                  recipientId: senderId,
                  igAccountId: activeAccount.igBusinessAccountId,
                  text: renderTemplate(rule.dmMessage, 'there'),
                  buttons: [{ type: 'web_url', url: trackedUrl, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }]
                }).catch(() => {});
              } else {
                const profileUrl = activeAccount.igUsername
                  ? `https://www.instagram.com/${activeAccount.igUsername}/`
                  : 'https://www.instagram.com/';
                await sendInstagramGraphReply({
                  accessToken: activeAccount.igAccessToken,
                  recipientId: senderId,
                  igAccountId: activeAccount.igBusinessAccountId,
                  text: 'Looks like you haven’t followed yet! Tap Visit Profile, hit Follow, then tap below:',
                  buttons: [
                    { type: 'web_url', url: profileUrl, title: 'Visit Profile' },
                    { type: 'postback', title: 'I Followed — Send Link', payload: `CHECK_FOLLOW_${rule.id}` }
                  ]
                }).catch(() => {});
              }
              results.push({ postback: postbackPayload, isFollowing });
            }
          } else if (msgEvent.message?.text && !msgEvent.message?.is_echo && senderId) {
            // Inbound DM or Instagram Story Reply trigger (check real follower status via Meta Graph API)
            const isStory = Boolean(msgEvent.message?.reply_to?.story);
            let isFollower = false;
            let senderUsername = 'there';
            if (activeAccount.igAccessToken) {
              try {
                const host = String(activeAccount.igAccessToken).startsWith('IG') ? 'graph.instagram.com' : 'graph.facebook.com';
                const uResp = await fetch(`https://${host}/v21.0/${encodeURIComponent(senderId)}?fields=is_user_follow_business,username&access_token=${encodeURIComponent(activeAccount.igAccessToken)}`);
                const uData = await uResp.json();
                if (typeof uData.is_user_follow_business === 'boolean') isFollower = uData.is_user_follow_business;
                if (uData.username) senderUsername = uData.username;
              } catch {}
            }
            const out = await processAutomation(db, {
              username: senderUsername,
              commentText: msgEvent.message.text,
              isFollower,
              senderId,
              targetUserId: matchedOwner?.id,
              targetAccount: activeAccount,
              triggerType: isStory ? 'story' : 'dm'
            });
            results.push(out);
          }
        }

        for (const change of entry.changes || []) {
          if (change.field === 'comments' && change.value) {
            const val = change.value;
            // Skip duplicate webhook deliveries, reply comments, and our own account's replies
            if (!val.id || processedCommentIds.has(val.id)) continue;
            if (val.parent_id) continue;
            const fromUser = (val.from?.username || '').toLowerCase();
            if (activeAccount.igUsername && fromUser === activeAccount.igUsername.toLowerCase()) continue;
            if (activeAccount.igBusinessAccountId && String(val.from?.id) === String(activeAccount.igBusinessAccountId)) continue;
            processedCommentIds.add(val.id);
            if (processedCommentIds.size > 500) processedCommentIds.clear();

            const out = await processAutomation(db, {
              username: val.from?.username || 'instagram_user',
              commentText: val.text || '',
              isFollower: false,
              commentId: val.id,
              senderId: val.from?.id,
              mediaId: val.media?.id,
              targetUserId: matchedOwner?.id,
              targetAccount: activeAccount
            });
            results.push(out);
          }
        }
      }
      return sendJson(res, 200, { received: true, processed: results.length });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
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
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return sendJson(res, 400, { error: 'Please enter a valid email address.' });
      }
      const db = loadDb();
      const brevoKey = db.settings.brevoApiKey || process.env.BREVO_API_KEY || '';
      const resendKey = db.settings.resendApiKey || process.env.RESEND_API_KEY || '';
      if (!brevoKey && !resendKey) {
        return sendJson(res, 200, { ok: true, sent: false, otpNotConfigured: true });
      }
      const code = String(Math.floor(100000 + Math.random() * 900000));
      db.otpCodes = db.otpCodes || {};
      db.otpCodes[email] = { code, expiresAt: Date.now() + 10 * 60 * 1000, attempts: 0 };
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
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 4) {
        return sendJson(res, 400, { error: 'Valid email and password (min 4 chars) required.' });
      }
      const db = loadDb();
      const otpActive = Boolean(db.settings.brevoApiKey || process.env.BREVO_API_KEY || db.settings.resendApiKey || process.env.RESEND_API_KEY);
      if (otpActive) {
        const entry = db.otpCodes?.[email];
        if (!entry || Date.now() > entry.expiresAt) {
          return sendJson(res, 400, { error: 'Please click "Send OTP" and enter the 6-digit code sent to your email.' });
        }
        entry.attempts = (entry.attempts || 0) + 1;
        if (entry.attempts > 5) {
          delete db.otpCodes[email];
          saveDb(db);
          return sendJson(res, 400, { error: 'Too many invalid OTP attempts. Request a new code.' });
        }
        if (entry.code !== otp) {
          saveDb(db);
          return sendJson(res, 400, { error: 'Incorrect 6-digit OTP code.' });
        }
        delete db.otpCodes[email];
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
        role: email === ADMIN_EMAIL ? 'admin' : 'user',
        plan: email === ADMIN_EMAIL ? 'owner_free' : 'free',
        priceInr: 0,
        igConnected: false,
        loginCount: 1,
        lastLoginAt: new Date().toISOString(),
        createdAt: new Date().toISOString()
      };
      db.users.push(newUser);
      saveDb(db);
      const token = signToken({ id: newUser.id, role: newUser.role });
      res.setHeader('Set-Cookie', `flow_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax`);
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
      const db = loadDb();
      const user = db.users.find((u) => u.email === email && u.passwordHash === hashPassword(password));
      if (!user) return sendJson(res, 401, { error: 'Invalid email or password.' });
      user.loginCount = (user.loginCount || 0) + 1;
      user.lastLoginAt = new Date().toISOString();
      saveDb(db);
      const token = signToken({ id: user.id, role: user.role });
      res.setHeader('Set-Cookie', `flow_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax`);
      return sendJson(res, 200, { user: sanitizeUser(user) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/auth/logout' && req.method === 'POST') {
    res.setHeader('Set-Cookie', 'flow_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
    return sendJson(res, 200, { ok: true });
  }

  // Self-service Password Reset (Email + registered WhatsApp/Phone verification)
  if (pathname === '/api/auth/reset-password' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const phone = String(body.phone || '').replace(/\D/g, '');
      const newPassword = String(body.newPassword || '');
      if (!email || !phone || newPassword.length < 4) {
        return sendJson(res, 400, { error: 'Enter email, registered WhatsApp number, and new password (min 4 chars).' });
      }
      const db = loadDb();
      const user = db.users.find((u) => u.email === email);
      const savedPhone = String(user?.phone || '').replace(/\D/g, '');
      if (!user || !savedPhone || (savedPhone !== phone && !savedPhone.endsWith(phone.slice(-10)))) {
        return sendJson(res, 400, { error: 'Email or WhatsApp number did not match. Contact support via Help.' });
      }
      user.passwordHash = hashPassword(newPassword);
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
      const body = await readBody(req);
      const newPassword = String(body.newPassword || 'Flow1234');
      const target = db.users.find((u) => u.id === userId);
      if (!target) return sendJson(res, 404, { error: 'User not found.' });
      target.passwordHash = hashPassword(newPassword);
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
    const oauthUrl = `https://www.facebook.com/v21.0/dialog/oauth?client_id=${encodeURIComponent(META_APP_ID)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(scope)}&response_type=code&auth_type=rerequest`;
    res.writeHead(302, { Location: oauthUrl });
    return res.end();
  }

  if (pathname === '/api/auth/instagram/callback' && req.method === 'GET') {
    const code = url.searchParams.get('code');
    if (!code || !META_APP_ID || !META_APP_SECRET) {
      res.writeHead(302, { Location: '/?ig_error=oauth_failed' });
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

      if (user) {
        user.igConnected = true;
        user.igUsername = igUsername;
        user.igBusinessAccountId = igAccountId;
        user.igAccessToken = activeToken;
        user.igConnectedAt = new Date().toISOString();
        grantIgTrialIfEligible(db, user, igAccountId);
      }
      if (!user || user.role === 'admin') {
        db.settings.igAccessToken = activeToken;
        db.settings.igBusinessAccountId = igAccountId;
        db.settings.igUsername = igUsername;
        db.settings.mode = 'live';
      }
      saveDb(db);
      res.writeHead(302, { Location: igUsername ? `/?ig_connected=${encodeURIComponent(igUsername)}` : '/?ig_connected=1' });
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
          passwordHash: hashPassword('Flow1234'),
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
      saveDb(db);
      return sendJson(res, 200, { ok: true, created, tempPassword: created ? 'Flow1234' : null, user: sanitizeUser(user) });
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

  if (pathname === '/api/leads' && req.method === 'POST') {
    try {
      const db = loadDb();
      const user = getSessionUser(req, db);
      const body = await readBody(req);
      db.leads = db.leads || [];
      const lead = {
        id: `lead_${crypto.randomUUID().slice(0, 8)}`,
        userId: user?.id || String(body.userId || 'public'),
        igHandle: String(body.igHandle || '@visitor'),
        email: String(body.email || '').trim(),
        phone: String(body.phone || '').trim(),
        sourceText: String(body.sourceText || 'Manual / Form'),
        ruleId: String(body.ruleId || ''),
        createdAt: new Date().toISOString()
      };
      db.leads.unshift(lead);
      saveDb(db);
      return sendJson(res, 201, { lead });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Built-in PDF / Lead Magnet Upload & Hosting
  if (pathname === '/api/upload' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const rawName = String(body.filename || 'lead-magnet.pdf').replace(/[^a-zA-Z0-9._-]/g, '_');
      const safeName = `${Date.now()}_${rawName}`;
      const b64 = String(body.dataBase64 || '').split(',').pop();
      if (!b64) return sendJson(res, 400, { error: 'No file data provided.' });
      const buf = Buffer.from(b64, 'base64');
      if (buf.length > 5 * 1024 * 1024) {
        return sendJson(res, 400, { error: 'File must be under 5 MB.' });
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
    if (fs.existsSync(fpath) && fs.statSync(fpath).isFile()) {
      const ext = path.extname(fpath).toLowerCase();
      const mime = ext === '.pdf' ? 'application/pdf' : 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': mime });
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
      if (!['http:', 'https:'].includes(parsed.protocol)) {
        return sendJson(res, 400, { error: 'Only http/https URLs are supported.' });
      }
      const resp = await fetch(parsed.toString(), {
        headers: { 'User-Agent': 'FlowSmartCloserBot/1.0 (+https://flow.hancreative.in)' },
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
      const { razorpay_order_id, razorpay_subscription_id, razorpay_payment_id, razorpay_signature, plan } = body;
      const rzpSecret = db.settings.razorpayKeySecret || RAZORPAY_KEY_SECRET;
      const signPayload = razorpay_subscription_id
        ? `${razorpay_payment_id}|${razorpay_subscription_id}`
        : `${razorpay_order_id}|${razorpay_payment_id}`;
      const expected = crypto
        .createHmac('sha256', rzpSecret)
        .update(signPayload)
        .digest('hex');
      if (expected !== razorpay_signature) {
        return sendJson(res, 400, { error: 'Invalid payment signature.' });
      }
      const nextPlan = plan === 'agency' ? 'agency' : plan === 'creator' ? 'creator' : 'pro';
      const billingCycle = body.billingCycle === 'annual' ? 'annual' : 'monthly';
      let paidAmt = nextPlan === 'agency'
        ? Number(db.settings.agencyPriceInr || PLAN_PRICES.agency)
        : nextPlan === 'creator'
        ? Number(db.settings.creatorPriceInr || PLAN_PRICES.creator)
        : Number(db.settings.proPriceInr || PLAN_PRICES.pro);
      if (billingCycle === 'annual') paidAmt = paidAmt * 10;
      const cCode = String(body.couponCode || '').trim().toUpperCase();
      if (cCode) {
        const coupon = (db.coupons || []).find((c) => c.code === cCode && c.active);
        if (coupon) {
          const disc = coupon.type === 'flat'
            ? Math.min(paidAmt - 1, Number(coupon.value || 0))
            : Math.round((paidAmt * Math.min(95, Number(coupon.value || 0))) / 100);
          paidAmt = Math.max(1, paidAmt - disc);
          coupon.uses = (coupon.uses || 0) + 1;
          coupon.revenueInr = (coupon.revenueInr || 0) + paidAmt;
        }
      }
      const now = new Date();
      user.plan = nextPlan;
      user.priceInr = paidAmt;
      user.planStartDate = now.toISOString();
      user.planEndDate = new Date(now.getTime() + (billingCycle === 'annual' ? 365 : 30) * 86400000).toISOString();
      db.payments = db.payments || [];
      db.payments.unshift({
        id: razorpay_payment_id,
        userId: user.id,
        email: user.email,
        plan: nextPlan,
        amountInr: paidAmt,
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
    return sendJson(res, 200, {
      settings: {
        ...db.settings,
        igUsername: activeIgUser || '',
        igProfilePic: activeIgPic || '',
        igBusinessAccountId: activeIgId || '',
        mode: activeToken ? 'live' : 'simulation',
        igAccessToken: activeToken ? '••••••••' : '',
        razorpayKeySecret: db.settings.razorpayKeySecret ? '••••••••' : '',
        geminiApiKey: db.settings.geminiApiKey ? '••••••••' : '',
        brevoApiKey: db.settings.brevoApiKey ? '••••••••' : '',
        resendApiKey: db.settings.resendApiKey ? '••••••••' : '',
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
      db.rules[idx] = { ...db.rules[idx], ...body, id, userId: db.rules[idx].userId };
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
      const result = await processAutomation(db, {
        username: String(body.username || '@demo_user'),
        commentText: String(body.commentText || ''),
        isFollower: Boolean(body.isFollower),
        ruleId: body.ruleId || undefined,
        triggerType: ['comment', 'dm', 'story'].includes(body.triggerType) ? body.triggerType : 'comment',
        targetUserId: user?.id || undefined,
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
      const nextIgId = body.igBusinessAccountId ?? user.igBusinessAccountId ?? '';
      user.igBusinessAccountId = nextIgId;
      if (body.igAccessToken && body.igAccessToken !== '••••••••') {
        user.igAccessToken = body.igAccessToken;
      }
      user.igConnected = Boolean(user.igAccessToken);
      if (user.role === 'admin') {
        const nextToken =
          body.igAccessToken && body.igAccessToken !== '••••••••'
            ? body.igAccessToken
            : db.settings.igAccessToken;
        db.settings = {
          ...db.settings,
          verifyToken: body.verifyToken ?? db.settings.verifyToken,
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

  if (pathname === '/data-deletion' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(legalShell('Data Deletion', `<h1>User Data Deletion Instructions</h1><p>You can disconnect your Instagram account and delete your Flow automation rules, leads, and logs at any time from your Flow dashboard under <strong>Plans &amp; Connect</strong>, or by revoking app access in your Instagram/Facebook <strong>Settings &rarr; Apps and Websites</strong>.</p><p>You may also request full account removal by emailing <a href="mailto:flow@hancreative.in">flow@hancreative.in</a> from your registered email address.</p>`));
  }

  if (pathname === '/terms' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(legalShell('Terms & Refund Policy', `<h1>Terms of Service &amp; Refund Policy</h1><p>Flow (<strong>flow.hancreative.in</strong>), a SaaS product by <strong>HanCreative</strong>, provides Instagram comment-to-DM, story reply, Mini Creator Website, and Smart Closer AI automation using official Meta Graph APIs. Users are responsible for complying with Instagram and Meta platform policies.</p><h2>Plans &amp; Billing</h2><p>Flow offers a Free plan (₹0, up to 100 DMs/month), <strong>Creator</strong> (₹399/month or ₹3,990/year), <strong>Pro + Smart Closer</strong> (₹799/month or ₹7,990/year), and <strong>Agency</strong> (₹2,499/month or ₹24,990/year for 5 Instagram accounts). Eligible new Instagram Professional accounts also receive a 14-day trial.</p><h2>Cancellation &amp; Refunds</h2><p>Paid plans can be cancelled anytime before the next billing cycle. If you experience a technical issue connecting your Instagram Professional account within 7 days of purchase that our team cannot resolve, contact <a href="mailto:flow@hancreative.in">flow@hancreative.in</a> for a full refund.</p>`));
  }

  // Static files (prefer root index.html when uploaded to repo root, else public/index.html)
  const safePath = pathname === '/' ? '/index.html' : pathname;
  const rootFallback = path.join(__dirname, safePath);
  const pubPath = path.join(PUBLIC_DIR, safePath);
  let filePath = pubPath;
  if (rootFallback.startsWith(__dirname) && fs.existsSync(rootFallback) && fs.statSync(rootFallback).isFile()) {
    filePath = rootFallback;
  }
  if ((filePath.startsWith(PUBLIC_DIR) || filePath.startsWith(__dirname)) && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath).toLowerCase();
    const mime =
      ext === '.html'
        ? 'text/html; charset=utf-8'
        : ext === '.js'
        ? 'application/javascript'
        : ext === '.css'
        ? 'text/css'
        : ext === '.jpg' || ext === '.jpeg'
        ? 'image/jpeg'
        : ext === '.png'
        ? 'image/png'
        : ext === '.webp'
        ? 'image/webp'
        : ext === '.svg'
        ? 'image/svg+xml'
        : ext === '.gif'
        ? 'image/gif'
        : ext === '.ico'
        ? 'image/x-icon'
        : 'application/octet-stream';
    const headers = { 'Content-Type': mime };
    if (['.jpg', '.jpeg', '.png', '.webp', '.svg', '.gif', '.ico'].includes(ext)) {
      headers['Cache-Control'] = 'public, max-age=86400';
    }
    res.writeHead(200, headers);
    return fs.createReadStream(filePath).pipe(res);
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

initDb().finally(() => {
  server.listen(PORT, () => {
    console.log(`Flow running at http://localhost:${PORT}`);
  });
});
