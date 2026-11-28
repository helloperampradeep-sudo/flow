import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, 'data');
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

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function hashPassword(pw) {
  return crypto.createHash('sha256').update(String(pw)).digest('hex');
}

const PLAN_PRICES = {
  free: 0,
  owner_free: 0,
  pro: 499,
  agency: 1999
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
    planPriceInr: 499
  },
  rules: [],
  logs: []
};

function loadDb() {
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(DB_PATH, JSON.stringify(DEFAULT_DB, null, 2));
    return structuredClone(DEFAULT_DB);
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    if (!Array.isArray(parsed.users) || !parsed.users.length) {
      parsed.users = structuredClone(DEFAULT_DB.users);
      saveDb(parsed);
    }
    return parsed;
  } catch {
    return structuredClone(DEFAULT_DB);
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

function getSessionUser(req, db) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/(?:^|;\s*)flow_session=([^;]+)/);
  if (!match) return null;
  const payload = verifyToken(decodeURIComponent(match[1]));
  if (!payload?.id) return null;
  return db.users.find((u) => u.id === payload.id) || null;
}

function sanitizeUser(u) {
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    plan: u.plan,
    priceInr: u.priceInr ?? PLAN_PRICES[u.plan] ?? 0,
    igConnected: Boolean(u.igConnected),
    createdAt: u.createdAt
  };
}

function saveDb(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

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
      if (body.length > 1e6) req.destroy();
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

function matchRule(rules, commentText, mediaId) {
  const normalized = String(commentText || '').trim().toLowerCase();
  if (!normalized) return null;
  for (const rule of rules) {
    if (!rule.active) continue;
    if (rule.postId && rule.postId !== 'ALL' && mediaId && rule.postId !== String(mediaId)) {
      continue;
    }
    const keywords = (rule.keywords || []).map((k) => k.trim().toLowerCase()).filter(Boolean);
    const matched =
      rule.matchType === 'exact'
        ? keywords.some((k) => normalized === k)
        : keywords.some((k) => normalized.includes(k));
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

  const messageObj = Array.isArray(buttons) && buttons.length
    ? {
        attachment: {
          type: 'template',
          payload: {
            template_type: 'button',
            text,
            buttons
          }
        }
      }
    : { text };

  const payload = isPrivateReply
    ? { recipient: { comment_id: commentId }, message: messageObj }
    : commentId
    ? { message: text }
    : { recipient: { id: recipientId }, message: messageObj };

  const resp = await fetch(endpoint, {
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
  }
  return { ok: resp.ok, status: resp.status, simulated: false };
}

const processedCommentIds = new Set();

async function processAutomation(db, { username, commentText, isFollower, ruleId, commentId, senderId, mediaId }) {
  const cleanUser = username.startsWith('@') ? username : `@${username}`;
  const rule = ruleId
    ? db.rules.find((r) => r.id === ruleId)
    : matchRule(db.rules, commentText, mediaId);

  if (!rule) {
    return { matched: false, message: 'No active automation rule matched this comment.' };
  }

  rule.triggersCount += 1;
  const replies = rule.publicReplies?.length ? rule.publicReplies : ['Sent you a DM!'];
  const publicReply = rule.publicReplyEnabled
    ? replies[Math.floor(Math.random() * replies.length)]
    : null;

  const needsFollowGate = rule.followGateEnabled && !isFollower;
  const dmText = needsFollowGate
    ? renderTemplate(rule.nonFollowerMessage, cleanUser)
    : renderTemplate(rule.dmMessage, cleanUser);

  rule.dmsSentCount += 1;
  if (!needsFollowGate && rule.followGateEnabled) {
    rule.followsGainedCount += 1;
  }

  const logEntry = {
    id: `log_${crypto.randomUUID().slice(0, 8)}`,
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
  if (db.logs.length > 100) db.logs = db.logs.slice(0, 100);
  saveDb(db);

  if (db.settings.igAccessToken && (commentId || senderId)) {
    if (publicReply && commentId) {
      await sendInstagramGraphReply({
        accessToken: db.settings.igAccessToken,
        commentId,
        text: publicReply
      }).catch(() => {});
    }
    if (commentId || senderId) {
      const profileUrl = db.settings.igUsername
        ? `https://www.instagram.com/${db.settings.igUsername}/`
        : 'https://www.instagram.com/';
      const dmButtons = needsFollowGate
        ? [
            { type: 'web_url', url: profileUrl, title: 'Visit Profile' },
            { type: 'postback', title: 'I Followed — Send Link', payload: `CHECK_FOLLOW_${rule.id}` }
          ]
        : [
            { type: 'web_url', url: rule.ctaUrl, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }
          ];
      await sendInstagramGraphReply({
        accessToken: db.settings.igAccessToken,
        commentId,
        recipientId: senderId,
        igAccountId: db.settings.igBusinessAccountId,
        isPrivateReply: Boolean(commentId),
        text: dmText,
        buttons: dmButtons
      }).catch(() => {});
    }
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
        // Handle "I Followed — Send Link" button taps (messaging_postbacks)
        for (const msgEvent of entry.messaging || []) {
          const postbackPayload = msgEvent.postback?.payload || '';
          const senderId = msgEvent.sender?.id;
          if (postbackPayload.startsWith('CHECK_FOLLOW_') && senderId) {
            const ruleId = postbackPayload.replace('CHECK_FOLLOW_', '');
            const rule = db.rules.find((r) => r.id === ruleId) || db.rules[0];
            if (rule && db.settings.igAccessToken) {
              // Check follower status if Meta grants is_user_follow_business, otherwise deliver link
              let isFollowing = true;
              try {
                const host = String(db.settings.igAccessToken).startsWith('IG') ? 'graph.instagram.com' : 'graph.facebook.com';
                const uResp = await fetch(`https://${host}/v21.0/${encodeURIComponent(senderId)}?fields=is_user_follow_business,username&access_token=${encodeURIComponent(db.settings.igAccessToken)}`);
                const uData = await uResp.json();
                if (typeof uData.is_user_follow_business === 'boolean') {
                  isFollowing = uData.is_user_follow_business;
                }
              } catch {}

              if (isFollowing) {
                rule.followsGainedCount = (rule.followsGainedCount || 0) + 1;
                saveDb(db);
                await sendInstagramGraphReply({
                  accessToken: db.settings.igAccessToken,
                  recipientId: senderId,
                  igAccountId: db.settings.igBusinessAccountId,
                  text: renderTemplate(rule.dmMessage, 'there'),
                  buttons: [{ type: 'web_url', url: rule.ctaUrl, title: (rule.ctaLabel || 'Open Link').slice(0, 20) }]
                }).catch(() => {});
              } else {
                const profileUrl = db.settings.igUsername
                  ? `https://www.instagram.com/${db.settings.igUsername}/`
                  : 'https://www.instagram.com/';
                await sendInstagramGraphReply({
                  accessToken: db.settings.igAccessToken,
                  recipientId: senderId,
                  igAccountId: db.settings.igBusinessAccountId,
                  text: 'Looks like you haven’t followed yet! Tap Visit Profile, hit Follow, then tap below:',
                  buttons: [
                    { type: 'web_url', url: profileUrl, title: 'Visit Profile' },
                    { type: 'postback', title: 'I Followed — Send Link', payload: `CHECK_FOLLOW_${rule.id}` }
                  ]
                }).catch(() => {});
              }
              results.push({ postback: postbackPayload, isFollowing });
            }
          }
        }

        for (const change of entry.changes || []) {
          if (change.field === 'comments' && change.value) {
            const val = change.value;
            // Skip duplicate webhook deliveries, reply comments, and our own account's replies
            if (!val.id || processedCommentIds.has(val.id)) continue;
            if (val.parent_id) continue;
            const fromUser = (val.from?.username || '').toLowerCase();
            if (db.settings.igUsername && fromUser === db.settings.igUsername.toLowerCase()) continue;
            if (db.settings.igBusinessAccountId && String(val.from?.id) === String(db.settings.igBusinessAccountId)) continue;
            processedCommentIds.add(val.id);
            if (processedCommentIds.size > 500) processedCommentIds.clear();

            const out = await processAutomation(db, {
              username: val.from?.username || 'instagram_user',
              commentText: val.text || '',
              isFollower: false,
              commentId: val.id,
              senderId: val.from?.id,
              mediaId: val.media?.id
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

  if (pathname === '/api/auth/register' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const name = String(body.name || 'Creator').trim();
      const password = String(body.password || '');
      if (!email || password.length < 4) {
        return sendJson(res, 400, { error: 'Valid email and password (min 4 chars) required.' });
      }
      const db = loadDb();
      if (db.users.some((u) => u.email === email)) {
        return sendJson(res, 409, { error: 'Email already registered. Please sign in.' });
      }
      const newUser = {
        id: `usr_${crypto.randomUUID().slice(0, 8)}`,
        name,
        email,
        passwordHash: hashPassword(password),
        role: email === ADMIN_EMAIL ? 'admin' : 'user',
        plan: email === ADMIN_EMAIL ? 'owner_free' : 'free',
        priceInr: 0,
        igConnected: false,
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

  // 1-Click Instagram Connect (Meta Unified Login / Facebook Login for Business)
  if (pathname === '/api/auth/instagram' && req.method === 'GET') {
    if (IG_LOGIN_URL) {
      res.writeHead(302, { Location: IG_LOGIN_URL });
      return res.end();
    }
    if (!META_APP_ID) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(`<!DOCTYPE html><html><body style="font-family:system-ui;max-width:560px;margin:60px auto;padding:20px"><h2>1-Click Instagram Connect Not Configured Yet</h2><p>As the Flow owner, add <code>IG_LOGIN_URL</code> (or <code>META_APP_ID</code> &amp; <code>META_APP_SECRET</code>) in Render &rarr; Environment Variables once.</p><a href="/">Back to Flow</a></body></html>`);
    }
    const redirectUri = `${APP_BASE_URL}/api/auth/instagram/callback`;
    const scope = 'instagram_basic,instagram_manage_comments,instagram_manage_messages,pages_show_list';
    const oauthUrl = `https://www.facebook.com/v21.0/dialog/oauth?client_id=${encodeURIComponent(META_APP_ID)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(scope)}&response_type=code`;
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
          `https://graph.facebook.com/v21.0/me/accounts?fields=name,access_token,instagram_business_account{id,username}&access_token=${encodeURIComponent(tokenData.access_token)}`
        );
        const pagesData = await pagesResp.json();
        const linkedPage = (pagesData.data || []).find((p) => p.instagram_business_account);
        if (linkedPage) {
          igAccountId = linkedPage.instagram_business_account.id;
          igUsername = linkedPage.instagram_business_account.username || '';
          if (linkedPage.access_token) activeToken = linkedPage.access_token;
        }
      } catch {}

      if (user) {
        user.igConnected = true;
        user.igUsername = igUsername;
        user.igAccessToken = activeToken;
      }
      db.settings.igAccessToken = activeToken;
      db.settings.igBusinessAccountId = igAccountId;
      db.settings.igUsername = igUsername;
      db.settings.mode = 'live';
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
    const totalRevenueInr = users.reduce((sum, u) => sum + (u.priceInr || 0), 0);
    const paidUsers = users.filter((u) => (u.priceInr || 0) > 0).length;
    return sendJson(res, 200, {
      metrics: {
        totalUsers: users.length,
        paidUsers,
        freeUsers: users.length - paidUsers,
        monthlyRevenueInr: totalRevenueInr
      },
      users
    });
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
      saveDb(db);
      return sendJson(res, 200, { user: sanitizeUser(target) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/api/instagram/media' && req.method === 'GET') {
    const db = loadDb();
    const token = db.settings.igAccessToken;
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

      // If user provided direct Instagram Account ID (from Meta Unified Login), query it directly
      if (db.settings.igBusinessAccountId) {
        const igResp = await fetch(
          `https://graph.facebook.com/v21.0/${encodeURIComponent(db.settings.igBusinessAccountId)}?fields=id,username,media.limit(12){${fields}}&access_token=${encodeURIComponent(token)}`
        );
        const igData = await igResp.json();
        if (igResp.ok && !igData.error) {
          if (igData.username) {
            db.settings.igUsername = igData.username;
            saveDb(db);
          }
          return sendJson(res, 200, { connected: true, media: igData.media?.data || [] });
        }
      }

      // Otherwise look up via Facebook Pages (/me/accounts)
      const pagesResp = await fetch(
        `https://graph.facebook.com/v21.0/me/accounts?fields=name,access_token,instagram_business_account{id,username,media.limit(12){${fields}}}&access_token=${encodeURIComponent(token)}`
      );
      const pagesData = await pagesResp.json();
      const linkedPage = (pagesData.data || []).find((p) => p.instagram_business_account);
      if (linkedPage?.instagram_business_account) {
        const ig = linkedPage.instagram_business_account;
        db.settings.igBusinessAccountId = ig.id;
        if (ig.username) db.settings.igUsername = ig.username;
        saveDb(db);
        return sendJson(res, 200, { connected: true, media: ig.media?.data || [] });
      }
      if (pagesData.error) {
        return sendJson(res, 200, { connected: true, media: [], error: pagesData.error.message });
      }
      return sendJson(res, 200, {
        connected: true,
        media: [],
        error: 'No Instagram Professional account linked to your Facebook Page yet.'
      });
    } catch (err) {
      return sendJson(res, 200, { connected: true, media: [], error: err.message });
    }
  }

  if (pathname === '/api/state' && req.method === 'GET') {
    const db = loadDb();
    const stats = db.rules.reduce(
      (acc, r) => {
        acc.totalTriggers += r.triggersCount || 0;
        acc.totalDms += r.dmsSentCount || 0;
        acc.totalFollows += r.followsGainedCount || 0;
        return acc;
      },
      { totalTriggers: 0, totalDms: 0, totalFollows: 0 }
    );
    return sendJson(res, 200, {
      settings: {
        ...db.settings,
        igAccessToken: db.settings.igAccessToken ? '••••••••' : ''
      },
      rules: db.rules,
      logs: db.logs,
      stats
    });
  }

  if (pathname === '/api/rules' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const db = loadDb();
      const newRule = {
        id: `rule_${crypto.randomUUID().slice(0, 8)}`,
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
          : [String(body.publicReply || 'Sent you a DM! Check your inbox 🔥')],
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
      const idx = db.rules.findIndex((r) => r.id === id);
      if (idx === -1) return sendJson(res, 404, { error: 'Rule not found' });
      db.rules[idx] = { ...db.rules[idx], ...body, id };
      saveDb(db);
      return sendJson(res, 200, { rule: db.rules[idx] });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname.startsWith('/api/rules/') && req.method === 'DELETE') {
    const id = pathname.split('/').pop();
    const db = loadDb();
    db.rules = db.rules.filter((r) => r.id !== id);
    saveDb(db);
    return sendJson(res, 200, { deleted: true });
  }

  if (pathname === '/api/simulate' && req.method === 'POST') {
    try {
      const body = await readBody(req);
      const db = loadDb();
      const result = await processAutomation(db, {
        username: String(body.username || '@demo_user'),
        commentText: String(body.commentText || ''),
        isFollower: Boolean(body.isFollower),
        ruleId: body.ruleId || undefined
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
      db.settings = {
        ...db.settings,
        verifyToken: body.verifyToken ?? db.settings.verifyToken,
        igBusinessAccountId: body.igBusinessAccountId ?? db.settings.igBusinessAccountId,
        igAccessToken:
          body.igAccessToken && body.igAccessToken !== '••••••••'
            ? body.igAccessToken
            : db.settings.igAccessToken,
        mode: db.settings.igAccessToken || body.igAccessToken ? 'live' : 'simulation'
      };
      saveDb(db);
      return sendJson(res, 200, { ok: true, mode: db.settings.mode });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Meta-required Privacy Policy & Data Deletion pages
  if (pathname === '/privacy' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Privacy Policy — Flow</title><style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.6;color:#111}</style></head><body><h1>Privacy Policy — Flow</h1><p>Flow processes Instagram comment and messaging webhook events solely to deliver automated replies and direct messages configured by the account owner.</p><p>We do not sell, rent, or share user data with third parties. Access tokens and automation rules are used only to perform requested automations.</p><p>To request data deletion, visit <a href="/data-deletion">/data-deletion</a>.</p></body></html>`);
  }

  if (pathname === '/data-deletion' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Data Deletion — Flow</title><style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.6;color:#111}</style></head><body><h1>User Data Deletion Instructions</h1><p>You can disconnect your Instagram account and delete your Flow automation rules and logs at any time from the dashboard, or by revoking app access in your Instagram/Facebook Settings &rarr; Apps and Websites.</p></body></html>`);
  }

  // Static files (supports both public/index.html and root index.html)
  const safePath = pathname === '/' ? '/index.html' : pathname;
  let filePath = path.join(PUBLIC_DIR, safePath);
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    const rootFallback = path.join(__dirname, safePath);
    if (rootFallback.startsWith(__dirname) && fs.existsSync(rootFallback) && fs.statSync(rootFallback).isFile()) {
      filePath = rootFallback;
    }
  }
  if ((filePath.startsWith(PUBLIC_DIR) || filePath.startsWith(__dirname)) && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath);
    const mime =
      ext === '.html'
        ? 'text/html; charset=utf-8'
        : ext === '.js'
        ? 'application/javascript'
        : ext === '.css'
        ? 'text/css'
        : 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': mime });
    return fs.createReadStream(filePath).pipe(res);
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

server.listen(PORT, () => {
  console.log(`CommentFlow running at http://localhost:${PORT}`);
});
