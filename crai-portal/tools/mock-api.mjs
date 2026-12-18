// Portal & API adapter for CRAI.
// Handles multi-user auth, sessions, RFC-6238 TOTP 2FA, isolated per-user keys/profiles/alerts/billing
// in _state/portal.json (outside site/), real usage metering, and /v1/* + /api/chat proxy to 9Router (:20128).

import { readFileSync, statSync } from 'node:fs';
import { readFile, writeFile, mkdir, stat, realpath, rename, copyFile, appendFile, readdir, unlink } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { randomBytes, scrypt, timingSafeEqual, createHmac, createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { promisify } from 'node:util';
import { gzipSync, gunzipSync, inflateSync, brotliDecompressSync } from 'node:zlib';
import { homedir } from 'node:os';
import { makeQrSvgDataUrl, makeVietQrSvgDataUrl } from './qr.mjs';
import {
  creditWallet,
  getWalletConfig,
  setWalletConfig,
  addBonusTurns,
  setBanned,
  createRedeemCode,
  listWalletsAdmin,
  formatVnd,
} from './tg-wallet.mjs';

const scryptAsync = promisify(scrypt);
const DUMMY_HASH_PROMISE = (async () => {
  const salt = randomBytes(16).toString('hex');
  const hash = (await scryptAsync('dummy-timing-pad', salt, 64)).toString('hex');
  return `${salt}:${hash}`;
})();

const ROUTER_URL = (process.env.NINEROUTER_URL || 'http://127.0.0.1:20128').replace(/\/+$/, '');
const FREE_TOKEN_LIMIT = Number(process.env.FREE_TOKEN_LIMIT || 0);
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;
// Only the 7-day pass is sold per order now; `free` is a downgrade, not a purchase.
const PLAN_PRICES_CENTS = Object.assign(Object.create(null), { weekly_unlimited: 2200 });
const PURCHASABLE_PLANS = new Set(['free', 'weekly_unlimited']);

function planPriceCents(planId) {
  if (typeof planId !== 'string' || !Object.hasOwn(PLAN_PRICES_CENTS, planId)) return null;
  const v = PLAN_PRICES_CENTS[planId];
  return Number.isFinite(v) && v > 0 ? v : null;
}

const LIST_DEFAULT = new Set([
  '/api/v1/affiliate/referrals',
  '/api/v1/affiliate/payouts',
]);

async function exists(p) { try { await stat(p); return true; } catch { return false; } }

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    req.on('data', (c) => {
      if (settled) return;
      size += c.length;
      if (size > 16 * 1024 * 1024) {
        settled = true;
        req.destroy();
        const err = new Error('Payload Too Large');
        err.status = 413;
        reject(err);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      let buf = Buffer.concat(chunks);
      const enc = String(req.headers?.['content-encoding'] || '').trim().toLowerCase();
      if (buf.length > 0 && enc) {
        try {
          if (enc === 'gzip' || enc === 'x-gzip') buf = gunzipSync(buf, { maxOutputLength: 32 * 1024 * 1024 });
          else if (enc === 'deflate') buf = inflateSync(buf, { maxOutputLength: 32 * 1024 * 1024 });
          else if (enc === 'br') buf = brotliDecompressSync(buf, { maxOutputLength: 32 * 1024 * 1024 });
          delete req.headers['content-encoding'];
        } catch {}
      }
      resolve(buf);
    });
    req.on('error', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.alloc(0));
    });
  });
}

function parseJsonSafe(buf) {
  if (!buf || !buf.length) return {};
  try {
    const v = JSON.parse(buf.toString('utf8'));
    return (v && typeof v === 'object' && !Array.isArray(v)) ? v : {};
  } catch { return {}; }
}

function capField(v, maxLen, cleanChars = false) {
  let s = String(v ?? '').trim();
  if (cleanChars) s = s.replace(/[<>&"'\\\u0000-\u001f\u2028\u2029]/g, '');
  return s.slice(0, maxLen);
}

// Alert-history rows render `conditionText` verbatim; the bundle only owns the live rule text.
const ALERT_CONDITION_TEXT = Object.freeze({
  en: Object.freeze({
    spend_daily: 'Daily spend exceeds {amount}',
    spend_monthly: 'Monthly spend exceeds {amount}',
    account_balance: 'Wallet balance drops below {amount}',
    unknown: 'Unknown condition',
  }),
  vi: Object.freeze({
    spend_daily: 'Chi tiêu trong ngày vượt {amount}',
    spend_monthly: 'Chi tiêu trong tháng vượt {amount}',
    account_balance: 'Số dư ví xuống dưới {amount}',
    unknown: 'Điều kiện không xác định',
  }),
});

function alertConditionText(rule, lang = 'en') {
  const table = ALERT_CONDITION_TEXT[lang] || ALERT_CONDITION_TEXT.en;
  const amount = '$' + Number(rule && rule.threshold);
  const template = Object.hasOwn(table, rule && rule.type) ? table[rule.type] : table.unknown;
  return template.replace('{amount}', amount);
}

function pickLang(req) {
  const al = String((req && req.headers && req.headers['accept-language']) || '').toLowerCase();
  return al.split(',')[0].trim().startsWith('vi') ? 'vi' : 'en';
}

async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const hash = (await scryptAsync(String(password), salt, 64)).toString('hex');
  return `${salt}:${hash}`;
}

// The transactions UI reads amountUsd / balanceAfter / referenceId (dollars, signed),
// while the ledger stores amountCents / balanceAfterCents. One adapter, one shape.
function txView(t) {
  const amountCents = Number(t.amountCents || 0);
  const balanceAfterCents = t.balanceAfterCents != null
    ? Number(t.balanceAfterCents)
    : Math.round(Number(t.balanceAfter ?? 0) * 100);
  const type = ['credit', 'debit', 'refund', 'bonus', 'adjustment'].includes(t.type) ? t.type : (amountCents >= 0 ? 'credit' : 'debit');
  return {
    id: t.id,
    type,
    description: String(t.description || ''),
    referenceId: String(t.referenceId ?? t.reference ?? ''),
    amountCents,
    amountUsd: Number((amountCents / 100).toFixed(2)),
    balanceAfterCents,
    balanceAfter: Number((balanceAfterCents / 100).toFixed(2)),
    createdAt: t.createdAt,
    requestId: t.requestId || null,
  };
}

async function verifyPassword(password, stored) {
  const [salt, hex] = String(stored || '').split(':');
  if (!salt || !hex || String(password).length > 1024) return false;
  const expected = Buffer.from(hex, 'hex');
  const actual = await scryptAsync(String(password), salt, 64);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

// RFC-6238 TOTP helpers (base32 + HMAC-SHA1)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function toBase32(buf) {
  let bits = 0; let value = 0; let out = '';
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function fromBase32(str) {
  let bits = 0; let value = 0; const out = [];
  for (const ch of String(str || '').toUpperCase().replace(/=+$/, '')) {
    const idx = B32.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totpAt(secretB32, counter) {
  const key = fromBase32(secretB32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac('sha1', key).update(msg).digest();
  const off = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[off] & 0x7f) << 24) | (hmac[off + 1] << 16) | (hmac[off + 2] << 8) | hmac[off + 3];
  return String(code % 1_000_000).padStart(6, '0');
}
// Returns the absolute RFC-6238 counter that produced `code`, or null.
// Current step first, then the skew neighbours.
function matchTotpStep(secretB32, code) {
  const clean = String(code || '').trim();
  if (!/^\d{6}$/.test(clean) || !secretB32) return null;
  const step = Math.floor(Date.now() / 30_000);
  for (const d of [0, -1, 1]) {
    if (totpAt(secretB32, step + d) === clean) return step + d;
  }
  return null;
}

function verifyTotp(secretB32, code) {
  return matchTotpStep(secretB32, code) !== null;
}

function consumeTwoFactorCode(user, rawCode) {
  const clean = String(rawCode || '').trim();
  if (!clean) return false;
  const step = matchTotpStep(user.totpSecret, clean);
  if (step !== null) {
    // Replay guard: one counter value per account, ever. Without this the ±1 step
    // skew window lets the same 6 digits authorise login, password change and
    // 2FA-disable for up to 90 seconds.
    if (step <= Number(user.lastTotpStep || 0)) return false;
    user.lastTotpStep = step;
    return true;
  }
  if (!Array.isArray(user.backupCodes) || !user.backupCodes.length) return false;
  const idx = user.backupCodes.findIndex((bc) => {
    const a = Buffer.from(String(bc));
    const b = Buffer.from(clean);
    return a.length === b.length && timingSafeEqual(a, b);
  });
  if (idx >= 0) {
    user.backupCodes.splice(idx, 1);
    return true;
  }
  return false;
}

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  for (const part of String(cookieHeader || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!k) continue;
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}

function cookieFlags(req) {
  const isHttps = Boolean(req.socket?.encrypted) || String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https';
  return `Path=/; HttpOnly; SameSite=Lax${isHttps ? '; Secure' : ''}`;
}

function clientIp(req) {
  const ra = String(req.socket?.remoteAddress || '').replace(/^(?:::ffff:|0:0:0:0:0:ffff:)/i, '');
  if (ra === '127.0.0.1' || ra === '::1' || process.env.TRUST_PROXY === '1') {
    const cfIp = String(req.headers['cf-connecting-ip'] || '').trim().replace(/^(?:::ffff:|0:0:0:0:0:ffff:)/i, '');
    if (cfIp) return cfIp;
    const xffParts = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    const xff = xffParts.length ? xffParts[xffParts.length - 1].replace(/^(?:::ffff:|0:0:0:0:0:ffff:)/i, '') : '';
    if (xff) return xff;
  }
  return ra;
}

const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'tempmail.com', 'temp-mail.org', 'guerrillamail.com', 'guerrillamail.net', 'guerrillamail.org',
  '10minutemail.com', '10minutemail.net', 'mailinator.com', 'yopmail.com', 'yopmail.fr', 'yopmail.net',
  'throwawaymail.com', 'trashmail.com', 'sharklasers.com', 'grr.la', 'pokemail.net', 'spam4.me',
  'dispostable.com', 'maildrop.cc', 'getnada.com', 'mohmal.com', 'fakeinbox.com', 'mintemail.com',
  'emailondeck.com', 'tempail.com', 'burnermail.io', 'dropmail.me', 'mailnesia.com', 'inboxbear.com',
  'moakt.com', 'tmailor.com', 'cmail.club', '1secmail.com', '1secmail.org', '1secmail.net',
]);

function canonicalEmail(email) {
  const e = String(email || '').trim().toLowerCase();
  const at = e.lastIndexOf('@');
  if (at <= 0) return e;
  let local = e.slice(0, at);
  let domain = e.slice(at + 1).replace(/\.+$/, '');
  if (domain === 'googlemail.com') domain = 'gmail.com';
  const plus = local.indexOf('+');
  if (plus >= 0) local = local.slice(0, plus);
  if (domain === 'gmail.com') local = local.replace(/\./g, '');
  return `${local}@${domain}`;
}

function isDisposableEmail(email) {
  const e = String(email || '').trim().toLowerCase();
  const domain = e.slice(e.lastIndexOf('@') + 1).replace(/\.+$/, '');
  if (!domain || domain.includes('..') || domain.startsWith('.')) return true;
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain)) return true;
  const parts = domain.split('.');
  for (let i = 1; i < parts.length - 1; i++) {
    if (DISPOSABLE_EMAIL_DOMAINS.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

function expandIpv6(ip) {
  const s = String(ip || '').trim().toLowerCase();
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const full = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (full.length !== 8 || full.some((h) => !/^[0-9a-f]{1,4}$/.test(h))) return null;
  return full.map((h) => h.padStart(4, '0'));
}

function ipSubnetKey(ip) {
  const s = String(ip || '').trim().replace(/^(?:::ffff:|0:0:0:0:0:ffff:)/i, '');
  if (!s || s === '127.0.0.1' || s === '::1') return 'local';
  const v4 = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (s.includes(':')) {
    const full = expandIpv6(s);
    if (full) return `${full.slice(0, 3).join(':')}::/48`;
    return s.toLowerCase();
  }
  return s;
}

function vnDayKey() {
  // Resets daily at 00:00 UTC+7 (Vietnam time)
  const vn = new Date(Date.now() + 7 * 3600 * 1000);
  return vn.toISOString().slice(0, 10);
}

const DAILY_FREE_TOKENS = Number(process.env.DAILY_FREE_TOKENS || 100_000_000); // 100M tokens/day per IP subnet

function getDailyFreeUsage(db, userId, ip, telegramId = null) {
  const day = vnDayKey();
  const bucket = (db?.dailyFreeUsage && db.dailyFreeUsage[day]) || {};
  const subnet = ipSubnetKey(ip);
  const userUsed = Number(bucket[`u:${userId}`] || 0);
  const tgUsed = telegramId ? Number(bucket[`tg:${telegramId}`] || 0) : 0;
  const ipUsed = subnet !== 'local' ? Number(bucket[`ip:${ip}`] || 0) : 0;
  const subnetUsed = subnet !== 'local' ? Number(bucket[`net:${subnet}`] || 0) : 0;
  const used = Math.max(userUsed, tgUsed, ipUsed, subnetUsed);
  const dbLim = Number(db?.freeTokenLimit);
  const limit = Number.isFinite(dbLim) && dbLim > 0 ? Math.floor(dbLim) : DAILY_FREE_TOKENS;
  return { day, ip, subnet, userUsed, tgUsed, ipUsed, subnetUsed, used, limit };
}

function addDailyFreeUsage(db, userId, ip, tokens, telegramId = null) {
  const t = Math.max(0, Math.round(Number(tokens || 0)));
  if (!db || t <= 0) return;
  const day = vnDayKey();
  db.dailyFreeUsage = (db.dailyFreeUsage && typeof db.dailyFreeUsage === 'object') ? db.dailyFreeUsage : {};
  // Prune buckets older than 3 days to keep portal.json small
  const keepDays = new Set([0, 1, 2].map((d) => new Date(Date.now() + 7 * 3600 * 1000 - d * 86400_000).toISOString().slice(0, 10)));
  for (const k of Object.keys(db.dailyFreeUsage)) {
    if (!keepDays.has(k)) delete db.dailyFreeUsage[k];
  }
  const b = (db.dailyFreeUsage[day] ||= {});
  const subnet = ipSubnetKey(ip);
  const prevUsed = Math.max(
    Number(b[`u:${userId}`] || 0),
    telegramId ? Number(b[`tg:${telegramId}`] || 0) : 0,
    subnet !== 'local' ? Number(b[`ip:${ip}`] || 0) : 0,
    subnet !== 'local' ? Number(b[`net:${subnet}`] || 0) : 0,
  );
  const dbLim = Number(db?.freeTokenLimit);
  const dailyLim = Number.isFinite(dbLim) && dbLim > 0 ? Math.floor(dbLim) : DAILY_FREE_TOKENS;
  let bonusUsed = 0;
  if (prevUsed + t > dailyLim && Array.isArray(db.users)) {
    const u = db.users.find((x) => x.id === userId);
    if (u && Number(u.bonusFreeTokens || 0) > 0) {
      const overflow = (prevUsed + t) - Math.max(prevUsed, dailyLim);
      bonusUsed = Math.min(Number(u.bonusFreeTokens), overflow);
      u.bonusFreeTokens = Math.max(0, Number(u.bonusFreeTokens) - bonusUsed);
    }
  }
  const bucketAdd = Math.max(0, t - bonusUsed);
  if (bucketAdd > 0) {
    b[`u:${userId}`] = Number(b[`u:${userId}`] || 0) + bucketAdd;
    if (telegramId) {
      b[`tg:${telegramId}`] = Number(b[`tg:${telegramId}`] || 0) + bucketAdd;
    }
    if (subnet !== 'local') {
      b[`ip:${ip}`] = Number(b[`ip:${ip}`] || 0) + bucketAdd;
      b[`net:${subnet}`] = Number(b[`net:${subnet}`] || 0) + bucketAdd;
    }
  }
}

function checkFreeTierAccess(db, user, ip) {
  if (!user) return { ok: false, status: 401, message: 'Invalid user' };
  if (!user.telegramVerified) {
    return {
      ok: false,
      status: 403,
      code: 'permission_error',
      message: 'Tài khoản Free cần xác thực Telegram để kích hoạt 100M token/ngày. Vào crai.dpdns.org/dashboard để xác thực miễn phí trong 5 giây, hoặc nạp ví để dùng ngay!',
    };
  }
  const freeStat = getDailyFreeUsage(db, user.id, ip, user.telegramId);
  const bonusTokens = Math.max(0, Number(user.bonusFreeTokens || 0));
  if (freeStat.used >= freeStat.limit + bonusTokens) {
    return {
      ok: false,
      status: 429,
      code: 'insufficient_quota',
      message: `Đã dùng hết hạn mức miễn phí ${(freeStat.limit / 1_000_000).toFixed(0)}M token hôm nay trên tài khoản/dải IP này (${freeStat.subnet}). Reset lúc 00:00 (GMT+7) hoặc nạp ví tại crai.dpdns.org/dashboard/billing.`,
    };
  }
  return { ok: true };
}

function ipAllowed(keyObj, req) {
  const list = Array.isArray(keyObj.allowedIps) ? keyObj.allowedIps.map((s) => String(s).trim().replace(/^::ffff:/i, '').toLowerCase()).filter(Boolean) : [];
  if (!list.length) return true;
  return list.includes(clientIp(req).toLowerCase());
}

// One IP per entry. CIDR / hostname / wildcard are rejected: ipAllowed compares a
// single address, so a range would compile fine and then silently 403 every call.
function normalizeIpLiteral(raw) {
  let s = String(raw ?? '').trim();
  if (!s) return '';
  s = s.replace(/^::ffff:/i, '');
  const v4 = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const ok = v4.slice(1).every((oct) => {
      if (oct.length > 3 || (oct.length > 1 && oct[0] === '0')) return false;
      const n = Number(oct);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
    return ok ? s : null;
  }
  if (s.includes(':')) {
    if (s.includes('/')) return null;
    return expandIpv6(s) ? s.toLowerCase() : null;
  }
  return null;
}

function normalizeAllowedIps(value) {
  if (value == null) return { ok: true, list: [] };
  if (!Array.isArray(value)) return { ok: false, error: 'allowedIps phải là mảng địa chỉ IP' };
  if (value.length > 20) return { ok: false, error: 'allowedIps tối đa 20 địa chỉ IP' };
  const list = [];
  for (const item of value) {
    if (typeof item !== 'string') return { ok: false, error: 'allowedIps chỉ nhận chuỗi địa chỉ IP' };
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (trimmed.length > 64) return { ok: false, error: `Địa chỉ IP quá dài: "${trimmed.slice(0, 24)}…"` };
    const norm = normalizeIpLiteral(trimmed);
    if (!norm) {
      return {
        ok: false,
        error: `IP không hợp lệ: "${trimmed}". Chỉ nhận một địa chỉ IPv4 hoặc IPv6 (không nhận CIDR, hostname hay wildcard), ví dụ 203.0.113.7`,
      };
    }
    const canonical = norm.toLowerCase();
    if (!list.includes(canonical)) list.push(canonical);
  }
  return { ok: true, list };
}

const rateBuckets = new Map(); // key -> { hits: number[], windowMs: number }
let lastRateSweep = 0;
function sweepRateBuckets(now) {
  if (now - lastRateSweep > 10_000 || rateBuckets.size > 10_000) {
    lastRateSweep = now;
    for (const [k, entry] of rateBuckets) {
      const w = entry?.windowMs || 60_000;
      const live = (entry?.hits || []).filter((t) => now - t < w);
      if (live.length) rateBuckets.set(k, { hits: live, windowMs: w, lastHitAt: entry?.lastHitAt || live[live.length - 1] });
      else rateBuckets.delete(k);
    }
    if (rateBuckets.size > 10_000) {
      // Over the ceiling after expired entries are gone: evict least-recently-used
      // only. lastHitAt moves on every attempt (including blocked ones), so a key
      // that is actively hammering its limit is the last candidate, never the first.
      const byLastHit = [...rateBuckets.entries()]
        .map(([k, e]) => [k, Number(e?.lastHitAt || (e?.hits?.length ? e.hits[e.hits.length - 1] : 0)) || 0])
        .sort((a, b) => a[1] - b[1]);
      for (const [k] of byLastHit) {
        if (rateBuckets.size <= 10_000) break;
        rateBuckets.delete(k);
      }
    }
  }
}
function isRateLimited(key, limit, windowMs = 60_000) {
  const now = Date.now();
  sweepRateBuckets(now);
  const entry = rateBuckets.get(key);
  const live = (entry?.hits || []).filter((t) => now - t < windowMs);
  return live.length >= limit;
}
function hitRateLimit(key, limit, windowMs = 60_000) {
  const now = Date.now();
  sweepRateBuckets(now);
  const entry = rateBuckets.get(key);
  const arr = (entry?.hits || []).filter((t) => now - t < windowMs);
  if (arr.length >= limit) {
    // Still blocked: refresh lastHitAt so LRU eviction treats a hammering key as hot.
    rateBuckets.set(key, { hits: arr, windowMs, lastHitAt: now });
    return true;
  }
  arr.push(now);
  rateBuckets.set(key, { hits: arr, windowMs, lastHitAt: now });
  return false;
}

function extractApiKey(req, url) {
  const auth = req.headers.authorization || '';
  if (/^Bearer\s+/i.test(auth)) {
    const t = auth.replace(/^Bearer\s+/i, '').trim();
    if (t) return t;
  }
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  if (req.headers['x-goog-api-key']) return String(req.headers['x-goog-api-key']).trim();
  const q = url.searchParams.get('key');
  return q ? q.trim() : '';
}

// Query-string auth is accepted above, but the credential is read here and never
// forwarded: 9Router logs the request URL, so ?key= would land in its logs.
function stripKeyParam(search) {
  const raw = String(search || '');
  if (!raw || raw.length < 2) return '';
  const qs = new URLSearchParams(raw);
  if (!qs.has('key')) return raw;
  qs.delete('key');
  const out = qs.toString();
  return out ? `?${out}` : '';
}

const SPEND_WINDOW_MS = 30 * 86400 * 1000;

// spend_30d is a rolling 30-day window. Without a start stamp it grew forever and a
// key that hit its monthly limit once stayed 429 for life.
function rollKeySpendWindow(keyObj) {
  if (!keyObj) return false;
  const started = Date.parse(keyObj.spendWindowStartedAt || 0);
  if (!Number.isFinite(started) || started <= 0 || Date.now() - started >= SPEND_WINDOW_MS) {
    const hadSpend = Number(keyObj.spend_30d || 0) !== 0;
    keyObj.spend_30d = 0;
    keyObj.spendWindowStartedAt = new Date().toISOString();
    return hadSpend;
  }
  return false;
}

// Casso webhook signature: `t=<unix-seconds>,v1=<hex hmac-sha256>`, where the MAC is
// computed over `<t>.<rawBody>` (v2) or the raw body alone (v1). Accept either so a
// gateway that flips format never drops a real transfer.
function verifyCassoSignature(headerValue, rawBody, secret) {
  const raw = String(headerValue || '').trim();
  if (!raw || !secret || !rawBody || !rawBody.length) return false;
  const parts = {};
  for (const piece of raw.split(',')) {
    const i = piece.indexOf('=');
    if (i <= 0) continue;
    parts[piece.slice(0, i).trim().toLowerCase()] = piece.slice(i + 1).trim();
  }
  const stamp = String(parts.t || '');
  const given = String(parts.v1 || parts.v2 || '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(given)) return false;
  const expected = Buffer.from(given, 'hex');
  const candidates = [];
  if (stamp) candidates.push(createHmac('sha256', secret).update(`${stamp}.`).update(rawBody).digest());
  candidates.push(createHmac('sha256', secret).update(rawBody).digest());
  return candidates.some((mac) => mac.length === expected.length && timingSafeEqual(mac, expected));
}

function mapKeyToCrai(k) {
  const limitUsd = k.monthlySpendUsd;
  return {
    id: k.id,
    name: k.name || 'API Key',
    suffix: String(k.key || '').slice(-4),
    createdAt: k.createdAt,
    lastUsedAt: k.lastUsedAt || null,
    status: k.isActive ? 'active' : 'revoked',
    spendCents: Math.round(Number(k.spend_30d || 0) * 100),
    spendingLimitCents: limitUsd != null ? Math.round(Number(limitUsd) * 100) : null,
    expiresAt: k.expiresAt || null,
    allowedIps: Array.isArray(k.allowedIps) ? k.allowedIps : [],
    allowedModels: Array.isArray(k.allowedModels) ? k.allowedModels : [],
  };
}

// File-backed avatars: base64 lives in _state/avatars/, never inside portal.json.
// Cache keyed by the unique file name so a replaced avatar can never serve stale bytes.
const AVATAR_MAX_BYTES = 512 * 1024;
const avatarDataCache = new Map();

function sniffImageMime(buf) {
  if (!buf || buf.length < 4) return '';
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.subarray(0, 4).toString('ascii') === 'GIF8') return 'image/gif';
  if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
  return '';
}

function avatarExtForMime(mime) {
  return mime === 'image/png' ? 'png' : mime === 'image/jpeg' ? 'jpg' : mime === 'image/gif' ? 'gif' : 'webp';
}

function publicUser(u) {
  return {
    id: u.id,
    name: u.name,
    displayName: u.name,
    email: u.email,
    username: u.username || '',
    bio: u.bio || '',
    company: u.company || '',
    website: u.website || '',
    timezone: u.timezone || 'UTC',
    avatarUrl: u.avatarUrl || (u.avatarFile ? (avatarDataCache.get(u.avatarFile) || null) : null),
    plan: u.plan || 'free',
    walletBalance: Number(u.walletBalance || 0),
    telegramVerified: Boolean(u.telegramVerified),
  };
}

function getRedeemTable() {
  try {
    const parsed = JSON.parse(process.env.REDEEM_CODES || '{}');
    if (parsed && typeof parsed === 'object') return parsed;
  } catch {}
  return {};
}

export function createApiHandler({ root }) {
  const stateDir = join(root, '..', '_state');
  const avatarDir = join(stateDir, 'avatars');
  const avatarPathOf = (file) => join(avatarDir, String(file || '').replace(/[^a-zA-Z0-9._-]/g, ''));

  // Store the image on disk and keep only the file name on the user record, so
  // portal.json stays small and avatars survive restarts.
  async function writeAvatarFor(user, buf) {
    if (!buf || !buf.length) return { error: 'empty image' };
    if (buf.length > AVATAR_MAX_BYTES) return { error: 'too large' };
    const mime = sniffImageMime(buf);
    if (!mime) return { error: 'unsupported format' };
    await mkdir(avatarDir, { recursive: true });
    const file = `${user.id}-${randomBytes(4).toString('hex')}.${avatarExtForMime(mime)}`;
    await writeFile(join(avatarDir, file), buf);
    const prev = user.avatarFile;
    user.avatarFile = file;
    user.avatarUrl = null;
    avatarDataCache.set(file, `data:${mime};base64,${buf.toString('base64')}`);
    if (prev && prev !== file) {
      avatarDataCache.delete(prev);
      await unlink(avatarPathOf(prev)).catch(() => {});
    }
    return { ok: true };
  }

  async function clearAvatarFor(user) {
    const prev = user.avatarFile;
    user.avatarFile = null;
    user.avatarUrl = null;
    if (prev) {
      avatarDataCache.delete(prev);
      await unlink(avatarPathOf(prev)).catch(() => {});
    }
  }

  async function hydrateAvatar(user) {
    if (!user || !user.avatarFile) return;
    if (avatarDataCache.has(user.avatarFile)) return;
    try {
      const buf = await readFile(avatarPathOf(user.avatarFile));
      const mime = sniffImageMime(buf);
      if (mime) avatarDataCache.set(user.avatarFile, `data:${mime};base64,${buf.toString('base64')}`);
    } catch {}
  }
  const stubDir = join(root, '_api');
  const stubRootLex = resolve(stubDir);
  let realStubDir = null;
  const dbPath = join(stateDir, 'portal.json');

  let dbPromise = null;
  async function getDb() {
    if (!dbPromise) {
      dbPromise = (async () => {
        for (const candidate of [dbPath, dbPath + '.bak']) {
          try {
            const raw = await readFile(candidate, 'utf8');
            if (!raw.trim()) continue;
            const parsed = JSON.parse(raw);
            if (parsed && typeof parsed === 'object') {
              parsed.users ||= [];
              parsed.keys ||= [];
              parsed.sessions ||= [];
              parsed.alerts ||= [];
              parsed.alertHistory ||= [];
              parsed.notifications ||= [];
              parsed.transactions ||= [];
              parsed.logs ||= [];
              parsed.usedRedeemCodes ||= {};
              parsed.redeemCodes ||= [];
              parsed.adminPassHash ||= null;
              parsed.systemConfig ||= {};
              parsed.systemAlerts ||= [];
              parsed.secret ||= randomBytes(32).toString('hex');
              return parsed;
            }
          } catch {}
        }
        return {
          secret: randomBytes(32).toString('hex'),
          users: [],
          keys: [],
          sessions: [],
          alerts: [],
          alertHistory: [],
          notifications: [],
          transactions: [],
          logs: [],
          usedRedeemCodes: {},
          redeemCodes: [],
          adminPassHash: null,
          systemConfig: {},
          systemAlerts: [],
        };
      })();
    }
    return dbPromise;
  }

  let writeQueue = Promise.resolve();
  function saveDb(db) {
    const run = writeQueue.then(async () => {
      await mkdir(stateDir, { recursive: true });
      const data = JSON.stringify(db, null, 2);
      const tmp = `${dbPath}.${process.pid}.tmp`;
      await writeFile(tmp, data);
      await copyFile(dbPath, dbPath + '.bak').catch(() => {});
      await rename(tmp, dbPath);
    });
    writeQueue = run.catch(() => {});
    return run;
  }

  const DEFAULT_PLAN_LIMITS = {
    free: { rpm: 20, concurrency: 2 },
    starter: { rpm: 60, concurrency: 5 },
    pro: { rpm: 120, concurrency: 10 },
    ultra: { rpm: 240, concurrency: 15 },
    enterprise: { rpm: 600, concurrency: 25 },
    weekly_unlimited: { rpm: 30, concurrency: 3 },
  };

  function getSystemConfig(db) {
    const sc = (db && db.systemConfig && typeof db.systemConfig === 'object') ? db.systemConfig : {};
    const pl = (sc.planLimits && typeof sc.planLimits === 'object') ? sc.planLimits : {};
    const planLimits = {};
    for (const [k, def] of Object.entries(DEFAULT_PLAN_LIMITS)) {
      const cur = pl[k] || {};
      const r = Number(cur.rpm);
      const c = Number(cur.concurrency);
      planLimits[k] = {
        rpm: Number.isFinite(r) && r >= 0 ? Math.floor(r) : def.rpm,
        concurrency: Number.isFinite(c) && c >= 0 ? Math.floor(c) : def.concurrency,
      };
    }
    return {
      planLimits,
      telegramBotToken: String(sc.telegramBotToken || ''),
      telegramChatId: String(sc.telegramChatId || ''),
      alertsEnabled: sc.alertsEnabled !== false,
      webhookSecret: String(sc.webhookSecret || process.env.CRAI_WEBHOOK_SECRET || ''),
      vndPerUsd: Math.max(1000, Number(sc.vndPerUsd || 25000) || 25000),
      paidMode: sc.paidMode !== false,
      defaultInputPer1M: Math.max(0.001, Number(sc.defaultInputPer1M ?? 0.01) || 0.01),
      defaultOutputPer1M: Math.max(0.001, Number(sc.defaultOutputPer1M ?? 0.03) || 0.03),
      bankId: String(sc.bankId || process.env.CRAI_BANK_ID || ''),
      bankAccount: String(sc.bankAccount || process.env.CRAI_BANK_ACCOUNT || ''),
      bankOwner: String(sc.bankOwner || process.env.CRAI_BANK_NAME || ''),
      backupIntervalMin: Math.max(5, Number(sc.backupIntervalMin || 60) || 60),
      lastBackupAt: sc.lastBackupAt || null,
      lastBackupSizeKb: Number(sc.lastBackupSizeKb || 0),
    };
  }

  const activeUserStreams = new Map();
  const activeKeyStreams = new Map();
  const alertCooldowns = new Map();
  let lastHealthState = { routerOnline: true, warpLow: false, spike429: false };

  async function sendTelegram(cfg, text, docBuf = null, docName = null) {
    if (!cfg?.telegramBotToken || !cfg?.telegramChatId) return { ok: false, error: 'Telegram not configured' };
    try {
      const base = `https://api.telegram.org/bot${cfg.telegramBotToken}`;
      if (docBuf && docName) {
        const fd = new FormData();
        fd.append('chat_id', cfg.telegramChatId);
        if (text) fd.append('caption', text.slice(0, 1000));
        fd.append('document', new Blob([docBuf], { type: 'application/gzip' }), docName);
        const r = await fetch(`${base}/sendDocument`, { method: 'POST', body: fd, signal: AbortSignal.timeout(15000) });
        const j = await r.json().catch(() => ({}));
        return { ok: Boolean(r.ok && j.ok), error: j.description || (r.ok ? null : `HTTP ${r.status}`) };
      }
      const r = await fetch(`${base}/sendMessage`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ chat_id: cfg.telegramChatId, text: String(text).slice(0, 4000) }),
        signal: AbortSignal.timeout(10000),
      });
      const j = await r.json().catch(() => ({}));
      return { ok: Boolean(r.ok && j.ok), error: j.description || (r.ok ? null : `HTTP ${r.status}`) };
    } catch (e) {
      return { ok: false, error: e?.message || 'Telegram request failed' };
    }
  }

  async function sendTelegramToChat(chatId, text, token) {
    if (!token || !chatId) return { ok: false, error: 'missing token or chatId' };
    try {
      const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ chat_id: String(chatId), text: String(text).slice(0, 4000) }),
        signal: AbortSignal.timeout(8000),
      });
      const j = await r.json().catch(() => ({}));
      return { ok: Boolean(r.ok && j.ok), error: j.description || (r.ok ? null : `HTTP ${r.status}`) };
    } catch (e) {
      return { ok: false, error: e?.message || 'telegram request failed' };
    }
  }

  // Bot token for user-facing DMs: env -> /opt/crai/.tg.env -> systemConfig.
  async function resolveTelegramBotToken(db) {
    if (process.env.TG_BOT_TOKEN) return process.env.TG_BOT_TOKEN;
    try {
      const raw = await readFile('/opt/crai/.tg.env', 'utf8');
      const m = raw.match(/^\s*TG_BOT_TOKEN\s*=\s*['"]?([^'"\r\n]+)/m);
      if (m && m[1].trim()) return m[1].trim();
    } catch {}
    try {
      const cfg = getSystemConfig(db);
      if (cfg.telegramBotToken) return cfg.telegramBotToken;
    } catch {}
    return '';
  }

  async function pushSystemAlert(db, type, message, cfg = null) {
    const now = Date.now();
    const lastAt = alertCooldowns.get(type) || 0;
    if (now - lastAt < 600_000) return false;
    alertCooldowns.set(type, now);
    db.systemAlerts ||= [];
    db.systemAlerts.unshift({ id: 'alt_' + randomBytes(5).toString('hex'), type, message, createdAt: new Date(now).toISOString() });
    if (db.systemAlerts.length > 100) db.systemAlerts.length = 100;
    await saveDb(db);
    const c = cfg || getSystemConfig(db);
    if (c.alertsEnabled && c.telegramBotToken && c.telegramChatId) {
      sendTelegram(c, `[CRAI Alert · ${type}]\n${message}`).catch(() => {});
    }
    return true;
  }

  async function archiveOverflowLogs(overflow) {
    if (!overflow || !overflow.length) return;
    try {
      const archDir = join(stateDir, 'archives');
      await mkdir(archDir, { recursive: true });
      const day = new Date().toISOString().slice(0, 10);
      const lines = overflow.map((l) => JSON.stringify(l)).join('\n') + '\n';
      await appendFile(join(archDir, `logs-${day}.ndjson`), lines);
    } catch {}
  }

  async function runBackupSnapshot(reason = 'auto', sendTg = false) {
    const db = await getDb();
    const cfg = getSystemConfig(db);
    const bDir = join(stateDir, 'backups');
    await mkdir(bDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const portalRaw = await readFile(dbPath).catch(() => Buffer.from(JSON.stringify(db, null, 2)));
    const portalGz = gzipSync(portalRaw);
    const portalName = `portal-${stamp}.json.gz`;
    await writeFile(join(bDir, portalName), portalGz);

    let totalBytes = portalGz.length;
    const sqlitePath = join(process.env.NINEROUTER_DATA_DIR || join(homedir(), '.9router'), 'db', 'data.sqlite');
    let sqliteName = null;
    try {
      if (await exists(sqlitePath)) {
        const sqRaw = await readFile(sqlitePath);
        const sqGz = gzipSync(sqRaw);
        sqliteName = `9router-${stamp}.sqlite.gz`;
        await writeFile(join(bDir, sqliteName), sqGz);
        totalBytes += sqGz.length;
      }
    } catch {}

    try {
      const files = (await readdir(bDir)).sort();
      const portals = files.filter((f) => f.startsWith('portal-') && f.endsWith('.json.gz'));
      const sqlites = files.filter((f) => f.startsWith('9router-') && f.endsWith('.sqlite.gz'));
      for (const old of portals.slice(0, Math.max(0, portals.length - 12))) await unlink(join(bDir, old)).catch(() => {});
      for (const old of sqlites.slice(0, Math.max(0, sqlites.length - 5))) await unlink(join(bDir, old)).catch(() => {});
    } catch {}

    db.systemConfig ||= {};
    db.systemConfig.lastBackupAt = new Date().toISOString();
    db.systemConfig.lastBackupSizeKb = Math.round(totalBytes / 1024);
    await saveDb(db);

    let tgResult = null;
    if (sendTg && cfg.telegramBotToken && cfg.telegramChatId) {
      tgResult = await sendTelegram(cfg, `[CRAI Backup · ${reason}] ${portalName} (${Math.round(portalGz.length / 1024)} KB)`, portalGz, portalName);
    }
    return { portalName, sqliteName, totalKb: db.systemConfig.lastBackupSizeKb, at: db.systemConfig.lastBackupAt, tgResult };
  }

  async function listBackups() {
    try {
      const bDir = join(stateDir, 'backups');
      const files = (await readdir(bDir)).filter((f) => f.endsWith('.gz')).sort().reverse().slice(0, 20);
      const out = [];
      for (const f of files) {
        const st = await stat(join(bDir, f)).catch(() => null);
        if (st) out.push({ name: f, sizeKb: Math.round(st.size / 1024), mtime: st.mtime.toISOString() });
      }
      return out;
    } catch { return []; }
  }

  let lastAutoBackupAt = 0;
  setInterval(async () => {
    try {
      const db = await getDb();
      const cfg = getSystemConfig(db);
      if (Date.now() - lastAutoBackupAt >= cfg.backupIntervalMin * 60_000) {
        lastAutoBackupAt = Date.now();
        await runBackupSnapshot('auto', false).catch(() => {});
      }
      const [hRes, wRes] = await Promise.all([
        fetch(`${ROUTER_URL}/api/health`, { signal: AbortSignal.timeout(4000) }).then((r) => r.ok).catch(() => false),
        fetch(`${ROUTER_URL}/api/warp-pool`, { signal: AbortSignal.timeout(4000) }).then((r) => r.ok ? r.json() : null).catch(() => null),
      ]);
      if (!hRes && lastHealthState.routerOnline) {
        await pushSystemAlert(db, 'ROUTER_DOWN', '9Router (:20128) không phản hồi /api/health', cfg);
      }
      lastHealthState.routerOnline = hRes;

      if (wRes && wRes.initialized) {
        const healthySlots = (wRes.slots || []).filter((s) => s.healthy).length;
        const low = healthySlots < Math.min(4, Number(wRes.poolSize || 4));
        if (low && !lastHealthState.warpLow) {
          await pushSystemAlert(db, 'WARP_LOW', `WARP Pool chỉ còn ${healthySlots}/${wRes.poolSize} slot healthy`, cfg);
        }
        lastHealthState.warpLow = low;
      }

      const cut5m = Date.now() - 300_000;
      const recent = db.logs.filter((l) => Date.parse(l.createdAt) >= cut5m);
      const errs429 = recent.filter((l) => Number(l.status) === 429 || Number(l.status) >= 500).length;
      const spike = recent.length >= 10 && errs429 / recent.length >= 0.5;
      if (spike && !lastHealthState.spike429) {
        await pushSystemAlert(db, 'ERROR_SPIKE', `Tỷ lệ lỗi 429/5xx tăng cao: ${errs429}/${recent.length} request trong 5 phút`, cfg);
      }
      lastHealthState.spike429 = spike;
    } catch {}
  }, 60_000).unref();

  function signToken(secret, user, sessionId) {
    const now = Date.now();
    const payload = Buffer.from(JSON.stringify({
      uid: user.id,
      sid: sessionId || null,
      tv: user.tokenVersion || 1,
      iat: now,
      exp: now + TOKEN_TTL_MS,
    })).toString('base64url');
    const sig = createHmac('sha256', secret).update(payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  function verifyToken(secret, token) {
    if (!token) return null;
    const parts = String(token).split('.');
    if (parts.length !== 2) return null;
    const [payload, sig] = parts;
    const expected = createHmac('sha256', secret).update(payload).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    try {
      const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (
        typeof data?.uid !== 'string' || !data.uid ||
        typeof data.iat !== 'number' || typeof data.exp !== 'number' ||
        data.exp <= data.iat || data.exp > data.iat + TOKEN_TTL_MS ||
        Date.now() > data.exp
      ) return null;
      return data;
    } catch { return null; }
  }

  async function authUser(req) {
    const db = await getDb();
    const cookies = parseCookies(req.headers.cookie || '');
    const tok = verifyToken(db.secret, cookies.portal_token);
    if (!tok || !tok.sid) return { db, user: null, session: null };
    const user = db.users.find((u) => u.id === tok.uid) || null;
    if (!user || user.disabled || (tok.tv || 1) !== (user.tokenVersion || 1)) return { db, user: null, session: null };
    const session = db.sessions.find((s) => s.id === tok.sid && s.userId === user.id) || null;
    if (!session || session.revoked) return { db, user: null, session: null };
    // Heartbeat at most once a minute per session; every request would rewrite
    // portal.json for nothing.
    const lastSeenMs = Date.parse(session.lastSeenAt || session.createdAt || 0);
    if (!Number.isFinite(lastSeenMs) || Date.now() - lastSeenMs >= 60_000) {
      session.lastSeenAt = new Date().toISOString();
      saveDb(db).catch(() => {});
    }
    await hydrateAvatar(user);
    return { db, user, session };
  }

  const FALLBACK_MODELS = [
    { id: '1', owned_by: 'combo', context_length: 1000000, max_completion_tokens: 128000, capabilities: { vision: true, tools: true, reasoning: true } },
    { id: 'oc/big-pickle', owned_by: 'oc', context_length: 200000, max_completion_tokens: 32000, capabilities: { tools: true, reasoning: true } },
    { id: 'oc/deepseek-v4.1-flash-free', owned_by: 'oc', context_length: 200000, max_completion_tokens: 32000, capabilities: { tools: true, reasoning: true } },
    { id: 'oc/mimo-v2.6-flash-free', owned_by: 'oc', context_length: 200000, max_completion_tokens: 32000, capabilities: { tools: true, reasoning: true } },
  ];

  // Payload of site/_api/api/v1/billing/topup-config.json. The route serves the stub
  // file when the site tree carries it, and falls back to this copy when the deploy
  // ships without `_api/` — the billing page queries it on every load, a 404 there
  // leaves the top-up form with no presets and no gateway list.
  const TOPUP_CONFIG_FALLBACK = {
    minUsd: 10,
    maxUsd: 10000,
    presets: [10, 20, 50, 100, 200, 500],
    gateways: [
      { id: 'payos', label: 'PayOS · Vietnam bank QR', disabled: true, charge: { currency: 'VND', perUsd: 26280 } },
      { id: 'oxapay', label: 'Cryptocurrency · OxaPay', disabled: true },
      { id: 'whop', label: 'Card · Visa/Mastercard/Amex (Whop)', disabled: true, limits: { maxUsdPerDay: 2000 } },
    ],
    planOnlyGateways: [],
    requiresWithdrawalConsent: false,
    checkoutTermsVersion: '2026-11-26.standard',
    whopWechatPay: false,
    whopWechatPayPlans: false,
    whopApplePay: false,
    whopApplePayPlans: false,
    whopGooglePay: false,
    whopGooglePayPlans: false,
  };

  function formatModelName(id, owned = '') {
    if (owned === 'combo') {
      if (/^\d+$/.test(id)) return `Combo #${id} (Bypass)`;
      const pretty = id.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
      return pretty.includes('(Bypass)') ? pretty : `${pretty} (Bypass)`;
    }
    const raw = id.includes('/') ? id.split('/').slice(1).join('/') : id;
    return raw.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  }

  const THINK_RANK = { max: 7, ultra: 6, xhigh: 5, high: 4, medium: 3, low: 2, minimal: 1, none: 0, off: 0 };
  function sortThinkingHighestFirst(levels) {
    if (!Array.isArray(levels) || levels.length === 0) return null;
    const sorted = [...levels].sort((a, b) => (THINK_RANK[String(b).toLowerCase()] ?? -1) - (THINK_RANK[String(a).toLowerCase()] ?? -1));
    return { levels: sorted, default: sorted[0] };
  }

  function resolveModelPricing(id, owned) {
    const s = String(id || '').toLowerCase();
    const isLight = s !== '1' && s !== '2'
      && /(?:mini|flash|lite|nano|small|4b|7b|8b|9b|12b|15b|gemma-3|starcoder2|cosmos|embed|rerank|whisper|tts)/i.test(s);
    if (s === '1' || (owned === 'oc' && !isLight)) {
      // Tier 1 (Flagship / 1M Context): 1.000đ in / 3.000đ out per 1M tokens
      return { inputPer1M: 0.04, outputPer1M: 0.12, cacheReadPer1M: 0.01, tier: 'flagship' };
    }
    if (isLight) {
      // Tier 3 (Fast / Light): 150đ in / 450đ out per 1M tokens
      return { inputPer1M: 0.006, outputPer1M: 0.018, cacheReadPer1M: 0.0015, tier: 'fast' };
    }
    // Tier 2 (Combo #2 Bypass / Balanced): 250đ in / 750đ out per 1M tokens
    return { inputPer1M: 0.01, outputPer1M: 0.03, cacheReadPer1M: 0.0025, tier: 'balanced' };
  }

  function mapRouterModelToCatalog(m) {
    const owned = m.owned_by || (m.id.includes('/') ? m.id.split('/')[0] : 'oc');
    const pr = resolveModelPricing(m.id, owned);
    return {
      id: m.id,
      name: formatModelName(m.id, owned),
      brand: owned === 'combo' ? 'Combo' : owned === 'oc' ? 'OpenCode' : owned.toUpperCase(),
      provider: owned,
      modality: 'chat',
      description: owned === 'combo' ? 'CRAI smart combo route' : `CRAI live model (${owned})`,
      contextLength: m.context_length || m.capabilities?.contextWindow || 128000,
      maxOutputTokens: m.max_completion_tokens || m.capabilities?.maxOutput || 32000,
      pricing: {
        input: String(pr.inputPer1M),
        output: String(pr.outputPer1M),
        cacheRead: String(pr.cacheReadPer1M),
        cacheWrite: String(pr.inputPer1M),
        inputPer1M: pr.inputPer1M,
        outputPer1M: pr.outputPer1M,
        currency: 'USD',
        unit: 'per_1m_tokens',
      },
      isFree: false,
      requiresPaidAccount: true,
      capabilities: {
        vision: Boolean(m.capabilities?.vision),
        tools: Boolean(m.capabilities?.tools),
        functionCalling: Boolean(m.capabilities?.tools),
        reasoning: Boolean(m.capabilities?.reasoning),
      },
      imageEdit: null,
      reasoningControl: sortThinkingHighestFirst(m.thinking_levels),
      modalities: { input: m.capabilities?.vision ? ['text', 'image'] : ['text'], output: ['text'] },
      supportedParameters: ['temperature', 'max_tokens', 'stream'],
      isModerated: false,
      tags: [pr.tier],
      logo: null,
    };
  }

  let catalogCache = { items: null, lastGood: null, at: 0, inflight: null };
  async function refreshCatalogNow() {
    try {
      const [mRes, pRes, cRes] = await Promise.all([
        fetch(`${ROUTER_URL}/v1/models`, { signal: AbortSignal.timeout(20000) }).catch(() => null),
        fetch(`${ROUTER_URL}/api/providers`, { signal: AbortSignal.timeout(8000) }).catch(() => null),
        fetch(`${ROUTER_URL}/api/combos`, { signal: AbortSignal.timeout(8000) }).catch(() => null),
      ]);
      const modelsJson = mRes && mRes.ok ? await mRes.json().catch(() => null) : null;
      const provJson = pRes && pRes.ok ? await pRes.json().catch(() => null) : null;
      const comboJson = cRes && cRes.ok ? await cRes.json().catch(() => null) : null;

      const availablePrefixes = new Set();
      const unavailablePrefixes = new Set();
      for (const c of (provJson?.connections || [])) {
        const pref = c.provider === 'nvidia' ? 'nvidia' : (c.providerSpecificData?.prefix || c.provider);
        if (!pref) continue;
        if (c.isActive !== false && c.testStatus !== 'unavailable') {
          availablePrefixes.add(pref);
        } else if (c.testStatus === 'unavailable') {
          unavailablePrefixes.add(pref);
        }
      }
      for (const pref of availablePrefixes) unavailablePrefixes.delete(pref);
      const unavailableCombos = new Set();
      for (const cb of (comboJson?.combos || [])) {
        const targets = Array.isArray(cb.models) ? cb.models : [];
        if (targets.length > 0 && targets.every((t) => unavailablePrefixes.has(String(t).split('/')[0]))) {
          unavailableCombos.add(cb.name);
        }
      }

      const hasLiveModels = Array.isArray(modelsJson?.data) && modelsJson.data.length > 0;
      if (!hasLiveModels && catalogCache.lastGood) {
        catalogCache.at = Date.now();
        return catalogCache.lastGood;
      }
      const ALLOWED_WEB_PREFIXES = new Set(['oc', 'nvidia']);
      const rawList = hasLiveModels ? modelsJson.data : FALLBACK_MODELS;
      const filtered = rawList.filter((m) => {
        if (!m?.id) return false;
        if (m.owned_by === 'combo') return !unavailableCombos.has(m.id);
        const pref = m.id.includes('/') ? m.id.split('/')[0] : '';
        if (!pref || !ALLOWED_WEB_PREFIXES.has(pref)) return false;
        if (unavailablePrefixes.has(pref)) return false;
        return true;
      });
      const items = (filtered.length > 0 ? filtered : FALLBACK_MODELS).map(mapRouterModelToCatalog);
      catalogCache.items = items;
      if (hasLiveModels && filtered.length > 0) catalogCache.lastGood = items;
      catalogCache.at = Date.now();
      return items;
    } catch {
      if (catalogCache.lastGood) {
        catalogCache.at = Date.now();
        return catalogCache.lastGood;
      }
      const items = FALLBACK_MODELS.map(mapRouterModelToCatalog);
      catalogCache.items = items;
      catalogCache.at = Date.now();
      return items;
    } finally {
      catalogCache.inflight = null;
    }
  }
  async function catalog() {
    const age = Date.now() - catalogCache.at;
    if (catalogCache.lastGood && age < 60_000) return catalogCache.lastGood;
    if (catalogCache.lastGood && !catalogCache.inflight) {
      catalogCache.inflight = refreshCatalogNow();
      return catalogCache.lastGood;
    }
    if (!catalogCache.inflight) catalogCache.inflight = refreshCatalogNow();
    return catalogCache.inflight;
  }

  let routerKeyCache = { key: process.env.NINEROUTER_API_KEY || '', at: 0 };
  function readRouterKeyFromDisk() {
    const candidates = [
      process.env.NINEROUTER_DATA_DIR ? join(process.env.NINEROUTER_DATA_DIR, 'db.json') : '',
      '/root/.9router/db.json',
      '/opt/crai/9router-data/db.json',
    ].filter(Boolean);
    for (const p of candidates) {
      try {
        const d = JSON.parse(readFileSync(p, 'utf8'));
        const list = Array.isArray(d?.apiKeys) ? d.apiKeys : (Array.isArray(d?.keys) ? d.keys : []);
        const k = list.find((x) => (x?.isActive !== false) && x?.key)?.key || '';
        if (k) return k;
      } catch {}
    }
    return '';
  }
  async function getRouterKey() {
    if (process.env.NINEROUTER_API_KEY) return process.env.NINEROUTER_API_KEY;
    if (routerKeyCache.key && Date.now() - routerKeyCache.at < 10 * 60_000) return routerKeyCache.key;
    try {
      const r = await fetch(`${ROUTER_URL}/api/keys`, { signal: AbortSignal.timeout(8000) });
      if (r.ok) {
        const j = await r.json();
        const k = (j.keys || []).find((x) => x.isActive && x.key)?.key || '';
        if (k) { routerKeyCache = { key: k, at: Date.now() }; return k; }
      }
    } catch {}
    if (!routerKeyCache.key) {
      const diskKey = readRouterKeyFromDisk();
      if (diskKey) { routerKeyCache = { key: diskKey, at: Date.now() }; return diskKey; }
    }
    return routerKeyCache.key;
  }

  async function liveRouterModels() {
    try {
      const r = await fetch(`${ROUTER_URL}/v1/models`, { signal: AbortSignal.timeout(15000) });
      if (r.ok) {
        const j = await r.json();
        return Array.isArray(j.data) ? j.data : [];
      }
    } catch {}
    return [];
  }

  const SEC_HEADERS = {
    'x-frame-options': 'DENY',
    'content-security-policy': "frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  };

  function ok(res, data, extraHeaders = {}) {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache', ...SEC_HEADERS, ...extraHeaders });
    res.end(JSON.stringify({ success: true, statusCode: 200, data }));
  }

  function fail(res, code, message, extraHeaders = {}) {
    res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', ...SEC_HEADERS, ...extraHeaders });
    res.end(JSON.stringify({ success: false, statusCode: code, message: message || 'error', data: null }));
  }

  // CSV download. Cell values are quoted and prefixed when they could be read as a formula.
  function csv(res, body, baseName) {
    const stamp = new Date().toISOString().slice(0, 10);
    res.writeHead(200, {
      'content-type': 'text/csv; charset=utf-8',
      'content-disposition': `attachment; filename="${baseName}-${stamp}.csv"`,
      'cache-control': 'no-cache',
      ...SEC_HEADERS,
    });
    res.end('\uFEFF' + body);
  }

  function csvCell(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  }

  function publicBaseUrl(req) {
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1:8081');
    const proto = String(req.headers['x-forwarded-proto'] || 'http');
    return `${proto}://${host}`;
  }

  // The client table (request-logs / dashboard) reads camelCase row objects:
  // modelId / modelName / brand / ts / statusCode / inputRejected / keyName.
  // The internal log record uses model / status / createdAt. Map once, here.
  async function logRow(db, l) {
    const cat = await catalog();
    const modelId = String(l.model || 'unknown');
    const m = cat.find((x) => x.id === modelId);
    const key = db.keys.find((k) => k.id === l.keyId);
    const brand = m?.brand || (modelId.includes('/') ? modelId.split('/')[0] : '');
    const statusCode = Number(l.status || 200);
    const costCents = Number(l.costCents || 0);
    return {
      id: l.id,
      ts: l.createdAt,
      createdAt: l.createdAt,
      model: modelId,
      modelId,
      modelName: m?.name || modelId,
      brand,
      provider: m?.provider || brand,
      keyId: l.keyId || null,
      keyName: key?.name || (l.keySuffix ? `${key?.name || 'API Key'}` : 'API Key'),
      keySuffix: String(l.keySuffix || ''),
      managed: false,
      status: String(statusCode),
      statusCode,
      inputRejected: false,
      promptTokens: Number(l.promptTokens || 0),
      completionTokens: Number(l.completionTokens || 0),
      cacheReadTokens: 0,
      cacheWriteTokens: 0,
      reasoningTokens: 0,
      totalTokens: Number(l.totalTokens || 0),
      costCents,
      planCostCents: 0,
      paygCostCents: costCents,
      discountPct: null,
      stream: false,
      finishReason: null,
      errorCode: null,
      errorType: null,
      errorMessage: null,
    };
  }

  function exportTransactionsCsv(res, url, user, db) {
    const typeFilter = String(url.searchParams.get('type') || 'all').toLowerCase();
    const q = capField(url.searchParams.get('q'), 200, true).toLowerCase();
    const fromMs = url.searchParams.get('from') ? Date.parse(url.searchParams.get('from')) : NaN;
    const toMs = url.searchParams.get('to') ? Date.parse(url.searchParams.get('to')) : NaN;
    const rows = db.transactions
      .filter((t) => t.userId === user.id)
      .map(txView)
      .filter((t) => {
        if (typeFilter === 'credits' && !(t.amountUsd > 0)) return false;
        if (typeFilter === 'debits' && !(t.amountUsd < 0)) return false;
        if (typeFilter !== 'all' && typeFilter !== 'credits' && typeFilter !== 'debits' && t.type !== typeFilter) return false;
        if (q && !`${t.id} ${t.description} ${t.referenceId} ${t.type}`.toLowerCase().includes(q)) return false;
        const ms = Date.parse(t.createdAt);
        if (Number.isFinite(fromMs) && ms < fromMs) return false;
        if (Number.isFinite(toMs) && ms > toMs + 86_399_999) return false;
        return true;
      })
      .slice(0, 10_000);
    const header = 'id,type,description,referenceId,amountUsd,balanceAfter,createdAt';
    const body = rows.map((t) => [t.id, t.type, t.description, t.referenceId, t.amountUsd, t.balanceAfter, t.createdAt].map(csvCell).join(','));
    return csv(res, [header, ...body].join('\r\n'), 'transactions');
  }

  function exportRequestLogsCsv(res, url, user, db) {
    const q = capField(url.searchParams.get('q'), 200, true).toLowerCase();
    const statusFilter = String(url.searchParams.get('status') || 'all').toLowerCase();
    const rows = db.logs
      .filter((l) => l.userId === user.id)
      .filter((e) => {
        const st = Number(e.status);
        if (statusFilter === 'error' && !(st >= 400)) return false;
        if (statusFilter === 'success' && st >= 400) return false;
        if (!q) return true;
        return `${e.id} ${e.model} ${e.keySuffix} ${e.status}`.toLowerCase().includes(q);
      })
      .slice(0, 10_000);
    const header = 'id,createdAt,model,keySuffix,promptTokens,completionTokens,totalTokens,costCents,status';
    const body = rows.map((e) => [e.id, e.createdAt, e.model, e.keySuffix, e.promptTokens, e.completionTokens, e.totalTokens, e.costCents, e.status].map(csvCell).join(','));
    return csv(res, [header, ...body].join('\r\n'), 'request-logs');
  }

  function openaiFail(res, code, message, type = 'invalid_request_error') {
    res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', ...SEC_HEADERS });
    res.end(JSON.stringify({ error: { message, type, code: String(code) } }));
  }

  async function serveStub(res, pathname) {
    const rel = String(pathname || '').replace(/^\/+/, '');
    if (!rel || rel.includes('\0') || rel.includes('\\')) return false;
    if (rel.split('/').some((s) => !s || s === '.' || s === '..')) return false;
    const lexical = resolve(stubRootLex, rel + '.json');
    if (!lexical.toLowerCase().startsWith(stubRootLex.toLowerCase() + sep)) return false;
    try {
      if (!realStubDir) realStubDir = await realpath(stubRootLex);
      const real = await realpath(lexical);
      if (!real.toLowerCase().startsWith(realStubDir.toLowerCase() + sep)) return false;
      const info = await stat(real);
      if (!info.isFile()) return false;
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache', ...SEC_HEADERS });
      res.end(await readFile(real));
      return true;
    } catch { return false; }
  }

  async function recordLog(db, keyObj, model, promptTokens, completionTokens, status, latencyMs = null, reqIp = '', billedToWallet = false) {
    const pt = Number(promptTokens || 0);
    const ct = Number(completionTokens || 0);
    const total = pt + ct;
    // Compute PAYG cost using catalog pricing (paid users deduct wallet; free users consume 100M/day IP-subnet pool)
    const sysCfg = getSystemConfig(db);
    const cat = await catalog();
    const m = cat.find((x) => x.id === model);
    const inRate = Number(m?.pricing?.inputPer1M || 0) > 0 ? Number(m.pricing.inputPer1M) : sysCfg.defaultInputPer1M;
    const outRate = Number(m?.pricing?.outputPer1M || 0) > 0 ? Number(m.pricing.outputPer1M) : sysCfg.defaultOutputPer1M;
    const inUsd = (pt / 1_000_000) * inRate;
    const outUsd = (ct / 1_000_000) * outRate;
    const owner = db.users.find((u) => u.id === keyObj.userId);
    const isAdminOwner = owner?.role === 'admin';
    const hasActiveUnlimited = owner?.plan === 'weekly_unlimited' && owner?.planExpiresAt && Date.now() < Date.parse(owner.planExpiresAt);
    const isPaidWallet = Boolean(billedToWallet) || Number(owner?.walletBalance || 0) !== 0;
    const costUsd = (isAdminOwner || hasActiveUnlimited || !isPaidWallet) ? 0 : (inUsd + outUsd);
    const costCents = Math.round(costUsd * 10000) / 100;

    const rec = {
      id: 'req_' + randomBytes(6).toString('hex'),
      userId: keyObj.userId,
      keyId: keyObj.id,
      createdAt: new Date().toISOString(),
      model: model || 'unknown',
      keySuffix: String(keyObj.key || '').slice(-4),
      promptTokens: pt,
      completionTokens: ct,
      totalTokens: total,
      costCents,
      status: String(status || 200),
      latencyMs,
    };
    keyObj.lastUsedAt = rec.createdAt;
    rollKeySpendWindow(keyObj);
    keyObj.spend_30d = Number(keyObj.spend_30d || 0) + costUsd;
    if (owner && !isAdminOwner && !hasActiveUnlimited) {
      if (isPaidWallet && costUsd > 0) {
        const nextBal = Number(owner.walletBalance || 0) - costUsd;
        // paygOverflow off = no debt. Clamp at 0 so a burst of concurrent requests
        // cannot drive the wallet arbitrarily negative; paygOverflow on keeps the
        // existing debt behaviour.
        const debitAllowed = owner.paygOverflow === true;
        owner.walletBalance = Number((debitAllowed ? nextBal : Math.max(0, nextBal)).toFixed(6));
      } else if (total > 0) {
        addDailyFreeUsage(db, owner.id, reqIp, total, owner.telegramId);
      }
    }
    if (owner && (owner.plan || 'free') === 'free') {
      owner.freeTokensUsed = Number(owner.freeTokensUsed || 0) + total;
    }
    bumpDailyTokenCounter(db, keyObj.userId, total);
    db.logs.unshift(rec);
    if (db.logs.length > 2000) {
      const overflow = db.logs.slice(2000);
      db.logs.length = 2000;
      archiveOverflowLogs(overflow).catch(() => {});
    }
    await saveDb(db);
  }

  // Durable per-day token counter, keyed by the GMT+7 quota day.
  // db.logs is trimmed to 2000 rows, so a log scan alone under-counts a heavy day;
  // the counter survives the trim. Reads take max(logScan, counter) so a deploy with
  // no counter yet self-heals from whatever logs are still on disk.
  function vnDayWindowMs(day) {
    const startMs = Date.parse(`${day}T00:00:00+07:00`);
    return Number.isFinite(startMs) ? { startMs, endMs: startMs + 86_400_000 } : null;
  }

  function bumpDailyTokenCounter(db, userId, tokens) {
    const t = Math.round(Number(tokens || 0));
    if (!db || !userId || t <= 0) return;
    const day = vnDayKey();
    const cur = (db.dailyTokens && typeof db.dailyTokens === 'object') ? db.dailyTokens : null;
    if (!cur || cur.day !== day || !cur.byUser || typeof cur.byUser !== 'object') {
      db.dailyTokens = { day, byUser: {} };
    }
    const b = db.dailyTokens.byUser;
    b[userId] = Number(b[userId] || 0) + t;
  }

  function getTokensUsedOnDay(db, day, userId = null) {
    const win = vnDayWindowMs(day);
    if (!win) return 0;
    let fromLogs = 0;
    for (const l of (db.logs || [])) {
      if (userId != null && l.userId !== userId) continue;
      const ms = Date.parse(l.createdAt);
      if (!Number.isFinite(ms) || ms < win.startMs || ms >= win.endMs) continue;
      fromLogs += Number(l.totalTokens || 0);
    }
    const bucket = (db.dailyTokens && db.dailyTokens.day === day && db.dailyTokens.byUser) ? db.dailyTokens.byUser : {};
    let fromCounter = 0;
    if (userId != null) fromCounter = Number(bucket[userId] || 0);
    else for (const v of Object.values(bucket)) fromCounter += Number(v || 0);
    return Math.max(fromLogs, fromCounter);
  }

  function getFreeTokensUsedToday(db, userId) {
    return getTokensUsedOnDay(db, vnDayKey(), userId);
  }

  function getFreeCap(db) {
    const v = Number(db?.freeTokenLimit);
    return Number.isFinite(v) && v > 0 ? Math.floor(v) : DAILY_FREE_TOKENS;
  }

  function isFreeQuotaExceeded(db, keyObj, user = null) {
    const owner = user || (keyObj && db.users.find((u) => u.id === keyObj.userId));
    if (!owner || (owner.plan || 'free') !== 'free') return false;
    return getFreeTokensUsedToday(db, owner.id) >= getFreeCap(db);
  }

  function extractUsageFromLine(s) {
    if (!s || s === '[DONE]') return null;
    try {
      const j = JSON.parse(s);
      const u = j.usage || j.message?.usage || j.response?.usage;
      const gm = j.usageMetadata;
      if (u && typeof u === 'object') {
        const basePt = Number(u.prompt_tokens ?? u.input_tokens ?? 0) || 0;
        const cacheCreate = Number(u.cache_creation_input_tokens ?? 0) || 0;
        const cacheRead = Number(u.cache_read_input_tokens ?? 0) || 0;
        const pt = basePt + cacheCreate + Math.round(cacheRead * 0.25);
        const ct = Number(u.completion_tokens ?? u.output_tokens ?? 0) || 0;
        const tt = Number(u.total_tokens ?? 0) || 0;
        return { pt: pt || (tt > ct ? tt - ct : 0), ct };
      }
      if (gm && typeof gm === 'object') {
        const pt = Number(gm.promptTokenCount ?? 0) || 0;
        const ct = (Number(gm.candidatesTokenCount ?? 0) || 0) + (Number(gm.thoughtsTokenCount ?? 0) || 0);
        return { pt, ct };
      }
    } catch {}
    return null;
  }

  function extractTextCharsFromLine(s) {
    if (!s || s === '[DONE]') return 0;
    try {
      const j = JSON.parse(s);
      let n = 0;
      const c0 = j.choices?.[0];
      if (c0) {
        if (typeof c0.delta?.content === 'string') n += c0.delta.content.length;
        if (typeof c0.delta?.reasoning_content === 'string') n += c0.delta.reasoning_content.length;
        if (typeof c0.delta?.reasoning === 'string') n += c0.delta.reasoning.length;
        if (Array.isArray(c0.delta?.tool_calls)) {
          for (const tc of c0.delta.tool_calls) {
            if (typeof tc?.function?.name === 'string') n += tc.function.name.length;
            if (typeof tc?.function?.arguments === 'string') n += tc.function.arguments.length;
          }
        }
        if (typeof c0.message?.content === 'string') n += c0.message.content.length;
        if (typeof c0.message?.reasoning_content === 'string') n += c0.message.reasoning_content.length;
        if (Array.isArray(c0.message?.tool_calls)) {
          for (const tc of c0.message.tool_calls) {
            if (typeof tc?.function?.name === 'string') n += tc.function.name.length;
            if (typeof tc?.function?.arguments === 'string') n += tc.function.arguments.length;
          }
        }
        if (typeof c0.text === 'string') n += c0.text.length;
      }
      if (typeof j.delta?.text === 'string') n += j.delta.text.length;
      if (typeof j.delta?.thinking === 'string') n += j.delta.thinking.length;
      if (typeof j.delta?.partial_json === 'string') n += j.delta.partial_json.length;
      if (typeof j.delta === 'string') n += j.delta.length;
      if (Array.isArray(j.content)) {
        for (const blk of j.content) {
          if (typeof blk?.text === 'string') n += blk.text.length;
          if (typeof blk?.thinking === 'string') n += blk.thinking.length;
          if (blk?.input && typeof blk.input === 'object') n += JSON.stringify(blk.input).length;
        }
      }
      const parts = j.candidates?.[0]?.content?.parts;
      if (Array.isArray(parts)) n += parts.reduce((acc, p) => acc + (typeof p?.text === 'string' ? p.text.length : 0), 0);
      return n;
    } catch {}
    return 0;
  }

  async function proxyRawToRouter(req, res, targetPath, rawBody, { overrideAuth = null, db = null, keyObj = null, model = '', inputChars = 0, earlySse = false, billedToWallet = false } = {}) {
    const reqStartMs = Date.now();
    let logAttempted = false;
    const logProxyResult = async (pt, ct, status) => {
      if (!db || !keyObj || logAttempted) return;
      logAttempted = true;
      try {
        await recordLog(db, keyObj, model, pt, ct, status, Date.now() - reqStartMs, clientIp(req), billedToWallet);
      } catch (err) {
        console.error('CRAI: proxy request logging failed', err?.name || 'Error');
      }
    };
    const h = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
      const lk = k.toLowerCase();
      if (['host', 'connection', 'content-length', 'cookie', 'set-cookie', 'x-real-ip', 'forwarded', 'cf-connecting-ip', ...(overrideAuth ? ['x-api-key', 'x-goog-api-key'] : [])].includes(lk) || lk.startsWith('x-forwarded-')) continue;
      if (v != null) h[k] = v;
    }
    if (overrideAuth) h['authorization'] = `Bearer ${overrideAuth}`;
    h['x-forwarded-for'] = clientIp(req) || '127.0.0.1';
    h['x-forwarded-host'] = req.headers.host || 'crai-portal';

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 300_000);
    // Only abort upstream if the client response socket closes BEFORE response finishes.
    // Never listen to req.on('close'): in Node 18+, IncomingMessage emits 'close' as soon
    // as its request body finishes reading, which races proxyRawToRouter and aborts fetch()!
    const onClose = () => { if (!res.writableEnded) ac.abort(); };
    res.on('close', onClose);

    let sseKa = null;
    if (earlySse) {
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache', 'x-accel-buffering': 'no', ...SEC_HEADERS });
      try { res.write(': connected\n\n'); } catch {}
      sseKa = setInterval(() => { if (!res.writableEnded) { try { res.write(': keepalive\n\n'); } catch {} } }, 8_000);
    }

    let pt = 0; let ct = 0; let outChars = 0; let upstreamStatus = 0; let isSse = earlySse;
    try {
      const r = await fetch(`${ROUTER_URL}${targetPath}`, {
        method: req.method,
        headers: h,
        body: ['GET', 'HEAD'].includes((req.method || 'GET').toUpperCase()) ? undefined : rawBody,
        signal: ac.signal,
      });
      upstreamStatus = r.status;
      if (earlySse && !r.ok) {
        const errText = await r.text().catch(() => '');
        let errMsg = `Upstream error (${r.status})`;
        try { errMsg = JSON.parse(errText)?.error?.message || errMsg; } catch { if (errText) errMsg = errText.slice(0, 200); }
        if (!res.writableEnded) {
          res.write(`data: ${JSON.stringify({ error: { message: errMsg, type: 'server_error', code: r.status } })}\n\ndata: [DONE]\n\n`);
          res.end();
        }
        await logProxyResult(0, 0, r.status);
        return;
      }
      if (!earlySse) {
        const outHeaders = { 'x-accel-buffering': 'no' };
        r.headers.forEach((v, k) => {
          if (!['transfer-encoding', 'content-encoding', 'content-length'].includes(k.toLowerCase())) {
            outHeaders[k] = v;
          }
        });
        res.writeHead(r.status, outHeaders);
      }
      if (!r.body) {
        await logProxyResult(0, 0, r.status);
        res.end();
        return;
      }

      const reader = r.body.getReader();
      let lineBuf = '';
      const dec = new TextDecoder();
      const processLine = (rawLine) => {
        const s = rawLine.startsWith('data:') ? rawLine.slice(5).trim() : rawLine.trim();
        if (!s || s === '[DONE]') return;
        if (s.includes('usage') || s.includes('TokenCount')) {
          const u = extractUsageFromLine(s);
          if (u) {
            if (u.pt > pt) pt = u.pt;
            if (u.ct > ct) ct = u.ct;
          }
        }
        outChars += extractTextCharsFromLine(s);
      };
      isSse = earlySse || String(r.headers.get('content-type') || '').includes('text/event-stream');
      if (isSse && !sseKa) {
        sseKa = setInterval(() => { if (!res.writableEnded) { try { res.write(': keepalive\n\n'); } catch {} } }, 8_000);
      }
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!res.writableEnded) res.write(value);
        lineBuf += dec.decode(value, { stream: true });
        const lines = lineBuf.split(/\r?\n/);
        lineBuf = lines.pop() || '';
        for (const ln of lines) processLine(ln);
      }
      lineBuf += dec.decode();
      if (lineBuf.trim()) processLine(lineBuf);
      if (r.status < 400) {
        if (pt === 0 && inputChars > 0) pt = Math.max(1, Math.ceil(inputChars / 4));
        const estCt = outChars > 0 ? Math.max(1, Math.ceil(outChars / 4)) : 0;
        if (ct <= 1 && estCt > ct) ct = estCt;
      }
      await logProxyResult(pt, ct, r.status);
      if (!res.writableEnded) res.end();
    } catch (err) {
      const errStatus = (err?.name === 'AbortError' || res.destroyed) ? 499 : 502;
      const errMsg = errStatus === 499 ? 'Request aborted' : 'CRAI AI service temporarily unavailable';
      if (!res.headersSent) openaiFail(res, 503, 'CRAI AI service temporarily unavailable', 'server_error');
      else if (!res.writableEnded) {
        if (isSse) {
          try { res.write(`data: ${JSON.stringify({ error: { message: errMsg, type: 'server_error', code: errStatus } })}\n\ndata: [DONE]\n\n`); } catch {}
        }
        res.end();
      }
      // Always meter partial tokens (both prompt & output independently) streamed before client early-disconnect!
      if (upstreamStatus > 0 && upstreamStatus < 400 && (pt > 0 || ct > 0 || outChars > 0 || inputChars > 0)) {
        if (pt === 0 && inputChars > 0) pt = Math.max(1, Math.ceil(inputChars / 4));
        const estCt = outChars > 0 ? Math.max(1, Math.ceil(outChars / 4)) : 0;
        ct = Math.max(ct, estCt);
        await logProxyResult(pt, ct, errStatus);
      } else {
        await logProxyResult(0, 0, errStatus);
      }
    } finally {
      if (sseKa) clearInterval(sseKa);
      clearTimeout(timer);
      res.off('close', onClose);
    }
  }

  // CRAI patch: public-status and key-model-policy v2
  function craiNormalizeAllowedModels(value) {
    if (!Array.isArray(value) || value.length > 100) return null;
    const models = [];
    for (const item of value) {
      if (typeof item !== 'string') return null;
      const id = item.trim();
      if (!id || id.length > 200 || /[\s\x00-\x1f\x7f]/.test(id)) return null;
      models.push(id);
    }
    return [...new Set(models)];
  }

  function craiModelAllowed(keyObj, model) {
    return !keyObj.allowedModels?.length ||
      (typeof model === 'string' && keyObj.allowedModels.includes(model));
  }

  async function craiProbePublicRouter() {
    const started = Date.now();
    const unknownPool = { healthySlots: null, poolSize: null };
    let warpPool = unknownPool;
    let healthy = false;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      const configured = process.env.CRAI_ROUTER_HEALTH_PATH || '/v1/models';
      if (!/^\/[A-Za-z0-9/_-]*$/.test(configured) || configured.startsWith('//')) {
        throw new Error('Invalid router health path');
      }
      const response = await fetch(String(ROUTER_URL).replace(/\/+$/, '') + configured, {
        signal: controller.signal,
        redirect: 'error',
      });
      healthy = response.ok;
      if (configured !== '/v1/models' && response.headers.get('content-type')?.includes('application/json')) {
        const data = await response.json();
        healthy = healthy && data?.ok !== false;
        const { healthySlots, poolSize } = data?.warpPool || {};
        if (Number.isSafeInteger(healthySlots) && Number.isSafeInteger(poolSize) &&
            healthySlots >= 0 && healthySlots <= poolSize) {
          warpPool = { healthySlots, poolSize };
        }
      } else {
        await response.body?.cancel();
      }
    } catch {
      healthy = false;
    } finally {
      clearTimeout(timer);
    }
    return { router: { ok: healthy, latencyMs: Date.now() - started }, warpPool };
  }

  let craiPublicProbeCache;
  function craiPublicRouterStatus() {
    const now = Date.now();
    if (!craiPublicProbeCache || now >= craiPublicProbeCache.expiresAt) {
      const warpPoolProbe = async () => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 2500);
        try {
          const response = await fetch(String(ROUTER_URL).replace(/\/+$/, '') + '/api/warp-pool', {
            signal: controller.signal,
            redirect: 'error',
          });
          if (!response.ok) {
            await response.body?.cancel();
            return undefined;
          }
          const wj = await response.json();
          if (!Array.isArray(wj?.slots)) return undefined;
          const slots = wj.slots;
          const healthySlots = slots.filter((s) => s && s.healthy).length;
          const poolSize = Number(wj.poolSize ?? slots.length);
          if (!Number.isSafeInteger(poolSize) || poolSize < healthySlots) return undefined;
          return { healthySlots, poolSize };
        } catch {
          return undefined;
        } finally {
          clearTimeout(timer);
        }
      };

      craiPublicProbeCache = {
        expiresAt: now + 5000,
        result: Promise.all([craiProbePublicRouter(), warpPoolProbe()]).then(
          ([health, warpPool]) => warpPool === undefined ? health : { ...health, warpPool },
        ),
      };
    }
    return craiPublicProbeCache.result;
  }

  async function craiPublicStatus(res) {
    const [db, items, health] = await Promise.all([
      getDb(),
      Promise.resolve().then(() => catalog()).catch(() => []),
      craiPublicRouterStatus(),
    ]);
    const now = Date.now();
    const since = now - 86_400_000;
    /* crai-status-sync:v1 */
    const bucketMs = 20 * 60 * 1000;
    const bucketCount = 72;
    const groups = new Map();
    const endpointTags = new Map();
    const allowedEndpoints = new Set([
      'chat', 'responses', 'embeddings', 'completions', 'images',
      'audio', 'speech', 'transcriptions', 'translations', 'moderations', 'rerank',
    ]);
    function endpointTag(value) {
      if (typeof value !== 'string') return undefined;
      const path = value.trim().toLowerCase().split(/[?#]/, 1)[0]
        .replace(/^https?:\/\/[^/]+/, '').replace(/^\/+|\/+$/g, '')
        .replace(/^(?:api\/)?v1\//, '');
      const tag = path === 'chat/completions' || path === 'chat.completions' ? 'chat'
        : path.startsWith('images/') ? 'images'
        : path.startsWith('audio/') ? path.slice(6) : path;
      return allowedEndpoints.has(tag) ? tag : undefined;
    }
    let allRequests = 0;
    let allSuccesses = 0;
    for (const item of items) {
      if (typeof item?.id !== 'string') continue;
      groups.set(item.id, []);
      if (!endpointTags.has(item.id)) endpointTags.set(item.id, new Set());
      const raw = item.endpoints ?? item.endpoint;
      for (const value of Array.isArray(raw) ? raw : [raw]) {
        const tag = endpointTag(typeof value === 'object' && value !== null
          ? value.path ?? value.id ?? value.name : value);
        if (tag) endpointTags.get(item.id).add(tag);
      }
    }

    // Chỉ công bố ID từ catalog; không phản chiếu model tùy ý từ request/log.
    for (const log of db.logs || []) {
      const timestamp = Date.parse(log.createdAt);
      if (!Number.isFinite(timestamp) || timestamp < since || timestamp > now) continue;
      // Tính KPI trên toàn bộ traffic, nhưng chỉ công bố card thuộc catalog.
      allRequests++;
      const status = Number(log.status);
      if (status >= 200 && status < 300) allSuccesses++;
      if (!groups.has(log.model)) continue;
      groups.get(log.model).push({ log, timestamp });
      const tag = [log.endpoint, log.path, log.route].map(endpointTag).find(Boolean);
      if (tag) endpointTags.get(log.model).add(tag);
    }

    const models = [...groups].map(([model, logs]) => {
      let successes = 0;
      let errors429 = 0;
      let errors5xx = 0;
      let latencyTotal = 0;
      let latencyCount = 0;
      const buckets = Array.from({ length: bucketCount }, (_, index) => ({
        start: new Date(since + index * bucketMs).toISOString(),
        end: new Date(since + (index + 1) * bucketMs).toISOString(),
        requests: 0, successes: 0, errors429: 0, errors5xx: 0, successRate: null,
      }));
      for (const { log, timestamp } of logs) {
        const status = Number(log.status);
        // 72 khoảng 20 phút sát thời điểm cập nhật; now thuộc cột cuối.
        const index = Math.min(bucketCount - 1, Math.floor((timestamp - since) / bucketMs));
        const bucket = buckets[index];
        bucket.requests++;
        if (status >= 200 && status < 300) bucket.successes++;
        if (status === 429) bucket.errors429++;
        if (status >= 500 && status < 600) bucket.errors5xx++;
        if (status >= 200 && status < 300) successes++;
        if (status === 429) errors429++;
        if (status >= 500 && status < 600) errors5xx++;
        if (Number.isFinite(log.latencyMs) && log.latencyMs >= 0) {
          latencyTotal += log.latencyMs;
          latencyCount++;
        }
      }
      for (const bucket of buckets) {
        if (bucket.requests) bucket.successRate = bucket.successes / bucket.requests;
      }
      // Badge dựa trên traffic của cột gần nhất có dữ liệu, không phải probe riêng cho model.
      const latest = buckets.slice().reverse().find(bucket => bucket.requests);
      const statusLabel = !latest ? 'No traffic'
        : latest.errors5xx ? 'Degraded'
        : latest.errors429 ? 'Demote'
        : latest.successes < latest.requests ? 'Degraded' : 'Normal';
      return {
        model,
        buckets,
        statusLabel,
        endpoints: [...endpointTags.get(model)].sort(),
        requests: logs.length,
        successRate: logs.length ? successes / logs.length : null,
        errors429,
        errors5xx,
        avgLatencyMs: latencyCount ? Math.round(latencyTotal / latencyCount) : null,
      };
    });

    res.writeHead(200, {
      ...SEC_HEADERS,
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    });
    res.end(JSON.stringify({
      ok: true,
      uptimeSec: Math.floor(process.uptime()),
      router: health.router,
      warpPool: health.warpPool,
      // Không coi model chưa có traffic là bị lỗi; chỉ Degraded bị loại khỏi KPI.
      availableModels: models.filter(item => item.statusLabel !== 'Degraded').length,
      totalModels: groups.size,
      overallSuccessRate: allRequests ? allSuccesses / allRequests : null,
      statusUpdatedAt: new Date(now).toISOString(),
      models,
      updatedAt: new Date(now).toISOString(),
    }));
  }

  async function handle(req, res, url) {
    try {
      return await handleInner(req, res, url);
    } catch (err) {
      if (err?.status === 413) {
        if (!res.headersSent) return fail(res, 413, 'Payload Too Large');
        return;
      }
      throw err;
    }
  }

  async function handleInner(req, res, url) {
    let rawPath;
    try { rawPath = decodeURIComponent(url.pathname); }
    catch { return fail(res, 400, 'Malformed URL'); }
    if (rawPath.includes('\\') || rawPath.includes('\0') || rawPath.split('/').some((s) => s === '..')) {
      return fail(res, 400, 'Bad path');
    }
    let p = rawPath.replace(/\/+$/, '') || '/api';
    // The client now ships as CRAI Code and asks for /client/craicode/...;
    // every handler below was written against the original product path.
    // Rewrite the alias once here so both spellings hit the same code.
    p = p.replace('/api/v1/client/craicode/', '/api/v1/client/xkcode/');
    const pLower = p.toLowerCase();
    const method = (req.method || 'GET').toUpperCase();

    if (pLower === '/api/admin' || pLower.startsWith('/api/admin/')) {
      return fail(res, 403, 'Forbidden');
    }

    // CSRF defense for /api/* state-changing requests:
    // 1) Block simple-request content-types (text/plain, form-urlencoded, multipart) -> 415
    // 2) Enforce same-host Origin / Referer when present -> 403
    if (p.startsWith('/api/') && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      const cl = Number(req.headers['content-length'] || 0);
      const allowMultipart = p === '/api/v1/settings/avatar' && ct === 'multipart/form-data';
      if (!allowMultipart && ((ct && ct !== 'application/json') || (!ct && cl > 0))) {
        return fail(res, 415, 'Expected application/json');
      }
      const reqHost = String(req.headers.host || '').toLowerCase();
      const origin = req.headers.origin;
      if (origin) {
        try {
          if (new URL(origin).host.toLowerCase() !== reqHost) return fail(res, 403, 'Bad origin');
        } catch { return fail(res, 403, 'Bad origin'); }
      } else if (req.headers.referer) {
        try {
          if (new URL(req.headers.referer).host.toLowerCase() !== reqHost) return fail(res, 403, 'Bad referer');
        } catch { return fail(res, 403, 'Bad referer'); }
      }
    }

    // 1. Direct OpenAI / Anthropic / Gemini API proxy to 9Router (:20128)
    if (p === '/v1' || p.startsWith('/v1/') || p.startsWith('/v1beta') || p.startsWith('/responses')) {
      if (method === 'GET' && p === '/v1/models') {
        const mod = url.searchParams.get('modality');
        if (mod && mod !== 'chat') {
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache', ...SEC_HEADERS });
          res.end(JSON.stringify({ object: 'list', data: [] }));
          return;
        }
        const items = await catalog();
        const data = items.map((m) => {
          const ctx = Number(m.contextLength) || 128000;
          const out = Number(m.maxOutputTokens) || 32000;
          return {
            id: m.id,
            object: 'model',
            created: 0,
            owned_by: m.provider || 'oc',
            context_length: ctx,
            max_completion_tokens: out,
            max_context_tokens: ctx,
            limit: { context: ctx, output: out },
            capabilities: {
              ...(m.capabilities || {}),
              contextWindow: ctx,
              maxOutput: out,
            },
          };
        });
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache', ...SEC_HEADERS });
        res.end(JSON.stringify({ object: 'list', data }));
        return;
      }

      const apiKey = extractApiKey(req, url);
      if (!apiKey) return openaiFail(res, 401, 'API key required', 'authentication_error');
      const db = await getDb();
      const keyObj = db.keys.find((k) => k.key === apiKey && k.isActive);
      if (!keyObj || (keyObj.expiresAt && Date.now() > Date.parse(keyObj.expiresAt))) {
        return openaiFail(res, 401, 'Invalid or revoked API key', 'authentication_error');
      }
      const keyOwner = db.users.find((u) => u.id === keyObj.userId);
      if (!keyOwner) {
        return openaiFail(res, 401, 'Invalid API key owner', 'authentication_error');
      }
      if (keyOwner.disabled) {
        return openaiFail(res, 403, 'Account is disabled', 'permission_error');
      }
      if (!ipAllowed(keyObj, req)) {
        return openaiFail(res, 403, 'API key not allowed from this IP', 'permission_error');
      }
      rollKeySpendWindow(keyObj);
      if (keyObj.monthlySpendUsd != null && Number(keyObj.spend_30d || 0) >= Number(keyObj.monthlySpendUsd)) {
        return openaiFail(res, 429, 'API key monthly spend limit reached', 'insufficient_quota');
      }
      const sysCfgPre = getSystemConfig(db);
      const hasActiveUnlimited = keyOwner?.plan === 'weekly_unlimited' && keyOwner?.planExpiresAt && Date.now() < Date.parse(keyOwner.planExpiresAt);
      const ownerBal = Number(keyOwner?.walletBalance || 0);
      if (keyOwner?.role !== 'admin' && !hasActiveUnlimited && ownerBal < 0) {
        return openaiFail(res, 402, 'Số dư ví đang âm. Vui lòng nạp tiền tại crai.dpdns.org/dashboard/billing để thanh toán công nợ trước khi tiếp tục.', 'insufficient_quota');
      }
      const hasPaidWallet = ownerBal > 0;
      if (keyOwner?.role !== 'admin' && !hasActiveUnlimited && !hasPaidWallet) {
        const freeGate = checkFreeTierAccess(db, keyOwner, clientIp(req));
        if (!freeGate.ok) {
          return openaiFail(res, freeGate.status, freeGate.message, freeGate.code);
        }
      }

      const sysCfg = getSystemConfig(db);
      const rawPlan = (keyOwner?.plan || 'free').toLowerCase();
      const planActive = rawPlan !== 'free' && keyOwner?.planExpiresAt && Date.now() < Date.parse(keyOwner.planExpiresAt);
      const ownerPlan = planActive ? rawPlan : 'free';
      const planLimit = sysCfg.planLimits[ownerPlan] || sysCfg.planLimits.free;
      const rpmLimit = Number(keyObj.rpmLimit ?? planLimit.rpm ?? 0);
      const maxConc = Number(keyObj.maxConcurrency ?? planLimit.concurrency ?? 0);
      const reqSub = ipSubnetKey(clientIp(req));
      if (keyOwner?.role !== 'admin' && rpmLimit > 0 && (
        isRateLimited(`keyrpm:${keyObj.id}`, rpmLimit, 60_000)
        || isRateLimited(`usrrpm:${keyObj.userId}`, rpmLimit, 60_000)
        || (ownerPlan === 'free' && reqSub !== 'local' && isRateLimited(`netrpm:${reqSub}`, rpmLimit * 2, 60_000))
      )) {
        res.setHeader('Retry-After', '60');
        return openaiFail(res, 429, `Rate limit exceeded (${rpmLimit} RPM)`, 'rate_limit_exceeded');
      }
      const uid = keyObj.userId;
      const curConc = activeUserStreams.get(uid) || 0;
      if (keyOwner?.role !== 'admin' && maxConc > 0 && curConc >= maxConc) {
        res.setHeader('Retry-After', '5');
        return openaiFail(res, 429, `Too many concurrent requests (${curConc}/${maxConc})`, 'rate_limit_exceeded');
      }
      // Record RPM hits and reserve concurrency slot synchronously BEFORE any await (eliminates TOCTOU race!)
      if (keyOwner?.role !== 'admin' && rpmLimit > 0) {
        hitRateLimit(`keyrpm:${keyObj.id}`, rpmLimit, 60_000);
        hitRateLimit(`usrrpm:${keyObj.userId}`, rpmLimit, 60_000);
        if (ownerPlan === 'free' && reqSub !== 'local') hitRateLimit(`netrpm:${reqSub}`, rpmLimit * 2, 60_000);
      }
      activeUserStreams.set(uid, curConc + 1);
      activeKeyStreams.set(keyObj.id, (activeKeyStreams.get(keyObj.id) || 0) + 1);
      try {
        const rawBody = ['GET', 'HEAD'].includes(method) ? null : await readRawBody(req);
        const parsed = rawBody ? parseJsonSafe(rawBody) : {};
        const pathModel = p.match(/\/models\/([^/:]+)(?=[:/]|$)/)?.[1];
        const model = pathModel ?? parsed?.model;
        if (!craiModelAllowed(keyObj, model) ||
            (pathModel && parsed?.model != null && !craiModelAllowed(keyObj, parsed.model))) {
          return openaiFail(res, 403, 'Model not allowed for this API key', 'permission_error');
        }
        let forwardBody = rawBody;
        if (p === '/v1/chat/completions' && parsed && parsed.stream === true && !parsed.stream_options) {
          try {
            forwardBody = Buffer.from(JSON.stringify({ ...parsed, stream_options: { include_usage: true } }));
          } catch {}
        }
        const inputChars = rawBody ? rawBody.length : 0;
        const routerKey = await getRouterKey();
        return await proxyRawToRouter(req, res, url.pathname + stripKeyParam(url.search), forwardBody, {
          overrideAuth: routerKey || apiKey,
          db,
          keyObj,
          model,
          inputChars,
          billedToWallet: hasPaidWallet,
        });
      } finally {
        const uNow = (activeUserStreams.get(uid) || 1) - 1;
        if (uNow <= 0) activeUserStreams.delete(uid); else activeUserStreams.set(uid, uNow);
        const kNow = (activeKeyStreams.get(keyObj.id) || 1) - 1;
        if (kNow <= 0) activeKeyStreams.delete(keyObj.id); else activeKeyStreams.set(keyObj.id, kNow);
      }
    }

    if (method === 'GET' && p === '/api/public/status') {
      return craiPublicStatus(res);
    }

    // 2. Auth endpoints
    if (method === 'POST' && p === '/api/v1/auth/register') {
      if (hitRateLimit('reg:' + clientIp(req), 25, 60_000)) return fail(res, 429, 'Too many registration attempts');
      const body = parseJsonSafe(await readRawBody(req));
      const email = capField(body.email, 254, true).toLowerCase();
      const password = String(body.password || '');
      const name = capField(body.name, 120, true) || email.split('@')[0] || 'User';
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(res, 400, 'Valid email is required');
      if (isDisposableEmail(email)) return fail(res, 400, 'Không hỗ trợ đăng ký bằng email tạm thời (tempmail). Vui lòng dùng Gmail/Outlook thật.');
      if (password.length < 6 || password.length > 1024) return fail(res, 400, 'Password must be 6-1024 characters');
      const db = await getDb();
      const canonEm = canonicalEmail(email);
      if (db.users.some((u) => u.email === email || canonicalEmail(u.email) === canonEm)) {
        await hashPassword(password);
        return ok(res, { accepted: true });
      }
      const regIp = clientIp(req);
      const regSubnet = ipSubnetKey(regIp);
      if (regSubnet !== 'local') {
        const dupAcct = db.users.find((u) =>
          !u.disabled
          && u.role !== 'admin'
          && ((u.signupIp && u.signupIp === regIp) || (u.signupSubnet && u.signupSubnet === regSubnet))
        );
        if (dupAcct) {
          return fail(res, 429, `Mỗi thiết bị / dải IP (${regSubnet}) chỉ được đăng ký tối đa 1 tài khoản miễn phí. Vui lòng đăng nhập tài khoản đã tạo.`);
        }
      }
      const pwHash = await hashPassword(password);
      // Re-check duplicate email and IP/subnet right before synchronous push to guard against TOCTOU across await hashPassword().
      if (db.users.some((u) => u.email === email || canonicalEmail(u.email) === canonEm)) {
        return ok(res, { accepted: true });
      }
      if (regSubnet !== 'local') {
        const dupAcct = db.users.find((u) =>
          !u.disabled
          && u.role !== 'admin'
          && ((u.signupIp && u.signupIp === regIp) || (u.signupSubnet && u.signupSubnet === regSubnet))
        );
        if (dupAcct) {
          return fail(res, 429, `Mỗi thiết bị / dải IP (${regSubnet}) chỉ được đăng ký tối đa 1 tài khoản miễn phí. Vui lòng đăng nhập tài khoản đã tạo.`);
        }
      }
      const now = new Date().toISOString();
      const user = {
        id: 'usr_' + randomBytes(8).toString('hex'),
        signupIp: regIp,
        signupSubnet: regSubnet,
        name,
        email,
        username: 'user_' + randomBytes(4).toString('hex'),
        bio: '',
        company: '',
        website: '',
        timezone: 'UTC',
        avatarUrl: null,
        passwordHash: pwHash,
        tokenVersion: 1,
        twoFactorEnabled: false,
        totpSecret: null,
        pendingTotpSecret: null,
        backupCodes: [],
        plan: 'free',
        walletBalance: 0,
        paygOverflow: false,
        telegramVerified: false,
        createdAt: now,
      };
      const defaultKey = {
        id: 'key_' + randomBytes(8).toString('hex'),
        userId: user.id,
        name: 'Default Key',
        key: 'sk-' + randomBytes(24).toString('hex'),
        isActive: true,
        spend_30d: 0,
        monthlySpendUsd: null,
        expiresAt: null,
        allowedIps: [],
        createdAt: now,
      };
      const session = {
        id: 'ses_' + randomBytes(8).toString('hex'),
        userId: user.id,
        userAgent: String(req.headers['user-agent'] || 'Unknown').slice(0, 160),
        ip: req.socket?.remoteAddress || '127.0.0.1',
        createdAt: now,
        lastSeenAt: now,
        revoked: false,
      };
      db.users.push(user);
      db.keys.push(defaultKey);
      db.sessions.unshift(session);
      if (db.sessions.length > 500) db.sessions.length = 500;
      await saveDb(db);
      const tok = signToken(db.secret, user, session.id);
      return ok(res, { user: publicUser(user) }, {
        'set-cookie': `portal_token=${tok}; Max-Age=604800; ${cookieFlags(req)}`,
      });
    }

    if (method === 'POST' && p === '/api/v1/auth/login') {
      const body = parseJsonSafe(await readRawBody(req));
      const email = capField(body.email, 254, true).toLowerCase();
      const ip = clientIp(req);
      if (isRateLimited('login-ip:' + ip, 40, 60_000) || isRateLimited('login:' + ip + ':' + email, 10, 60_000)) {
        return fail(res, 429, 'Too many login attempts');
      }
      const password = String(body.password || '');
      const db = await getDb();
      const user = db.users.find((u) => u.email === email);
      const dummyHash = await DUMMY_HASH_PROMISE;
      const pwValid = await verifyPassword(password, user ? user.passwordHash : dummyHash);
      if (!user || !pwValid) {
        hitRateLimit('login-ip:' + ip, 40, 60_000);
        hitRateLimit('login:' + ip + ':' + email, 10, 60_000);
        return fail(res, 401, 'Invalid email or password');
      }
      if (user.disabled) return fail(res, 403, 'Account is disabled');
      if (user.twoFactorEnabled) {
        const totp = String(body.totpCode || body.twoFactorCode || body.code || body.backupCode || '');
        if (!consumeTwoFactorCode(user, totp)) {
          hitRateLimit('login-ip:' + ip, 40, 60_000);
          hitRateLimit('login:' + ip + ':' + email, 10, 60_000);
          return fail(res, 403, '2FA code required or invalid');
        }
      }
      const now = new Date().toISOString();
      const session = {
        id: 'ses_' + randomBytes(8).toString('hex'),
        userId: user.id,
        userAgent: String(req.headers['user-agent'] || 'Unknown').slice(0, 160),
        ip: req.socket?.remoteAddress || '127.0.0.1',
        createdAt: now,
        lastSeenAt: now,
        revoked: false,
      };
      db.sessions.unshift(session);
      if (db.sessions.length > 500) db.sessions.length = 500;
      await saveDb(db);
      await hydrateAvatar(user);
      const tok = signToken(db.secret, user, session.id);
      return ok(res, { user: publicUser(user) }, {
        'set-cookie': `portal_token=${tok}; Max-Age=604800; ${cookieFlags(req)}`,
      });
    }

    if (method === 'POST' && p === '/api/v1/auth/logout') {
      const { db, session } = await authUser(req);
      if (session) {
        session.revoked = true;
        await saveDb(db);
      }
      return ok(res, { ok: true }, {
        'set-cookie': `portal_token=; Max-Age=0; ${cookieFlags(req)}`,
      });
    }

    // Automated payment / bank transfer webhook (supports BOTH SePay & Casso + Portal & Telegram Bot wallets)
    if (method === 'POST' && p === '/api/v1/billing/webhook') {
      const db = await getDb();
      const cfg = getSystemConfig(db);
      if (!cfg.webhookSecret) return fail(res, 503, 'Webhook secret not configured');
      const rawBuf = await readRawBody(req);
      const authHdr = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').replace(/^Apikey\s+/i, '').trim();
      const provided = String(req.headers['x-crai-webhook-secret'] || req.headers['secure-token'] || authHdr || '').trim();
      const a = Buffer.from(provided);
      const b = Buffer.from(cfg.webhookSecret);
      const tokenOk = Boolean(provided) && a.length === b.length && timingSafeEqual(a, b);
      // Casso signs the payload instead of sending a shared token; either credential
      // is accepted, both are constant-time compared.
      const sigOk = verifyCassoSignature(req.headers['x-casso-signature'], rawBuf, cfg.webhookSecret);
      if (!tokenOk && !sigOk) {
        return fail(res, 401, 'Invalid webhook secret or signature');
      }
      const body = parseJsonSafe(rawBuf);
      // Normalize SePay (bare transaction object) / Casso v1 ({ data: [...] }) /
      // Casso v2 ({ data: {...} }) into a single list of transfer objects.
      const rawItems = Array.isArray(body?.data)
        ? body.data
        : (body?.data && typeof body.data === 'object' ? [body.data] : [body]);
      const results = [];
      let dbDirty = false;
      // Load Telegram Bot token + Admin IDs from env, /opt/crai/.tg.env, or systemConfig
      let envTgToken = process.env.TG_BOT_TOKEN || '';
      let envTgAdmins = process.env.TG_ADMIN_IDS || '';
      let envTgApiBase = process.env.TG_API_BASE || '';
      if (!envTgToken || !envTgAdmins) {
        try {
          const rawEnv = await readFile('/opt/crai/.tg.env', 'utf8');
          for (const ln of rawEnv.split(/\r?\n/)) {
            const m = ln.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
            if (!m) continue;
            const val = m[2].trim().replace(/^['"]|['"]$/g, '');
            if (m[1] === 'TG_BOT_TOKEN' && !envTgToken && val) envTgToken = val;
            if (m[1] === 'TG_ADMIN_IDS' && !envTgAdmins && val) envTgAdmins = val;
            if (m[1] === 'TG_API_BASE' && !envTgApiBase && val) envTgApiBase = val;
          }
        } catch {}
      }
      const tgBotToken = envTgToken || cfg.telegramBotToken || '';
      const tgApiBase = (envTgApiBase || 'https://api.telegram.org').replace(/\/+$/, '');
      const adminChatIds = Array.from(new Set([
        ...String(envTgAdmins || '6641316653').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean),
        ...(cfg.telegramChatId ? [String(cfg.telegramChatId).trim()] : []),
      ]));
      const notifyTgUser = async (chatId, text) => {
        if (!tgBotToken || !chatId) return;
        try {
          await fetch(`${tgApiBase}/bot${tgBotToken}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: chatId, text }),
            signal: AbortSignal.timeout(8000),
          });
        } catch {}
      };
      const notifyAdmins = async (text) => {
        if (!tgBotToken || !adminChatIds.length) return;
        await Promise.allSettled(adminChatIds.map((aid) => notifyTgUser(aid, text)));
      };
      const recordUnmatched = (itemObj, amountVndVal, rawContent, refVal, reasonStr) => {
        db.unmatchedTransfers ||= [];
        const cleanContent = String(rawContent || '').replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 160);
        const cleanRef = String(refVal || '').replace(/[\r\n\t\x00-\x1f\x7f]+/g, '').slice(0, 80);
        if (db.unmatchedTransfers.some((u) => u.refId === cleanRef)) return;
        const entry = {
          id: 'unm_' + randomBytes(5).toString('hex'),
          refId: cleanRef,
          amountVnd: amountVndVal,
          content: cleanContent,
          reason: String(reasonStr || '').slice(0, 120),
          gateway: String(itemObj.gateway || itemObj.bank || 'MB').slice(0, 32),
          transactionDate: String(itemObj.transactionDate || new Date().toISOString()).slice(0, 40),
          createdAt: new Date().toISOString(),
          resolved: false,
        };
        db.unmatchedTransfers.unshift(entry);
        if (db.unmatchedTransfers.length > 200) {
          const pending = db.unmatchedTransfers.filter((u) => !u.resolved).slice(0, 200);
          const done = db.unmatchedTransfers.filter((u) => u.resolved).slice(0, 50);
          db.unmatchedTransfers = [...pending, ...done].slice(0, 200);
        }
        dbDirty = true;
        if (!hitRateLimit('unmatched-alert', 20, 60_000)) {
          notifyAdmins(
            `⚠️ GIAO DỊCH CHƯA KHỚP MÃ!\n━━━━━━━━━━━━━━━━━━━━\n💰 Số tiền: +${formatVnd(amountVndVal)}\n📝 Nội dung: ${cleanContent || '(trống)'}\n🔖 Mã GD: ${cleanRef}\n📌 Lý do: ${entry.reason}\n\n👉 Cộng tay nhanh cho khách Bot:\n/addbal <chatId> ${amountVndVal}\n(Xem danh sách: /unmatched)`
          ).catch(() => {});
        }
      };

      for (const item of rawItems) {
        if (!item || typeof item !== 'object') continue;
        if (String(item.transferType || '').toLowerCase() === 'out') {
          results.push({ ignored: true, reason: 'outgoing transfer' });
          continue;
        }
        const rawAmount = Number(item.transferAmount ?? item.amount ?? 0);
        if (!Number.isFinite(rawAmount) || rawAmount <= 0) {
          results.push({ ignored: true, reason: 'non-positive amount' });
          continue;
        }
        const content = String(item.content || item.description || item.note || '').trim();
        const rawId = [item.referenceCode, item.tid, item.id].find((v) => v != null && String(v).trim() !== '');
        const detFallback = 'wh_' + createHash('sha256')
          .update(`${item.gateway || ''}|${item.accountNumber || ''}|${item.transactionDate || ''}|${rawAmount}|${content}`)
          .digest('hex').slice(0, 24);
        const refId = rawId != null ? String(rawId).trim().slice(0, 80) : detFallback;
        const currency = String(item.currency || 'VND').toUpperCase();

        // 0) Per-Order Dynamic VietQR top-up / product purchase: memo contains "CRAIO <orderCode>"
        const mOrd = content.match(/CRAIO[\s_-]*([A-F0-9]{6,12})/i);
        if (mOrd) {
          const ordCode = mOrd[1].toUpperCase();
          db.paymentOrders ||= [];
          const ord = db.paymentOrders.find((o) => o.orderCode === ordCode);
          if (!ord) {
            const amountVnd = currency === 'USD' ? Math.round(rawAmount * cfg.vndPerUsd) : Math.round(rawAmount);
            recordUnmatched(item, amountVnd, content, refId, `Không tìm thấy đơn CRAIO ${ordCode}`);
            results.push({ ignored: true, reason: 'order not found', orderCode: ordCode, referenceId: refId });
            continue;
          }
          if (db.transactions.some((t) => t.reference === refId || t.referenceId === refId)) {
            results.push({ target: 'order', orderCode: ordCode, duplicate: true, referenceId: refId });
            continue;
          }
          const amountVnd = currency === 'USD' ? Math.round(rawAmount * cfg.vndPerUsd) : Math.round(rawAmount);
          if (ord.status === 'paid') {
            recordUnmatched(item, amountVnd, content, refId, `Đơn CRAIO ${ordCode} đã thanh toán trước đó (GD mới)`);
            results.push({ ignored: true, reason: 'order already paid (new ref logged)', orderCode: ordCode, referenceId: refId });
            continue;
          }
          // Per-order replay guard. Partial payments are counted into ord.receivedVnd
          // without writing a ledger row, so db.transactions alone cannot dedupe them.
          ord.receivedRefIds = Array.isArray(ord.receivedRefIds) ? ord.receivedRefIds : [];
          if (ord.receivedRefIds.includes(refId)) {
            results.push({ target: 'order', orderCode: ordCode, duplicate: true, referenceId: refId });
            continue;
          }
          const targetUser = db.users.find((u) => u.id === ord.userId);
          if (!targetUser) {
            recordUnmatched(item, amountVnd, content, refId, `Tài khoản của đơn CRAIO ${ordCode} không còn tồn tại`);
            results.push({ ignored: true, reason: 'order user not found', orderCode: ordCode, referenceId: refId });
            continue;
          }
          const now = new Date().toISOString();
          const usdFull = amountVnd / cfg.vndPerUsd;
          const isWeekly = ord.productType === 'weekly_unlimited';
          const isOrderExpired = ord.expiresAt && Date.now() > Date.parse(ord.expiresAt);

          if (!isWeekly) {
            // Wallet top-up: any positive amount is a complete payment for this order.
            ord.status = 'paid';
            ord.paidAt = now;
            ord.paidAmountVnd = amountVnd;
            ord.refId = refId;
            ord.receivedRefIds.push(refId);
            const addedUsd = Math.floor(usdFull * 10000) / 10000;
            targetUser.walletBalance = Number((Number(targetUser.walletBalance || 0) + addedUsd).toFixed(4));
            const note = `Đơn CRAIO ${ordCode} (${formatVnd(amountVnd)})`;
            db.transactions.unshift({
              id: 'tx_' + randomBytes(6).toString('hex'),
              userId: targetUser.id,
              createdAt: now,
              type: 'credit',
              description: note,
              reference: refId,
              amountCents: Math.round(addedUsd * 100),
              balanceAfterCents: Math.round(targetUser.walletBalance * 100),
            });
            db.notifications.unshift({
              id: 'ntf_' + randomBytes(6).toString('hex'),
              userId: targetUser.id,
              title: 'Thanh toán đơn hàng thành công',
              message: `${note} · Mã GD: ${refId}.`,
              createdAt: now,
              read: false,
            });
            dbDirty = true;
            results.push({ target: 'order', orderCode: ordCode, productType: ord.productType, paidAmountVnd: amountVnd, userEmail: targetUser.email, referenceId: refId });
            notifyAdmins(
              `💰 DOANH THU WEB (ĐƠN HÀNG)\n━━━━━━━━━━━━━━━━━━━━\n📦 Đơn: CRAIO ${ordCode} (${ord.productType})\n👤 Khách: ${targetUser.email}\n💵 Nhận: +${formatVnd(amountVnd)}\n🔖 Mã GD: ${refId}`
            ).catch(() => {});
            continue;
          }

          // weekly_unlimited: accumulate. A partial transfer never closes the order,
          // so the customer can send the rest against the same memo.
          const receivedVnd = Math.max(0, Math.round(Number(ord.receivedVnd || 0))) + amountVnd;
          ord.receivedRefIds.push(refId);
          ord.receivedVnd = receivedVnd;

          if (!isOrderExpired && receivedVnd >= Number(ord.amountVnd || 0)) {
            // Fully paid -> activate (or extend) the 7-day Unlimited Pass.
            ord.status = 'paid';
            ord.paidAt = now;
            ord.paidAmountVnd = receivedVnd;
            ord.refId = refId;
            const baseExpMs = (targetUser.plan === 'weekly_unlimited' && targetUser.planExpiresAt)
              ? Math.max(Date.now(), Date.parse(targetUser.planExpiresAt) || 0)
              : Date.now();
            targetUser.plan = 'weekly_unlimited';
            targetUser.planCancelAtPeriodEnd = false;
            targetUser.planExpiresAt = new Date(baseExpMs + 7 * 86400 * 1000).toISOString();
            const excessVnd = receivedVnd - Number(ord.amountVnd || 0);
            if (excessVnd > 0) {
              targetUser.walletBalance = Number((Number(targetUser.walletBalance || 0) + excessVnd / cfg.vndPerUsd).toFixed(4));
            }
            db.transactions.unshift({
              id: 'tx_' + randomBytes(6).toString('hex'),
              userId: targetUser.id,
              createdAt: now,
              type: 'credit',
              description: `Đơn CRAIO ${ordCode} — Gói Không giới hạn 7 ngày (${formatVnd(receivedVnd)})`,
              reference: refId,
              amountCents: Math.round((receivedVnd / cfg.vndPerUsd) * 100),
              balanceAfterCents: Math.round(Number(targetUser.walletBalance || 0) * 100),
            });
            db.notifications.unshift({
              id: 'ntf_' + randomBytes(6).toString('hex'),
              userId: targetUser.id,
              title: 'Kích hoạt Gói Không giới hạn 7 ngày thành công',
              message: `Đơn CRAIO ${ordCode} (${formatVnd(receivedVnd)}) đã thanh toán — gói 7 ngày đã bật ngay!`,
              createdAt: now,
              read: false,
            });
            dbDirty = true;
            results.push({ target: 'order', orderCode: ordCode, productType: ord.productType, paidAmountVnd: receivedVnd, userEmail: targetUser.email, referenceId: refId });
            notifyAdmins(
              `💰 DOANH THU WEB (ĐƠN HÀNG)\n━━━━━━━━━━━━━━━━━━━━\n📦 Đơn: CRAIO ${ordCode} (${ord.productType})\n👤 Khách: ${targetUser.email}\n💵 Nhận: +${formatVnd(amountVnd)} (tổng ${formatVnd(receivedVnd)}/${formatVnd(ord.amountVnd)})\n🔖 Mã GD: ${refId}`
            ).catch(() => {});
            continue;
          }

          if (!isOrderExpired) {
            // Underpaid but still inside the 15-minute window: keep the order open,
            // bank the progress, tell the customer the exact shortfall.
            ord.partialPaidVnd = receivedVnd;
            const shortfallVnd = Math.max(0, Number(ord.amountVnd || 0) - receivedVnd);
            db.notifications.unshift({
              id: 'ntf_' + randomBytes(6).toString('hex'),
              userId: targetUser.id,
              title: 'Đã nhận một phần thanh toán',
              message: `Đơn CRAIO ${ordCode}: đã nhận ${formatVnd(receivedVnd)}/${formatVnd(ord.amountVnd)}. Còn thiếu ${formatVnd(shortfallVnd)} — chuyển tiếp với nội dung "${ord.memo}" trước khi đơn hết hạn.`,
              createdAt: now,
              read: false,
            });
            dbDirty = true;
            results.push({
              target: 'order',
              orderCode: ordCode,
              productType: ord.productType,
              partial: true,
              receivedVnd,
              shortfallVnd,
              referenceId: refId,
            });
            notifyAdmins(
              `⏳ THANH TOÁN MỘT PHẦN — ĐƠN CRAIO ${ordCode}\n━━━━━━━━━━━━━━━━━━━━\n👤 Khách: ${targetUser.email}\n💵 Nhận: +${formatVnd(amountVnd)} (tổng ${formatVnd(receivedVnd)}/${formatVnd(ord.amountVnd)})\n⚠️ Còn thiếu: ${formatVnd(shortfallVnd)}\n🔖 Mã GD: ${refId}`
            ).catch(() => {});
            continue;
          }

          // Order window already closed: park every đồng received on this order into
          // the wallet instead of silently swallowing the money.
          ord.status = 'paid';
          ord.paidAt = now;
          ord.paidAmountVnd = receivedVnd;
          ord.receivedVnd = 0;
          ord.refId = refId;
          const expiredUsd = Math.floor((receivedVnd / cfg.vndPerUsd) * 10000) / 10000;
          targetUser.walletBalance = Number((Number(targetUser.walletBalance || 0) + expiredUsd).toFixed(4));
          const expiredNote = `Đơn CRAIO ${ordCode} quá hạn (${formatVnd(receivedVnd)}) — đã cộng toàn bộ vào ví`;
          db.transactions.unshift({
            id: 'tx_' + randomBytes(6).toString('hex'),
            userId: targetUser.id,
            createdAt: now,
            type: 'credit',
            description: expiredNote,
            reference: refId,
            amountCents: Math.round(expiredUsd * 100),
            balanceAfterCents: Math.round(targetUser.walletBalance * 100),
          });
          db.notifications.unshift({
            id: 'ntf_' + randomBytes(6).toString('hex'),
            userId: targetUser.id,
            title: 'Đơn hàng quá hạn — đã cộng vào ví',
            message: `${expiredNote} · Mã GD: ${refId}.`,
            createdAt: now,
            read: false,
          });
          dbDirty = true;
          results.push({ target: 'order', orderCode: ordCode, productType: ord.productType, expired: true, creditedVnd: receivedVnd, userEmail: targetUser.email, referenceId: refId });
          notifyAdmins(
            `⚠️ ĐƠN QUÁ HẠN — ĐÃ CỘNG VÍ\n━━━━━━━━━━━━━━━━━━━━\n📦 Đơn: CRAIO ${ordCode} (${ord.productType})\n👤 Khách: ${targetUser.email}\n💵 Cộng ví: +${formatVnd(receivedVnd)}\n🔖 Mã GD: ${refId}`
          ).catch(() => {});
          continue;
        }

        // 1) Telegram Bot Wallet top-up: memo contains "CRAITG <chatId>"
        const mTg = content.match(/CRAITG[\s_-]*(\d{5,15})/i);
        if (mTg) {
          const tgChatId = mTg[1];
          const amountVnd = currency === 'USD' ? Math.round(rawAmount * cfg.vndPerUsd) : Math.round(rawAmount);
          const cr = creditWallet(tgChatId, amountVnd, `VietQR Auto (${refId})`, refId);
          if (cr.duplicate) {
            results.push({ target: 'telegram', chatId: tgChatId, duplicate: true, referenceId: refId });
          } else if (cr.ok) {
            results.push({ target: 'telegram', chatId: tgChatId, creditedVnd: amountVnd, balanceVnd: cr.balanceVnd, referenceId: refId });
            notifyTgUser(tgChatId, `✅ NẠP TIỀN THÀNH CÔNG!\n━━━━━━━━━━━━━━━━━━━━\n💰 Cộng thêm: +${formatVnd(amountVnd)}\n💳 Số dư hiện tại: ${formatVnd(cr.balanceVnd)}\n🔖 Mã GD: ${refId}\n\nBạn có thể chat hoặc gửi file ngay bây giờ!`).catch(() => {});
            notifyAdmins(
              `💰 DOANH THU BOT TELEGRAM\n━━━━━━━━━━━━━━━━━━━━\n👤 Khách TG: ${tgChatId}\n💵 Nhận: +${formatVnd(amountVnd)}\n💳 Số dư mới: ${formatVnd(cr.balanceVnd)}\n🔖 Mã GD: ${refId}`
            ).catch(() => {});
          }
          continue;
        }

        // 2) Web Portal Wallet top-up: memo contains "CRAI <userIdSuffix>" or email
        if (db.transactions.some((t) => t.reference === refId || t.referenceId === refId)) {
          results.push({ target: 'portal', duplicate: true, referenceId: refId });
          continue;
        }
        let targetUser = null;
        const mCode = content.match(/CRAI[\s_-]*([a-f0-9]{8,16})/i);
        if (mCode) {
          const needle = mCode[1].toLowerCase();
          const matches = db.users.filter((u) => u.id.toLowerCase().endsWith(needle));
          if (matches.length === 1) {
            targetUser = matches[0];
          } else if (matches.length > 1) {
            // The 8-hex suffix collided: do not guess a recipient, park the transfer
            // and tell admins which ids are in play so the money is not lost.
            const amountVndAmbig = currency === 'USD' ? Math.round(rawAmount * cfg.vndPerUsd) : Math.round(rawAmount);
            recordUnmatched(item, amountVndAmbig, content, refId, `Mã CRAI ${needle} khớp ${matches.length} tài khoản (trùng hậu tố)`);
            results.push({ ignored: true, reason: 'ambiguous user code', suffix: needle, matches: matches.length, referenceId: refId });
            notifyAdmins(
              `⚠️ MÃ CRAI TRÙNG NHIỀU TÀI KHOẢN — CẦN CỘNG TAY\n━━━━━━━━━━━━━━━━━━━━\n🔖 Mã GD: ${refId}\n💰 Số tiền: +${formatVnd(amountVndAmbig)}\n📝 Nội dung: ${String(content || '').slice(0, 120)}\n🔎 Hậu tố "${needle}" khớp ${matches.length} user:\n${matches.slice(0, 5).map((u) => `• ${u.id} (${u.email})`).join('\n')}`
            ).catch(() => {});
            continue;
          }
        }
        if (!targetUser && item.email) {
          const em = String(item.email).trim().toLowerCase();
          targetUser = db.users.find((u) => u.email === em);
        }
        if (!targetUser) {
          const amountVnd = currency === 'USD' ? Math.round(rawAmount * cfg.vndPerUsd) : Math.round(rawAmount);
          recordUnmatched(item, amountVnd, content, refId, 'Thiếu hoặc sai mã CRAITG / CRAIO / CRAI');
          results.push({ ignored: true, reason: 'no matching user code', content: content.slice(0, 80), referenceId: refId });
          continue;
        }
        const amountVnd = currency === 'USD' ? Math.round(rawAmount * cfg.vndPerUsd) : Math.round(rawAmount);
        if (amountVnd < 1000) {
          recordUnmatched(item, amountVnd, content, refId, 'Số tiền quá nhỏ (< 1.000đ)');
          results.push({ ignored: true, reason: 'amount below minimum', amountVnd, referenceId: refId });
          continue;
        }
        const usd = currency === 'USD' ? rawAmount : rawAmount / cfg.vndPerUsd;
        const addedUsd = Math.floor(usd * 10000) / 10000;
        const amountCents = Math.round(addedUsd * 100);
        targetUser.walletBalance = Number((Number(targetUser.walletBalance || 0) + addedUsd).toFixed(4));
        const balCents = Math.round(targetUser.walletBalance * 100);
        const now = new Date().toISOString();
        db.transactions.unshift({
          id: 'tx_' + randomBytes(6).toString('hex'),
          userId: targetUser.id,
          createdAt: now,
          type: 'credit',
          description: `VietQR Auto (${formatVnd(amountVnd)})`,
          reference: refId,
          amountCents,
          balanceAfterCents: balCents,
        });
        db.notifications.unshift({
          id: 'ntf_' + randomBytes(6).toString('hex'),
          userId: targetUser.id,
          title: 'Nạp tiền tự động thành công',
          message: `Đã cộng +${formatVnd(amountVnd)} (+$${addedUsd.toFixed(2)}) vào ví (Mã GD: ${refId}).`,
          createdAt: now,
          read: false,
        });
        dbDirty = true;
        results.push({ target: 'portal', creditedVnd: amountVnd, creditedUsd: addedUsd, userEmail: targetUser.email, walletBalance: targetUser.walletBalance, referenceId: refId });
        notifyAdmins(
          `💰 DOANH THU WEB (NẠP VÍ)\n━━━━━━━━━━━━━━━━━━━━\n👤 Khách: ${targetUser.email}\n💵 Nhận: +${formatVnd(amountVnd)} (+$${addedUsd.toFixed(2)})\n🔖 Mã GD: ${refId}`
        ).catch(() => {});
      }
      if (dbDirty) await saveDb(db);
      return ok(res, { processed: results.length, results });
    }

    // Public endpoints
    if (method === 'GET' && p === '/api/v1/config') {
      return ok(res, { registrationEnabled: true, hcaptchaEnabled: false, oauthProviders: [] });
    }
    if (method === 'GET' && p === '/api/chat/models') {
      const cat = await catalog();
      const models = {};
      for (const m of cat) models[m.id] = { billing: m.isFree ? 'free' : 'plan', access: { available: true, actions: [] } };
      return ok(res, { models });
    }
    if (method === 'GET' && p === '/api/v1/catalog') {
      const mod = url.searchParams.get('modality');
      if (mod && mod !== 'chat') return ok(res, []);
      return ok(res, await catalog());
    }
    if (method === 'GET' && (p === '/api/v1/plans/included-models' || p === '/api/v1/plans/request-estimates')) {
      const cat = await catalog();
      // Sellable plans only, mirrored field-for-field from site/_api/api/v1/plans.json.
      // The legacy starter/pro/ultra/enterprise rows are gone from the sheet; users
      // still carrying them in portal.json keep working through DEFAULT_PLAN_LIMITS,
      // they just cannot be bought or re-assigned.
      const planDefs = [
        {
          key: 'free', name: 'Free', priceUsd: null,
          windowShortSec: 86400, windowLongSec: 604800, hasMonth: false,
          allowanceUsd: {}, // no USD allowance: the cap is the 100M token/day quota
          est: { '7d': 5000 }, // request-equivalent the UI shows for that budget
        },
        {
          key: 'weekly_unlimited', name: 'Weekly Unlimited', priceUsd: '22',
          windowShortSec: 18000, windowLongSec: 604800, hasMonth: false,
          allowanceUsd: { '5h': '4.00', '7d': '22.00' }, // 30% / 100% split, as in plans.json
          est: { '5h': 9000, '7d': 30000 },
        },
      ];
      if (p === '/api/v1/plans/included-models') {
        const models = cat.map((m) => {
          const fam = m.provider || (m.id.includes('/') ? m.id.split('/')[0] : 'oc');
          const plansMap = {};
          for (const pl of planDefs) {
            plansMap[pl.key] = {
              available: true,
              estimatedRequests: pl.est,
              limitUsd: pl.allowanceUsd,
              firstSubscriptionEstimatedRequests: pl.est,
            };
          }
          return {
            id: m.id,
            name: m.name,
            family: fam,
            familyLabel: m.brand || fam.toUpperCase(),
            free: Boolean(m.isFree),
            channels: ['web', 'api'],
            plans: plansMap,
          };
        });
        return ok(res, {
          object: 'plan.included_models',
          typicalRequest: { inputTokens: 1000, outputTokens: 200, cacheReadTokens: 0 },
          plans: planDefs.map(({ est, ...rest }) => rest),
          models,
        });
      }
      const models = cat.map((m) => {
        const fam = m.provider || (m.id.includes('/') ? m.id.split('/')[0] : 'oc');
        const estimates = {};
        for (const pl of planDefs) {
          estimates[pl.key] = { available: true, ...pl.est, firstSubscription: pl.est };
        }
        return { id: m.id, name: m.name, family: fam, familyLabel: m.brand || fam.toUpperCase(), estimates };
      });
      return ok(res, {
        object: 'plan.request_estimates',
        typicalRequest: { inputTokens: 1000, outputTokens: 200, cacheReadTokens: 0 },
        plans: planDefs.map(({ key, name, windowShortSec, windowLongSec, hasMonth }) => ({ key, name, windowShortSec, windowLongSec, hasMonth })),
        models,
      });
    }
    if (method === 'GET' && p === '/api/v1/plans') {
      if (await serveStub(res, p)) return;
    }
    if (method === 'GET' && p === '/api/v1/pricing') {
      if (await serveStub(res, '/api/v1/plans')) return;
    }

    // 3. Dashboard AI Chat / Audio / Images -> 9Router using validated portal user + router key
    if (method === 'POST' && p === '/api/chat') {
      const rawBody = await readRawBody(req);
      const { db, user } = await authUser(req);
      if (!user) return fail(res, 401, 'Unauthorized');
      const keyObj = db.keys.find((k) => k.userId === user.id && k.isActive && !k.isSystemBotKey);
      if (!keyObj) return fail(res, 401, 'Please create an active API key first.');
      if (keyObj.expiresAt && Date.now() > Date.parse(keyObj.expiresAt)) return fail(res, 401, 'API key expired');
      if (!ipAllowed(keyObj, req)) return fail(res, 403, 'API key not allowed from this IP');
      rollKeySpendWindow(keyObj);
      if (keyObj.monthlySpendUsd != null && Number(keyObj.spend_30d || 0) >= Number(keyObj.monthlySpendUsd)) {
        return fail(res, 429, 'API key monthly spend limit reached');
      }
      const sysCfg = getSystemConfig(db);
      const rawPlan = (user.plan || 'free').toLowerCase();
      const planActive = rawPlan !== 'free' && user.planExpiresAt && Date.now() < Date.parse(user.planExpiresAt);
      const ownerPlan = planActive ? rawPlan : 'free';
      const hasActiveUnl = ownerPlan === 'weekly_unlimited';
      const userBalChat = Number(user.walletBalance || 0);
      if (user.role !== 'admin' && !hasActiveUnl && userBalChat < 0) {
        return fail(res, 402, 'Số dư ví đang âm. Vui lòng nạp tiền để thanh toán công nợ trước khi tiếp tục.');
      }
      const paidToWallet = userBalChat > 0;
      if (user.role !== 'admin' && !hasActiveUnl && !paidToWallet) {
        const freeGate = checkFreeTierAccess(db, user, clientIp(req));
        if (!freeGate.ok) {
          return fail(res, freeGate.status, freeGate.message);
        }
      }
      const planLimit = sysCfg.planLimits[ownerPlan] || sysCfg.planLimits.free;
      const rpmLimit = Number(keyObj.rpmLimit ?? planLimit.rpm ?? 0);
      const maxConc = Number(keyObj.maxConcurrency ?? planLimit.concurrency ?? 0);
      const reqSub = ipSubnetKey(clientIp(req));
      if (user.role !== 'admin' && rpmLimit > 0 && (
        isRateLimited(`keyrpm:${keyObj.id}`, rpmLimit, 60_000)
        || isRateLimited(`usrrpm:${user.id}`, rpmLimit, 60_000)
        || (ownerPlan === 'free' && reqSub !== 'local' && isRateLimited(`netrpm:${reqSub}`, rpmLimit * 2, 60_000))
      )) {
        return fail(res, 429, `Rate limit exceeded (${rpmLimit} RPM)`);
      }
      const curConc = activeUserStreams.get(user.id) || 0;
      if (user.role !== 'admin' && maxConc > 0 && curConc >= maxConc) {
        return fail(res, 429, `Too many concurrent requests (${curConc}/${maxConc})`);
      }
      const parsed = parseJsonSafe(rawBody);
      const model = parsed?.model;
      if (!craiModelAllowed(keyObj, model)) {
        return fail(res, 403, 'Model not allowed for this API key');
      }
      if (user.role !== 'admin' && rpmLimit > 0) {
        hitRateLimit(`keyrpm:${keyObj.id}`, rpmLimit, 60_000);
        hitRateLimit(`usrrpm:${user.id}`, rpmLimit, 60_000);
        if (ownerPlan === 'free' && reqSub !== 'local') hitRateLimit(`netrpm:${reqSub}`, rpmLimit * 2, 60_000);
      }
      let forwardBody = rawBody;
      if (parsed && parsed.stream === true && !parsed.stream_options) {
        try { forwardBody = Buffer.from(JSON.stringify({ ...parsed, stream_options: { include_usage: true } })); } catch {}
      }
      activeUserStreams.set(user.id, curConc + 1);
      try {
        const routerKey = await getRouterKey();
        return await proxyRawToRouter(req, res, '/v1/chat/completions', forwardBody, {
          overrideAuth: routerKey || keyObj.key,
          db,
          keyObj,
          model,
          inputChars: rawBody ? rawBody.length : 0,
          earlySse: parsed?.stream === true,
          billedToWallet: paidToWallet,
        });
      } finally {
        const uNow = (activeUserStreams.get(user.id) || 1) - 1;
        if (uNow <= 0) activeUserStreams.delete(user.id); else activeUserStreams.set(user.id, uNow);
      }
    }
    if (method === 'POST' && (p === '/api/audio/speech' || p === '/api/images/generations' || p === '/api/images/edits')) {
      const rawBody = await readRawBody(req);
      const { db, user } = await authUser(req);
      if (!user) return fail(res, 401, 'Unauthorized');
      const keyObj = db.keys.find((k) => k.userId === user.id && k.isActive && !k.isSystemBotKey);
      if (!keyObj) return fail(res, 401, 'Please create an active API key first.');
      if (keyObj.expiresAt && Date.now() > Date.parse(keyObj.expiresAt)) return fail(res, 401, 'API key expired');
      if (!ipAllowed(keyObj, req)) return fail(res, 403, 'API key not allowed from this IP');
      rollKeySpendWindow(keyObj);
      if (keyObj.monthlySpendUsd != null && Number(keyObj.spend_30d || 0) >= Number(keyObj.monthlySpendUsd)) {
        return fail(res, 429, 'API key monthly spend limit reached');
      }
      const parsed = rawBody ? parseJsonSafe(rawBody) : {};
      const reqModel = parsed?.model || (p.includes('audio') ? 'tts' : 'image');
      if (!craiModelAllowed(keyObj, reqModel)) {
        return fail(res, 403, 'Model not allowed for this API key');
      }
      const sysCfg = getSystemConfig(db);
      const rawPlan = (user.plan || 'free').toLowerCase();
      const planActive = rawPlan !== 'free' && user.planExpiresAt && Date.now() < Date.parse(user.planExpiresAt);
      const ownerPlan = planActive ? rawPlan : 'free';
      const hasActiveUnl = ownerPlan === 'weekly_unlimited';
      const userBalChat = Number(user.walletBalance || 0);
      if (user.role !== 'admin' && !hasActiveUnl && userBalChat < 0) {
        return fail(res, 402, 'Số dư ví đang âm. Vui lòng nạp tiền để thanh toán công nợ trước khi tiếp tục.');
      }
      const paidToWallet = userBalChat > 0;
      if (user.role !== 'admin' && !hasActiveUnl && !paidToWallet) {
        const freeGate = checkFreeTierAccess(db, user, clientIp(req));
        if (!freeGate.ok) {
          return fail(res, freeGate.status, freeGate.message);
        }
      }
      const planLimit = sysCfg.planLimits[ownerPlan] || sysCfg.planLimits.free;
      const rpmLimit = Number(keyObj.rpmLimit ?? planLimit.rpm ?? 0);
      const maxConc = Number(keyObj.maxConcurrency ?? planLimit.concurrency ?? 0);
      const reqSub = ipSubnetKey(clientIp(req));
      if (user.role !== 'admin' && rpmLimit > 0 && (
        isRateLimited(`keyrpm:${keyObj.id}`, rpmLimit, 60_000)
        || isRateLimited(`usrrpm:${user.id}`, rpmLimit, 60_000)
        || (ownerPlan === 'free' && reqSub !== 'local' && isRateLimited(`netrpm:${reqSub}`, rpmLimit * 2, 60_000))
      )) {
        return fail(res, 429, `Rate limit exceeded (${rpmLimit} RPM)`);
      }
      const curConc = activeUserStreams.get(user.id) || 0;
      if (user.role !== 'admin' && maxConc > 0 && curConc >= maxConc) {
        return fail(res, 429, `Too many concurrent requests (${curConc}/${maxConc})`);
      }
      if (user.role !== 'admin' && rpmLimit > 0) {
        hitRateLimit(`keyrpm:${keyObj.id}`, rpmLimit, 60_000);
        hitRateLimit(`usrrpm:${user.id}`, rpmLimit, 60_000);
        if (ownerPlan === 'free' && reqSub !== 'local') hitRateLimit(`netrpm:${reqSub}`, rpmLimit * 2, 60_000);
      }
      activeUserStreams.set(user.id, curConc + 1);
      try {
        const routerKey = await getRouterKey();
        return await proxyRawToRouter(req, res, p.replace(/^\/api/, '/v1') + stripKeyParam(url.search), rawBody, {
          overrideAuth: routerKey || keyObj.key,
          db,
          keyObj,
          model: reqModel,
          inputChars: rawBody ? rawBody.length : 0,
          billedToWallet: paidToWallet,
        });
      } finally {
        const uNow = (activeUserStreams.get(user.id) || 1) - 1;
        if (uNow <= 0) activeUserStreams.delete(user.id); else activeUserStreams.set(user.id, uNow);
      }
    }

    // 3a-bis. Internal lookup/provision of Portal API key for linked Telegram user (localhost-only)
    if (p === '/api/_internal/tg-chat-key' && req.method === 'GET') {
      const ra = String(req.socket?.remoteAddress || '');
      const isLoop = ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1';
      if (!isLoop || req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']) {
        return fail(res, 403, 'Forbidden');
      }
      const chatId = String(url.searchParams.get('chat_id') || '').trim();
      if (!chatId) return fail(res, 400, 'Missing chat_id');
      const db = await getDb();
      const targetUser = db.users.find((u) => u.telegramId && String(u.telegramId) === chatId);
      if (!targetUser) return ok(res, { linked: false });
      let keyObj = db.keys.find((k) => k.userId === targetUser.id && k.isSystemBotKey === true && k.isActive !== false && !k.revokedAt);
      if (!keyObj) {
        const now = new Date().toISOString();
        keyObj = {
          id: 'key_' + randomBytes(8).toString('hex'),
          userId: targetUser.id,
          name: 'Telegram Bot Internal',
          key: 'sk-' + randomBytes(24).toString('hex'),
          isActive: true,
          isSystemBotKey: true,
          spend_30d: 0,
          monthlySpendUsd: null,
          expiresAt: null,
          allowedIps: [],
          createdAt: now,
        };
        db.keys.push(keyObj);
        await saveDb(db);
      }
      const freeStat = getDailyFreeUsage(db, targetUser.id, '127.0.0.1', targetUser.telegramId);
      return ok(res, {
        linked: true,
        email: targetUser.email,
        apiKey: keyObj.key,
        walletBalance: Number(targetUser.walletBalance || 0),
        freeUsedTokens: Number(freeStat.used || 0),
        freeLimitTokens: Number(freeStat.limit || 100_000_000),
        bonusFreeTokens: Number(targetUser.bonusFreeTokens || 0),
      });
    }

    // 3a-ter. Internal grant of bonus free tokens from Telegram referral (localhost-only)
    if (p === '/api/_internal/tg-bonus-tokens' && req.method === 'POST') {
      const ra = String(req.socket?.remoteAddress || '');
      const isLoop = ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1';
      if (!isLoop || req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']) {
        return fail(res, 403, 'Forbidden');
      }
      const body = parseJsonSafe(await readRawBody(req));
      const chatId = String(body.chatId || '').trim();
      const tokens = Math.max(0, Math.round(Number(body.tokens || 0)));
      if (!chatId || !tokens) return fail(res, 400, 'Missing chatId or tokens');
      const db = await getDb();
      const targetUser = db.users.find((u) => u.telegramId && String(u.telegramId) === chatId);
      if (!targetUser) return ok(res, { granted: false, reason: 'not_linked' });
      targetUser.bonusFreeTokens = Number(targetUser.bonusFreeTokens || 0) + tokens;
      await saveDb(db);
      return ok(res, { granted: true, bonusFreeTokens: targetUser.bonusFreeTokens });
    }

    // 3a. Internal Telegram <-> Portal account linking (localhost-only)
    if (p === '/api/_internal/link-telegram' && req.method === 'POST') {
      const ra = String(req.socket?.remoteAddress || '');
      const isLoop = ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1';
      if (!isLoop || req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']) {
        return fail(res, 403, 'Forbidden');
      }
      const body = parseJsonSafe(await readRawBody(req));
      const code = String(body.code || '').replace(/^link_/i, '').trim().toLowerCase();
      const chatId = String(body.chatId || '').trim();
      const username = String(body.username || '').trim();
      if (!code || !chatId) return fail(res, 400, 'Thiếu mã xác thực hoặc Chat ID.');
      const db = await getDb();
      const targetUser = db.users.find((u) => u.tgLinkCode && String(u.tgLinkCode).toLowerCase() === code);
      if (!targetUser) return fail(res, 404, 'Mã xác thực không hợp lệ hoặc đã hết hạn.');
      const existingOwner = db.users.find((u) => u.telegramId && String(u.telegramId) === chatId && u.id !== targetUser.id);
      if (existingOwner) {
        return fail(res, 409, 'Tài khoản Telegram này đã liên kết với một tài khoản Portal khác (mỗi Telegram chỉ dùng cho 1 tài khoản Free)!');
      }
      targetUser.telegramVerified = true;
      targetUser.telegramId = chatId;
      targetUser.telegramUsername = username || targetUser.telegramUsername || null;
      targetUser.tgLinkCode = null;
      await saveDb(db);
      return ok(res, { linked: true, email: targetUser.email, userId: targetUser.id });
    }

    // 3b. Admin APIs (/api/_crai-admin/*) for managing CRAI portal users & redeem codes
    if (p.startsWith('/api/_crai-admin/')) {
      const db = await getDb();
      const cookies = parseCookies(req.headers.cookie || '');
      const adminTok = verifyToken(db.secret, cookies.crai_admin);
      const ra = String(req.socket?.remoteAddress || '');
      const isLoop = ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1';
      const isDirectLocal = isLoop && !req.headers['cf-connecting-ip'] && !req.headers['x-forwarded-for'];
      const cfJwtRaw = String(req.headers['cf-access-jwt-assertion'] || '').trim();
      let isCfAccess = false;
      if (isLoop && cfJwtRaw) {
        try {
          const parts = cfJwtRaw.split('.');
          if (parts.length === 3) {
            const hdr = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
            const pl = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
            const nowSec = Math.floor(Date.now() / 1000);
            const teamDomainEnv = String(process.env.CF_ACCESS_TEAM_DOMAIN || process.env.CF_ACCESS_TEAM || '').trim();
            const expectedIss = (teamDomainEnv || 'https://white-sun-32c4.cloudflareaccess.com').replace(/\/+$/, '');
            const allowedAdminEmail = (process.env.CF_ACCESS_ADMIN_EMAIL || 'vanlong842008@gmail.com').toLowerCase();
            const expectedAud = String(process.env.CF_ACCESS_AUD || '').trim();
            // When the team domain is configured, AUD must be configured too and must
            // match: without it any Access app token from the same team (same signer,
            // same email) would open the admin API. Unset AUD + set team = fail closed.
            const audRequired = Boolean(teamDomainEnv || expectedAud);
            const audOk = expectedAud
              ? (Array.isArray(pl?.aud) ? pl.aud.includes(expectedAud) : pl?.aud === expectedAud)
              : !audRequired;
            const nbfOk = pl?.nbf == null || (Number.isFinite(Number(pl.nbf)) && Number(pl.nbf) <= nowSec + 60);
            if (hdr?.alg === 'RS256' && typeof hdr?.kid === 'string' && hdr.kid && pl?.iss === expectedIss && audOk && nbfOk && Number(pl?.exp) > nowSec && String(pl?.email || '').toLowerCase() === allowedAdminEmail) {
              if (!globalThis.__cfAccessJwks || Date.now() - (globalThis.__cfAccessJwksAt || 0) > 3600_000) {
                const jr = await fetch(`${expectedIss}/cdn-cgi/access/certs`, { signal: AbortSignal.timeout(5000) });
                if (jr.ok) {
                  globalThis.__cfAccessJwks = await jr.json();
                  globalThis.__cfAccessJwksAt = Date.now();
                }
              }
              const keys = globalThis.__cfAccessJwks?.keys || [];
              const jwk = keys.find((k) => k.kid === hdr.kid && k.kty === 'RSA' && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig'));
              if (jwk) {
                const pubKey = createPublicKey({ key: jwk, format: 'jwk' });
                const sigOk = cryptoVerify('RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`), pubKey, Buffer.from(parts[2], 'base64url'));
                if (sigOk) isCfAccess = true;
              }
            }
          }
        } catch {}
      }
      const adminTv = Number(db.adminTokenVersion || 1);
      const isAuthed = Boolean(isCfAccess || (adminTok && adminTok.uid === '__admin__' && Number(adminTok.tv || 1) === adminTv && db.adminPassHash));

      if (p === '/api/_crai-admin/status' && method === 'GET') {
        return ok(res, { needsSetup: !db.adminPassHash, setupAllowed: isDirectLocal && !db.adminPassHash, authenticated: isAuthed, viaEmail: isCfAccess });
      }
      if (p === '/api/_crai-admin/logout' && method === 'POST') {
        if (adminTok && adminTok.uid === '__admin__' && Number(adminTok.tv || 1) === adminTv) {
          db.adminTokenVersion = adminTv + 1;
          await saveDb(db);
        }
        return ok(res, { loggedOut: true }, { 'set-cookie': `crai_admin=; Max-Age=0; ${cookieFlags(req)}` });
      }
      const body = method === 'GET' ? {} : parseJsonSafe(await readRawBody(req));
      if (p === '/api/_crai-admin/setup' && method === 'POST') {
        if (!isDirectLocal) return fail(res, 403, 'Setup only allowed from direct localhost');
        if (db.adminPassHash) return fail(res, 400, 'Admin password already configured');
        const pw = String(body.password || '');
        if (pw.length < 6) return fail(res, 400, 'Password must be at least 6 characters');
        db.adminPassHash = await hashPassword(pw);
        db.adminTokenVersion = adminTv;
        await saveDb(db);
        const tok = signToken(db.secret, { id: '__admin__', tokenVersion: adminTv }, 'admin');
        return ok(res, { configured: true }, { 'set-cookie': `crai_admin=${tok}; Max-Age=86400; ${cookieFlags(req)}` });
      }
      if (p === '/api/_crai-admin/login' && method === 'POST') {
        if (!db.adminPassHash) return fail(res, 400, 'Setup required first');
        const ip = clientIp(req);
        if (hitRateLimit('admin-login:' + ip, 20, 60_000) || hitRateLimit('admin-login:global', 30, 900_000)) return fail(res, 429, 'Too many attempts');
        const pw = String(body.password || '');
        const valid = await verifyPassword(pw, db.adminPassHash);
        if (!valid) {
          return fail(res, 401, 'Invalid admin password');
        }
        const tok = signToken(db.secret, { id: '__admin__', tokenVersion: adminTv }, 'admin');
        return ok(res, { authenticated: true }, { 'set-cookie': `crai_admin=${tok}; Max-Age=86400; ${cookieFlags(req)}` });
      }
      if (!isAuthed) return fail(res, 401, 'Unauthorized');

      if (p === '/api/_crai-admin/password' && method === 'POST') {
        const cur = String(body.currentPassword || '');
        const nw = String(body.newPassword || '');
        if (!(await verifyPassword(cur, db.adminPassHash))) return fail(res, 401, 'Current password incorrect');
        if (nw.length < 6) return fail(res, 400, 'New password must be at least 6 characters');
        db.adminPassHash = await hashPassword(nw);
        db.adminTokenVersion = adminTv + 1;
        await saveDb(db);
        const tok = signToken(db.secret, { id: '__admin__', tokenVersion: db.adminTokenVersion }, 'admin');
        return ok(res, { updated: true }, { 'set-cookie': `crai_admin=${tok}; Max-Age=86400; ${cookieFlags(req)}` });
      }
      if (p === '/api/_crai-admin/export' && method === 'GET') {
        const safeExport = {
          ...db,
          secret: '[REDACTED]',
          adminPassHash: '[REDACTED]',
          systemConfig: {
            ...(db.systemConfig || {}),
            telegramBotToken: db.systemConfig?.telegramBotToken ? '[REDACTED]' : '',
            webhookSecret: db.systemConfig?.webhookSecret ? '[REDACTED]' : '',
          },
          users: (db.users || []).map(({ passwordHash, totpSecret, pendingTotpSecret, backupCodes, deleteOtpHash, twoFactorSecret, twoFactorBackupCodes, ...u }) => u),
          keys: (db.keys || []).map((k) => ({ ...k, key: k.key ? `...${String(k.key).slice(-6)}` : '' })),
        };
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'content-disposition': `attachment; filename="crai-portal-${new Date().toISOString().slice(0, 10)}.json"`,
          'cache-control': 'no-store',
          ...SEC_HEADERS,
        });
        res.end(JSON.stringify(safeExport, null, 2));
        return;
      }
      if (p === '/api/_crai-admin/overview' && method === 'GET') {
        // Quota day is GMT+7 (vnDayKey); a UTC prefix here showed yesterday's numbers
        // between 00:00 and 07:00 local time.
        const vnToday = vnDayKey();
        const vnWin = vnDayWindowMs(vnToday);
        const tokensToday = getTokensUsedOnDay(db, vnToday, null);
        const userById = new Map(db.users.map((u) => [u.id, u]));
        const [wpRes, rmList, catItems] = await Promise.all([
          fetch(`${ROUTER_URL}/api/warp-pool`, { signal: AbortSignal.timeout(2000) }).then((r) => r.ok ? r.json() : null).catch(() => null),
          liveRouterModels().catch(() => []),
          catalog().catch(() => []),
        ]);
        const users = db.users.map((u) => ({
          id: u.id,
          email: u.email,
          name: u.name,
          role: u.role || 'user',
          signupIp: u.signupIp || null,
          signupSubnet: u.signupSubnet || null,
          plan: u.plan || 'free',
          planExpiresAt: u.planExpiresAt || null,
          walletBalance: Number(u.walletBalance || 0),
          disabled: Boolean(u.disabled),
          twoFactorEnabled: Boolean(u.twoFactorEnabled),
          createdAt: u.createdAt,
          keysCount: db.keys.filter((k) => k.userId === u.id && !k.isSystemBotKey).length,
          tokensToday: getFreeTokensUsedToday(db, u.id),
          sessionsCount: db.sessions.filter((s) => s.userId === u.id && !s.revoked).length,
        }));
        const keys = db.keys.filter((k) => !k.isSystemBotKey).map((k) => ({
          id: k.id,
          userId: k.userId,
          userEmail: userById.get(k.userId)?.email || 'unknown',
          name: k.name,
          suffix: String(k.key || '').slice(-4),
          isActive: Boolean(k.isActive),
          spend30d: Number(k.spend_30d || 0),
          monthlySpendUsd: k.monthlySpendUsd ?? null,
          createdAt: k.createdAt,
          lastUsedAt: k.lastUsedAt || null,
        }));
        const envTable = getRedeemTable();
        const redeemCodes = [
          ...db.redeemCodes.map((r) => ({
            code: r.code,
            amountUsd: Number(r.amountUsd || 0),
            maxUses: Number(r.maxUses || 1),
            usedCount: Array.isArray(r.usedBy) ? r.usedBy.length : 0,
            createdAt: r.createdAt || null,
            fromEnv: false,
          })),
          ...Object.entries(envTable).map(([code, amt]) => ({
            code,
            amountUsd: Number(amt),
            maxUses: 1,
            usedCount: Object.hasOwn(db.usedRedeemCodes, code) && db.usedRedeemCodes[code] ? 1 : 0,
            fromEnv: true,
          })),
        ];
        const transactions = db.transactions.slice(0, 100).map((t) => ({
          ...t,
          userEmail: userById.get(t.userId)?.email || 'unknown',
        }));
        const logs = db.logs.slice(0, 120).map((l) => ({
          ...l,
          userEmail: userById.get(l.userId)?.email || 'unknown',
        }));
        const sysCfg = getSystemConfig(db);
        const backups = await listBackups();
        let activeStreams = 0;
        for (const v of activeUserStreams.values()) activeStreams += v;
        const vnDay = vnDayKey();
        const dayBucket = (db.dailyFreeUsage && db.dailyFreeUsage[vnDay]) || {};
        const freeCap = getFreeCap(db);
        const ipQuotas = Object.entries(dayBucket)
          .filter(([k]) => k.startsWith('net:'))
          .map(([k, tokens]) => ({
            subnet: k.slice(4),
            tokens: Number(tokens || 0),
            limit: freeCap,
            pct: freeCap > 0 ? Math.min(100, Math.round((Number(tokens || 0) / freeCap) * 1000) / 10) : 0,
          }))
          .sort((a, b) => b.tokens - a.tokens);
        let runtimeFlags = { webClosed: false, tgPaidMode: true, tgMaintenance: false };
        try {
          const envRaw = await readFile(process.env.TG_ENV_FILE || '/opt/crai/.tg.env', 'utf8');
          runtimeFlags = {
            webClosed: /^\s*CRAI_WEB_CLOSED\s*=\s*['"]?1['"]?\s*$/m.test(envRaw),
            tgPaidMode: /^\s*TG_PAID_MODE\s*=\s*['"]?(1|true)['"]?\s*$/mi.test(envRaw),
            tgMaintenance: /^\s*TG_MAINTENANCE\s*=\s*['"]?(1|true|on|yes)['"]?\s*$/mi.test(envRaw),
          };
        } catch {}
        const telegramBot = listWalletsAdmin();
        return ok(res, {
          stats: {
            users: db.users.length,
            keys: db.keys.length,
            activeKeys: db.keys.filter((k) => k.isActive).length,
            tokensToday,
            requestsToday: db.logs.filter((l) => {
              const ms = Date.parse(l.createdAt);
              return vnWin && Number.isFinite(ms) && ms >= vnWin.startMs && ms < vnWin.endMs;
            }).length,
            totalBalanceUsd: db.users.reduce((s, u) => s + Number(u.walletBalance || 0), 0),
            freeTokenLimit: freeCap,
            routerOnline: Boolean(wpRes || (Array.isArray(rmList) && rmList.length > 0)),
            routerModels: (Array.isArray(rmList) && rmList.length > 0) ? rmList.length : (Array.isArray(catItems) ? catItems.length : 0),
            warpPool: wpRes ? { poolSize: wpRes.poolSize, initialized: wpRes.initialized, activeIp: wpRes.activeSlot?.ip || null } : null,
            activeStreams,
          },
          users,
          keys,
          redeemCodes,
          transactions,
          logs,
          notifications: db.notifications.slice(0, 50),
          systemConfig: {
            ...sysCfg,
            telegramBotToken: sysCfg.telegramBotToken ? '••••' + sysCfg.telegramBotToken.slice(-6) : '',
            hasTelegramToken: Boolean(sysCfg.telegramBotToken),
            webhookSecret: sysCfg.webhookSecret ? '••••' + sysCfg.webhookSecret.slice(-4) : '',
            hasWebhookSecret: Boolean(sysCfg.webhookSecret),
          },
          backups,
          systemAlerts: (db.systemAlerts || []).slice(0, 30),
          telegramBot,
          ipQuotas,
          vnDay,
          runtimeFlags,
        });
      }
      if (p === '/api/_crai-admin/settings' && method === 'POST') {
        if (body.freeTokenLimit !== undefined) {
          const lim = Number(body.freeTokenLimit);
          if (!Number.isFinite(lim) || lim < 0) return fail(res, 400, 'Invalid token limit');
          db.freeTokenLimit = Math.floor(lim);
        }
        db.systemConfig ||= {};
        if (body.planLimits && typeof body.planLimits === 'object') {
          const nextPl = { ...(db.systemConfig.planLimits || {}) };
          for (const planName of ['free', 'starter', 'pro', 'ultra', 'enterprise', 'weekly_unlimited']) {
            if (body.planLimits[planName]) {
              const rv = Number(body.planLimits[planName].rpm);
              const cv = Number(body.planLimits[planName].concurrency);
              const r = Number.isFinite(rv) ? Math.max(0, Math.min(2000, Math.floor(rv))) : 0;
              const c = Number.isFinite(cv) ? Math.max(0, Math.min(200, Math.floor(cv))) : 0;
              nextPl[planName] = { rpm: r, concurrency: c };
            }
          }
          db.systemConfig.planLimits = nextPl;
        }
        if (typeof body.telegramBotToken === 'string' && body.telegramBotToken.trim() && !body.telegramBotToken.startsWith('••••')) {
          db.systemConfig.telegramBotToken = body.telegramBotToken.trim().slice(0, 200);
        }
        if (body.telegramBotToken === '') db.systemConfig.telegramBotToken = '';
        if (typeof body.telegramChatId === 'string') db.systemConfig.telegramChatId = body.telegramChatId.trim().slice(0, 64);
        if (typeof body.alertsEnabled === 'boolean') db.systemConfig.alertsEnabled = body.alertsEnabled;
        if (typeof body.webhookSecret === 'string' && body.webhookSecret.trim() && !body.webhookSecret.startsWith('••••')) {
          db.systemConfig.webhookSecret = body.webhookSecret.trim().slice(0, 128);
        }
        if (body.vndPerUsd !== undefined) {
          const rate = Number(body.vndPerUsd);
          if (Number.isFinite(rate) && rate >= 1000) db.systemConfig.vndPerUsd = Math.round(rate);
        }
        if (typeof body.bankId === 'string') db.systemConfig.bankId = body.bankId.trim().slice(0, 32);
        if (typeof body.bankAccount === 'string') db.systemConfig.bankAccount = body.bankAccount.trim().slice(0, 64);
        if (typeof body.bankOwner === 'string') db.systemConfig.bankOwner = body.bankOwner.trim().slice(0, 120);
        // 2-way sync VietQR bank config to Telegram Bot wallet automatically
        if (typeof body.bankId === 'string' || typeof body.bankAccount === 'string' || typeof body.bankOwner === 'string') {
          setWalletConfig({
            ...(typeof body.bankId === 'string' ? { bankId: db.systemConfig.bankId } : {}),
            ...(typeof body.bankAccount === 'string' ? { bankAccount: db.systemConfig.bankAccount } : {}),
            ...(typeof body.bankOwner === 'string' ? { bankName: db.systemConfig.bankOwner } : {}),
          });
        }
        if (body.backupIntervalMin !== undefined) {
          const bi = Number(body.backupIntervalMin);
          if (Number.isFinite(bi) && bi >= 5) db.systemConfig.backupIntervalMin = Math.round(bi);
        }
        await saveDb(db);
        return ok(res, { freeTokenLimit: getFreeCap(db), saved: true });
      }
      if (p === '/api/_crai-admin/tg-bot' && method === 'POST') {
        const act = String(body.action || '');
        if (act === 'setConfig') {
          const updated = setWalletConfig({
            chatPriceVnd: body.chatPriceVnd,
            sandboxPriceVnd: body.sandboxPriceVnd,
          });
          return ok(res, { config: updated });
        }
        if (act === 'addBal') {
          const cid = String(body.chatId || '').trim();
          const amt = Number(body.amountVnd || 0);
          if (!cid || !Number.isFinite(amt) || amt === 0) return fail(res, 400, 'Invalid chatId or amountVnd');
          const r = creditWallet(cid, amt, 'Admin Web adjustment');
          return ok(res, r);
        }
        if (act === 'addTurns') {
          const cid = String(body.chatId || '').trim();
          const dc = Number(body.chatTurns || 0);
          const dv = Number(body.vmTurns || 0);
          if (!cid || (!dc && !dv)) return fail(res, 400, 'Invalid chatId or turns');
          const r = addBonusTurns(cid, dc, dv);
          return ok(res, r);
        }
        if (act === 'ban' || act === 'unban') {
          const cid = String(body.chatId || '').trim();
          if (!cid) return fail(res, 400, 'Invalid chatId');
          const banned = setBanned(cid, act === 'ban');
          return ok(res, { chatId: cid, banned });
        }
        if (act === 'genKey') {
          const amt = Number(body.amountVnd || 0);
          const maxUses = Number(body.maxUses || 1);
          const k = createRedeemCode(amt, maxUses, String(body.code || ''));
          if (!k) return fail(res, 400, 'Invalid amountVnd');
          return ok(res, k);
        }
        return fail(res, 400, 'Unknown tg-bot action');
      }
      if (p === '/api/_crai-admin/ip-quota-reset' && method === 'POST') {
        const vnDay = vnDayKey();
        const subnet = String(body.subnet || '').trim();
        if (db.dailyFreeUsage && db.dailyFreeUsage[vnDay]) {
          if (subnet === '__all__') {
            db.dailyFreeUsage[vnDay] = {};
          } else if (subnet) {
            delete db.dailyFreeUsage[vnDay][`net:${subnet}`];
            for (const k of Object.keys(db.dailyFreeUsage[vnDay])) {
              if (k.startsWith('ip:') && ipSubnetKey(k.slice(3)) === subnet) {
                delete db.dailyFreeUsage[vnDay][k];
              }
            }
          }
          await saveDb(db);
        }
        return ok(res, { reset: subnet || '__all__', day: vnDay });
      }
      if (p === '/api/_crai-admin/runtime-flags' && method === 'POST') {
        try {
          const envPath = process.env.TG_ENV_FILE || '/opt/crai/.tg.env';
          const raw = await readFile(envPath, 'utf8').catch(() => '');
          const lines = raw.split(/\r?\n/).filter((l) => {
            if (!l.includes('=') || l.trim().startsWith('#')) return true;
            const k = l.split('=', 1)[0].trim();
            if (body.webClosed !== undefined && k === 'CRAI_WEB_CLOSED') return false;
            if (body.tgPaidMode !== undefined && k === 'TG_PAID_MODE') return false;
            if (body.tgMaintenance !== undefined && k === 'TG_MAINTENANCE') return false;
            return true;
          });
          if (body.webClosed !== undefined) lines.push(`CRAI_WEB_CLOSED=${body.webClosed ? '1' : '0'}`);
          if (body.tgPaidMode !== undefined) lines.push(`TG_PAID_MODE=${body.tgPaidMode ? '1' : '0'}`);
          if (body.tgMaintenance !== undefined) lines.push(`TG_MAINTENANCE=${body.tgMaintenance ? '1' : '0'}`);
          await writeFile(envPath, lines.filter((x, i, a) => x !== '' || i < a.length - 1).join('\n') + '\n', 'utf8');
          return ok(res, { saved: true });
        } catch (err) {
          return fail(res, 500, 'Failed to update runtime flags');
        }
      }
      if (p === '/api/_crai-admin/backup' && method === 'POST') {
        const sendTg = Boolean(body.sendTelegram);
        const snap = await runBackupSnapshot('manual', sendTg);
        return ok(res, snap);
      }
      if (p === '/api/_crai-admin/alert-test' && method === 'POST') {
        const cfg = getSystemConfig(db);
        const r = await sendTelegram(cfg, `[CRAI Test] Cảnh báo Telegram hoạt động (${new Date().toISOString()})`);
        if (!r.ok) return fail(res, 400, r.error || 'Telegram send failed');
        return ok(res, { sent: true });
      }
      if (p === '/api/_crai-admin/notify' && method === 'POST') {
        const title = String(body.title || '').trim().slice(0, 120);
        const message = String(body.message || '').trim().slice(0, 1000);
        const target = String(body.userId || 'all');
        if (!title || !message) return fail(res, 400, 'Title and message required');
        const targets = target === 'all' ? db.users : db.users.filter((u) => u.id === target);
        if (targets.length === 0) return fail(res, 404, 'No matching user');
        const now = new Date().toISOString();
        for (const tu of targets) {
          db.notifications.unshift({ id: 'ntf_' + randomBytes(6).toString('hex'), userId: tu.id, title, message, createdAt: now, read: false });
          if (target === 'all') tu.announcementsSeenAt = null;
        }
        if (db.notifications.length > 500) db.notifications.length = 500;
        await saveDb(db);
        return ok(res, { sent: targets.length });
      }
      if (p === '/api/_crai-admin/key' && method === 'POST') {
        const k = db.keys.find((x) => x.id === body.keyId);
        if (!k) return fail(res, 404, 'Key not found');
        // The Telegram bridge key is created and rotated by the portal itself;
        // toggling or deleting it from the admin panel silently breaks bot usage.
        if (k.isSystemBotKey) return fail(res, 403, 'Key hệ thống (Telegram bridge) không thao tác được từ Admin');
        if (body.action === 'toggle') {
          k.isActive = !k.isActive;
          k.adminRevoked = !k.isActive;
          await saveDb(db);
          return ok(res, { isActive: k.isActive });
        }
        if (body.action === 'set-limit') {
          const lim = body.monthlySpendUsd === null || body.monthlySpendUsd === '' ? null : Number(body.monthlySpendUsd);
          if (lim !== null && (!Number.isFinite(lim) || lim < 0)) return fail(res, 400, 'Invalid spend limit');
          k.monthlySpendUsd = lim;
          k.adminMonthlySpendUsd = lim;
          await saveDb(db);
          return ok(res, { monthlySpendUsd: k.monthlySpendUsd });
        }
        if (body.action === 'delete') {
          db.keys = db.keys.filter((x) => x.id !== k.id);
          await saveDb(db);
          return ok(res, { deleted: true });
        }
        return fail(res, 400, 'Unknown action');
      }
      if (p === '/api/_crai-admin/user' && method === 'POST') {
        if (body.action === 'create') {
          const email = capField(body.email, 254, true).toLowerCase();
          const name = capField(body.name || email.split('@')[0], 80, true);
          const pw = String(body.password || '');
          const plan = PURCHASABLE_PLANS.has(body.plan) ? body.plan : 'free';
          const wallet = Math.max(0, Number(body.walletBalance || 0) || 0);
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(res, 400, 'Invalid email');
          if (pw.length < 8) return fail(res, 400, 'Password must be >= 8 chars');
          if (db.users.some((x) => x.email === email)) return fail(res, 409, 'Email already exists');
          const now = new Date().toISOString();
          const uNew = {
            id: 'usr_' + randomBytes(8).toString('hex'),
            email,
            name,
            displayName: name,
            username: 'user_' + randomBytes(4).toString('hex'),
            bio: '', company: '', website: '', timezone: 'UTC', avatarUrl: null,
            passwordHash: await hashPassword(pw),
            tokenVersion: 1,
            twoFactorEnabled: false, twoFactorSecret: null, twoFactorBackupCodes: [],
            plan,
            planExpiresAt: plan === 'free' ? null : new Date(Date.now() + (plan === 'weekly_unlimited' ? 7 : 30) * 86400 * 1000).toISOString(),
            walletBalance: Number(wallet.toFixed(2)),
            telegramVerified: false,
            createdAt: now,
          };
          const rawKey = 'sk-' + randomBytes(24).toString('hex');
          db.users.push(uNew);
          db.keys.push({
            id: 'key_' + randomBytes(8).toString('hex'),
            userId: uNew.id,
            name: 'Default key',
            key: rawKey,
            createdAt: now,
            lastUsedAt: null,
            isActive: true,
            spend_30d: 0,
            monthlySpendUsd: null,
            expiresAt: null,
            allowedIps: [],
          });
          await saveDb(db);
          return ok(res, { user: publicUser(uNew), apiKey: rawKey });
        }
        const u = db.users.find((x) => x.id === body.userId);
        if (!u) return fail(res, 404, 'User not found');
        if (body.action === 'disable-2fa') {
          u.twoFactorEnabled = false; u.totpSecret = null; u.pendingTotpSecret = null; u.backupCodes = []; u.twoFactorSecret = null; u.twoFactorBackupCodes = [];
          await saveDb(db);
          return ok(res, { twoFactorEnabled: false });
        }
        if (body.action === 'revoke-sessions') {
          u.tokenVersion = (u.tokenVersion || 1) + 1;
          for (const s of db.sessions) if (s.userId === u.id) s.revoked = true;
          await saveDb(db);
          return ok(res, { revoked: true });
        }
        if (body.action === 'create-key') {
          const kName = capField(body.name || 'Admin key', 60, true) || 'Admin key';
          const rawKey = 'sk-' + randomBytes(24).toString('hex');
          db.keys.push({
            id: 'key_' + randomBytes(8).toString('hex'),
            userId: u.id,
            name: kName,
            key: rawKey,
            createdAt: new Date().toISOString(),
            lastUsedAt: null,
            isActive: true,
            spend_30d: 0,
            monthlySpendUsd: null,
            expiresAt: null,
            allowedIps: [],
          });
          await saveDb(db);
          return ok(res, { plaintext: rawKey });
        }
        if (body.action === 'adjust-wallet') {
          const amt = Number(body.amountUsd);
          if (!Number.isFinite(amt) || amt === 0) return fail(res, 400, 'Invalid amount');
          const prevBal = Number(u.walletBalance || 0);
          const nextBal = Number((prevBal + amt).toFixed(6));
          const actualDelta = Number((nextBal - prevBal).toFixed(6));
          if (actualDelta === 0) return fail(res, 400, 'Invalid amount');
          u.walletBalance = nextBal;
          db.transactions.unshift({
            id: 'tx_' + randomBytes(6).toString('hex'),
            userId: u.id,
            createdAt: new Date().toISOString(),
            type: actualDelta >= 0 ? 'credit' : 'debit',
            description: actualDelta >= 0 ? 'Admin credit' : 'Admin adjustment',
            reference: 'admin',
            amountCents: Math.round(actualDelta * 100),
            balanceAfterCents: Math.round(nextBal * 100),
          });
          await saveDb(db);
          return ok(res, { walletBalance: u.walletBalance });
        }
        if (body.action === 'set-plan') {
          const plan = String(body.plan || 'free').trim().toLowerCase();
          // Only the sellable plans can be assigned. Legacy rows (starter/pro/ultra/
          // enterprise) stay readable and keep their limits, but cannot be re-applied.
          if (!PURCHASABLE_PLANS.has(plan)) return fail(res, 400, `Gói "${plan}" không còn được bán. Hiện chỉ có: free, weekly_unlimited.`);
          u.plan = plan;
          u.planExpiresAt = plan === 'free' ? null : new Date(Date.now() + 7 * 86400 * 1000).toISOString();
          await saveDb(db);
          return ok(res, { plan: u.plan });
        }
        if (body.action === 'toggle-disable') {
          u.disabled = Boolean(body.disabled);
          if (u.disabled) u.tokenVersion = (u.tokenVersion || 1) + 1;
          await saveDb(db);
          return ok(res, { disabled: u.disabled });
        }
        if (body.action === 'reset-password') {
          const npw = String(body.newPassword || '');
          if (npw.length < 8) return fail(res, 400, 'Password must be at least 8 characters');
          u.passwordHash = await hashPassword(npw);
          u.tokenVersion = (u.tokenVersion || 1) + 1;
          await saveDb(db);
          return ok(res, { updated: true });
        }
        if (body.action === 'delete') {
          db.users = db.users.filter((x) => x.id !== u.id);
          db.keys = db.keys.filter((k) => k.userId !== u.id);
          db.sessions = db.sessions.filter((s) => s.userId !== u.id);
          await saveDb(db);
          return ok(res, { deleted: true });
        }
        return fail(res, 400, 'Unknown action');
      }
      if (p === '/api/_crai-admin/redeem' && method === 'POST') {
        if (body.action === 'create') {
          const code = String(body.code || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
          const amountUsd = Number(body.amountUsd);
          const maxUses = Math.max(1, Math.floor(Number(body.maxUses || 1)));
          if (!code || !Number.isFinite(amountUsd) || amountUsd <= 0) return fail(res, 400, 'Invalid code or amount');
          if (db.redeemCodes.some((r) => r.code === code)) return fail(res, 400, 'Code already exists');
          db.redeemCodes.unshift({ code, amountUsd: Number(amountUsd.toFixed(2)), maxUses, usedBy: [], createdAt: new Date().toISOString() });
          await saveDb(db);
          return ok(res, { created: code });
        }
        if (body.action === 'delete') {
          const code = String(body.code || '').trim().toUpperCase();
          db.redeemCodes = db.redeemCodes.filter((r) => r.code !== code);
          await saveDb(db);
          return ok(res, { deleted: code });
        }
        return fail(res, 400, 'Unknown action');
      }
      return fail(res, 404, 'Not found');
    }

    // 4. All private endpoints require authenticated session
    const { db, user, session } = await authUser(req);
    if (!user) return fail(res, 401, 'Unauthorized');

    if (method === 'GET') {
      if (p === '/api/v1/models') return ok(res, await catalog());

      if (p === '/api/v1/keys') {
        return ok(res, db.keys.filter((k) => k.userId === user.id && !k.isSystemBotKey).map(mapKeyToCrai));
      }

      if (p === '/api/v1/wallet') {
        const bal = Number(user.walletBalance || 0);
        const fmt = bal === 0 ? '0' : bal.toFixed(2);
        return ok(res, { balanceUsd: fmt, depositUsd: fmt, bonusUsd: '0', currency: 'USD', nextExpiry: null });
      }

      if (p === '/api/v1/me/subscription') {
        const vnNow = new Date(Date.now() + 7 * 3600 * 1000);
        const nextVnMidUtc = Date.UTC(vnNow.getUTCFullYear(), vnNow.getUTCMonth(), vnNow.getUTCDate() + 1) - 7 * 3600 * 1000;
        const resetAt = new Date(nextVnMidUtc).toISOString();
        const planActive = Boolean(user.plan && user.plan !== 'free' && user.planExpiresAt && Date.now() < Date.parse(user.planExpiresAt));
        const freeStat = getDailyFreeUsage(db, user.id, clientIp(req), user.telegramId);
        const periodCents = db.logs.filter((l) => l.userId === user.id).reduce((s, l) => s + Number(l.costCents || 0), 0);
        return ok(res, {
          planId: planActive ? user.plan : null,
          paygOverflow: { enabled: Boolean(user.paygOverflow), allowedByPlan: true },
          paygSpend: { periodUsd: (periodCents / 100).toFixed(2), since: new Date(Date.now() - 30 * 86400 * 1000).toISOString() },
          subscription: planActive ? {
            planId: user.plan,
            status: user.planCancelAtPeriodEnd ? 'canceling' : 'active',
            currentPeriodEnd: user.planExpiresAt || null,
          } : null,
          usage: null,
          currentPlanModels: null,
          boostFamilies: [],
          firstSubscriptionBoostEligible: true,
          freeQuota: {
            usedToday: freeStat.used,
            cap: freeStat.limit,
            resetAt,
            breakdown: { input: 0, output: 0, cacheWrite: 0, cacheRead: 0, cacheReadCounted: 0 },
            bonusRemaining: Math.max(0, Number(user.bonusFreeTokens || 0)),
            telegramVerified: Boolean(user.telegramVerified),
          },
          legacyRenewal: null,
        });
      }

      if (p === '/api/v1/me/telegram/status' || p === '/api/v1/me/telegram/link') {
        if (!user.telegramVerified && !user.tgLinkCode) {
          user.tgLinkCode = randomBytes(6).toString('hex');
          await saveDb(db);
        }
        const hasPaid = Number(user.walletBalance || 0) > 0 || (user.plan === 'weekly_unlimited' && user.planExpiresAt && Date.now() < Date.parse(user.planExpiresAt));
        return ok(res, {
          verified: Boolean(user.telegramVerified),
          required: Boolean(!hasPaid),
          username: user.telegramUsername || null,
          linkCode: user.telegramVerified ? null : user.tgLinkCode,
          botUsername: process.env.TG_BOT_USERNAME || 'CrackSteam_BypassBot',
        });
      }

      if (p === '/api/v1/usage/kpi') {
        const ulogs = db.logs.filter((l) => l.userId === user.id);
        const tokens = ulogs.reduce((s, l) => s + Number(l.totalTokens || 0), 0);
        const costCents = ulogs.reduce((s, l) => s + Number(l.costCents || 0), 0);
        const errs = ulogs.filter((l) => Number(l.status) >= 400).length;
        const errRate = ulogs.length ? Number(((errs / ulogs.length) * 100).toFixed(2)) : 0;
        return ok(res, {
          requests: { value: ulogs.length, deltaPct: 0 },
          tokens: { value: tokens, deltaPct: 0 },
          costCents: { value: Math.round(costCents), deltaPct: null },
          errorRatePct: { value: errRate, deltaPct: null },
        });
      }

      if (p === '/api/v1/usage/breakdown') {
        const ulogs = db.logs.filter((l) => l.userId === user.id);
        const mMap = new Map(); const kMap = new Map(); const sMap = new Map();
        let totalCostCents = 0;
        for (const l of ulogs) {
          totalCostCents += Number(l.costCents || 0);
          const mKey = String(l.model || 'unknown');
          mMap.set(mKey, (mMap.get(mKey) || 0) + 1);
          kMap.set(l.keySuffix, (kMap.get(l.keySuffix) || 0) + 1);
          sMap.set(l.status, (sMap.get(l.status) || 0) + 1);
        }
        const cat = await catalog();
        const modelRows = [...mMap.entries()].map(([modelId, count]) => {
          const m = cat.find((x) => x.id === modelId);
          const brand = m?.brand || (modelId.includes('/') ? modelId.split('/')[0] : '');
          const rows = ulogs.filter((l) => String(l.model || 'unknown') === modelId);
          const pt = rows.reduce((s, l) => s + Number(l.promptTokens || 0), 0);
          const ct = rows.reduce((s, l) => s + Number(l.completionTokens || 0), 0);
          const cost = rows.reduce((s, l) => s + Number(l.costCents || 0), 0);
          return {
            modelId,
            model: modelId,
            modelName: m?.name || modelId,
            brand,
            provider: m?.provider || brand,
            requests: count,
            promptTokens: pt,
            completionTokens: ct,
            reasoningTokens: 0,
            totalTokens: pt + ct,
            costCents: Number(cost.toFixed(2)),
          };
        });
        return ok(res, {
          byModel: modelRows,
          byKey: [...kMap.entries()].map(([keySuffix, requests]) => ({ keySuffix, requests })),
          byStatus: [...sMap.entries()].map(([status, requests]) => ({ status, requests })),
          totalRequests: ulogs.length,
          totalCostCents: Number(totalCostCents.toFixed(2)),
        });
      }

      if (p === '/api/v1/usage/timeseries') {
        // Shape contract (read from the client bundles, not guessed):
        //   usage chart  : requests[].{ts,total} · tokens[].{ts,totalTokens,costCents}
        //                  errorRate[].{ts,errorRatePct}
        //   billing card : tokens[].{ts,costCents,planCostCents,paygCostCents}
        // Every row must carry `ts`; the bundle calls row.ts.slice(0,10) unguarded.
        const ulogs = db.logs.filter((l) => l.userId === user.id);
        const fromMs = url.searchParams.get('start') ? Date.parse(url.searchParams.get('start')) : NaN;
        const toMs = url.searchParams.get('end') ? Date.parse(url.searchParams.get('end')) : NaN;
        const gran = ['hour', 'day', 'week', 'month'].includes(String(url.searchParams.get('gran') || ''))
          ? String(url.searchParams.get('gran')) : 'day';
        const bucketOf = (iso) => {
          const d = new Date(iso);
          if (Number.isNaN(d.getTime())) return null;
          if (gran === 'hour') { d.setUTCMinutes(0, 0, 0); return d; }
          if (gran === 'week') {
            const w = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
            const dow = (w.getUTCDay() + 6) % 7;
            w.setUTCDate(w.getUTCDate() - dow);
            return w;
          }
          if (gran === 'month') return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1));
          return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
        };
        const byDay = new Map();
        for (const l of ulogs) {
          const t = Date.parse(l.createdAt);
          if (Number.isFinite(fromMs) && t < fromMs) continue;
          if (Number.isFinite(toMs) && t > toMs + 86_399_999) continue;
          const b = bucketOf(l.createdAt);
          if (!b) continue;
          const key = b.toISOString();
          const cur = byDay.get(key) || {
            at: key, count: 0, input: 0, output: 0, total: 0, errs: 0, costCents: 0, planCostCents: 0, paygCostCents: 0,
          };
          cur.count += 1;
          cur.input += Number(l.promptTokens || 0);
          cur.output += Number(l.completionTokens || 0);
          cur.total += Number(l.totalTokens || 0);
          const cost = Number(l.costCents || 0);
          cur.costCents += cost;
          cur.paygCostCents += cost;
          if (Number(l.status) >= 400) cur.errs += 1;
          byDay.set(key, cur);
        }
        const days = [...byDay.values()].sort((a, b) => a.at.localeCompare(b.at));
        const tsOf = (d) => d.at;
        const dayOf = (d) => d.at.slice(0, 10);
        return ok(res, {
          granularity: gran,
          requests: days.map((d) => ({ ts: tsOf(d), date: dayOf(d), total: d.count, count: d.count })),
          tokens: days.map((d) => ({
            ts: tsOf(d),
            date: dayOf(d),
            promptTokens: d.input,
            completionTokens: d.output,
            totalTokens: d.total,
            costCents: Number(d.costCents.toFixed(2)),
            planCostCents: Number(d.planCostCents.toFixed(2)),
            paygCostCents: Number(d.paygCostCents.toFixed(2)),
          })),
          errorRate: days.map((d) => ({
            ts: tsOf(d),
            date: dayOf(d),
            rate: d.count ? Number(((d.errs / d.count) * 100).toFixed(2)) : 0,
            errorRatePct: d.count ? Number(((d.errs / d.count) * 100).toFixed(2)) : 0,
          })),
        });
      }

      if (p === '/api/v1/requests') {
        if (String(url.searchParams.get('format') || '').toLowerCase() === 'csv') {
          return exportRequestLogsCsv(res, url, user, db);
        }
        const sizeRaw = Number(url.searchParams.get('size') ?? url.searchParams.get('limit') ?? 50);
        const size = Number.isFinite(sizeRaw) ? Math.min(Math.max(Math.trunc(sizeRaw), 1), 200) : 50;
        const offRaw = Number(url.searchParams.get('cursor') ?? 0);
        const offset = Number.isFinite(offRaw) && offRaw > 0 ? Math.trunc(offRaw) : 0;
        const statusFilter = String(url.searchParams.get('status') || 'all').toLowerCase();
        const q = capField(url.searchParams.get('q'), 200, true).toLowerCase();
        const modelIds = String(url.searchParams.get('models') || '').split(',').map((s) => s.trim()).filter(Boolean);
        const keyIds = String(url.searchParams.get('keys') || '').split(',').map((s) => s.trim()).filter(Boolean);
        const fromRaw = url.searchParams.get('start');
        const toRaw = url.searchParams.get('end');
        const fromMs = fromRaw ? Date.parse(fromRaw) : NaN;
        const toMs = toRaw ? Date.parse(toRaw) : NaN;

        const mine = db.logs.filter((l) => l.userId === user.id);
        const matches = (e) => {
          const st = Number(e.status);
          if (statusFilter === 'error' && !(st >= 400)) return false;
          if (statusFilter === 'success' && st >= 400) return false;
          if (modelIds.length && !modelIds.includes(String(e.model))) return false;
          if (keyIds.length && !keyIds.some((k) => String(e.keyId || '').endsWith(k) || String(e.keySuffix || '') === k)) return false;
          if (q) {
            const hay = `${e.id} ${e.model} ${e.keySuffix} ${e.status}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          const t = Date.parse(e.createdAt);
          if (Number.isFinite(fromMs) && t < fromMs) return false;
          if (Number.isFinite(toMs) && t > toMs + 86_399_999) return false;
          return true;
        };

        // stats always cover the whole filtered set, not just the page
        const filteredAll = mine.filter(matches);
        const totalCostCents = filteredAll.reduce((s, e) => s + Number(e.costCents || 0), 0);
        const errs = filteredAll.filter((e) => Number(e.status) >= 400).length;

        const slice = filteredAll.slice(offset, offset + size);
        const next = offset + slice.length;
        const entries = [];
        for (const l of slice) entries.push(await logRow(db, l));
        return ok(res, {
          entries,
          total: filteredAll.length,
          nextCursor: next < filteredAll.length ? String(next) : null,
          stats: {
            errorRatePct: filteredAll.length ? Number(((errs / filteredAll.length) * 100).toFixed(2)) : 0,
            totalCostCents: Number(totalCostCents.toFixed(2)),
          },
        });
      }

      if (p === '/api/v1/requests/export' && method === 'GET') {
        return exportRequestLogsCsv(res, url, user, db);
      }

      const reqDetail = p.match(/^\/api\/v1\/requests\/([^/]+)\/detail$/);
      if (reqDetail) {
        const entry = db.logs.find((l) => l.id === reqDetail[1] && l.userId === user.id);
        if (!entry) return fail(res, 404, 'Request log not found');
        const row = await logRow(db, entry);
        const base = publicBaseUrl(req);
        return ok(res, {
          ...row,
          stream: false,
          finishReason: row.statusCode >= 400 ? 'error' : 'stop',
          latencyMs: entry.latencyMs ?? null,
          upstream: null,
          errorCode: null,
          errorType: row.statusCode >= 400 ? 'upstream_error' : null,
          errorMessage: null,
          curlCommand: `curl -X POST '${base}/v1/chat/completions' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Authorization: Bearer <API_KEY_${row.keySuffix}>' \\\n  -d '${JSON.stringify({ model: row.modelId, messages: [{ role: 'user', content: '...' }] })}'`,
        });
      }

      if (p === '/api/v1/transactions') {
        if (String(url.searchParams.get('format') || '').toLowerCase() === 'csv') {
          return exportTransactionsCsv(res, url, user, db);
        }
        const sizeRaw = Number(url.searchParams.get('limit') ?? url.searchParams.get('size') ?? 50);
        const size = Number.isFinite(sizeRaw) ? Math.min(Math.max(Math.trunc(sizeRaw), 1), 200) : 50;
        const offRaw = Number(url.searchParams.get('cursor') ?? 0);
        const offset = Number.isFinite(offRaw) && offRaw > 0 ? Math.trunc(offRaw) : 0;
        const typeFilter = String(url.searchParams.get('type') || 'all').toLowerCase();
        const q = capField(url.searchParams.get('q'), 200, true).toLowerCase();
        const fromRaw = url.searchParams.get('from');
        const toRaw = url.searchParams.get('to');
        const fromMs = fromRaw ? Date.parse(fromRaw) : NaN;
        const toMs = toRaw ? Date.parse(toRaw) : NaN;

        const mine = db.transactions.filter((t) => t.userId === user.id).map(txView);
        const matches = (t) => {
          if (typeFilter === 'credits' && !(t.amountUsd > 0)) return false;
          if (typeFilter === 'debits' && !(t.amountUsd < 0)) return false;
          if (typeFilter !== 'all' && typeFilter !== 'credits' && typeFilter !== 'debits' && t.type !== typeFilter) return false;
          if (q && !`${t.id} ${t.description} ${t.referenceId} ${t.type}`.toLowerCase().includes(q)) return false;
          const ms = Date.parse(t.createdAt);
          if (Number.isFinite(fromMs) && ms < fromMs) return false;
          if (Number.isFinite(toMs) && ms > toMs + 86_399_999) return false;
          return true;
        };

        const filteredAll = mine.filter(matches);
        const slice = filteredAll.slice(offset, offset + size);
        const next = offset + slice.length;
        return ok(res, {
          transactions: slice,
          total: filteredAll.length,
          nextCursor: next < filteredAll.length ? String(next) : null,
        });
      }

      if (p === '/api/v1/transactions/export' && method === 'GET') {
        return exportTransactionsCsv(res, url, user, db);
      }

      if (p === '/api/v1/transactions/summary') {
        const txs = db.transactions.filter((t) => t.userId === user.id);
        let credits = 0; let debits = 0;
        for (const t of txs) {
          const ac = Number(t.amountCents || 0);
          if (ac >= 0) credits += ac;
          else debits += Math.abs(ac);
        }
        return ok(res, {
          totalCredits: Math.round(credits),
          totalDebits: Math.round(debits),
          netChange: Math.round(credits - debits),
          transactionCount: txs.length,
          prevTotalCredits: 0, prevTotalDebits: 0, prevNetChange: 0, prevTransactionCount: 0,
        });
      }

      if (p === '/api/v1/settings' || p === '/api/v1/settings/profile') {
        const profile = {
          name: user.name || '',
          displayName: user.name || '',
          email: user.email || '',
          username: user.username || '',
          bio: user.bio || '',
          company: user.company || '',
          website: user.website || '',
          timezone: user.timezone || 'UTC',
          avatarUrl: publicUser(user).avatarUrl,
          accountType: user.plan || 'free',
          balance: Number(user.walletBalance || 0),
          createdAt: user.createdAt || new Date().toISOString(),
        };
        if (p.endsWith('/profile')) return ok(res, profile);
        return ok(res, {
          profile,
          preferences: { locale: 'en', theme: 'dark', emailNotifications: true, productUpdates: true },
          security: { twoFactorEnabled: Boolean(user.twoFactorEnabled) },
        });
      }

      if (p === '/api/v1/settings/username-check') {
        if (hitRateLimit('uname:' + clientIp(req) + ':' + user.id, 20, 60_000)) {
          return fail(res, 429, 'Too many requests');
        }
        const uq = capField(url.searchParams.get('username'), 40, true).toLowerCase();
        const taken = uq ? db.users.some((u) => u.id !== user.id && String(u.username || '').toLowerCase() === uq) : false;
        return ok(res, { available: Boolean(uq) && !taken });
      }

      if (p === '/api/v1/alerts') {
        const rules = db.alerts.filter((a) => a.userId === user.id);
        for (const r of rules) r.status = r.enabled === false ? 'disabled' : 'ok';
        return ok(res, rules);
      }
      if (p === '/api/v1/alerts/history') {
        const sizeRaw = Number(url.searchParams.get('size') ?? 10);
        const size = Number.isFinite(sizeRaw) ? Math.min(Math.max(Math.trunc(sizeRaw), 1), 100) : 10;
        const offRaw = Number(url.searchParams.get('cursor') ?? 0);
        const offset = Number.isFinite(offRaw) && offRaw > 0 ? Math.trunc(offRaw) : 0;
        const statusFilter = String(url.searchParams.get('status') || 'all').toLowerCase();
        const H_STATUS = new Set(['fired', 'resolved', 'test']);
        const mine = (db.alertHistory || [])
          .filter((h) => h.userId === user.id)
          .map((h) => {
            const status = H_STATUS.has(h.status) ? h.status : 'test';
            const conditionText = alertConditionText(h, pickLang(req));
            const durationSeconds = status === 'resolved' && Number.isFinite(h.durationSeconds) ? h.durationSeconds : null;
            return { ...h, status, conditionText, durationSeconds };
          });
        const filtered = statusFilter === 'all' ? mine : mine.filter((h) => h.status === statusFilter);
        const slice = filtered.slice(offset, offset + size);
        const next = offset + slice.length;
        return ok(res, {
          entries: slice,
          nextCursor: next < filtered.length ? String(next) : null,
          total: filtered.length,
        });
      }
      if (p === '/api/v1/announcements/state') {
        return ok(res, {
          hasUnread: !user.announcementsSeenAt,
          seenAt: user.announcementsSeenAt || null,
        });
      }
      if (p === '/api/v1/notifications') return ok(res, db.notifications.filter((n) => n.userId === user.id));
      if (p === '/api/v1/notifications/unread-count') {
        return ok(res, { count: db.notifications.filter((n) => n.userId === user.id && !n.read).length });
      }
      if (p === '/api/v1/affiliate/me') {
        if (!user.affiliateCode) return ok(res, null);
        return ok(res, {
          joined: true,
          code: user.affiliateCode,
          stats: { heldForReview: 0, totalClicks: 0, signups: 0, conversions: 0, totalEarnedUsd: '0.00', pendingUsd: '0.00', availableUsd: '0.00' },
        });
      }
      if (p === '/api/v1/settings/2fa') {
        return ok(res, {
          totpEnabled: Boolean(user.twoFactorEnabled),
          smsEnabled: false,
          backupCodesRemaining: Array.isArray(user.backupCodes) ? user.backupCodes.length : 0,
        });
      }
      if (p === '/api/v1/settings/sessions' || p === '/api/v1/settings/sessions/history') {
        const parseUa = (ua = '') => {
          const s = String(ua || '');
          const os = /windows/i.test(s) ? 'Windows' : /mac os|macintosh/i.test(s) ? 'macOS' : /android/i.test(s) ? 'Android' : /iphone|ipad|ios/i.test(s) ? 'iOS' : /linux/i.test(s) ? 'Linux' : 'Unknown';
          const browser = /edg\//i.test(s) ? 'Edge' : /firefox/i.test(s) ? 'Firefox' : /chrome|crios/i.test(s) ? 'Chrome' : /safari/i.test(s) ? 'Safari' : /node|undici|curl/i.test(s) ? 'API Client' : 'Browser';
          const device = /mobile|android|iphone/i.test(s) ? 'Mobile' : 'Desktop';
          return { os, browser, device };
        };
        const list = db.sessions.filter((s) => s.userId === user.id).map((s) => {
          const uaInfo = parseUa(s.userAgent);
          return {
            id: s.id,
            userAgent: s.userAgent || '',
            os: uaInfo.os,
            browser: uaInfo.browser,
            device: uaInfo.device,
            ip: s.ip || '',
            location: 'Local',
            createdAt: s.createdAt,
            lastSeen: s.lastSeenAt || s.createdAt,
            lastSeenAt: s.lastSeenAt || s.createdAt,
            lastUsedAt: s.lastSeenAt || s.createdAt,
            timestamp: s.createdAt,
            current: Boolean(session && session.id === s.id),
            isCurrent: Boolean(session && session.id === s.id),
            revoked: Boolean(s.revoked),
          };
        });
        if (p.endsWith('/history')) return ok(res, { items: list, nextCursor: null });
        return ok(res, { sessions: list.filter((s) => !s.revoked), loginHistory: { items: list, nextCursor: null } });
      }
      if (p === '/api/v1/client/xkcode/remote/account/devices') return ok(res, { devices: [], sessions: [] });
      if (p === '/api/v1/events') return ok(res, { events: [] });
      if (p === '/api/v1/promo-wallet') return ok(res, { balanceUsd: '0', currency: 'USD' });

      if (p === '/api/v1/billing/topup-config') {
        // Stub file first (site/_api/api/v1/billing/topup-config.json), embedded copy
        // when the deploy ships without `_api/` — the billing page always expects 200.
        if (await serveStub(res, p)) return;
        return ok(res, TOPUP_CONFIG_FALLBACK);
      }

      if (p.startsWith('/api/v1/billing/order/')) {
        const code = p.slice('/api/v1/billing/order/'.length).trim().toUpperCase();
        const ord = (db.paymentOrders || []).find((o) => o.orderCode === code && o.userId === user.id);
        if (!ord) return fail(res, 404, 'Order not found');
        const cfg = getSystemConfig(db);
        const isExpired = ord.status === 'pending' && Date.now() > Date.parse(ord.expiresAt || 0);
        return ok(res, {
          orderCode: ord.orderCode,
          memo: ord.memo,
          productType: ord.productType,
          amountVnd: ord.amountVnd,
          paidAmountVnd: ord.paidAmountVnd || 0,
          receivedVnd: Math.max(0, Number(ord.receivedVnd || 0)),
          status: isExpired ? 'expired' : ord.status,
          expiresAt: ord.expiresAt,
          paidAt: ord.paidAt || null,
          balanceVnd: Math.round(Number(user.walletBalance || 0) * cfg.vndPerUsd),
          plan: user.plan || 'free',
        });
      }
      if (p === '/api/v1/billing/vietqr') {
        const cfg = getSystemConfig(db);
        const wCfg = getWalletConfig();
        const bankId = (cfg.bankId || wCfg.bankId || '').trim().toUpperCase();
        const bankAccount = (cfg.bankAccount || wCfg.bankAccount || '').trim();
        const bankOwner = (cfg.bankOwner || wCfg.bankName || '').trim().toUpperCase();
        const rawAmtQ = Number(url.searchParams.get('amount') ?? 50000);
        const amountVnd = Number.isFinite(rawAmtQ) ? Math.max(0, Math.min(50_000_000, Math.round(rawAmtQ))) : 50000;
        const memo = `CRAI ${user.id.slice(-8).toUpperCase()}`;
        const qs = new URLSearchParams();
        if (amountVnd > 0) qs.set('amount', String(amountVnd));
        qs.set('addInfo', memo);
        if (bankOwner) qs.set('accountName', bankOwner);
        const qrUrl = bankId && bankAccount
          ? `https://img.vietqr.io/image/${encodeURIComponent(bankId)}-${encodeURIComponent(bankAccount)}-compact2.png?${qs.toString()}`
          : null;
        const balanceVnd = Math.round(Number(user.walletBalance || 0) * cfg.vndPerUsd);
        return ok(res, { bankId, bankAccount, bankOwner, memo, amountVnd, qrUrl, vndPerUsd: cfg.vndPerUsd, balanceVnd, configured: Boolean(qrUrl) });
      }

      if (LIST_DEFAULT.has(p)) return ok(res, { data: [], total: 0 });
      if (await serveStub(res, p)) return;
      return fail(res, 404, 'not found');
    }

    if (p === '/api/v1/settings/avatar' && method === 'DELETE') {
      await clearAvatarFor(user);
      await saveDb(db);
      return ok(res, { avatarUrl: null });
    }
    if (p === '/api/v1/settings/avatar' && method === 'POST') {
      const raw = await readRawBody(req);
      const fullCt = String(req.headers['content-type'] || '');
      let fileBuf = null;
      if (fullCt.toLowerCase().includes('multipart/form-data')) {
        const bm = fullCt.match(/boundary=([^\s;]+)/i);
        const boundary = bm ? bm[1].replace(/^"|"$/g, '') : '';
        if (!boundary) return fail(res, 400, 'Missing multipart boundary');
        const bBuf = Buffer.from('--' + boundary);
        const start = raw.indexOf(bBuf);
        if (start >= 0) {
          const hdrEnd = raw.indexOf(Buffer.from('\r\n\r\n'), start + bBuf.length);
          if (hdrEnd >= 0) {
            const bodyStart = hdrEnd + 4;
            const endMarker = raw.indexOf(Buffer.from('\r\n--' + boundary), bodyStart);
            if (endMarker > bodyStart) fileBuf = raw.subarray(bodyStart, endMarker);
          }
        }
        if (!fileBuf || fileBuf.length === 0) return fail(res, 400, 'Invalid avatar image size');
        if (fileBuf.length > AVATAR_MAX_BYTES) return fail(res, 413, `Ảnh vượt quá ${AVATAR_MAX_BYTES / 1024}KB`);
      } else {
        const jb = parseJsonSafe(raw);
        const av = jb.avatarUrl;
        if (typeof av !== 'string' || av.length > AVATAR_MAX_BYTES * 2) {
          return fail(res, 400, av && typeof av === 'string' && av.length > AVATAR_MAX_BYTES * 2
            ? `Ảnh vượt quá ${AVATAR_MAX_BYTES / 1024}KB`
            : 'Invalid avatarUrl');
        }
        const m = av.match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
        if (!m) return fail(res, 400, 'Invalid avatarUrl');
        fileBuf = Buffer.from(m[2], 'base64');
        if (fileBuf.length === 0) return fail(res, 400, 'Invalid avatar image size');
        if (fileBuf.length > AVATAR_MAX_BYTES) return fail(res, 413, `Ảnh vượt quá ${AVATAR_MAX_BYTES / 1024}KB`);
      }
      const saved = await writeAvatarFor(user, fileBuf);
      if (saved.error === 'unsupported format') return fail(res, 400, 'Unsupported image format');
      if (saved.error) return fail(res, 400, 'Invalid avatar image size');
      await saveDb(db);
      return ok(res, { avatarUrl: publicUser(user).avatarUrl });
    }

    const body = parseJsonSafe(await readRawBody(req));

    // 5. API key mutations
    if (p === '/api/v1/keys' && method === 'POST') {
      if (hitRateLimit('keycreate:' + clientIp(req) + ':' + user.id, 10, 60_000)) {
        return fail(res, 429, 'Too many API key creations. Try again in a minute.');
      }
      const hasActivePlan = Boolean(user.plan && user.plan !== 'free' && user.planExpiresAt && Date.now() < Date.parse(user.planExpiresAt));
      const maxKeys = user.role === 'admin' ? 50 : (Number(user.walletBalance || 0) > 0 || hasActivePlan ? 15 : 3);
      if (db.keys.filter((k) => k.userId === user.id && !k.isSystemBotKey).length >= maxKeys) {
        return fail(res, 400, `Tài khoản hiện tại chỉ tạo tối đa ${maxKeys} API key.`);
      }
      let capUsd = null;
      if (body.spendingLimitCents != null) {
        const n = Number(body.spendingLimitCents);
        if (!Number.isFinite(n) || n < 0 || n > 100_000_000) return fail(res, 400, 'Invalid spendingLimitCents');
        capUsd = n / 100;
      }
      let expiresAt = null;
      if (body.expiresAt != null && String(body.expiresAt).trim() !== '') {
        const expStr = capField(body.expiresAt, 64);
        const ts = Date.parse(expStr);
        if (!Number.isFinite(ts) || ts <= Date.now()) return fail(res, 400, 'expiresAt must be in the future');
        expiresAt = new Date(ts).toISOString();
      }
      const allowedModels = body.allowedModels === undefined ? [] : craiNormalizeAllowedModels(body.allowedModels);
      if (allowedModels === null) return fail(res, 400, 'Invalid allowedModels');
      const ips = normalizeAllowedIps(body.allowedIps);
      if (!ips.ok) return fail(res, 400, ips.error);
      const created = {
        id: 'key_' + randomBytes(8).toString('hex'),
        userId: user.id,
        name: capField(body.name, 120, true) || 'API Key',
        key: 'sk-' + randomBytes(24).toString('hex'),
        isActive: true,
        spend_30d: 0,
        spendWindowStartedAt: new Date().toISOString(),
        monthlySpendUsd: capUsd,
        allowedModels,
        expiresAt,
        allowedIps: ips.list,
        createdAt: new Date().toISOString(),
      };
      db.keys.push(created);
      await saveDb(db);
      return ok(res, { key: mapKeyToCrai(created), plaintext: created.key });
    }

    if (p === '/api/v1/keys/revoke-all' && method === 'POST') {
      for (const k of db.keys) if (k.userId === user.id && !k.isSystemBotKey) k.isActive = false;
      await saveDb(db);
      return ok(res, { revoked: true });
    }

    const km = p.match(/^\/api\/v1\/keys\/([^/]+)(\/revoke|\/reactivate)?$/);
    if (km) {
      const idx = db.keys.findIndex((k) => k.id === km[1] && k.userId === user.id && !k.isSystemBotKey);
      if (idx < 0) return fail(res, 404, 'API key not found');
      if ((km[2] === '/revoke' || km[2] === '/reactivate') && method === 'POST') {
        if (km[2] === '/reactivate' && db.keys[idx].adminRevoked && user.role !== 'admin') {
          return fail(res, 403, 'API key was disabled by an administrator');
        }
        db.keys[idx].isActive = km[2] === '/reactivate';
        await saveDb(db);
        return ok(res, {});
      }
      if (method === 'DELETE' && !km[2]) {
        db.keys.splice(idx, 1);
        await saveDb(db);
        return ok(res, {});
      }
      if (method === 'PATCH' && !km[2]) {
        const key = db.keys[idx];
        const changes = {};
        if (body.name != null) changes.name = capField(body.name, 120, true) || key.name;
        if (body.allowedModels !== undefined) {
          const allowedModels = craiNormalizeAllowedModels(body.allowedModels);
          if (allowedModels === null) return fail(res, 400, 'Invalid allowedModels');
          changes.allowedModels = allowedModels;
        }
        if (body.monthlySpendUsd !== undefined && body.spendingLimitCents !== undefined) {
          return fail(res, 400, 'Specify monthlySpendUsd or spendingLimitCents, not both');
        }
        if (body.monthlySpendUsd !== undefined || body.spendingLimitCents !== undefined) {
          const inCents = body.spendingLimitCents !== undefined;
          const limit = inCents ? body.spendingLimitCents : body.monthlySpendUsd;
          if (limit === null) {
            if (key.adminMonthlySpendUsd != null && user.role !== 'admin') {
              return fail(res, 403, 'Cannot remove admin-enforced spending limit');
            }
            changes.monthlySpendUsd = null;
          } else {
            const n = (typeof limit === 'number' || (typeof limit === 'string' && limit.trim()))
              ? Number(limit) : NaN;
            if (!Number.isFinite(n) || n < 0 || n > (inCents ? 100_000_000 : 1_000_000)) {
              return fail(res, 400, inCents ? 'Invalid spendingLimitCents' : 'Invalid monthlySpendUsd');
            }
            const nextUsd = inCents ? n / 100 : n;
            if (key.adminMonthlySpendUsd != null && user.role !== 'admin' && nextUsd > key.adminMonthlySpendUsd) {
              return fail(res, 403, 'Cannot exceed admin-enforced spending limit');
            }
            changes.monthlySpendUsd = nextUsd;
          }
        }
        if (body.allowedIps !== undefined) {
          const ips = normalizeAllowedIps(body.allowedIps);
          if (!ips.ok) return fail(res, 400, ips.error);
          changes.allowedIps = ips.list;
        }
        if (body.expiresAt !== undefined) {
          if (body.expiresAt === null || String(body.expiresAt).trim() === '') {
            changes.expiresAt = null;
          } else {
            const ts = Date.parse(capField(body.expiresAt, 64));
            if (!Number.isFinite(ts) || ts <= Date.now()) return fail(res, 400, 'expiresAt must be in the future');
            changes.expiresAt = new Date(ts).toISOString();
          }
        }
        Object.assign(key, changes);
        await saveDb(db);
        return ok(res, { key: mapKeyToCrai(key) });
      }
    }

    // 6. Settings: password, 2FA, sessions, profile, account delete
    if (p === '/api/v1/settings/password' && method === 'POST') {
      if (hitRateLimit('pwchg:' + clientIp(req) + ':' + user.id, 10, 60_000)) {
        return fail(res, 429, 'Too many attempts');
      }
      const cur = String(body.currentPassword || '');
      const next = String(body.newPassword || '');
      if (!(await verifyPassword(cur, user.passwordHash))) return fail(res, 403, 'Current password is incorrect');
      if (next.length < 6 || next.length > 1024) return fail(res, 400, 'New password must be 6-1024 characters');
      user.passwordHash = await hashPassword(next);
      for (const s of db.sessions) {
        if (s.userId === user.id && (!session || s.id !== session.id)) s.revoked = true;
      }
      await saveDb(db);
      return ok(res, { updated: true });
    }

    if (p === '/api/v1/settings/2fa/setup' && method === 'POST') {
      if (hitRateLimit('2fa:' + clientIp(req) + ':' + user.id, 15, 60_000)) return fail(res, 429, 'Too many attempts');
      if (user.twoFactorEnabled) return fail(res, 400, '2FA is already enabled');
      const pw = String(body.currentPassword || body.password || '');
      if (!pw) return fail(res, 403, 'Current password required');
      if (!(await verifyPassword(pw, user.passwordHash))) {
        return fail(res, 403, 'Invalid current password');
      }
      const secret = toBase32(randomBytes(20));
      user.pendingTotpSecret = secret;
      await saveDb(db);
      const otpauthUrl = `otpauth://totp/CRAI:${encodeURIComponent(user.email)}?secret=${secret}&issuer=CRAI`;
      return ok(res, {
        secret,
        otpauthUrl,
        qrDataUrl: makeQrSvgDataUrl(otpauthUrl),
      });
    }

    if (p === '/api/v1/settings/2fa/enable' && method === 'POST') {
      if (hitRateLimit('2fa:' + clientIp(req) + ':' + user.id, 15, 60_000)) return fail(res, 429, 'Too many attempts');
      const pw = String(body.currentPassword || body.password || '');
      if (!pw || !(await verifyPassword(pw, user.passwordHash))) {
        return fail(res, 403, 'Current password required');
      }
      const enableStep = matchTotpStep(user.pendingTotpSecret, body.code || body.token);
      if (enableStep === null) {
        return fail(res, 400, 'Invalid 2FA verification code');
      }
      user.totpSecret = user.pendingTotpSecret;
      user.pendingTotpSecret = null;
      user.twoFactorEnabled = true;
      user.lastTotpStep = enableStep; // same counter must not authorise the next login
      user.backupCodes = Array.from({ length: 8 }, () => randomBytes(4).toString('hex'));
      await saveDb(db);
      return ok(res, { enabled: true, backupCodes: user.backupCodes });
    }

    if (p === '/api/v1/settings/2fa/backup-codes/regenerate' && method === 'POST') {
      if (hitRateLimit('2fa:' + clientIp(req) + ':' + user.id, 15, 60_000)) return fail(res, 429, 'Too many attempts');
      if (!user.twoFactorEnabled) return fail(res, 400, '2FA is not enabled');
      const code = String(body.code || body.totpCode || body.backupCode || '').trim();
      if (!code) return fail(res, 403, '2FA code required');
      if (!consumeTwoFactorCode(user, code)) return fail(res, 403, '2FA code required or invalid');
      user.backupCodes = Array.from({ length: 8 }, () => randomBytes(4).toString('hex'));
      await saveDb(db);
      return ok(res, { backupCodes: user.backupCodes, backupCodesRemaining: user.backupCodes.length });
    }

    if (p === '/api/v1/settings/2fa/disable' && method === 'POST') {
      if (hitRateLimit('2fa:' + clientIp(req) + ':' + user.id, 15, 60_000)) return fail(res, 429, 'Too many attempts');
      if (!user.twoFactorEnabled) return ok(res, { enabled: false });
      const code = String(body.code || body.totpCode || body.backupCode || '').trim();
      const pw = String(body.password || body.currentPassword || '');
      const pwOk = pw.length > 0 && (await verifyPassword(pw, user.passwordHash));
      const codeOk = pwOk && consumeTwoFactorCode(user, code);
      if (!codeOk || !pwOk) {
        return fail(res, 403, 'Both current password and valid 2FA code are required');
      }
      user.twoFactorEnabled = false;
      user.totpSecret = null;
      user.backupCodes = [];
      for (const s of db.sessions) {
        if (s.userId === user.id && (!session || s.id !== session.id)) s.revoked = true;
      }
      await saveDb(db);
      return ok(res, { enabled: false });
    }

    if (p === '/api/v1/settings/sessions/revoke-all' && method === 'POST') {
      for (const s of db.sessions) {
        if (s.userId === user.id && (!session || s.id !== session.id)) s.revoked = true;
      }
      await saveDb(db);
      return ok(res, { revoked: true });
    }

    const sm = p.match(/^\/api\/v1\/settings\/sessions\/([^/]+)$/);
    if (sm && method === 'DELETE') {
      const s = db.sessions.find((x) => x.id === sm[1] && x.userId === user.id);
      if (!s) return fail(res, 404, 'Session not found');
      s.revoked = true;
      await saveDb(db);
      return ok(res, {});
    }

    if (p === '/api/v1/settings/account/delete-otp' && method === 'POST') {
      // Step 2 of the danger zone. There is no mail transport here, so the code is
      // delivered over Telegram to the linked chat. With no channel the endpoint
      // says so instead of answering sent:true and leaving DELETE permanently 403.
      if (hitRateLimit('delotp:' + clientIp(req) + ':' + user.id, 5, 60_000)) return fail(res, 429, 'Too many attempts');
      const pw = String(body.currentPassword || body.password || '');
      if (!pw || !(await verifyPassword(pw, user.passwordHash))) return fail(res, 403, 'Password required');
      const chatId = user.telegramId ? String(user.telegramId) : '';
      if (!chatId) {
        return fail(res, 409, 'Tài khoản chưa liên kết Telegram nên hệ thống không có kênh gửi mã xác nhận xoá tài khoản. Hãy liên kết Telegram trong Dashboard rồi thử lại (hoặc liên hệ hỗ trợ).');
      }
      const botToken = await resolveTelegramBotToken(db);
      if (!botToken) {
        return fail(res, 503, 'Chưa cấu hình bot Telegram để gửi mã xác nhận xoá tài khoản. Vui lòng liên hệ hỗ trợ.');
      }
      const code = String(100000 + (randomBytes(3).readUIntBE(0, 3) % 900000));
      const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
      const sent = await sendTelegramToChat(
        chatId,
        `⚠️ CRAI — Mã xoá tài khoản\n\nMã xác nhận: ${code}\nHết hạn sau 10 phút.\nNếu không phải bạn yêu cầu, hãy đổi mật khẩu ngay và bỏ qua tin nhắn này.`,
        botToken
      );
      if (!sent.ok) {
        return fail(res, 502, `Không gửi được mã xác nhận qua Telegram: ${sent.error || 'unknown error'}`);
      }
      user.deleteOtpHash = createHmac('sha256', user.passwordHash).update(code).digest('hex');
      user.deleteOtpExpiresAt = expiresAt;
      await saveDb(db);
      return ok(res, { sent: true, channel: 'telegram', retryAfter: 60, expiresIn: 600 });
    }

    if (p === '/api/v1/settings/account' && method === 'DELETE') {
      if (hitRateLimit('delacct:' + clientIp(req) + ':' + user.id, 5, 60_000) || hitRateLimit('delacct-u:' + user.id, 5, 600_000)) return fail(res, 429, 'Too many attempts');
      if (Number(user.walletBalance || 0) < 0) {
        return fail(res, 400, 'Không thể xóa tài khoản khi ví đang âm công nợ.');
      }
      const pw = String(body.currentPassword || body.password || '');
      if (!pw || !(await verifyPassword(pw, user.passwordHash))) {
        return fail(res, 403, 'Password required');
      }
      if (!user.deleteOtpHash) {
        return fail(res, 403, 'Delete confirmation OTP required');
      }
      const otp = String(body.otp || '').trim();
      const fresh = user.deleteOtpExpiresAt && Date.parse(user.deleteOtpExpiresAt) > Date.now();
      const hash = createHmac('sha256', user.passwordHash).update(otp).digest('hex');
      const same = fresh && otp.length === 6 && hash.length === user.deleteOtpHash.length
        && timingSafeEqual(Buffer.from(hash), Buffer.from(user.deleteOtpHash));
      if (!same) return fail(res, 403, 'Invalid or expired code');
      if (user.twoFactorEnabled && !consumeTwoFactorCode(user, body.code || body.totpCode || body.backupCode)) {
        return fail(res, 403, '2FA code required');
      }
      user.deleteOtpHash = null;
      user.deleteOtpExpiresAt = null;
      // Accounting trail is kept: transactions and request logs stay with a delete
      // marker so revenue and usage can still be reconciled. Personal account rows
      // (profile, keys, sessions, alerts, notifications) are removed.
      const deletedAt = new Date().toISOString();
      for (const t of db.transactions) {
        if (t.userId !== user.id) continue;
        t.anonymized = true;
        t.deletedUserId = user.id;
        t.anonymizedAt = deletedAt;
      }
      for (const l of db.logs) {
        if (l.userId !== user.id) continue;
        l.anonymized = true;
        l.deletedUserId = user.id;
        l.anonymizedAt = deletedAt;
      }
      await clearAvatarFor(user);
      db.users = db.users.filter((u) => u.id !== user.id);
      db.keys = db.keys.filter((k) => k.userId !== user.id);
      db.sessions = db.sessions.filter((s) => s.userId !== user.id);
      db.alerts = db.alerts.filter((a) => a.userId !== user.id);
      db.notifications = db.notifications.filter((n) => n.userId !== user.id);
      await saveDb(db);
      return ok(res, { deleted: true }, {
        'set-cookie': `portal_token=; Max-Age=0; ${cookieFlags(req)}`,
      });
    }

    if ((p === '/api/v1/settings/profile' || p === '/api/v1/settings') && (method === 'PATCH' || method === 'PUT' || method === 'POST')) {
      const profile = body.profile || body;
      if (profile.username != null) {
        const nextUn = capField(profile.username, 40, true);
        if (nextUn && db.users.some((u) => u.id !== user.id && String(u.username || '').toLowerCase() === nextUn.toLowerCase())) {
          return fail(res, 409, 'Username already taken');
        }
        user.username = nextUn;
      }
      if (profile.displayName != null) user.name = capField(profile.displayName, 120, true);
      if (profile.name != null) user.name = capField(profile.name, 120, true);
      if (profile.bio != null) user.bio = capField(profile.bio, 1000, true);
      if (profile.company != null) user.company = capField(profile.company, 120, true);
      if (profile.website != null) {
        const w = capField(profile.website, 300, true);
        if (w && !/^https?:\/\//i.test(w)) return fail(res, 400, 'Website must start with http:// or https://');
        user.website = w;
      }
      if (profile.timezone != null) user.timezone = capField(profile.timezone, 64, true);
      if (profile.avatarUrl !== undefined) {
        if (profile.avatarUrl === null || profile.avatarUrl === '') {
          await clearAvatarFor(user);
        } else {
          const av = String(profile.avatarUrl);
          const m = av.length <= AVATAR_MAX_BYTES * 2 ? av.match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/) : null;
          if (!m) {
            return fail(res, 400, av.length > AVATAR_MAX_BYTES * 2
              ? `Ảnh vượt quá ${AVATAR_MAX_BYTES / 1024}KB`
              : 'Invalid avatarUrl');
          }
          const buf = Buffer.from(m[2], 'base64');
          if (!buf.length || buf.length > AVATAR_MAX_BYTES) return fail(res, 413, `Ảnh vượt quá ${AVATAR_MAX_BYTES / 1024}KB`);
          const saved = await writeAvatarFor(user, buf);
          if (saved.error === 'unsupported format') return fail(res, 400, 'Unsupported image format');
          if (saved.error) return fail(res, 400, 'Invalid avatar image size');
        }
      }
      await saveDb(db);
      return ok(res, {
        name: user.name,
        displayName: user.name,
        email: user.email,
        username: user.username,
        bio: user.bio,
        company: user.company,
        website: user.website,
        timezone: user.timezone,
        avatarUrl: publicUser(user).avatarUrl,
      });
    }

    // 7. Billing / Per-Order VietQR / Redeem / Balance checkout / Subscription
    // Create or reuse a pending payment order. Reuse window keeps order spam from
    // bloating portal.json (same user + product + amount, < 5 minutes old).
    async function ensurePendingOrder(db, owner, productType, amountVnd) {
      const nowMs = Date.now();
      db.paymentOrders ||= [];
      const existing = db.paymentOrders.find((o) =>
        o.userId === owner.id && o.status === 'pending' && o.productType === productType && o.amountVnd === amountVnd
        && (nowMs - Date.parse(o.createdAt || 0)) < 5 * 60 * 1000
        && Date.parse(o.expiresAt || 0) > nowMs + 60_000
      );
      if (existing) return existing;
      let orderCode = '';
      for (let attempt = 0; attempt < 8; attempt++) {
        const cand = randomBytes(5).toString('hex').toUpperCase();
        if (!db.paymentOrders.some((o) => o.orderCode === cand)) { orderCode = cand; break; }
      }
      if (!orderCode) orderCode = randomBytes(6).toString('hex').toUpperCase();
      const memo = `CRAIO ${orderCode}`;
      const expiresAt = new Date(nowMs + 15 * 60 * 1000).toISOString();
      const label = productType === 'weekly_unlimited' ? 'Gói Không giới hạn · 7 ngày' : `Nạp ví ${formatVnd(amountVnd)}`;
      const order = {
        orderCode,
        memo,
        userId: owner.id,
        productType,
        label,
        amountVnd,
        status: 'pending',
        createdAt: new Date(nowMs).toISOString(),
        expiresAt,
      };
      db.paymentOrders.unshift(order);
      // Never evict unexpired pending orders — only prune old paid/expired orders beyond 500
      if (db.paymentOrders.length > 500) {
        const activePending = db.paymentOrders.filter((o) => o.status === 'pending' && Date.parse(o.expiresAt || 0) > nowMs);
        const historical = db.paymentOrders.filter((o) => !(o.status === 'pending' && Date.parse(o.expiresAt || 0) > nowMs)).slice(0, 500);
        db.paymentOrders = [...activePending, ...historical];
      }
      await saveDb(db);
      return order;
    }

    if (p === '/api/v1/billing/order' && method === 'POST') {
      if (hitRateLimit('ord:' + user.id, 6, 300_000) || hitRateLimit('ord-ip:' + clientIp(req), 12, 300_000)) {
        return fail(res, 429, 'Bạn tạo quá nhiều đơn thanh toán liên tiếp. Vui lòng thử lại sau ít phút.');
      }
      const cfg = getSystemConfig(db);
      const wCfg = getWalletConfig();
      const bankId = (cfg.bankId || wCfg.bankId || '').trim().toUpperCase();
      const bankAccount = (cfg.bankAccount || wCfg.bankAccount || '').trim();
      const bankOwner = (cfg.bankOwner || wCfg.bankName || '').trim().toUpperCase();
      const productType = body.productType === 'weekly_unlimited' ? 'weekly_unlimited' : 'wallet';
      let amountVnd = 550000;
      if (productType !== 'weekly_unlimited') {
        const rawAmt = Number(body.amountVnd ?? 50000);
        if (!Number.isFinite(rawAmt) || rawAmt < 1000) return fail(res, 400, 'Invalid amountVnd');
        amountVnd = Math.max(10000, Math.min(50_000_000, Math.round(rawAmt)));
      }
      const order = await ensurePendingOrder(db, user, productType, amountVnd);
      const qrSvg = bankId && bankAccount ? makeVietQrSvgDataUrl({ bankId, accountNo: bankAccount, amountVnd: order.amountVnd, memo: order.memo }) : '';
      const qs = new URLSearchParams({ amount: String(order.amountVnd), addInfo: order.memo });
      if (bankOwner) qs.set('accountName', bankOwner);
      const qrUrl = bankId && bankAccount
        ? `https://img.vietqr.io/image/${encodeURIComponent(bankId)}-${encodeURIComponent(bankAccount)}-compact2.png?${qs.toString()}`
        : null;
      const balanceVnd = Math.round(Number(user.walletBalance || 0) * cfg.vndPerUsd);
      return ok(res, { ...order, bankId, bankAccount, bankOwner, qrSvg, qrUrl, balanceVnd, configured: Boolean(qrSvg || qrUrl) });
    }

    if (p === '/api/v1/billing/topup' && method === 'POST') {
      // The dashboard "Nạp tiền" button posts here and navigates to the checkoutUrl
      // it gets back. Card rails are not configured on this deployment, so answer
      // with a pending VietQR order instead of a dead 400.
      if (hitRateLimit('ord:' + user.id, 6, 300_000) || hitRateLimit('ord-ip:' + clientIp(req), 12, 300_000)) {
        return fail(res, 429, 'Bạn tạo quá nhiều đơn thanh toán liên tiếp. Vui lòng thử lại sau ít phút.');
      }
      const cfg = getSystemConfig(db);
      const wCfg = getWalletConfig();
      const bankId = (cfg.bankId || wCfg.bankId || '').trim().toUpperCase();
      const bankAccount = (cfg.bankAccount || wCfg.bankAccount || '').trim();
      const bankOwner = (cfg.bankOwner || wCfg.bankName || '').trim().toUpperCase();
      const rawVnd = body.amountVnd != null
        ? Number(body.amountVnd)
        : Math.round(Number(body.amountUsd || 0) * cfg.vndPerUsd);
      let amountVnd = Number.isFinite(rawVnd) && rawVnd > 0 ? Math.round(rawVnd) : 50000;
      amountVnd = Math.max(10000, Math.min(50_000_000, amountVnd));
      const order = await ensurePendingOrder(db, user, 'wallet', amountVnd);
      const qrSvg = bankId && bankAccount ? makeVietQrSvgDataUrl({ bankId, accountNo: bankAccount, amountVnd: order.amountVnd, memo: order.memo }) : '';
      const qs = new URLSearchParams({ amount: String(order.amountVnd), addInfo: order.memo });
      if (bankOwner) qs.set('accountName', bankOwner);
      const qrUrl = bankId && bankAccount
        ? `https://img.vietqr.io/image/${encodeURIComponent(bankId)}-${encodeURIComponent(bankAccount)}-compact2.png?${qs.toString()}`
        : null;
      const configured = Boolean(qrSvg || qrUrl);
      const checkoutUrl = `${publicBaseUrl(req)}/dashboard/billing?order=${encodeURIComponent(order.orderCode)}`;
      return ok(res, {
        checkoutUrl,
        gateway: 'vietqr',
        configured,
        ...order,
        bankId,
        bankAccount,
        bankOwner,
        qrSvg,
        qrUrl,
        balanceVnd: Math.round(Number(user.walletBalance || 0) * cfg.vndPerUsd),
      });
    }

    if ((p === '/api/v1/billing/redeem' || p === '/api/v1/redeem') && method === 'POST') {
      if (hitRateLimit('redeem-ip:' + clientIp(req), 8, 300_000) || hitRateLimit('redeem-u:' + user.id, 5, 300_000)) {
        return fail(res, 429, 'Quá nhiều lần nhập mã. Vui lòng thử lại sau 5 phút.');
      }
      const code = String(body.code || '').trim().toUpperCase();
      const dbEntry = db.redeemCodes.find((r) => r.code === code);
      const table = getRedeemTable();
      let amountUsd = 0;
      if (dbEntry) {
        const usedBy = Array.isArray(dbEntry.usedBy) ? dbEntry.usedBy : (dbEntry.usedBy = []);
        const usedByEmails = Array.isArray(dbEntry.usedByEmails) ? dbEntry.usedByEmails : (dbEntry.usedByEmails = []);
        const cEmail = canonicalEmail(user.email);
        if (usedBy.includes(user.id) || (cEmail && usedByEmails.includes(cEmail))) {
          return fail(res, 400, 'You already used this redeem code');
        }
        if (usedBy.length >= Number(dbEntry.maxUses || 1)) return fail(res, 400, 'Redeem code usage limit reached');
        amountUsd = Number(dbEntry.amountUsd || 0);
        if (!Number.isFinite(amountUsd) || amountUsd <= 0) return fail(res, 400, 'Invalid redeem code');
        usedBy.push(user.id);
        if (cEmail) usedByEmails.push(cEmail);
      } else {
        amountUsd = Object.hasOwn(table, code) ? Number(table[code]) : 0;
        if (!code || !Number.isFinite(amountUsd) || amountUsd <= 0) {
          return fail(res, 400, 'Invalid redeem code');
        }
        if (Object.hasOwn(db.usedRedeemCodes, code) && db.usedRedeemCodes[code]) return fail(res, 400, 'Redeem code already used');
        db.usedRedeemCodes[code] = user.id;
      }
      user.walletBalance = Number((Number(user.walletBalance || 0) + amountUsd).toFixed(6));
      const amountCents = Math.round(amountUsd * 100);
      db.transactions.unshift({
        id: 'tx_' + randomBytes(6).toString('hex'),
        userId: user.id,
        createdAt: new Date().toISOString(),
        type: 'credit',
        description: `Redeem code ${code}`,
        reference: code,
        amountCents,
        balanceAfterCents: Math.round(user.walletBalance * 100),
      });
      await saveDb(db);
      return ok(res, { amountUsd, balanceUsd: user.walletBalance.toFixed(2) });
    }

    function chargePlanFromWallet(planId, desc, prorate = false) {
      if (!PURCHASABLE_PLANS.has(planId)) {
        return { error: [400, `Gói "${planId}" không còn được bán. Hiện chỉ có: free, weekly_unlimited.`] };
      }
      if (planId === 'free') {
        // Downgrade path: nothing to charge, no prorate credit. Legacy paid plans
        // simply stop resolving as active because planExpiresAt is cleared.
        user.plan = 'free';
        user.planExpiresAt = null;
        user.planCancelAtPeriodEnd = false;
        return { ok: true, planId: 'free' };
      }
      const basePriceCents = planPriceCents(planId);
      if (!basePriceCents) return { error: [400, `Gói "${planId}" không còn được bán. Hiện chỉ có: free, weekly_unlimited.`] };
      const curActive = user.plan && user.plan !== 'free' && user.planExpiresAt && Date.now() < Date.parse(user.planExpiresAt);
      // Snapshot before user.plan is overwritten below: the renewal branch must only
      // extend when the user was already on THIS plan. Reading user.plan after the
      // assignment made every plan switch keep the old plan's remaining expiry.
      const wasOnSamePlan = Boolean(curActive) && user.plan === planId;
      if (prorate && curActive && user.plan === planId) {
        return { error: [400, 'Already subscribed to this plan'] };
      }
      let creditCents = 0;
      let isDowngrade = false;
      if (prorate && curActive) {
        const curPrice = planPriceCents(user.plan) || 0;
        const remMs = Math.max(0, Date.parse(user.planExpiresAt) - Date.now());
        const periodMs = (user.plan === 'weekly_unlimited' ? 7 : 30) * 86400 * 1000;
        isDowngrade = basePriceCents <= curPrice;
        creditCents = Math.min(basePriceCents, Math.floor(curPrice * Math.min(1, remMs / periodMs)));
      }
      const priceCents = Math.max(0, basePriceCents - creditCents);
      const curBal = Number(user.walletBalance || 0);
      if (!Number.isFinite(curBal)) return { error: [400, 'Wallet state invalid'] };
      const balCents = Math.floor(curBal * 100 + 1e-6);
      if (balCents < priceCents) return { error: [400, 'Insufficient wallet balance'] };
      user.walletBalance = Number(Math.max(0, curBal - priceCents / 100).toFixed(6));
      user.plan = planId;
      user.planCancelAtPeriodEnd = false;
      const durationDays = planId === 'weekly_unlimited' ? 7 : 30;
      const maxNewExp = Date.now() + durationDays * 86400 * 1000;
      if (isDowngrade && curActive) {
        // Never extend expiry beyond new plan's duration on downgrade (prevents 30d ultra -> 7d weekly_unlimited arbitrage!)
        user.planExpiresAt = new Date(Math.min(Date.parse(user.planExpiresAt), maxNewExp)).toISOString();
      } else if (!prorate && wasOnSamePlan) {
        const baseExpMs = Math.max(Date.now(), Date.parse(user.planExpiresAt) || 0);
        user.planExpiresAt = new Date(baseExpMs + durationDays * 86400 * 1000).toISOString();
      } else {
        user.planExpiresAt = new Date(maxNewExp).toISOString();
      }
      if (priceCents > 0) {
        db.transactions.unshift({
          id: 'tx_' + randomBytes(6).toString('hex'),
          userId: user.id,
          createdAt: new Date().toISOString(),
          type: 'debit',
          description: `${desc} ${planId} plan`,
          reference: planId,
          amountCents: -priceCents,
          balanceAfterCents: Math.round(user.walletBalance * 100),
        });
      }
      return { ok: true };
    }

    if (p === '/api/v1/billing/checkout' && method === 'POST') {
      // Card rails (paddle / lemonsqueezy / whop) have no provider keys in this mirror.
      // Answering 400 with a readable message beats the 404 the UI rendered as a crash.
      const planId = String(body.planId || body.planKey || '').trim().toLowerCase();
      const gateway = String(body.gateway || '').trim().toLowerCase();
      if (gateway === 'balance') {
        const r = chargePlanFromWallet(planId, 'Subscribe', false);
        if (r.error) return fail(res, r.error[0], r.error[1]);
        await saveDb(db);
        return ok(res, { planId: user.plan, status: 'active', currentPeriodEnd: user.planExpiresAt, gateway: 'balance' });
      }
      if (!PURCHASABLE_PLANS.has(planId)) return fail(res, 400, `Gói "${planId || '(trống)'}" không còn được bán. Hiện chỉ có: free, weekly_unlimited.`);
      return fail(res, 400, 'Card checkout is unavailable on this deployment; pay from your wallet balance');
    }

    if ((p === '/api/v1/billing/paypal/confirm' || p === '/api/v1/billing/paypal/capture') && method === 'POST') {
      return fail(res, 400, 'PayPal checkout is unavailable on this deployment; pay from your wallet balance');
    }

    if (p === '/api/v1/billing/checkout/balance' && method === 'POST') {
      // the client sends planKey; planId is kept as an alias for older callers
      const planId = String(body.planId || body.planKey || '').trim().toLowerCase();
      if (!PURCHASABLE_PLANS.has(planId)) return fail(res, 400, `Gói "${planId || '(trống)'}" không còn được bán. Hiện chỉ có: free, weekly_unlimited.`);
      const r = chargePlanFromWallet(planId, 'Subscribe', false);
      if (r.error) return fail(res, r.error[0], r.error[1]);
      await saveDb(db);
      return ok(res, { planId: user.plan, status: user.plan === 'free' ? 'free' : 'active', currentPeriodEnd: user.planExpiresAt });
    }

    if (p === '/api/v1/billing/subscription/change' && method === 'POST') {
      const planId = String(body.planId || body.planKey || 'free').trim().toLowerCase();
      if (!PURCHASABLE_PLANS.has(planId)) return fail(res, 400, `Gói "${planId}" không còn được bán. Hiện chỉ có: free, weekly_unlimited.`);
      const r = chargePlanFromWallet(planId, 'Change to', true);
      if (r.error) return fail(res, r.error[0], r.error[1]);
      await saveDb(db);
      return ok(res, planId === 'free'
        ? { planId: null, status: 'free' }
        : { planId: user.plan, status: 'active', currentPeriodEnd: user.planExpiresAt });
    }

    if (p === '/api/v1/billing/subscription/cancel' && method === 'POST') {
      user.planCancelAtPeriodEnd = true;
      await saveDb(db);
      return ok(res, { cancelled: true, currentPeriodEnd: user.planExpiresAt || null });
    }

    if ((p === '/api/v1/me/payg-overflow' || p === '/api/v1/me/subscription/payg-overflow') && (method === 'POST' || method === 'PATCH')) {
      user.paygOverflow = Boolean(body.enabled);
      await saveDb(db);
      return ok(res, { enabled: user.paygOverflow });
    }
    if (p === '/api/v1/affiliate/join' && method === 'POST') {
      user.affiliateCode ||= 'ref_' + user.id.slice(-6);
      await saveDb(db);
      return ok(res, { joined: true, code: user.affiliateCode });
    }
    if (p === '/api/v1/sales/enterprise-inquiries' && method === 'POST') {
      db.inquiries ||= [];
      if (db.inquiries.length < 200) {
        db.inquiries.unshift({
          id: 'inq_' + randomBytes(6).toString('hex'),
          userId: user.id,
          company: capField(body.company, 120, true),
          email: capField(body.email || user.email, 254, true),
          message: capField(body.message, 2000, true),
          createdAt: new Date().toISOString(),
        });
        await saveDb(db);
      }
      return ok(res, { submitted: true });
    }
    if (p.startsWith('/api/v1/client/xkcode/remote/') && method === 'POST') {
      return ok(res, { ok: true });
    }
    if (p === '/api/v1/me/telegram/ticket' && method === 'POST') {
      return ok(res, { ticket: 'tg_' + randomBytes(6).toString('hex'), botUrl: 'https://t.me/crai_bot' });
    }

    // 8. Per-user Alerts & Notifications
    const A_TYPES = ['spend_daily', 'spend_monthly', 'account_balance'];
    const A_COOLDOWN = ['1h', '4h', '24h', '1w'];
    const A_METRICS = ['spend', 'balance', 'requests'];
    // a channel is either the literal 'email' or an address; anything else is a typo
    // that would silently drop every delivery.
    const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
    const badChannel = (v) => {
      if (v == null || v === '') return false;
      const s = String(v).trim();
      if (s.toLowerCase() === 'email') return false;
      return !EMAIL_RE.test(s);
    };
    const badMetric = (v) => v != null && v !== '' && !A_METRICS.includes(String(v));
    if (p === '/api/v1/alerts' && method === 'POST') {
      // webhook delivery is not a channel this portal supports (email only). Rejecting it
      // beats accepting the field and silently dropping it.
      if (body.webhookUrl != null || String(body.channel || '').toLowerCase() === 'webhook') {
        return fail(res, 400, 'Webhook delivery is not supported; use emailEnabled');
      }
      if (badChannel(body.channel)) return fail(res, 400, 'Invalid channel');
      if (badMetric(body.metric)) return fail(res, 400, 'Invalid metric');
      if (db.alerts.filter((a) => a.userId === user.id).length >= 100) {
        return fail(res, 400, 'Maximum 100 alerts reached');
      }
      const rawType = body.type != null ? String(body.type) : (body.metric === 'balance' ? 'account_balance' : 'spend_daily');
      if (!A_TYPES.includes(rawType)) return fail(res, 400, 'Invalid type');
      const rawThresh = body.threshold ?? body.thresholdUsd ?? (body.thresholdCents != null ? Number(body.thresholdCents) / 100 : undefined);
      const threshold = Number(rawThresh);
      if (!Number.isFinite(threshold) || threshold <= 0 || threshold > 1_000_000) return fail(res, 400, 'Invalid threshold');
      const cooldown = String(body.cooldown || '1h');
      if (!A_COOLDOWN.includes(cooldown)) return fail(res, 400, 'Invalid cooldown');
      const rec = {
        id: 'alert_' + randomBytes(6).toString('hex'),
        name: capField(body.name || 'Alert', 120, true) || 'Alert',
        type: rawType,
        threshold,
        cooldown,
        emailEnabled: body.emailEnabled !== undefined ? Boolean(body.emailEnabled) : true,
        enabled: body.enabled !== false,
        status: body.enabled === false ? 'disabled' : 'ok',
        lastTriggeredAt: null,
        createdAt: new Date().toISOString(),
        userId: user.id,
      };
      db.alerts.unshift(rec);
      await saveDb(db);
      return ok(res, rec);
    }

    const am = p.match(/^\/api\/v1\/alerts\/([^/]+)(\/toggle|\/test)?$/);
    if (am) {
      const idx = db.alerts.findIndex((a) => a.id === am[1] && a.userId === user.id);
      if (idx < 0) return fail(res, 404, 'Alert not found');
      if (am[2] === '/toggle' && method === 'PATCH') {
        db.alerts[idx].enabled = !db.alerts[idx].enabled;
        db.alerts[idx].status = db.alerts[idx].enabled ? 'ok' : 'disabled';
        await saveDb(db);
        return ok(res, db.alerts[idx]);
      }
      if (am[2] === '/test' && method === 'POST') {
        const now = new Date().toISOString();
        const rule = db.alerts[idx];
        rule.lastTriggeredAt = now;
        db.alertHistory ||= [];
        db.alertHistory.unshift({
          id: 'ah_' + randomBytes(6).toString('hex'),
          alertId: rule.id,
          alertName: rule.name,
          type: rule.type,
          threshold: rule.threshold,
          status: 'test',
          durationSeconds: null,
          firedAt: now,
          userId: user.id,
        });
        if (db.alertHistory.length > 500) db.alertHistory.length = 500;
        await saveDb(db);
        return ok(res, { sent: true, firedAt: now });
      }
      if (!am[2] && method === 'PUT') {
        if (body.webhookUrl != null || String(body.channel || '').toLowerCase() === 'webhook') {
          return fail(res, 400, 'Webhook delivery is not supported; use emailEnabled');
        }
        if (badChannel(body.channel)) return fail(res, 400, 'Invalid channel');
        if (badMetric(body.metric)) return fail(res, 400, 'Invalid metric');
        if (body.type != null) {
          const t = String(body.type);
          if (!A_TYPES.includes(t)) return fail(res, 400, 'Invalid type');
          db.alerts[idx].type = t;
        }
        const rawThresh = body.threshold ?? body.thresholdUsd;
        if (rawThresh !== undefined && rawThresh !== null) {
          const th = Number(rawThresh);
          if (!Number.isFinite(th) || th <= 0 || th > 1_000_000) return fail(res, 400, 'Invalid threshold');
          db.alerts[idx].threshold = th;
        }
        if (body.cooldown != null) {
          const cd = String(body.cooldown);
          if (!A_COOLDOWN.includes(cd)) return fail(res, 400, 'Invalid cooldown');
          db.alerts[idx].cooldown = cd;
        }
        if (body.name != null) db.alerts[idx].name = capField(body.name, 120, true) || db.alerts[idx].name;
        if (body.emailEnabled !== undefined) db.alerts[idx].emailEnabled = Boolean(body.emailEnabled);
        if (body.enabled !== undefined) db.alerts[idx].enabled = Boolean(body.enabled);
        db.alerts[idx].status = db.alerts[idx].enabled === false ? 'disabled' : 'ok';
        await saveDb(db);
        return ok(res, db.alerts[idx]);
      }
      if (!am[2] && method === 'DELETE') {
        db.alerts.splice(idx, 1);
        await saveDb(db);
        return ok(res, {});
      }
    }

    if ((p === '/api/v1/announcements/read' || p === '/api/v1/announcements/mark-read') && (method === 'POST' || method === 'PATCH')) {
      user.announcementsSeenAt = new Date().toISOString();
      await saveDb(db);
      return ok(res, { hasUnread: false, seenAt: user.announcementsSeenAt });
    }

    if (p === '/api/v1/notifications/read-all' && (method === 'POST' || method === 'PATCH')) {
      for (const n of db.notifications) if (n.userId === user.id) n.read = true;
      await saveDb(db);
      return ok(res, {});
    }

    const nm = p.match(/^\/api\/v1\/notifications\/([^/]+)\/read$/);
    if (nm && method === 'PATCH') {
      const n = db.notifications.find((x) => x.id === nm[1] && x.userId === user.id);
      if (!n) return fail(res, 404, 'Notification not found');
      n.read = true;
      await saveDb(db);
      return ok(res, n);
    }

    return fail(res, 404, 'not found');
  }

  handle.verifySession = async function verifySession(req) {
    const { user } = await authUser(req);
    return Boolean(user);
  };

  handle.getSessionUser = async function getSessionUser(req) {
    const { user } = await authUser(req);
    return user ? publicUser(user) : null;
  };

  return handle;
}
