// Shared persistent VND wallet, redeem codes, VietQR builder & anti-duplicate ledger
// Used by both tg-bot.mjs (Telegram Bot PAYG) and mock-api.mjs (SePay / Casso webhook).

import { readFileSync, writeFileSync, renameSync, mkdirSync, copyFileSync, existsSync, statSync, openSync, closeSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';

const WALLETS_FILE = process.env.TG_WALLETS_FILE || '/opt/crai/tg-wallets.json';

let _state = null;
let _loadedMtimeMs = 0;
let _saveTimer = null;

function defaultState() {
  return {
    config: {
      chatPriceVnd: Math.max(0, Number(process.env.TG_CHAT_PRICE_VND || 250)),
      sandboxPriceVnd: Math.max(0, Number(process.env.TG_SANDBOX_PRICE_VND || 10000)),
      bankId: String(process.env.CRAI_BANK_ID || '').trim().toUpperCase(),
      bankAccount: String(process.env.CRAI_BANK_ACCOUNT || '').trim(),
      bankName: String(process.env.CRAI_BANK_NAME || '').trim().toUpperCase(),
    },
    users: {},
    redeemCodes: {},
    refCodes: {},
    processedRefs: [],
  };
}

function loadState() {
  if (_state) {
    try {
      if (existsSync(WALLETS_FILE)) {
        const mtime = statSync(WALLETS_FILE).mtimeMs;
        if (mtime === _loadedMtimeMs) return _state;
        if (_saveTimer) {
          saveWalletsNow();
          return _state;
        }
      } else {
        return _state;
      }
    } catch {
      return _state;
    }
  }
  const base = defaultState();
  for (const path of [WALLETS_FILE, `${WALLETS_FILE}.bak`]) {
    try {
      if (!existsSync(path)) continue;
      const stFile = statSync(path);
      const raw = JSON.parse(readFileSync(path, 'utf8'));
      if (raw && typeof raw === 'object') {
        _state = {
          config: {
            ...base.config,
            ...(raw.config && typeof raw.config === 'object' ? raw.config : {}),
          },
          users: raw.users && typeof raw.users === 'object' ? raw.users : {},
          redeemCodes: raw.redeemCodes && typeof raw.redeemCodes === 'object' ? raw.redeemCodes : {},
          refCodes: raw.refCodes && typeof raw.refCodes === 'object' ? raw.refCodes : {},
          processedRefs: Array.isArray(raw.processedRefs) ? raw.processedRefs.slice(-50000) : [],
        };
        if (path === WALLETS_FILE) _loadedMtimeMs = stFile.mtimeMs;
        return _state;
      }
    } catch {}
  }
  _state = base;
  return _state;
}

function mergeDiskStateBeforeSave(st, disk) {
  if (!disk || typeof disk !== 'object') return;
  if (disk.config && typeof disk.config === 'object') {
    st.config = { ...disk.config, ...(st.config || {}) };
  }
  if (disk.refCodes && typeof disk.refCodes === 'object') {
    st.refCodes = { ...disk.refCodes, ...(st.refCodes || {}) };
  }
  if (Array.isArray(disk.processedRefs)) {
    const seenRefs = new Set(Array.isArray(st.processedRefs) ? st.processedRefs : []);
    const mergedRefs = [...disk.processedRefs.filter((r) => !seenRefs.has(r)), ...(Array.isArray(st.processedRefs) ? st.processedRefs : [])];
    st.processedRefs = mergedRefs.slice(-50000);
  }
  if (disk.redeemCodes && typeof disk.redeemCodes === 'object') {
    if (!st.redeemCodes || typeof st.redeemCodes !== 'object') st.redeemCodes = {};
    for (const [code, de] of Object.entries(disk.redeemCodes)) {
      if (!de || typeof de !== 'object') continue;
      if (!Object.hasOwn(st.redeemCodes, code)) {
        st.redeemCodes[code] = de;
      } else {
        const se = st.redeemCodes[code];
        const mergedUsed = [...new Set([
          ...(Array.isArray(de.usedBy) ? de.usedBy : []),
          ...(Array.isArray(se.usedBy) ? se.usedBy : []),
        ])];
        st.redeemCodes[code] = { ...de, ...se, usedBy: mergedUsed };
      }
    }
  }
  if (disk.users && typeof disk.users === 'object') {
    if (!st.users || typeof st.users !== 'object') st.users = {};
    for (const [uid, du] of Object.entries(disk.users)) {
      if (!du || typeof du !== 'object') continue;
      if (!Object.hasOwn(st.users, uid)) {
        st.users[uid] = du;
        continue;
      }
      const su = st.users[uid];
      const suHist = Array.isArray(su.history) ? su.history : [];
      const duHist = Array.isArray(du.history) ? du.history : [];
      const seenHist = new Set(suHist.map((h) => `${h?.at || ''}|${h?.reason || ''}|${h?.deltaVnd || 0}`));
      const suOldestAt = suHist.length >= 50
        ? suHist.reduce((min, h) => (h?.at && (!min || String(h.at) < min) ? String(h.at) : min), '')
        : '';
      const extraHist = [];
      for (const dh of duHist) {
        const hk = `${dh?.at || ''}|${dh?.reason || ''}|${dh?.deltaVnd || 0}`;
        if (seenHist.has(hk)) continue;
        if (suOldestAt && dh?.at && String(dh.at) <= suOldestAt) continue;
        seenHist.add(hk);
        extraHist.push(dh);
        const dv = Number(dh?.deltaVnd || 0);
        if (Number.isFinite(dv) && dv !== 0) {
          su.balanceVnd = Math.max(0, Math.round(Number(su.balanceVnd || 0) + dv));
          if (dv > 0) su.depositedVnd = Math.round(Number(su.depositedVnd || 0) + dv);
          else su.spentVnd = Math.round(Number(su.spentVnd || 0) + (-dv));
        }
      }
      if (extraHist.length > 0) {
        su.history = [...suHist, ...extraHist]
          .sort((a, b) => String(b?.at || '').localeCompare(String(a?.at || '')))
          .slice(0, 50);
      }
      if (du.lastAt && (!su.lastAt || String(du.lastAt) > String(su.lastAt))) {
        su.lastAt = du.lastAt;
      }
    }
  }
}

export function saveWalletsNow() {
  if (_saveTimer) {
    clearTimeout(_saveTimer);
    _saveTimer = null;
  }
  const st = _state || loadState();
  const lockFile = `${WALLETS_FILE}.lock`;
  let lockFd = null;
  try {
    mkdirSync(dirname(WALLETS_FILE), { recursive: true });
    for (let i = 0; i < 100; i++) {
      try {
        lockFd = openSync(lockFile, 'wx');
        break;
      } catch (e) {
        if (e?.code === 'EEXIST') {
          try {
            if (Date.now() - statSync(lockFile).mtimeMs > 5000) unlinkSync(lockFile);
          } catch {}
          try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); } catch {}
          continue;
        }
        break;
      }
    }
    if (lockFd === null) {
      console.error('[tg-wallet] save skipped: lock acquisition failed');
      return false;
    }
    if (existsSync(WALLETS_FILE)) {
      try {
        const diskMtime = statSync(WALLETS_FILE).mtimeMs;
        if (diskMtime !== _loadedMtimeMs) {
          const disk = JSON.parse(readFileSync(WALLETS_FILE, 'utf8'));
          mergeDiskStateBeforeSave(st, disk);
        }
      } catch {}
    }
    const tmp = `${WALLETS_FILE}.tmp.${process.pid}`;
    writeFileSync(tmp, JSON.stringify(st, null, 2), 'utf8');
    if (existsSync(WALLETS_FILE)) {
      try {
        const bakTmp = `${WALLETS_FILE}.bak.tmp.${process.pid}`;
        copyFileSync(WALLETS_FILE, bakTmp);
        JSON.parse(readFileSync(bakTmp, 'utf8'));
        renameSync(bakTmp, `${WALLETS_FILE}.bak`);
      } catch {}
    }
    renameSync(tmp, WALLETS_FILE);
    try { _loadedMtimeMs = statSync(WALLETS_FILE).mtimeMs; } catch {}
    return true;
  } catch (e) {
    console.error('[tg-wallet] save error:', e?.message || e);
    return false;
  } finally {
    if (lockFd !== null) {
      try { closeSync(lockFd); } catch {}
      try { unlinkSync(lockFile); } catch {}
    }
  }
}

function scheduleSave() {
  if (_saveTimer) return;
  _saveTimer = setTimeout(() => {
    _saveTimer = null;
    saveWalletsNow();
  }, 500);
  if (typeof _saveTimer.unref === 'function') _saveTimer.unref();
}

export function formatVnd(n) {
  return `${Math.round(Number(n || 0)).toLocaleString('vi-VN')}đ`;
}

export function getWalletConfig() {
  const st = loadState();
  return {
    chatPriceVnd: Number(st.config.chatPriceVnd ?? 250),
    sandboxPriceVnd: Number(st.config.sandboxPriceVnd ?? 10000),
    bankId: String(st.config.bankId || process.env.CRAI_BANK_ID || '').trim().toUpperCase(),
    bankAccount: String(st.config.bankAccount || process.env.CRAI_BANK_ACCOUNT || '').trim(),
    bankName: String(st.config.bankName || process.env.CRAI_BANK_NAME || '').trim().toUpperCase(),
  };
}

export function setWalletConfig(patch = {}) {
  const st = loadState();
  if (patch.chatPriceVnd != null && Number.isFinite(Number(patch.chatPriceVnd)) && Number(patch.chatPriceVnd) >= 0) {
    st.config.chatPriceVnd = Math.round(Number(patch.chatPriceVnd));
  }
  if (patch.sandboxPriceVnd != null && Number.isFinite(Number(patch.sandboxPriceVnd)) && Number(patch.sandboxPriceVnd) >= 0) {
    st.config.sandboxPriceVnd = Math.round(Number(patch.sandboxPriceVnd));
  }
  if (typeof patch.bankId === 'string') st.config.bankId = patch.bankId.trim().toUpperCase();
  if (typeof patch.bankAccount === 'string') st.config.bankAccount = patch.bankAccount.trim();
  if (typeof patch.bankName === 'string') st.config.bankName = patch.bankName.trim().toUpperCase();
  saveWalletsNow();
  return getWalletConfig();
}

export function hasExistingWallet(chatId) {
  const st = loadState();
  return Object.hasOwn(st.users, String(chatId));
}

export function getReferralCode(chatId) {
  const st = loadState();
  const u = getWallet(chatId);
  if (!u.refCode) {
    const code = createHash('sha256').update(`crai-ref-v1:${chatId}`).digest('base64url').slice(0, 8);
    u.refCode = code;
    st.refCodes[code] = String(chatId);
    scheduleSave();
  } else if (!st.refCodes[u.refCode]) {
    st.refCodes[u.refCode] = String(chatId);
    scheduleSave();
  }
  return u.refCode;
}

export const REF_REWARD_REFERRER_VM = 1;
export const REF_REWARD_REFERRER_CHAT = 0;
export const REF_REWARD_NEW_USER_VM = 1;
export const REF_REWARD_NEW_USER_CHAT = 0;
export const REF_REWARD_TOKENS = 20_000_000;
const MAX_DAILY_REFS = 5; // max 5 verified referrals/day per user (kills farm bots)
const MAX_MONTHLY_REFS = 30; // max 30 verified referrals/month per user
const REF_MIN_AGE_MS = 30_000; // new user must stay >= 30s and send >= 2 real interactions
const REF_MIN_ACTIONS = 2;
const REF_COOLDOWN_MS = 60_000; // min 60s between reward payouts to same referrer

export function addBonusTurns(chatId, chatTurns = 0, vmTurns = 0) {
  const u = getWallet(chatId);
  const dc = Number(chatTurns || 0);
  const dv = Number(vmTurns || 0);
  if (!Number.isFinite(dc) || !Number.isFinite(dv)) {
    return { bonusChat: Number(u.bonusChat || 0), bonusSandbox: Number(u.bonusSandbox || 0) };
  }
  u.bonusChat = Math.max(0, Math.round(Number(u.bonusChat || 0) + Math.round(dc)));
  u.bonusSandbox = Math.max(0, Math.round(Number(u.bonusSandbox || 0) + Math.round(dv)));
  u.lastAt = new Date().toISOString();
  saveWalletsNow();
  return { bonusChat: u.bonusChat, bonusSandbox: u.bonusSandbox };
}

export function consumeBonusTurn(chatId, kind = 'chat') {
  const u = getWallet(chatId);
  if (kind === 'sandbox') {
    if (Number(u.bonusSandbox || 0) > 0) {
      u.bonusSandbox = Math.round(Number(u.bonusSandbox) - 1);
      u.sandboxCount = Number(u.sandboxCount || 0) + 1;
      u.lastAt = new Date().toISOString();
      saveWalletsNow();
      return { ok: true, remaining: u.bonusSandbox };
    }
    return { ok: false, remaining: 0 };
  }
  if (Number(u.bonusChat || 0) > 0) {
    u.bonusChat = Math.round(Number(u.bonusChat) - 1);
    u.chatCount = Number(u.chatCount || 0) + 1;
    u.lastAt = new Date().toISOString();
    saveWalletsNow();
    return { ok: true, remaining: u.bonusChat };
  }
  return { ok: false, remaining: 0 };
}

// Reverse of consumeBonusTurn: return a previously-consumed bonus turn to the pool AND
// decrement the matching usage counter so /stats stays accurate when a dispatch is rolled back.
export function restoreBonusTurn(chatId, kind = 'chat', reason = '') {
  const u = getWallet(chatId);
  const why = String(reason || 'Restore bonus turn (system rollback)').slice(0, 120);
  if (kind === 'sandbox') {
    u.bonusSandbox = Math.round(Number(u.bonusSandbox || 0) + 1);
    u.sandboxCount = Math.max(0, Math.round(Number(u.sandboxCount || 0) - 1));
  } else {
    u.bonusChat = Math.round(Number(u.bonusChat || 0) + 1);
    u.chatCount = Math.max(0, Math.round(Number(u.chatCount || 0) - 1));
  }
  u.lastAt = new Date().toISOString();
  u.history = Array.isArray(u.history) ? u.history : [];
  u.history.unshift({ at: u.lastAt, deltaVnd: 0, balanceVnd: Number(u.balanceVnd || 0), reason: why });
  if (u.history.length > 50) u.history.length = 50;
  saveWalletsNow();
  return { bonusChat: Number(u.bonusChat || 0), bonusSandbox: Number(u.bonusSandbox || 0) };
}

// Step 1: Register a pending referral on /start ref_XXXX (NO instant payout — prevents ghost-click farming!)
export function registerPendingReferral(newChatId, rawCode, isBrandNewUser = false) {
  const st = loadState();
  const code = String(rawCode || '').replace(/^ref_/i, '').trim();
  if (!code) return { ok: false, reason: 'empty' };
  let referrerId = Object.hasOwn(st.refCodes, code) && typeof st.refCodes[code] === 'string' ? st.refCodes[code] : null;
  if (!referrerId) {
    for (const [uid, u] of Object.entries(st.users)) {
      if (u?.refCode === code) { referrerId = uid; break; }
    }
  }
  const newKey = String(newChatId);
  if (!referrerId) return { ok: false, reason: 'not_found' };
  if (referrerId === newKey) return { ok: false, reason: 'self' };
  if (st.processedRefs.includes(`refpaid_${newKey}`)) return { ok: false, reason: 'already_paid' };

  const newUser = getWallet(newKey);
  if (!isBrandNewUser || newUser.referredBy || newUser.pendingReferrer) {
    return { ok: false, reason: 'already_registered' };
  }
  const refUser = getWallet(referrerId);
  if (refUser.banned || refUser.referredBy === newKey) {
    return { ok: false, reason: 'blocked' };
  }

  newUser.pendingReferrer = referrerId;
  newUser.pendingRefAt = Date.now();
  newUser.refActions = 0;
  saveWalletsNow();
  return { ok: true, pending: true, referrerId, neededActions: REF_MIN_ACTIONS };
}

// Step 2: Called after a real user interaction (chat message or file/sandbox run).
// Unlocks rewards ONLY after >= 2 genuine actions AND >= 30s since /start, within daily/monthly caps.
export function recordReferralActivity(chatId) {
  const st = loadState();
  const key = String(chatId);
  const u = st.users[key];
  if (!u || !u.pendingReferrer || u.referredBy) return { unlocked: false };
  if (st.processedRefs.includes(`refpaid_${key}`)) {
    delete u.pendingReferrer;
    scheduleSave();
    return { unlocked: false };
  }

  u.refActions = Number(u.refActions || 0) + 1;
  const elapsed = Date.now() - Number(u.pendingRefAt || 0);
  if (u.refActions < REF_MIN_ACTIONS || elapsed < REF_MIN_AGE_MS) {
    scheduleSave();
    return { unlocked: false, actions: u.refActions, needed: REF_MIN_ACTIONS };
  }

  const referrerId = String(u.pendingReferrer);
  const refUser = getWallet(referrerId);
  const nowVn = new Date(Date.now() + 7 * 3600 * 1000);
  const today = nowVn.toISOString().slice(0, 10);
  const month = today.slice(0, 7);

  if (refUser.refDay !== today) { refUser.refDay = today; refUser.refTodayCount = 0; }
  if (refUser.refMonth !== month) { refUser.refMonth = month; refUser.refMonthCount = 0; }

  // Anti-farm caps & burst cooldown
  if (refUser.banned || Number(refUser.refTodayCount || 0) >= MAX_DAILY_REFS || Number(refUser.refMonthCount || 0) >= MAX_MONTHLY_REFS) {
    u.referredBy = referrerId;
    delete u.pendingReferrer;
    st.processedRefs.push(`refpaid_${key}`);
    saveWalletsNow();
    return { unlocked: false, reason: 'referrer_cap' };
  }
  if (Date.now() - Number(refUser.lastRefPaidAt || 0) < REF_COOLDOWN_MS) {
    // Wait until next interaction after cooldown
    scheduleSave();
    return { unlocked: false, reason: 'cooldown' };
  }

  u.referredBy = referrerId;
  delete u.pendingReferrer;
  st.processedRefs.push(`refpaid_${key}`);
  if (st.processedRefs.length > 50000) st.processedRefs = st.processedRefs.slice(-50000);

  refUser.lastRefPaidAt = Date.now();
  refUser.refTodayCount = Number(refUser.refTodayCount || 0) + 1;
  refUser.refMonthCount = Number(refUser.refMonthCount || 0) + 1;
  refUser.referralCount = Number(refUser.referralCount || 0) + 1;
  refUser.bonusSandbox = Math.round(Number(refUser.bonusSandbox || 0) + REF_REWARD_REFERRER_VM);
  refUser.bonusChat = Math.round(Number(refUser.bonusChat || 0) + REF_REWARD_REFERRER_CHAT);
  u.bonusSandbox = Math.round(Number(u.bonusSandbox || 0) + REF_REWARD_NEW_USER_VM);
  u.bonusChat = Math.round(Number(u.bonusChat || 0) + REF_REWARD_NEW_USER_CHAT);
  saveWalletsNow();

  return {
    unlocked: true,
    referrerId,
    referrerVm: REF_REWARD_REFERRER_VM,
    referrerChat: REF_REWARD_REFERRER_CHAT,
    newUserVm: REF_REWARD_NEW_USER_VM,
    newUserChat: REF_REWARD_NEW_USER_CHAT,
    referrerTotalCount: refUser.referralCount,
    referrerBonusVm: refUser.bonusSandbox,
    referrerBonusChat: refUser.bonusChat,
    newUserBonusVm: u.bonusSandbox,
    newUserBonusChat: u.bonusChat,
  };
}

export function getWallet(chatId) {
  const st = loadState();
  const key = String(chatId);
  if (!Object.hasOwn(st.users, key)) {
    st.users[key] = {
      balanceVnd: 0,
      totalDepositedVnd: 0,
      totalSpentVnd: 0,
      chatCount: 0,
      sandboxCount: 0,
      banned: false,
      createdAt: new Date().toISOString(),
      lastAt: new Date().toISOString(),
      history: [],
    };
    scheduleSave();
  }
  return st.users[key];
}

export function hasProcessedRef(refId) {
  if (!refId) return false;
  const st = loadState();
  return st.processedRefs.includes(String(refId));
}

export function creditWallet(chatId, amountVnd, reason = 'Top-up', refId = '') {
  const st = loadState();
  const amt = Math.round(Number(amountVnd || 0));
  if (!Number.isFinite(amt) || amt === 0) return { ok: false, error: 'Invalid amount' };
  if (refId && st.processedRefs.includes(String(refId))) {
    return { ok: false, duplicate: true, balanceVnd: getWallet(chatId).balanceVnd };
  }
  const u = getWallet(chatId);
  u.balanceVnd = Math.max(0, Math.round(Number(u.balanceVnd || 0) + amt));
  if (amt > 0) u.totalDepositedVnd = Math.round(Number(u.totalDepositedVnd || 0) + amt);
  u.lastAt = new Date().toISOString();
  u.history = Array.isArray(u.history) ? u.history : [];
  u.history.unshift({
    at: u.lastAt,
    deltaVnd: amt,
    balanceVnd: u.balanceVnd,
    reason: String(reason || 'Top-up').slice(0, 120),
    refId: String(refId || '').slice(0, 64),
  });
  if (u.history.length > 50) u.history.length = 50;
  if (refId) {
    st.processedRefs.push(String(refId));
    if (st.processedRefs.length > 50000) st.processedRefs = st.processedRefs.slice(-50000);
  }
  saveWalletsNow();
  return { ok: true, balanceVnd: u.balanceVnd, deltaVnd: amt };
}

export function debitWallet(chatId, amountVnd, reason = 'Usage', kind = 'chat') {
  const raw = Number(amountVnd || 0);
  const u = getWallet(chatId);
  if (!Number.isFinite(raw)) return { ok: false, error: 'Invalid amount', balanceVnd: Number(u.balanceVnd || 0) };
  const amt = Math.round(raw);
  if (amt <= 0) return { ok: true, balanceVnd: u.balanceVnd, chargedVnd: 0 };
  if (Number(u.balanceVnd || 0) < amt) {
    return { ok: false, insufficient: true, balanceVnd: Number(u.balanceVnd || 0), requiredVnd: amt };
  }
  u.balanceVnd = Math.round(Number(u.balanceVnd || 0) - amt);
  u.totalSpentVnd = Math.round(Number(u.totalSpentVnd || 0) + amt);
  if (kind === 'sandbox') u.sandboxCount = Number(u.sandboxCount || 0) + 1;
  else u.chatCount = Number(u.chatCount || 0) + 1;
  u.lastAt = new Date().toISOString();
  u.history = Array.isArray(u.history) ? u.history : [];
  u.history.unshift({
    at: u.lastAt,
    deltaVnd: -amt,
    balanceVnd: u.balanceVnd,
    reason: String(reason || 'Usage').slice(0, 120),
  });
  if (u.history.length > 50) u.history.length = 50;
  saveWalletsNow();
  return { ok: true, balanceVnd: u.balanceVnd, chargedVnd: amt };
}

export function refundWallet(chatId, amountVnd, reason = 'Refund (system error)') {
  const raw = Number(amountVnd || 0);
  if (!Number.isFinite(raw)) return { ok: false, error: 'Invalid amount' };
  const amt = Math.round(raw);
  if (amt <= 0) return { ok: true };
  const u = getWallet(chatId);
  u.balanceVnd = Math.round(Number(u.balanceVnd || 0) + amt);
  u.totalSpentVnd = Math.max(0, Math.round(Number(u.totalSpentVnd || 0) - amt));
  u.lastAt = new Date().toISOString();
  u.history = Array.isArray(u.history) ? u.history : [];
  u.history.unshift({
    at: u.lastAt,
    deltaVnd: amt,
    balanceVnd: u.balanceVnd,
    reason: String(reason).slice(0, 120),
  });
  if (u.history.length > 50) u.history.length = 50;
  saveWalletsNow();
  return { ok: true, balanceVnd: u.balanceVnd };
}

export function setBanned(chatId, banned) {
  const u = getWallet(chatId);
  u.banned = Boolean(banned);
  saveWalletsNow();
  return u.banned;
}

export function createRedeemCode(amountVnd, maxUses = 1, customCode = '') {
  const st = loadState();
  const amt = Math.round(Number(amountVnd || 0));
  const mu = Number(maxUses || 1);
  if (!Number.isFinite(amt) || amt <= 0) return null;
  if (!Number.isFinite(mu) || mu < 1) return null;
  const code = (customCode || `CRAI-${randomBytes(4).toString('hex').toUpperCase()}`).toUpperCase();
  st.redeemCodes[code] = {
    code,
    amountVnd: amt,
    maxUses: Math.min(100000, Math.max(1, Math.round(mu))),
    usedBy: [],
    createdAt: new Date().toISOString(),
  };
  saveWalletsNow();
  return st.redeemCodes[code];
}

export function redeemWalletCode(chatId, rawCode) {
  const st = loadState();
  const code = String(rawCode || '').trim().toUpperCase();
  const entry = Object.hasOwn(st.redeemCodes, code) ? st.redeemCodes[code] : null;
  if (!entry) return { ok: false, error: 'Mã không tồn tại hoặc đã hết hạn.' };
  const key = String(chatId);
  if (!Array.isArray(entry.usedBy)) entry.usedBy = [];
  try {
    const fresh = JSON.parse(readFileSync(WALLETS_FILE, 'utf8'));
    const fe = fresh && fresh.redeemCodes && fresh.redeemCodes[code];
    if (fe && Array.isArray(fe.usedBy)) {
      for (const u of fe.usedBy) {
        if (!entry.usedBy.includes(u)) entry.usedBy.push(u);
      }
    }
  } catch {}
  if (entry.usedBy.includes(key)) return { ok: false, error: 'Bạn đã sử dụng mã này rồi.' };
  if (entry.usedBy.length >= entry.maxUses) return { ok: false, error: 'Mã này đã hết lượt sử dụng.' };
  const r = creditWallet(chatId, entry.amountVnd, `Redeem ${code}`, `redeem_${code}_${key}`);
  if (!r.ok) {
    return { ok: false, error: r.duplicate ? 'Bạn đã sử dụng mã này rồi.' : (r.error || 'Không thể cộng tiền.') };
  }
  const stAfter = loadState();
  const entryAfter = Object.hasOwn(stAfter.redeemCodes, code) ? stAfter.redeemCodes[code] : null;
  if (entryAfter) {
    if (!Array.isArray(entryAfter.usedBy)) entryAfter.usedBy = [];
    if (!entryAfter.usedBy.includes(key)) entryAfter.usedBy.push(key);
    saveWalletsNow();
  }
  return { ok: true, amountVnd: entry.amountVnd, balanceVnd: r.balanceVnd, code };
}

export function buildVietQrUrl(amountVnd, memo) {
  const cfg = getWalletConfig();
  if (!cfg.bankId || !cfg.bankAccount) return null;
  const qs = new URLSearchParams();
  if (amountVnd > 0) qs.set('amount', String(Math.round(amountVnd)));
  if (memo) qs.set('addInfo', memo);
  if (cfg.bankName) qs.set('accountName', cfg.bankName);
  return `https://img.vietqr.io/image/${encodeURIComponent(cfg.bankId)}-${encodeURIComponent(cfg.bankAccount)}-compact2.png?${qs.toString()}`;
}

export function getWalletStats() {
  const st = loadState();
  const keys = Object.keys(st.users);
  let totalBalanceVnd = 0;
  let totalDepositedVnd = 0;
  let totalSpentVnd = 0;
  let totalChats = 0;
  let totalSandboxes = 0;
  let paidUsers = 0;
  for (const k of keys) {
    const u = st.users[k];
    totalBalanceVnd += Number(u.balanceVnd || 0);
    totalDepositedVnd += Number(u.totalDepositedVnd || 0);
    totalSpentVnd += Number(u.totalSpentVnd || 0);
    totalChats += Number(u.chatCount || 0);
    totalSandboxes += Number(u.sandboxCount || 0);
    if (Number(u.totalDepositedVnd || 0) > 0) paidUsers++;
  }
  return {
    totalUsers: keys.length,
    paidUsers,
    totalBalanceVnd,
    totalDepositedVnd,
    totalSpentVnd,
    totalChats,
    totalSandboxes,
    activeRedeemCodes: Object.values(st.redeemCodes).filter((c) => (Array.isArray(c.usedBy) ? c.usedBy.length : 0) < Number(c.maxUses || 1)).length,
    config: getWalletConfig(),
  };
}

export function listWalletsAdmin() {
  const st = loadState();
  const users = Object.entries(st.users).map(([chatId, u]) => ({
    chatId,
    balanceVnd: Number(u.balanceVnd || 0),
    totalDepositedVnd: Number(u.totalDepositedVnd || 0),
    totalSpentVnd: Number(u.totalSpentVnd || 0),
    bonusChat: Number(u.bonusChat || 0),
    bonusSandbox: Number(u.bonusSandbox || 0),
    chatCount: Number(u.chatCount || 0),
    sandboxCount: Number(u.sandboxCount || 0),
    referralCount: Number(u.referralCount || 0),
    referredBy: u.referredBy || null,
    banned: Boolean(u.banned),
    lastAt: u.lastAt || u.createdAt || null,
  })).sort((a, b) => (Date.parse(b.lastAt || '') || 0) - (Date.parse(a.lastAt || '') || 0));
  const redeemCodes = Object.values(st.redeemCodes).map((r) => ({
    code: r.code,
    amountVnd: Number(r.amountVnd || 0),
    maxUses: Number(r.maxUses || 1),
    usedCount: Array.isArray(r.usedBy) ? r.usedBy.length : 0,
    createdAt: r.createdAt || null,
  })).sort((a, b) => (Date.parse(b.createdAt || '') || 0) - (Date.parse(a.createdAt || '') || 0));
  return { stats: getWalletStats(), config: getWalletConfig(), users, redeemCodes };
}
