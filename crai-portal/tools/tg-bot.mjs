// Lightweight Telegram AI Chat + Cloud Sandbox Agent Bot for CRAI Portal.
// Runs inside serve.mjs (0 extra processes, 0 user files downloaded or executed on VPS).
// - Normal chat: streams via local 9Router (:20128) with per-chat prompt-cached session & live editMessageText.
// - File / APK / /agent tasks: dispatches directly to isolated GitHub Actions Ubuntu 7GB Sandbox (or E2B if configured).

import {
  readFileSync,
  writeFileSync,
  createReadStream,
  createWriteStream,
  openAsBlob,
  mkdirSync,
  unlinkSync,
  rmSync,
  renameSync,
  statSync,
  readdirSync,
} from 'node:fs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { join, basename } from 'node:path';

function safeEq(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (!sa || !sb) return false;
  const ba = Buffer.from(sa);
  const bb = Buffer.from(sb);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

const cancelledStatusMsgs = new Map(); // statusMsgId -> cancelledAtMs
const mediaGroupTimers = new Map(); // `${chatId}:${mediaGroupId}` -> { timer, caption, startedAt }
const tgFileIdToLocalPath = new Map(); // fileId -> localPath under TG_LOCAL_ROOT
const uploadChunkQueues = new Map(); // uid -> Promise
const ALLOWED_RPC_METHODS = new Set(['sendMessage', 'editMessageText', 'deleteMessage', 'sendChatAction', 'getMe', 'getFile']);

function parseVndAmountInput(rawStr, hasK = false) {
  let s = String(rawStr || '').trim();
  if (!s) return NaN;
  if (/^\d{1,3}([.,]\d{3})+$/.test(s)) {
    s = s.replace(/[.,]/g, '');
  } else {
    s = s.replace(/,/g, '.');
  }
  const num = Number(s);
  if (!Number.isFinite(num) || num <= 0) return NaN;
  return hasK ? Math.round(num * 1000) : Math.round(num < 1000 ? num * 1000 : num);
}

function markStatusCancelled(msgId) {
  const n = Number(msgId || 0);
  if (!n) return;
  const now = Date.now();
  cancelledStatusMsgs.set(n, now);
  if (cancelledStatusMsgs.size > 500) {
    for (const [k, ts] of cancelledStatusMsgs) {
      if (now - ts > 600_000) cancelledStatusMsgs.delete(k);
    }
  }
}

function sanitizeFileName(raw) {
  const clean = basename(String(raw || 'file.bin')).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  const safe = clean.replace(/^\.+/, '');
  return safe && safe !== '.' && safe !== '..' ? safe : 'file.bin';
}
import {
  getWallet,
  hasExistingWallet,
  getReferralCode,
  registerPendingReferral,
  recordReferralActivity,
  addBonusTurns,
  consumeBonusTurn,
  restoreBonusTurn,
  REF_REWARD_REFERRER_VM,
  REF_REWARD_REFERRER_CHAT,
  REF_REWARD_NEW_USER_VM,
  REF_REWARD_NEW_USER_CHAT,
  creditWallet,
  debitWallet,
  refundWallet,
  setBanned,
  createRedeemCode,
  redeemWalletCode,
  getWalletConfig,
  setWalletConfig,
  buildVietQrUrl,
  formatVnd,
  getWalletStats,
} from './tg-wallet.mjs';
import { makeVietQrPngBuffer } from './qr.mjs';

const ROUTER_URL = (process.env.NINEROUTER_URL || 'http://127.0.0.1:20128').replace(/\/+$/, '');
const TG_LOCAL_ROOT = '/opt/crai/tg-bot-api';
const TG_LOCAL_TMP = '/opt/crai/tg-bot-api/tmp';
const MAX_TG_FILE_BYTES = 2000 * 1024 * 1024; // 2 GB (Local Telegram Bot API)
const MAX_HISTORY_TURNS = 16; // 8 user+assistant pairs
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days persistent memory
const DAILY_SANDBOX_LIMIT = Number(process.env.TG_DAILY_SANDBOX_LIMIT || 50);
const WARM_IDLE_MS = 25_000; // Maximum age of an idle runner heartbeat.
const LIVE_RUN_STALE_MS = 2 * 60 * 60 * 1000; // Max age of an un-heartbeated warm run before reconcile releases it.
const DAILY_FREE_SANDBOX = Number(process.env.TG_FREE_SANDBOX_DAILY || 1); // 1 free 6h VM session/day
const DAILY_FREE_CHAT = Number(process.env.TG_FREE_CHAT_DAILY || 50); // 50 free AI chats/day
const MAX_CONCURRENT_VMS = Number(process.env.TG_MAX_CONCURRENT_VMS || 20); // hard cap on simultaneous sandbox VMs
const PRIVATE_SKILLS_DIR = '/opt/crai/tg-skills';
const SKILL_STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'this', 'that', 'into', 'your', 'have', 'not', 'are', 'was',
  'can', 'all', 'use', 'using', 'get', 'set', 'file', 'files', 'full', 'code', 'help', 'make', 'run',
  'cua', 'cho', 'voi', 'nay', 'kia', 'mot', 'nhung', 'cac', 'duoc', 'khong', 'nhu', 'khi',
  'lai', 'xem', 'lam', 'giup', 'toi', 'minh', 'ban', 'gui', 'thu', 'nhe', 'nha', 'het', 'ra',
]);
let privateSkillCache = { mtimeMs: 0, items: [] };

function loadPrivateSkillIndex() {
  const idxPath = join(PRIVATE_SKILLS_DIR, 'index.json');
  try {
    const st = statSync(idxPath);
    if (privateSkillCache.items.length && privateSkillCache.mtimeMs === st.mtimeMs) {
      return privateSkillCache.items;
    }
    const raw = JSON.parse(readFileSync(idxPath, 'utf8'));
    const items = (Array.isArray(raw) ? raw : []).map((entry) => {
      const idLow = String(entry.id || '').toLowerCase();
      const descLow = String(entry.desc || '').toLowerCase();
      const idParts = new Set(idLow.split(/[^a-z0-9_+#]+/).filter((w) => w.length >= 2));
      const descWords = new Set(descLow.split(/[^a-z0-9_+#]+/).filter((w) => w.length >= 2));
      return { entry, idLow, idParts, descWords };
    });
    privateSkillCache = { mtimeMs: st.mtimeMs, items };
    return items;
  } catch {
    return [];
  }
}

function queryPrivateSkills({ fileName = '', prompt = '', minScore = 9, maxChars = 32_000 } = {}) {
  const items = loadPrivateSkillIndex();
  if (!items.length) return { count: 0, text: '' };
  const ctx = `${fileName} ${prompt}`.toLowerCase();
  const rawTokens = ctx.split(/[^a-z0-9_+#.-]+/).filter((w) => w.length >= 2);
  const tokens = [...new Set(rawTokens.filter((w) => !SKILL_STOPWORDS.has(w)))];
  const ext = (String(fileName).toLowerCase().match(/\.([a-z0-9]+)$/) || [])[1] || '';

  const extBoosts = {
    apk: ['apk-re', 're-apk', 'apk-auth', 're-android-native', 're-mobile-pack'],
    xapk: ['apk-re', 're-apk', 're-mobile-pack'],
    dex: ['apk-re', 're-apk', 'rev-dex-dumper'],
    so: ['pe-binary-re', 're-android-native', 're-format-elf'],
    exe: ['pe-binary-re', 're-format-pe', 'unpack-pe', 'skip-auth'],
    dll: ['pe-binary-re', 're-format-pe', 're-dotnet'],
    elf: ['pe-binary-re', 're-format-elf'],
    js: ['js-reverse', 'deobfuscate', 'code-fix'],
    py: ['re-python', 'deobfuscate', 'code-fix'],
    wasm: ['re-wasm', 'deobfuscate'],
  };
  const boostedIds = new Set(Object.hasOwn(extBoosts, ext) ? extBoosts[ext] : []);

  const scored = [];
  for (const item of items) {
    const { entry, idLow, idParts, descWords } = item;
    let score = 0;
    let tokenHits = 0;
    if (boostedIds.has(idLow)) score += 14;
    if (entry.core && boostedIds.has(idLow)) score += 6;
    for (const tok of tokens) {
      if (idLow === tok) { score += 18; tokenHits++; }
      else if (idParts.has(tok)) { score += 9; tokenHits++; }
      else if (tok.length >= 4 && idLow.includes(tok)) { score += 5; tokenHits++; }
      else if (descWords.has(tok)) { score += 3; tokenHits++; }
    }
    if (score > 0) {
      if (entry.core && tokenHits > 0) score += 4;
      scored.push({ entry, score });
    }
  }
  scored.sort((a, b) => b.score - a.score);

  const selected = [];
  const seen = new Set();
  for (const { entry, score } of scored) {
    if (score < minScore) break;
    if (seen.has(entry.file)) continue;
    seen.add(entry.file);
    selected.push(entry);
    if (selected.length >= 6) break;
  }
  if (selected.length === 0 && scored.length > 0) {
    for (const { entry } of scored.slice(0, 3)) {
      if (!seen.has(entry.file)) { seen.add(entry.file); selected.push(entry); }
    }
  }

  const loaded = [];
  let charBudget = maxChars;
  for (const entry of selected) {
    try {
      const safeFile = basename(String(entry.file || ''));
      if (!safeFile.endsWith('.md')) continue;
      const txt = readFileSync(join(PRIVATE_SKILLS_DIR, safeFile), 'utf8').trim();
      if (!txt) continue;
      const slice = txt.length > charBudget ? txt.slice(0, charBudget) + '\n...[truncated]' : txt;
      loaded.push(slice);
      charBudget -= slice.length;
      if (charBudget < 1200) break;
    } catch {}
  }
  return { count: loaded.length, text: loaded.join('\n\n---\n\n') };
}

const MODEL_LABELS = {
  '1': 'Model 1 (DeepSeek V4.1 Flash)',
  '2': 'Model 2 (Combo #2)',
  'oc/big-pickle': 'Big Pickle (Free)',
};
function modelLabel(m) {
  return Object.hasOwn(MODEL_LABELS, m) ? MODEL_LABELS[m] : String(m || '1');
}

// Periodic cleanup of any leftover temp/downloaded Telegram files (>30 min) so VPS disk stays near 0 MB
function getProtectedTgFiles() {
  const protectedPaths = new Set();
  const protectedNames = new Set();
  for (const s of sessions.values()) {
    if (!s) continue;
    const isActive = Boolean(s.activeRunId);
    const hasQueued = Array.isArray(s.warmTaskQueue) && s.warmTaskQueue.length > 0;
    const hasPending = Array.isArray(s.pendingFiles) && s.pendingFiles.length > 0;
    if (!isActive && !hasQueued && !hasPending) continue;
    const refs = [];
    if (hasPending) refs.push(...s.pendingFiles);
    if (hasQueued) {
      for (const tk of s.warmTaskQueue) {
        if (tk) refs.push(tk, ...(Array.isArray(tk.extraFiles) ? tk.extraFiles : []));
      }
    }
    if (isActive) {
      if (Array.isArray(s.lastFiles)) refs.push(...s.lastFiles);
      if (s.lastFile) refs.push(s.lastFile);
    }
    for (const ref of refs) {
      const fid = ref?.fileId || ref?.file_id;
      const fn = ref?.fileName || ref?.file_name;
      if (fn) protectedNames.add(String(fn));
      if (fid && tgFileIdToLocalPath.has(fid)) protectedPaths.add(tgFileIdToLocalPath.get(fid));
    }
  }
  return { protectedPaths, protectedNames };
}

function sweepOldTgFiles(dir, maxAgeMs = 30 * 60 * 1000, protectedPaths = new Set(), protectedNames = new Set()) {
  try {
    const now = Date.now();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        sweepOldTgFiles(full, maxAgeMs, protectedPaths, protectedNames);
      } else if (entry.isFile()) {
        // Keep TDLib database files (*.binlog, *.sqlite*, db.sqlite*); delete downloaded media & temp chunks
        if (/\.(binlog|sqlite|sqlite-wal|sqlite-shm)$/i.test(entry.name)) continue;
        if (protectedPaths.has(full) || protectedNames.has(entry.name)) continue;
        try {
          const st = statSync(full);
          if (now - st.mtimeMs > maxAgeMs) unlinkSync(full);
        } catch {}
      }
    }
  } catch {}
}
setInterval(() => {
  const { protectedPaths, protectedNames } = getProtectedTgFiles();
  sweepOldTgFiles(TG_LOCAL_TMP, 30 * 60 * 1000, protectedPaths, protectedNames);
  sweepOldTgFiles(join(TG_LOCAL_ROOT, 'data'), 30 * 60 * 1000, protectedPaths, protectedNames);
  pruneDailyCounts();
  if (typeof reconcileSessions === 'function') {
    try {
      const n = reconcileSessions(Date.now());
      if (n > 0) console.log(`[tg-bot] reconcileSessions released ${n} stale session(s)`);
    } catch (e) { console.error('[tg-bot] reconcileSessions err:', e?.message || e); }
  }
}, 5 * 60 * 1000).unref();

// Persistent lightweight session state (saved to /opt/crai/tg-sessions.json so restarts never wipe memory/lastFile!)
const SESSIONS_FILE = '/opt/crai/tg-sessions.json';
const LEARNED_SKILLS_FILE = '/opt/crai/tg-learned-skills.json';
const MAX_LEARNED_SKILLS = 1000;
let learnedSkills = [];

function loadLearnedSkills() {
  try {
    const arr = JSON.parse(readFileSync(LEARNED_SKILLS_FILE, 'utf8'));
    if (Array.isArray(arr)) learnedSkills = arr.slice(0, MAX_LEARNED_SKILLS);
  } catch {}
}

function saveLearnedSkills() {
  try {
    writeFileSync(LEARNED_SKILLS_FILE, JSON.stringify(learnedSkills.slice(0, MAX_LEARNED_SKILLS)), 'utf8');
  } catch {}
}

loadLearnedSkills();

function queryLearnedSkills(query, limit = 3) {
  if (!learnedSkills.length) return [];
  const tokens = [...new Set(String(query || '').toLowerCase().split(/[^a-z0-9_+#.-]+/).filter((w) => w.length >= 2))];
  if (!tokens.length) return [];
  const scored = [];
  for (const sk of learnedSkills) {
    const hay = `${sk.id} ${sk.title} ${(sk.tags || []).join(' ')}`.toLowerCase();
    let score = 0;
    for (const tok of tokens) {
      if (hay.includes(tok)) score += tok.length >= 4 ? 4 : 2;
    }
    if (score >= 4) scored.push({ sk, score });
  }
  scored.sort((a, b) => b.score - a.score || (b.sk.updatedAt || 0) - (a.sk.updatedAt || 0));
  const picked = scored.slice(0, limit).map((x) => x.sk);
  if (picked.length) {
    for (const sk of picked) sk.hits = (sk.hits || 0) + 1;
    saveLearnedSkills();
  }
  return picked;
}

const sessions = new Map(); // chatId -> { model, lang, messages, lastFile, lastPrompt, lastAt, busy, sessionId }
const dailySandboxCount = new Map(); // `${chatId}:${YYYY-MM-DD}` -> count
const dailyChatCount = new Map(); // `${chatId}:${YYYY-MM-DD}` -> count
function vnTodayStr() {
  return new Date(Date.now() + 7 * 3600 * 1000).toISOString().slice(0, 10);
}

// Drop stale `${chatId}:${YYYY-MM-DD}` day keys so the in-RAM counters only ever hold today (GMT+7).
function pruneDailyCounts() {
  const suffix = `:${vnTodayStr()}`;
  for (const k of dailySandboxCount.keys()) {
    if (!k.endsWith(suffix)) dailySandboxCount.delete(k);
  }
  for (const k of dailyChatCount.keys()) {
    if (!k.endsWith(suffix)) dailyChatCount.delete(k);
  }
}
let cachedRouterKey = '';
let cachedRouterKeyAt = 0;
let saveTimer = null;

function loadSessionsFromDisk() {
  try {
    const raw = JSON.parse(readFileSync(SESSIONS_FILE, 'utf8'));
    const now = Date.now();
    const sessMap = raw?.sessions || raw || {};
    for (const [k, v] of Object.entries(sessMap)) {
      if (k === '_dailyCounts' || !v || now - (v.lastAt || 0) > SESSION_TTL_MS) continue;
      const cid = /^-?\d+$/.test(k) ? Number(k) : k;
      sessions.set(cid, {
        model: v.model || '1',
        lang: Object.hasOwn(LANGS, v.lang) ? v.lang : 'vi',
        messages: Array.isArray(v.messages) ? v.messages.slice(-MAX_HISTORY_TURNS) : [],
        rollingSummary: typeof v.rollingSummary === 'string' ? v.rollingSummary.slice(0, 5000) : '',
        lastFile: v.lastFile || null,
        lastFiles: Array.isArray(v.lastFiles) ? v.lastFiles.slice(0, 15) : (v.lastFile ? [v.lastFile] : []),
        lastDeliverables: Array.isArray(v.lastDeliverables) ? v.lastDeliverables.slice(0, 3) : [],
        pendingFiles: Array.isArray(v.pendingFiles) ? v.pendingFiles.slice(0, 15) : [],
        lastPrompt: v.lastPrompt || '',
        awaitingFileTask: Boolean(v.awaitingFileTask),
        activeRunId: v.activeRunId || '',
        activeRepo: v.activeRepo || '',
        activeStatusMsgId: Number(v.activeStatusMsgId || 0),
        activeRunAt: Number(v.activeRunAt || 0),
        sandboxReservations: v.sandboxReservations || {},
        warmVmRunId: v.warmVmRunId || '',
        warmVmSeenAt: Number(v.warmVmSeenAt || 0),
        warmVmIsWin: Boolean(v.warmVmIsWin),
        warmTaskCount: Number(v.warmTaskCount || 0),
        warmTaskQueue: Array.isArray(v.warmTaskQueue) ? v.warmTaskQueue : [],
        chatEpoch: Number(v.chatEpoch || 0),
        lastAt: v.lastAt || now,
        busy: false,
        sessionId: v.sessionId || stableSessionIdForChat(cid),
      });
    }
    const today = vnTodayStr();
    for (const [dk, cnt] of Object.entries(raw?._dailyCounts || {})) {
      if (dk.endsWith(`:${today}`) && Number(cnt) > 0) dailySandboxCount.set(dk, Number(cnt));
    }
    for (const [dk, cnt] of Object.entries(raw?._dailyChatCounts || {})) {
      if (dk.endsWith(`:${today}`) && Number(cnt) > 0) dailyChatCount.set(dk, Number(cnt));
    }
    console.log(`[tg-bot] loaded ${sessions.size} sessions from disk`);
  } catch (err) {
    if (err?.code !== 'ENOENT') console.error('[tg-bot] loadSessions err:', err?.message || err);
  }
}

function scheduleSaveSessions() {
  if (saveTimer) return;
  saveTimer = setTimeout(saveSessionsNow, 1000);
  saveTimer.unref?.();
}

function saveSessionsNow() {
  clearTimeout(saveTimer);
  saveTimer = null;
  pruneDailyCounts();
  try {
    const sessObj = {};
    const now = Date.now();
    for (const [k, s] of sessions) {
      if (now - s.lastAt > SESSION_TTL_MS) continue;
      sessObj[String(k)] = {
        model: s.model,
        lang: s.lang,
        messages: s.messages.slice(-MAX_HISTORY_TURNS),
        rollingSummary: typeof s.rollingSummary === 'string' ? s.rollingSummary.slice(0, 5000) : '',
        lastFile: s.lastFile || null,
        lastFiles: Array.isArray(s.lastFiles) ? s.lastFiles.slice(0, 15) : [],
        lastDeliverables: Array.isArray(s.lastDeliverables) ? s.lastDeliverables.slice(0, 3) : [],
        pendingFiles: Array.isArray(s.pendingFiles) ? s.pendingFiles.slice(0, 15) : [],
        lastPrompt: s.lastPrompt || '',
        awaitingFileTask: Boolean(s.awaitingFileTask),
        activeRunId: s.activeRunId || '',
        activeRepo: s.activeRepo || '',
        activeStatusMsgId: Number(s.activeStatusMsgId || 0),
        activeRunAt: Number(s.activeRunAt || 0),
        sandboxReservations: s.sandboxReservations,
        warmVmRunId: s.warmVmRunId,
        warmVmSeenAt: s.warmVmSeenAt,
        warmVmIsWin: s.warmVmIsWin,
        warmTaskCount: s.warmTaskCount,
        warmTaskQueue: s.warmTaskQueue,
        lastAt: s.lastAt,
        sessionId: s.sessionId,
      };
    }
    const today = vnTodayStr();
    const countsObj = {};
    for (const [dk, cnt] of dailySandboxCount) {
      if (dk.endsWith(`:${today}`)) countsObj[dk] = cnt;
    }
    const chatCountsObj = {};
    for (const [dk, cnt] of dailyChatCount) {
      if (dk.endsWith(`:${today}`)) chatCountsObj[dk] = cnt;
    }
    const tempFile = `${SESSIONS_FILE}.tmp.${process.pid}`;
    writeFileSync(tempFile, JSON.stringify({ sessions: sessObj, _dailyCounts: countsObj, _dailyChatCounts: chatCountsObj }), 'utf8');
    renameSync(tempFile, SESSIONS_FILE);
  } catch (err) {
    console.error('[tg-bot] saveSessions err:', err?.message || err);
  }
}

// (loadSessionsFromDisk() is called right after LANGS is initialized below)

function parseFlagBool(v) {
  const s = String(v ?? '').trim().toLowerCase();
  return s === '1' || s === 'true' || s === 'on' || s === 'yes';
}

function getTgEnvFile() {
  return process.env.TG_ENV_FILE || '/opt/crai/.tg.env';
}

const MAINTENANCE_NOTICE = {
  vi: [
    'THÔNG BÁO TẠM ĐÓNG BOT TELEGRAM',
    '',
    'Bot sẽ tạm dừng hoạt động kể từ bây giờ để nâng cấp hệ thống.',
    '- Trong thời gian bảo trì, bot không nhận tác vụ mới và không phản hồi tin nhắn.',
    '- Tác vụ đang chạy có thể bị tạm dừng hoặc kết thúc sớm; kết quả đã gửi vẫn được giữ nguyên.',
    '- Bot sẽ mở lại sớm, rất mong anh/chị thông cảm vì sự bất tiện.',
    '',
    'Cảm ơn đã chờ đợi.',
  ].join('\n'),
  en: [
    'TELEGRAM BOT MAINTENANCE NOTICE',
    '',
    'The bot is temporarily paused for a system upgrade.',
    '- New tasks and replies are disabled during maintenance.',
    '- Running tasks may pause or end early; results already sent are kept.',
    '- The bot will be back soon. Thank you for your patience.',
  ].join('\n'),
  zh: [
    'Telegram 机器人维护通知',
    '',
    '机器人现已暂停服务以进行系统升级。',
    '- 维护期间不接收新任务、不回复消息。',
    '- 正在运行的任务可能暂停或提前结束，已发送的结果会保留。',
    '- 机器人将尽快恢复，感谢您的理解与等待。',
  ].join('\n'),
  ru: [
    'ОБСЛУЖИВАНИЕ TELEGRAM-БОТА',
    '',
    'Бот временно остановлен для обновления системы.',
    '- Новые задачи и ответы недоступны во время обслуживания.',
    '- Активные задачи могут быть приостановлены или завершены досрочно; отправленные результаты сохраняются.',
    '- Бот скоро вернётся. Спасибо за ожидание.',
  ].join('\n'),
};

const MAINTENANCE_CALLBACK_TEXT = {
  vi: '⏳ Bot đang bảo trì nâng cấp — vui lòng quay lại sau.',
  en: '⏳ Bot is under maintenance — please check back soon.',
  zh: '⏳ 机器人正在维护升级，请稍后再试。',
  ru: '⏳ Бот на обслуживании — пожалуйста, зайдите позже.',
};

const maintenanceNoticeAt = new Map(); // chatId -> last notice sent at (ms)
const MAINTENANCE_NOTICE_INTERVAL_MS = 10 * 60 * 1000;

function shouldSendMaintenanceNotice(chatId) {
  const key = String(chatId);
  const now = Date.now();
  const last = maintenanceNoticeAt.get(key) || 0;
  if (now - last < MAINTENANCE_NOTICE_INTERVAL_MS) return false;
  maintenanceNoticeAt.set(key, now);
  if (maintenanceNoticeAt.size > 2000) {
    for (const [k, ts] of maintenanceNoticeAt) {
      if (now - ts >= MAINTENANCE_NOTICE_INTERVAL_MS) maintenanceNoticeAt.delete(k);
    }
  }
  return true;
}

function updateEnvFlagFile(key, enabled) {
  const envPath = getTgEnvFile();
  try {
    let raw = '';
    try {
      raw = readFileSync(envPath, 'utf8');
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    const lines = raw.split(/\r?\n/).filter((line) => {
      if (!line.includes('=') || line.trim().startsWith('#')) return true;
      return line.split('=', 1)[0].trim() !== key;
    });
    while (lines.length && lines[lines.length - 1] === '') lines.pop();
    lines.push(`${key}=${enabled ? '1' : '0'}`);
    writeFileSync(envPath, lines.join('\n') + '\n', 'utf8');
    return { ok: true };
  } catch (err) {
    console.error('[tg-bot] update env flag failed:', key, err?.code || err?.message || 'error');
    return { ok: false, error: err?.code || 'write_failed' };
  }
}

function loadEnvFile() {
  const cfg = {
    botToken: process.env.TG_BOT_TOKEN || '',
    webhookSecret: process.env.TG_WEBHOOK_SECRET || '',
    ghToken: process.env.GH_TOKEN || '',
    ghRepo: process.env.TG_GH_REPO || 'cracksteam456/crai-stack',
    ghRepos: String(process.env.TG_GH_REPOS || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean),
    e2bKey: process.env.E2B_API_KEY || '',
    apiBase: (process.env.TG_API_BASE || 'http://127.0.0.1:8081').replace(/\/+$/, ''),
    paidMode: process.env.TG_PAID_MODE === '1',
    maintenance: parseFlagBool(process.env.TG_MAINTENANCE),
    adminIds: new Set(
      String(process.env.TG_ADMIN_IDS || '6641316653')
        .split(/[\s,;]+/)
        .map((x) => x.trim())
        .filter(Boolean)
    ),
    allowedIds: new Set(
      String(process.env.TG_ALLOWED_IDS || '')
        .split(/[\s,;]+/)
        .map((x) => x.trim())
        .filter(Boolean)
    ),
  };
  try {
    const raw = readFileSync(getTgEnvFile(), 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
      if (!m) continue;
      const k = m[1];
      const v = m[2].replace(/^['"]|['"]$/g, '').trim();
      if (k === 'TG_BOT_TOKEN' && v) cfg.botToken = v;
      if (k === 'TG_WEBHOOK_SECRET' && v) cfg.webhookSecret = v;
      if (k === 'GH_TOKEN' && v) cfg.ghToken = v;
      if (k === 'TG_GH_REPO' && v) cfg.ghRepo = v;
      if (k === 'TG_GH_REPOS' && v) cfg.ghRepos = v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
      if (k === 'E2B_API_KEY' && v) cfg.e2bKey = v;
      if (k === 'TG_API_BASE' && v) cfg.apiBase = v.replace(/\/+$/, '');
      if (k === 'TG_PAID_MODE') cfg.paidMode = parseFlagBool(v);
      if (k === 'TG_MAINTENANCE') cfg.maintenance = parseFlagBool(v);
      if (k === 'TG_ADMIN_IDS' && v) {
        cfg.adminIds = new Set(v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean));
      }
      if (k === 'TG_ALLOWED_IDS') {
        cfg.allowedIds = new Set(v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean));
      }
    }
  } catch {}
  if (!cfg.ghToken) {
    try { cfg.ghToken = readFileSync('/opt/crai/.gh.token', 'utf8').trim(); } catch {}
  }
  const repoSet = new Set([
    ...(Array.isArray(cfg.ghRepos) ? cfg.ghRepos : []),
    ...(cfg.ghRepo ? [cfg.ghRepo] : []),
  ].filter((r) => /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r)));
  cfg.ghRepos = [...repoSet];
  if (cfg.ghRepos.length > 0 && !cfg.ghRepos.includes(cfg.ghRepo)) {
    cfg.ghRepo = cfg.ghRepos[0];
  }
  return cfg;
}

const workerPoolState = new Map(); // repo -> { cooldownUntil, failures, totalDispatched, lastUsedAt }
function getRepoStat(repo) {
  let st = workerPoolState.get(repo);
  if (!st) {
    st = { cooldownUntil: 0, failures: 0, totalDispatched: 0, lastUsedAt: 0 };
    workerPoolState.set(repo, st);
  }
  return st;
}
function countActiveRunsByRepo() {
  const counts = new Map();
  const now = Date.now();
  for (const [, x] of sessions.entries()) {
    if (!x || !x.activeRunId) continue;
    if (now - (x.activeRunAt || x.lastAt || 0) > 21_600_000) continue;
    const repo = x.activeRepo || '';
    if (repo) counts.set(repo, (counts.get(repo) || 0) + 1);
  }
  return counts;
}
function pickOrderedWorkerRepos(cfg) {
  const repos = (Array.isArray(cfg.ghRepos) && cfg.ghRepos.length > 0) ? cfg.ghRepos : [cfg.ghRepo];
  const counts = countActiveRunsByRepo();
  const now = Date.now();
  return [...repos].sort((a, b) => {
    const sa = getRepoStat(a);
    const sb = getRepoStat(b);
    const ca = sa.cooldownUntil > now ? 1 : 0;
    const cb = sb.cooldownUntil > now ? 1 : 0;
    if (ca !== cb) return ca - cb;
    const ra = counts.get(a) || 0;
    const rb = counts.get(b) || 0;
    if (ra !== rb) return ra - rb;
    return (sa.lastUsedAt || 0) - (sb.lastUsedAt || 0);
  });
}

function getApiBase() {
  return loadEnvFile().apiBase || 'http://127.0.0.1:8081';
}

const adminTestModeIds = new Set();

function isRealTgAdmin(cfg, id) {
  return id != null && Boolean(cfg?.adminIds?.has(String(id)));
}

function isTgAdmin(cfg, id) {
  return isRealTgAdmin(cfg, id) && !adminTestModeIds.has(String(id));
}

let _cachedBotUsername = '';
async function getBotUsername(cfg) {
  if (_cachedBotUsername) return _cachedBotUsername;
  try {
    const me = await tgApi(cfg.botToken, 'getMe', {});
    if (me?.ok && me?.result?.username) {
      _cachedBotUsername = me.result.username;
      return _cachedBotUsername;
    }
  } catch {}
  return 'CrackSteam_BypassBot';
}

async function maybeUnlockReferral(cfg, chatId) {
  const res = recordReferralActivity(chatId);
  if (!res?.unlocked) return;
  const portalPort = Number(process.env.PORT || 8080);
  const tokenOk = new Map();
  await Promise.all(
    [chatId, res.referrerId].map(async (targetCid) => {
      try {
        const r = await fetch(`http://127.0.0.1:${portalPort}/api/_internal/tg-bonus-tokens`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chatId: String(targetCid), tokens: 20_000_000 }),
          signal: AbortSignal.timeout(5_000),
        });
        const j = r.ok ? await r.json().catch(() => null) : null;
        tokenOk.set(String(targetCid), Boolean(r.ok && (!j || j.ok !== false)));
      } catch {
        tokenOk.set(String(targetCid), false);
      }
    }),
  );
  const newUserTokenPart = tokenOk.get(String(chatId)) ? ' & +20M token Web Portal' : '';
  const refTokenPart = tokenOk.get(String(res.referrerId)) ? ' & +20M token Web Portal' : '';
  tgApi(cfg.botToken, 'sendMessage', {
    chat_id: chatId,
    text: `🎁 ĐÃ MỞ KHÓA QUÀ GIỚI THIỆU!\nBạn vừa nhận thêm +${res.newUserVm} phiên Máy ảo VM (6h)${newUserTokenPart}.`,
  }).catch(() => {});
  tgApi(cfg.botToken, 'sendMessage', {
    chat_id: res.referrerId,
    text: `🎉 MỜI BẠN THÀNH CÔNG!\n━━━━━━━━━━━━━━━━━━━━\n👥 Bạn của bạn vừa xác thực sử dụng Bot\n🎁 Thưởng ngay: +${res.referrerVm} phiên VM (6h)${refTokenPart}\n📦 Kho phiên VM thưởng: ${res.referrerBonusVm} phiên\n🏆 Tổng đã mời: ${res.referrerTotalCount} người`,
  }).catch(() => {});
}

function topupButtons() {
  return {
    inline_keyboard: [
      [
        { text: '💳 10.000đ', callback_data: 'topup:10000' },
        { text: '💳 20.000đ', callback_data: 'topup:20000' },
        { text: '💳 50.000đ', callback_data: 'topup:50000' },
      ],
      [
        { text: '💳 100.000đ', callback_data: 'topup:100000' },
        { text: '💳 200.000đ', callback_data: 'topup:200000' },
        { text: '✏️ Nhập số khác', callback_data: 'topup:custom' },
      ],
    ],
  };
}

const pendingQrTimers = new Map(); // chatId -> { msgId, timer, pollTimer }

function clearPendingQr(cfg, chatId, deleteOldMsg = false) {
  const k = String(chatId);
  const entry = pendingQrTimers.get(k);
  if (!entry) return;
  clearTimeout(entry.timer);
  clearInterval(entry.pollTimer);
  pendingQrTimers.delete(k);
  if (deleteOldMsg && entry.msgId > 0) {
    tgApi(cfg.botToken, 'deleteMessage', { chat_id: chatId, message_id: entry.msgId }).catch(() => {});
  }
}

async function sendVietQrTopup(cfg, chatId, amountVnd = 50000) {
  clearPendingQr(cfg, chatId, true);
  const amt = Math.max(1000, Math.min(50_000_000, Math.round(Number(amountVnd || 50000))));
  const wCfg = getWalletConfig();
  const memo = `CRAITG${chatId}`;
  const pngBuf = (wCfg.bankId && wCfg.bankAccount)
    ? makeVietQrPngBuffer({ bankId: wCfg.bankId, accountNo: wCfg.bankAccount, amountVnd: amt, memo }, 10)
    : null;
  const qrUrl = buildVietQrUrl(amt, memo);
  if (!pngBuf && !qrUrl) {
    const msgText = isTgAdmin(cfg, chatId)
      ? '⚠️ Hệ thống VietQR chưa cấu hình tài khoản ngân hàng.\n\n(Admin: chạy /setbank <BANK_ID> <STK> <TEN_CHU_TK> — VD: /setbank MB 0123456789 NGUYEN VAN A)'
      : '💬 Tính năng nạp VietQR tự động sắp mở!\nHiện bạn đã có sẵn miễn phí 50 lượt Chat + 5 lượt Máy ảo VM mỗi ngày — hoặc gõ /ref mời bạn bè để nhận thêm lượt (+2 VM & +10 Chat/bạn), hay nhập /redeem <MÃ> nếu có voucher.';
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: msgText });
    return;
  }

  // Send 1 clean combined QR photo + payment instruction card + inline buttons
  const balNow = Number(getWallet(chatId).balanceVnd || 0);
  const infoText = [
    '📱 QUÉT MÃ QR ĐỂ NẠP TIỀN',
    '━━━━━━━━━━━━━━━━━━━━',
    `🏦 Ngân hàng: ${wCfg.bankId} · ${wCfg.bankAccount}`,
    wCfg.bankName ? `👤 Chủ TK: ${wCfg.bankName}` : null,
    `💵 Số tiền: ${formatVnd(amt)}`,
    `📋 Nội dung CK: ${memo}`,
    '',
    '⏳ Hiệu lực: 10 phút (tự xóa khi thanh toán xong hoặc hết hạn)',
    '⚠️ LƯU Ý QUAN TRỌNG:',
    `Quý khách vui lòng giữ nguyên nội dung chuyển khoản ${memo} để hệ thống tự động cộng tiền sau 10–15 giây nhé!`,
  ].filter(Boolean).join('\n').slice(0, 1020);
  const replyMarkup = {
    inline_keyboard: [
      [{ text: '🔄 Kiểm tra giao dịch', callback_data: `topup:check:${balNow}:${amt}` }],
      [{ text: '❌ Hủy bỏ', callback_data: 'topup:cancel:0' }],
    ],
  };

  let qrMsgId = 0;
  if (pngBuf) {
    try {
      const fd = new FormData();
      fd.append('chat_id', String(chatId));
      fd.append('caption', infoText);
      fd.append('reply_markup', JSON.stringify(replyMarkup));
      fd.append('photo', new Blob([pngBuf], { type: 'image/png' }), `vietqr_${amt}.png`);
      const pr = await fetch(`${getApiBase()}/bot${cfg.botToken}/sendPhoto`, {
        method: 'POST',
        body: fd,
        signal: AbortSignal.timeout(15_000),
      });
      const pj = await pr.json().catch(() => null);
      if (pj?.ok && pj?.result?.message_id) qrMsgId = pj.result.message_id;
    } catch {}
  } else if (qrUrl) {
    const pj = await tgApi(cfg.botToken, 'sendPhoto', {
      chat_id: chatId,
      photo: qrUrl,
      caption: infoText,
      reply_markup: replyMarkup,
    });
    if (pj?.ok && pj?.result?.message_id) qrMsgId = pj.result.message_id;
  }

  if (!qrMsgId) {
    const sm = await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: infoText,
      reply_markup: replyMarkup,
    });
    qrMsgId = sm?.result?.message_id || 0;
  }

  if (qrMsgId > 0) {
    const pollTimer = setInterval(() => {
      const cur = Number(getWallet(chatId).balanceVnd || 0);
      if (cur > balNow) {
        clearPendingQr(cfg, chatId, true);
      }
    }, 5_000);
    const timer = setTimeout(() => {
      clearPendingQr(cfg, chatId, true);
    }, 600_000);
    if (typeof pollTimer.unref === 'function') pollTimer.unref();
    if (typeof timer.unref === 'function') timer.unref();
    pendingQrTimers.set(String(chatId), { msgId: qrMsgId, timer, pollTimer });
  }
}

async function handlePortalLink(cfg, chatId, username, rawCode) {
  const code = String(rawCode || '').replace(/^link_/i, '').trim();
  if (!code) {
    await tgSendFormatted(cfg.botToken, chatId, '💡 Cách dùng: `/link <MÃ_XÁC_THỰC>` (lấy tại https://crai.dpdns.org/dashboard)');
    return;
  }
  try {
    const port = process.env.PORT || 8080;
    const r = await fetch(`http://127.0.0.1:${port}/api/_internal/link-telegram`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, chatId: String(chatId), username: username || '' }),
      signal: AbortSignal.timeout(8_000),
    });
    const j = await r.json().catch(() => ({}));
    if (r.ok && j?.success) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `✅ XÁC THỰC PORTAL THÀNH CÔNG!\n━━━━━━━━━━━━━━━━━━━━\n📧 Tài khoản: ${j.data?.email || 'Portal'}\n🎁 Đã mở khóa hạn mức Free 100M token/ngày tại crai.dpdns.org.`,
      });
    } else {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `❌ Không thể xác thực: ${j?.message || 'Mã không hợp lệ hoặc Telegram đã liên kết tài khoản khác.'}`,
      });
    }
  } catch {
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: '❌ Lỗi kết nối máy chủ Portal, vui lòng thử lại sau ít giây.',
    });
  }
}

function stableSessionIdForChat(chatId) {
  const h = createHash('sha256').update(`crai-tg-v1:${chatId}`).digest('hex');
  return `ses_${h.slice(0, 12)}${h.slice(12, 26)}`;
}

const LANGS = {
  vi: {
    label: '🇻🇳 Tiếng Việt',
    aiName: 'Vietnamese (Tiếng Việt)',
    btnNew: '🆕 Phiên mới',
    btnClear: '🧹 Xóa hết',
    btnModel: '🤖 Chọn Model',
    btnStatus: '📊 Trạng thái',
    btnLang: '🌐 Ngôn ngữ',
    btnWallet: '💰 Ví / Nạp tiền',
    btnPrice: '💎 Bảng giá',
    btnRef: '🎁 Mời bạn bè',
    commands: [
      { command: 'agent', description: 'Chạy thẳng tác vụ trong Máy ảo VM (6h)' },
      { command: 'sodu', description: 'Xem số dư ví & nạp tiền VietQR' },
      { command: 'nap', description: 'Tạo mã VietQR nạp tiền tự động' },
      { command: 'gia', description: 'Xem bảng giá Chat (theo Web) & Phiên VM' },
      { command: 'ref', description: 'Mời bạn bè nhận +1 phiên VM & +20M token' },
      { command: 'redeem', description: 'Nhập mã voucher nạp tiền' },
      { command: 'new', description: 'Trò chuyện mới, giữ tệp & máy ảo' },
      { command: 'clear', description: 'Xóa hết lịch sử, tệp & tắt máy ảo' },
      { command: 'cancel', description: 'Hủy tác vụ & tắt máy ảo đang chạy' },
      { command: 'status', description: 'Xem trạng thái & bộ nhớ phiên' },
      { command: 'lang', description: 'Đổi ngôn ngữ (VI/EN/ZH/RU)' },
    ],
    welcome: [
      '✦ CRAI AI AGENT ✦',
      '━━━━━━━━━━━━━━━━━━━━',
      'Trợ lý AI Toàn diện: Web, App, Game, Data & Dịch ngược',
      '',
      '💬 Chat AI: Dùng chung gói Web Portal (Miễn phí 100M token/ngày khi liên kết tại crai.dpdns.org/dashboard)',
      '🧪 Máy ảo VM (giữ nóng tới 6h · 1 phiên free/ngày · 10.000đ/phiên · miễn phí sửa tiếp trong phiên):',
      '• Làm Web/Game/App: Tự code, tự test PC+ĐT bằng Playwright, quét bảo mật & gửi link Live Preview',
      '• Data & Văn phòng: Phân tích Excel/CSV/PDF, vẽ biểu đồ, xuất báo cáo',
      '• Dịch ngược & Patch: Gửi 1–15 tệp (.apk, Split APK, .exe, .dll, .so, .lua...) + test giả lập Android 14',
      '• Dán link GitHub, Google Drive, MediaFire, Gofile, Pixeldrain là tự tải & làm',
      '',
      '⚡ Reset hạn mức miễn phí lúc 00:00 mỗi ngày (GMT+7).',
      '💳 Nạp ví VM tự động 24/7: /nap · /sodu · /gia · /redeem <MÃ>',
    ].join('\n'),
    newOk: '✨ Đã mở cuộc trò chuyện mới (vẫn giữ nguyên các tệp bạn đã gửi)!',
    clearOk: '🧹 Đã xóa sạch toàn bộ lịch sử & tệp — bắt đầu lại từ đầu!',
    busy: '⏳ Đang xử lý tin nhắn trước của bạn, vui lòng đợi vài giây nhé!',
    thinking: '✦ Đang suy nghĩ...',
    reasoning: (n) => `🧠 Đang phân tích (${n} ký tự)...`,
    chooseModel: (m) => [
      '🤖 CHỌN MODEL AI',
      '━━━━━━━━━━━━━━━━━━━━',
      `Đang dùng: ${modelLabel(m)}`,
      'Chọn model bạn muốn chuyển sang:',
    ].join('\n'),
    modelSet: (m) => `✅ Đã chuyển sang ${modelLabel(m)}.`,
    chooseLang: (l) => [
      '🌐 NGÔN NGỮ / LANGUAGE',
      '━━━━━━━━━━━━━━━━━━━━',
      `Hiện tại: ${l}`,
      'Chọn ngôn ngữ hiển thị & trả lời:',
    ].join('\n'),
    langSet: (l) => `✅ Đã chuyển ngôn ngữ sang ${l}.`,
    sandboxRecv: (f, sz) => [
      '⚡ KHỞI TẠO PHIÊN XỬ LÝ',
      '━━━━━━━━━━━━━━━━━━━━',
      `📄 ${f}${sz}`,
      '⏳ Đang chuẩn bị môi trường...',
    ].join('\n'),
    sandboxStart: '⚡ KHỞI TẠO PHIÊN XỬ LÝ\n━━━━━━━━━━━━━━━━━━━━\n⏳ Đang chuẩn bị môi trường...',
    sandboxDefaultPrompt: (f) => `Hãy phân tích chi tiết cấu trúc, chức năng và các điểm đáng chú ý của file ${f}.`,
    fileTooBig: '⚠️ File vượt quá giới hạn 2 GB của Telegram.',
    quotaHit: (n) => `⚠️ Bạn đã dùng hết ${n} lượt Cloud Sandbox hôm nay. Mai hệ thống sẽ tự reset nhé!`,
    statusText: (s, used, lim, ghOk, _e2bOk, maintenance = false) => {
      const lf = s.lastFile
        ? `${s.lastFile.fileName} (${(s.lastFile.fileSize / (1024 * 1024)).toFixed(2)} MB)`
        : 'Chưa có';
      const engine = !ghOk || maintenance
        ? '🔴 Đang bảo trì'
        : (s.activeRunId ? '🔄 Đang xử lý tác vụ (gõ /cancel để hủy)' : '🟢 Sẵn sàng');
      return [
        '📊 TRẠNG THÁI HỆ THỐNG',
        '━━━━━━━━━━━━━━━━━━━━',
        `⚡ Phiên hiện tại: ${engine} (${LANGS[s.lang].label})`,
        `💬 Bộ nhớ: ${s.messages.length}/${MAX_HISTORY_TURNS} tin${s.rollingSummary ? ` (nén ${s.rollingSummary.length.toLocaleString('en-US')}c)` : ''} · 📎 Tệp: ${lf}`,
      ].join('\n');
    },
  },
  en: {
    label: '🇬🇧 English',
    aiName: 'English',
    btnNew: '🆕 New Chat',
    btnClear: '🧹 Clear All',
    btnModel: '🤖 Model',
    btnStatus: '📊 Status',
    btnLang: '🌐 Language',
    btnWallet: '💰 Wallet / Topup',
    btnPrice: '💎 Pricing',
    btnRef: '🎁 Invite Friends',
    commands: [
      { command: 'new', description: 'New chat, keep uploaded files' },
      { command: 'clear', description: 'Clear everything & start over' },
      { command: 'cancel', description: 'Cancel active task' },
      { command: 'lang', description: 'Switch language (VI/EN/ZH/RU)' },
      { command: 'status', description: 'Check status & quota' },
    ],
    welcome: [
      '✦ CRAI AI AGENT ✦',
      '━━━━━━━━━━━━━━━━━━━━',
      'Autonomous AI Agent — just chat or drop any file',
      '',
      '💬 Direct Chat & Code',
      'Ask anything — quick questions reply instantly, multi-file tools/projects build, test & zip automatically.',
      '',
      '📦 Analyze, Decompile & Patch Files (up to 2 GB)',
      'Drop 1–15 files (.apk, Split APK, .zip, .exe, .dll, .so, screenshots...) or a download link → auto-executes and ships deliverables.',
      '',
      '⚡ Commands: /new (keep files) · /clear (reset all) · /cancel · /lang · /status',
    ].join('\n'),
    newOk: '✨ Started a new conversation (your uploaded files are kept)!',
    clearOk: '🧹 Cleared all history & files — fresh start!',
    busy: '⏳ Still finishing your previous message, please wait a moment!',
    thinking: '✦ Thinking...',
    reasoning: (n) => `🧠 Analyzing (${n} chars)...`,
    chooseModel: (m) => [
      '🤖 SELECT AI MODEL',
      '━━━━━━━━━━━━━━━━━━━━',
      `Active: ${modelLabel(m)}`,
      'Choose a model below:',
    ].join('\n'),
    modelSet: (m) => `✅ Switched to ${modelLabel(m)}.`,
    chooseLang: (l) => [
      '🌐 LANGUAGE',
      '━━━━━━━━━━━━━━━━━━━━',
      `Current: ${l}`,
      'Select display & reply language:',
    ].join('\n'),
    langSet: (l) => `✅ Language set to ${l}.`,
    sandboxRecv: (f, sz) => [
      '⚡ INITIALIZING WORKSPACE',
      '━━━━━━━━━━━━━━━━━━━━',
      `📄 ${f}${sz}`,
      '⏳ Preparing environment...',
    ].join('\n'),
    sandboxStart: '⚡ INITIALIZING WORKSPACE\n━━━━━━━━━━━━━━━━━━━━\n⏳ Preparing environment...',
    sandboxDefaultPrompt: (f) => `Analyze the structure, functionality, and notable details of ${f} thoroughly.`,
    fileTooBig: '⚠️ File exceeds Telegram 2 GB limit.',
    quotaHit: (n) => `⚠️ Daily Cloud Sandbox limit reached (${n}/day). Resets tomorrow!`,
    statusText: (s, used, lim, ghOk, _e2bOk, maintenance = false) => {
      const lf = s.lastFile
        ? `${s.lastFile.fileName} (${(s.lastFile.fileSize / (1024 * 1024)).toFixed(2)} MB)`
        : 'None';
      const engine = !ghOk || maintenance
        ? '🔴 Maintenance'
        : (s.activeRunId ? '🔄 Task running (/cancel to stop)' : '🟢 Ready');
      return [
        '📊 SYSTEM STATUS',
        '━━━━━━━━━━━━━━━━━━━━',
        `🌐 Language: ${LANGS[s.lang].label}`,
        `💬 Session memory: ${s.messages.length}/${MAX_HISTORY_TURNS} msgs${s.rollingSummary ? ` · Compacted: ${s.rollingSummary.length.toLocaleString('en-US')} chars` : ''}`,
        `📎 Active file: ${lf}`,
        `⚡ Status: ${engine}`,
        '📦 File limit: Up to 2 GB',
        `🎯 Runs today: ${used}/${lim}`,
      ].join('\n');
    },
  },
  zh: {
    label: '🇨🇳 中文',
    aiName: 'Simplified Chinese (简体中文)',
    btnNew: '🆕 新对话',
    btnClear: '🧹 全部清空',
    btnModel: '🤖 选择模型',
    btnStatus: '📊 状态',
    btnLang: '🌐 语言',
    btnWallet: '💰 钱包 / 充值',
    btnPrice: '💎 价格表',
    btnRef: '🎁 邀请好友',
    commands: [
      { command: 'new', description: '新对话，保留已上传文件' },
      { command: 'clear', description: '清空全部，重新开始' },
      { command: 'cancel', description: '取消当前任务' },
      { command: 'lang', description: '切换语言 (VI/EN/ZH/RU)' },
      { command: 'status', description: '查看状态与额度' },
    ],
    welcome: [
      '✦ CRAI AI AGENT ✦',
      '━━━━━━━━━━━━━━━━━━━━',
      '全自动 AI 智能体 — 直接对话或发送文件即可执行',
      '',
      '💬 问答与编程',
      '直接发消息即可问答、写代码或自动构建打包完整项目。',
      '',
      '📦 文件分析与逆向（最高 2 GB）',
      '直接发送 1–15 个文件（.apk、Split APK、.zip、.exe、.dll、.so、截图等）或直链 → 自动分析、反编译、修复并回传成品。',
      '',
      '⚡ 快捷命令：/new（保留文件）· /clear（清空全部）· /cancel · /lang · /status',
    ].join('\n'),
    newOk: '✨ 已开启新对话（已保留你上传的文件）！',
    clearOk: '🧹 已清空全部对话与文件，重新开始！',
    busy: '⏳ 正在处理上一条消息，请稍等几秒！',
    thinking: '✦ 正在思考...',
    reasoning: (n) => `🧠 正在分析 (${n} 字符)...`,
    chooseModel: (m) => [
      '🤖 选择 AI 模型',
      '━━━━━━━━━━━━━━━━━━━━',
      `当前模型：${modelLabel(m)}`,
      '请选择要切换的模型：',
    ].join('\n'),
    modelSet: (m) => `✅ 已切换至 ${modelLabel(m)}。`,
    chooseLang: (l) => [
      '🌐 语言设置 / LANGUAGE',
      '━━━━━━━━━━━━━━━━━━━━',
      `当前语言：${l}`,
      '请选择界面与回复语言：',
    ].join('\n'),
    langSet: (l) => `✅ 语言已切换为 ${l}。`,
    sandboxRecv: (f, sz) => [
      '⚡ 正在初始化处理环境',
      '━━━━━━━━━━━━━━━━━━━━',
      `📄 ${f}${sz}`,
      '⏳ 准备就绪中...',
    ].join('\n'),
    sandboxStart: '⚡ 正在初始化处理环境\n━━━━━━━━━━━━━━━━━━━━\n⏳ 准备就绪中...',
    sandboxDefaultPrompt: (f) => `请详细分析文件 ${f} 的结构、功能及关键细节。`,
    fileTooBig: '⚠️ 文件超过 Telegram 2 GB 限制。',
    quotaHit: (n) => `⚠️ 今日云端沙箱次数已用完（${n} 次/天），明天自动重置！`,
    statusText: (s, used, lim, ghOk, _e2bOk, maintenance = false) => {
      const lf = s.lastFile
        ? `${s.lastFile.fileName} (${(s.lastFile.fileSize / (1024 * 1024)).toFixed(2)} MB)`
        : '无';
      const engine = !ghOk || maintenance
        ? '🔴 维护中'
        : (s.activeRunId ? '🔄 任务运行中（发送 /cancel 取消）' : '🟢 就绪');
      return [
        '📊 系统状态',
        '━━━━━━━━━━━━━━━━━━━━',
        `🌐 语言：${LANGS[s.lang].label}`,
        `💬 会话记忆：${s.messages.length}/${MAX_HISTORY_TURNS} 条${s.rollingSummary ? ` · 已压缩：${s.rollingSummary.length.toLocaleString('en-US')} 字` : ''}`,
        `📎 当前文件：${lf}`,
        `⚡ 状态：${engine}`,
        '📦 文件上限：最高 2 GB',
        `🎯 今日次数：${used}/${lim}`,
      ].join('\n');
    },
  },
  ru: {
    label: '🇷🇺 Русский',
    aiName: 'Russian (Русский)',
    btnNew: '🆕 Новый чат',
    btnClear: '🧹 Очистить всё',
    btnModel: '🤖 Модель',
    btnStatus: '📊 Статус',
    btnLang: '🌐 Язык',
    btnWallet: '💰 Кошелёк',
    btnPrice: '💎 Цены',
    btnRef: '🎁 Пригласить',
    commands: [
      { command: 'new', description: 'Новый чат, сохранить файлы' },
      { command: 'clear', description: 'Очистить всё и начать заново' },
      { command: 'cancel', description: 'Отменить текущую задачу' },
      { command: 'lang', description: 'Сменить язык (VI/EN/ZH/RU)' },
      { command: 'status', description: 'Статус и лимит' },
    ],
    welcome: [
      '✦ CRAI AI AGENT ✦',
      '━━━━━━━━━━━━━━━━━━━━',
      'Автономный ИИ-агент — просто пишите или отправляйте файлы',
      '',
      '💬 Чат и разработка',
      'Задавайте вопросы или просите собрать и упаковать готовый проект.',
      '',
      '📦 Анализ, декомпиляция и патчинг (до 2 ГБ)',
      'Отправьте 1–15 файлов (.apk, Split APK, .zip, .exe, .dll, .so, скриншоты...) или ссылку → автоматический разбор и выдача результата.',
      '',
      '⚡ Команды: /new (сохранить файлы) · /clear (сбросить всё) · /cancel · /lang · /status',
    ].join('\n'),
    newOk: '✨ Начат новый чат (загруженные файлы сохранены)!',
    clearOk: '🧹 История и файлы полностью очищены!',
    busy: '⏳ Еще отвечаю на предыдущее сообщение, подождите немного!',
    thinking: '✦ Думаю...',
    reasoning: (n) => `🧠 Анализирую (${n} симв.)...`,
    chooseModel: (m) => [
      '🤖 ВЫБОР МОДЕЛИ ИИ',
      '━━━━━━━━━━━━━━━━━━━━',
      `Текущая: ${modelLabel(m)}`,
      'Выберите модель:',
    ].join('\n'),
    modelSet: (m) => `✅ Переключено на ${modelLabel(m)}.`,
    chooseLang: (l) => [
      '🌐 ЯЗЫК / LANGUAGE',
      '━━━━━━━━━━━━━━━━━━━━',
      `Текущий: ${l}`,
      'Выберите язык интерфейса и ответов:',
    ].join('\n'),
    langSet: (l) => `✅ Язык изменен на ${l}.`,
    sandboxRecv: (f, sz) => [
      '⚡ ПОДГОТОВКА СРЕДЫ',
      '━━━━━━━━━━━━━━━━━━━━',
      `📄 ${f}${sz}`,
      '⏳ Запуск обработки...',
    ].join('\n'),
    sandboxStart: '⚡ ПОДГОТОВКА СРЕДЫ\n━━━━━━━━━━━━━━━━━━━━\n⏳ Запуск обработки...',
    sandboxDefaultPrompt: (f) => `Подробно проанализируй структуру, функционал и важные детали файла ${f}.`,
    fileTooBig: '⚠️ Файл превышает лимит Telegram (2 ГБ).',
    quotaHit: (n) => `⚠️ Дневной лимит облачной песочницы исчерпан (${n}/день). Сброс завтра!`,
    statusText: (s, used, lim, ghOk, _e2bOk, maintenance = false) => {
      const lf = s.lastFile
        ? `${s.lastFile.fileName} (${(s.lastFile.fileSize / (1024 * 1024)).toFixed(2)} MB)`
        : 'Нет';
      const engine = !ghOk || maintenance
        ? '🔴 Обслуживание'
        : (s.activeRunId ? '🔄 Выполняется задача (/cancel для отмены)' : '🟢 Готов');
      return [
        '📊 СТАТУС СИСТЕМЫ',
        '━━━━━━━━━━━━━━━━━━━━',
        `🌐 Язык: ${LANGS[s.lang].label}`,
        `💬 Память: ${s.messages.length}/${MAX_HISTORY_TURNS} сообщ.${s.rollingSummary ? ` · Сжато: ${s.rollingSummary.length.toLocaleString('en-US')} симв.` : ''}`,
        `📎 Активный файл: ${lf}`,
        `⚡ Статус: ${engine}`,
        '📦 Лимит файлов: до 2 ГБ',
        `🎯 Запусков сегодня: ${used}/${lim}`,
      ].join('\n');
    },
  },
};

function getT(lang) {
  return Object.hasOwn(LANGS, lang) ? LANGS[lang] : LANGS.vi;
}

loadSessionsFromDisk();
try {
  const n = reconcileSessions(Date.now());
  if (n > 0) console.log(`[tg-bot] startup reconcileSessions released ${n} stale session(s)`);
} catch (e) { console.error('[tg-bot] startup reconcileSessions err:', e?.message || e); }

function mainKeyboard(lang) {
  const t = getT(lang);
  return {
    keyboard: [
      [{ text: t.btnWallet || '💰 Ví / Nạp tiền' }, { text: t.btnRef || '🎁 Mời bạn bè' }],
      [{ text: t.btnPrice || '💎 Bảng giá' }, { text: t.btnStatus }],
      [{ text: t.btnNew }, { text: t.btnClear }, { text: t.btnLang }],
    ],
    resize_keyboard: true,
  };
}

const LANG_INLINE = {
  inline_keyboard: [
    [
      { text: '🇻🇳 Tiếng Việt', callback_data: 'lang:vi' },
      { text: '🇬🇧 English', callback_data: 'lang:en' },
    ],
    [
      { text: '🇨🇳 中文', callback_data: 'lang:zh' },
      { text: '🇷🇺 Русский', callback_data: 'lang:ru' },
    ],
  ],
};

function getSession(chatId) {
  const now = Date.now();
  // Opportunistic sweep
  if (sessions.size > 500) {
    for (const [k, s] of sessions) {
      if (now - s.lastAt > SESSION_TTL_MS && !s.busy && !s.activeRunId && !s.warmVmRunId) sessions.delete(k);
    }
  }
  let s = sessions.get(chatId);
  const isActiveSession = Boolean(s && (s.busy || s.activeRunId || s.warmVmRunId));
  if (!s || (now - s.lastAt > SESSION_TTL_MS && !isActiveSession)) {
    s = {
      model: s?.model || '1',
      lang: s?.lang || 'vi',
      messages: [],
      rollingSummary: '',
      lastFile: s?.lastFile || null,
      lastFiles: Array.isArray(s?.lastFiles) ? s.lastFiles : [],
      lastDeliverables: Array.isArray(s?.lastDeliverables) ? s.lastDeliverables : [],
      pendingFiles: [],
      lastPrompt: s?.lastPrompt || '',
      awaitingFileTask: false,
      activeRunId: '',
      activeStatusMsgId: 0,
      chatEpoch: Number(s?.chatEpoch || 0),
      lastAt: now,
      busy: false,
      sessionId: stableSessionIdForChat(chatId),
    };
    sessions.set(chatId, s);
  }
  if (!s.lang || !Object.hasOwn(LANGS, s.lang)) s.lang = 'vi';
  if (typeof s.rollingSummary !== 'string') s.rollingSummary = '';
  expireActiveSandbox(s, now);
  if (!Array.isArray(s.lastFiles)) s.lastFiles = s.lastFile ? [s.lastFile] : [];
  if (!Array.isArray(s.pendingFiles)) s.pendingFiles = [];
  s.lastAt = now;
  return s;
}

function readInternalRouterKeyFromDisk() {
  const candidates = [
    process.env.NINEROUTER_DATA_DIR ? join(process.env.NINEROUTER_DATA_DIR, 'db.json') : '',
    '/root/.9router/db.json',
    '/opt/crai/9router-data/db.json',
  ].filter(Boolean);
  for (const p of candidates) {
    try {
      const d = JSON.parse(readFileSync(p, 'utf8'));
      const arr = Array.isArray(d?.apiKeys) ? d.apiKeys : (Array.isArray(d?.keys) ? d.keys : []);
      const k = arr.find((x) => (x?.isActive !== false) && x?.key)?.key || '';
      if (k) return k;
    } catch {}
  }
  return '';
}

async function getInternalRouterKey() {
  const now = Date.now();
  if (cachedRouterKey && now - cachedRouterKeyAt < 10 * 60_000) return cachedRouterKey;
  try {
    const r = await fetch(`${ROUTER_URL}/api/keys`, { signal: AbortSignal.timeout(8000) });
    if (r.ok) {
      const j = await r.json();
      const arr = Array.isArray(j) ? j : (j.keys || []);
      const k = arr.find((x) => (x?.isActive !== false) && x?.key)?.key || '';
      if (k) {
        cachedRouterKey = k;
        cachedRouterKeyAt = now;
        return k;
      }
    }
  } catch {}
  if (!cachedRouterKey) {
    const diskKey = readInternalRouterKeyFromDisk();
    if (diskKey) {
      cachedRouterKey = diskKey;
      cachedRouterKeyAt = now;
    }
  }
  return cachedRouterKey;
}

async function tgSendTextFile(botToken, chatId, filename, content, caption = '') {
  try {
    const fd = new FormData();
    fd.append('chat_id', String(chatId));
    if (caption) fd.append('caption', String(caption).slice(0, 1000));
    fd.append('document', new Blob([Buffer.from(String(content), 'utf8')], { type: 'text/plain; charset=utf-8' }), filename);
    const r = await fetch(`${getApiBase()}/bot${botToken}/sendDocument`, {
      method: 'POST',
      body: fd,
      signal: AbortSignal.timeout(30_000),
    });
    const j = await r.json().catch(() => ({ ok: false }));
    if (!j.ok) console.error('[tg-bot] sendDocument failed:', j.error_code, j.description);
    return j;
  } catch (err) {
    console.error('[tg-bot] sendDocument err:', err?.message || err);
    return { ok: false };
  }
}

async function tgApi(botToken, method, body) {
  try {
    const r = await fetch(`${getApiBase()}/bot${botToken}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    });
    const j = await r.json();
    if (!j.ok && !String(j.description || '').includes('message is not modified')) {
      console.error(`[tg-bot] ${method} failed:`, j.error_code, j.description);
    }
    return j;
  } catch (err) {
    console.error(`[tg-bot] ${method} network err:`, err?.message || err);
    return { ok: false };
  }
}

const MODEL_INLINE = {
  inline_keyboard: [
    [
      { text: '⚡ Model 1 · DeepSeek V4.1 Flash', callback_data: 'model:1' },
    ],
    [
      { text: '🔥 Model 2 · Combo #2', callback_data: 'model:2' },
      { text: '🥒 Big Pickle · Free', callback_data: 'model:oc/big-pickle' },
    ],
  ],
};

function todayKey(chatId) {
  return `${chatId}:${vnTodayStr()}`;
}

const lastDispatchByChat = new Map();

function clearActiveSandbox(s) {
  s.activeRunId = '';
  s.activeStatusMsgId = 0;
  s.activeRunAt = 0;
  if (!s.warmVmRunId) s.activeRepo = '';
}

// A runner that has not sent any heartbeat/poll within this window is dead.
// Used by reconcileSessions() to release leaked warm VM slots, queue and quota.

function reconcileSessions(now = Date.now()) {
  let changed = 0;
  let cfg = null;
  try { cfg = loadEnvFile(); } catch {}
  for (const [chatId, s] of sessions) {
    if (!s || typeof s !== 'object') continue;
    let dirty = false;
    const hasRun = Boolean(s.activeRunId || s.warmVmRunId);

    // 1) Reservation-level: any reservation whose run never registered or died.
    // A reservation is only alive while tied to a currently-live warm VM.
    if (s.sandboxReservations && typeof s.sandboxReservations === 'object') {
      for (const [smid, res] of Object.entries(s.sandboxReservations)) {
        if (!res || typeof res !== 'object') {
          delete s.sandboxReservations[smid];
          dirty = true;
          continue;
        }
        const startedAt = Number(res.startedAt || 0);
        const resRun = String(res.runId || '');
        const pendingCharge = Boolean(res.pendingCharge);
        const liveResRun = resRun && resRun === String(s.warmVmRunId || '') && hasLiveWarmVm(s, now);
        const queued = Boolean(res.queued);
        const grace = pendingCharge ? 5 * 60_000 : (queued ? 10 * 60_000 : LIVE_RUN_STALE_MS);
        const expired = !liveResRun && startedAt > 0 && now - startedAt > grace;
        if (!expired) continue;
        try { settleSandboxReservation(chatId, s, smid, true); } catch {}
        dirty = true;
        const statusNum = Number(smid || 0);
        if (statusNum && typeof tgApi === 'function' && cfg?.botToken) {
          tgApi(cfg.botToken, 'editMessageText', {
            chat_id: chatId,
            message_id: statusNum,
            text: '⚠️ Máy ảo đã dừng. Đã hoàn lượt, vui lòng gửi lại yêu cầu.',
            reply_markup: { inline_keyboard: [] },
          }).catch(() => {});
        }
      }
    }
    if (!hasRun) {
      if (dirty) changed++;
      continue;
    }

    // 2) Warm VM lifecycle: heartbeat is stale beyond idle window, or max VM life elapsed.
    const warmSeen = Number(s.warmVmSeenAt || 0);
    const startedAt = Number(s.activeRunAt || 0);
    const warmAlive = s.warmVmRunId && warmSeen && (now - warmSeen <= WARM_IDLE_MS);
    const pendingRun = String(s.activeRunId || '').startsWith('pending:');
    const runTooOld = hasRun && startedAt > 0 && (now - startedAt > LIVE_RUN_STALE_MS);
    const shouldRelease = !pendingRun && (runTooOld || (s.warmVmRunId && !warmAlive));
    if (shouldRelease) {
      const queuedTasks = Array.isArray(s.warmTaskQueue) ? [...s.warmTaskQueue] : [];
      for (const task of queuedTasks) {
        const smid = Number(task?.statusMsgId || 0);
        if (!smid) continue;
        try { settleSandboxReservation(chatId, s, smid, true); } catch {}
        if (cfg?.botToken) {
          tgApi(cfg.botToken, 'editMessageText', {
            chat_id: chatId,
            message_id: smid,
            text: '⚠️ Máy ảo đã dừng. Đã hoàn lượt, vui lòng gửi lại yêu cầu.',
            reply_markup: { inline_keyboard: [] },
          }).catch(() => {});
        }
      }
      if (s.activeStatusMsgId) {
        try { settleSandboxReservation(chatId, s, s.activeStatusMsgId, true); } catch {}
      }
      if (s.sandboxReservations && typeof s.sandboxReservations === 'object') {
        for (const smid of Object.keys(s.sandboxReservations)) {
          const res = s.sandboxReservations[smid];
          if (res && res.startedAt && now - Number(res.startedAt) > 10 * 60_000) {
            try { settleSandboxReservation(chatId, s, smid, true); } catch {}
          }
        }
      }
      s.warmVmRunId = '';
      s.warmVmSeenAt = 0;
      s.warmVmIsWin = false;
      s.warmTaskQueue = [];
      s.warmTaskCount = 0;
      s.activeRunId = '';
      s.activeStatusMsgId = 0;
      s.activeRunAt = 0;
      s.activeRepo = '';
      dirty = true;
    }

    if (dirty) changed++;
  }
  if (changed > 0) saveSessionsNow();
  return changed;
}

function expireActiveSandbox(s, now) {
  if (!s.activeRunId) return;
  const pending = String(s.activeRunId).startsWith('pending:');
  const startedAt = s.activeRunAt || (pending ? Number(String(s.activeRunId).slice(8).split(':')[0]) : s.lastAt) || 0;
  // A dispatched worker can spend several minutes queuing and setting up before registration.
  const timeout = pending && !s.sandboxReservations?.[s.activeStatusMsgId] ? 180_000 : 21_600_000;
  if (now - startedAt > timeout) clearActiveSandbox(s);
}

function settleSandboxReservation(chatId, s, statusMsgId, failed) {
  const reservation = s.sandboxReservations?.[statusMsgId];
  if (!reservation) return null;
  if (failed && reservation.pendingCharge) {
    // Charge in flight or session crashed mid-enqueue: leave the reservation
    // for the caller to settle once the charge state is known.
    return null;
  }
  if (failed) {
    const { dailyKey, amount, bonus } = reservation;
    const reason = `Refund: sandbox failed (${statusMsgId})`;
    if (amount || bonus) {
      const wallet = getWallet(chatId);
      // The wallet write may already have succeeded before the session file was saved.
      if (!wallet.history?.some((entry) => entry.reason === reason)) {
        if (amount) {
          refundWallet(chatId, amount, reason, `sandbox_fail_${statusMsgId}`);
        } else {
          restoreBonusTurn(chatId, 'sandbox', reason);
        }
      }
    }
    if (dailyKey) {
      const used = dailySandboxCount.get(dailyKey) || 0;
      if (used > 0) dailySandboxCount.set(dailyKey, used - 1);
    }
  }
  delete s.sandboxReservations[statusMsgId];
  saveSessionsNow();
  return reservation;
}

function notifySandboxFailure(cfg, chatId, statusMsgId, refund) {
  if (!statusMsgId) return;
  const text = refund?.amount > 0
    ? `❌ Máy ảo gặp lỗi. Đã hoàn ${formatVnd(refund.amount)} vào ví và hoàn lượt VM.`
    : refund?.dailyKey
      ? '❌ Máy ảo gặp lỗi. Đã hoàn lượt VM.'
      : '❌ Máy ảo gặp lỗi. Vui lòng thử lại sau.';
  return tgApi(cfg.botToken, 'editMessageText', {
    chat_id: chatId,
    message_id: statusMsgId,
    text,
    reply_markup: { inline_keyboard: [] },
  });
}

function hasLiveWarmVm(s, now = Date.now()) {
  return Boolean(s.warmVmRunId && now - (s.warmVmSeenAt || 0) < WARM_IDLE_MS);
}

async function dispatchCloudSandbox(cfg, { chatId, statusMsgId, fileId = '', fileName = '', extraFiles = [], prompt, model, lang = 'vi', relayRound = 0, followUpRunId = '' }) {
  if (!cfg.ghToken) {
    await tgApi(cfg.botToken, 'editMessageText', {
      chat_id: chatId,
      message_id: statusMsgId,
      text: '⚠️ Hệ thống xử lý tệp đang bảo trì tạm thời, vui lòng thử lại sau.',
      reply_markup: { inline_keyboard: [] },
    });
    return;
  }
  const isRelay = Number(relayRound) > 0;
  const sess = getSession(chatId);
  if (prompt && !isRelay) {
    sess.lastPrompt = String(prompt).slice(0, 4000);
    scheduleSaveSessions();
  }
  // Centralized Quota + Concurrency + Bonus Turns + Paid overflow gate (checked BEFORE cancelling any active run!)
  const dk = todayKey(chatId);
  const isAdminUser = isTgAdmin(cfg, chatId);
  let chargedSandboxVnd = 0;
  let usedBonusSandbox = false;
  const pendingSentinel = `pending:${Date.now()}:${Math.random().toString(36).slice(2, 10)}`;

  // A busy runner polls again when its current task completes.
  const hasWinExt = (fn) => /\.(?:exe|dll|msi)$/i.test(String(fn || ''));
  const isWinTask = followUpRunId && followUpRunId === sess.warmVmRunId
    ? Boolean(sess.warmVmIsWin)
    : (hasWinExt(fileName) || (Array.isArray(extraFiles) && extraFiles.some((f) => hasWinExt(f?.fileName || f?.file_name))));
  const MAX_WARM_TASKS = 25;
  const warmBusy = Boolean(sess.warmVmRunId && sess.activeRunId === sess.warmVmRunId);
  const hasQueuedTasks = Boolean(sess.warmTaskQueue?.length);
  const warmIdle = !sess.activeRunId && (hasLiveWarmVm(sess) || (sess.warmVmRunId && hasQueuedTasks));
  // Warm VM queue goes through the exact same quota/reservation gate as cold dispatch.
  let warmQueueAllowed = !isRelay && (warmBusy || warmIdle) && Boolean(sess.warmVmIsWin) === isWinTask
    && (Number(sess.warmTaskCount || 0) < MAX_WARM_TASKS || isAdminUser);
  if (warmQueueAllowed && !isAdminUser && !isRelay) {
    const usedBeforeQ = dailySandboxCount.get(dk) || 0;
    if (usedBeforeQ >= DAILY_SANDBOX_LIMIT) {
      warmQueueAllowed = false;
    } else if (cfg.paidMode && usedBeforeQ >= DAILY_FREE_SANDBOX) {
      const hasBonus = Number(getWallet(chatId).bonusSandbox || 0) > 0;
      const wCfgQ = getWalletConfig();
      const balQ = Number(getWallet(chatId).balanceVnd || 0);
      if (!hasBonus && balQ < Number(wCfgQ.sandboxPriceVnd || 0)) warmQueueAllowed = false;
    }
  }
  if (warmQueueAllowed) {
    if (!Array.isArray(sess.warmTaskQueue)) sess.warmTaskQueue = [];
    const qReserved = [];
    let qCharged = 0;
    let qBonus = false;
    const qFileName = sanitizeFileName(fileName || 'task');
    const qPrompt = String(prompt || getT(lang).sandboxDefaultPrompt(sanitizeFileName(fileName || '') || 'file')).slice(0, 4000);
    const qFileId = String(fileId || '');
    const qExtraFiles = Array.isArray(extraFiles) ? extraFiles.slice(0, 14) : [];
    const qModel = String(model || '1');
    const qLang = String(lang || 'vi');
    // Publish the reservation BEFORE any await so a concurrent dispatch or
    // cancel callback always sees the reserved slot and can settle/refund it.
    sess.sandboxReservations ??= {};
    sess.sandboxReservations[statusMsgId] = {
      dailyKey: !isAdminUser ? dk : '',
      amount: 0,
      bonus: false,
      round: 0,
      startedAt: Date.now(),
      runId: String(sess.warmVmRunId || ''),
      isWin: isWinTask,
      queued: true,
      pendingCharge: !isAdminUser,
      repo: String(sess.activeRepo || cfg.ghRepo || ''),
    };
    if (!isAdminUser) {
      const usedBeforeQ = dailySandboxCount.get(dk) || 0;
      if (cfg.paidMode && usedBeforeQ >= DAILY_FREE_SANDBOX) {
        const bonus = consumeBonusTurn(chatId, 'sandbox');
        if (bonus.ok) qBonus = true;
        else {
          const wCfg = getWalletConfig();
          const debit = debitWallet(chatId, wCfg.sandboxPriceVnd, `Sandbox queue: ${qFileName}`, 'sandbox');
          if (!debit.ok) {
            delete sess.sandboxReservations[statusMsgId];
            saveSessionsNow();
            await tgApi(cfg.botToken, 'editMessageText', {
              chat_id: chatId,
              message_id: statusMsgId,
              text: `⚡ ĐÃ HẾT ${DAILY_FREE_SANDBOX}/${DAILY_FREE_SANDBOX} LƯỢT MÁY ẢO MIỄN PHÍ HÔM NAY\n━━━━━━━━━━━━━━━━━━━━\n🔄 Reset tự động lúc 00:00 (GMT+7)\n🎁 Mời bạn bè (/ref) nhận ngay +${REF_REWARD_REFERRER_VM} lượt VM miễn phí\n💰 Hoặc mua thêm: ${formatVnd(debit.requiredVnd)} / lượt VM (Ví: ${formatVnd(debit.balanceVnd)})`,
              reply_markup: topupButtons(),
            });
            return;
          }
          qCharged = debit.chargedVnd;
        }
      }
      dailySandboxCount.set(dk, usedBeforeQ + 1);
    }
    Object.assign(sess.sandboxReservations[statusMsgId], {
      amount: qCharged,
      bonus: qBonus,
      pendingCharge: false,
    });
    sess.warmTaskQueue.push({
      statusMsgId,
      fileId: qFileId,
      fileName: qFileName === 'task' && !fileName ? '' : qFileName,
      extraFiles: qExtraFiles,
      prompt: qPrompt,
      model: qModel,
      lang: qLang,
    });
    sess.warmTaskCount = Number(sess.warmTaskCount || 0) + 1;
    if (!warmBusy) {
      sess.activeRunId = String(sess.warmVmRunId);
      sess.activeStatusMsgId = statusMsgId;
      sess.activeRunAt = Date.now();
    }
    scheduleSaveSessions();
    await tgApi(cfg.botToken, 'editMessageText', {
      chat_id: chatId,
      message_id: statusMsgId,
      text: `⚡ Đã xếp tác vụ vào hàng đợi máy ảo (${sess.warmTaskCount}/${MAX_WARM_TASKS}, 0đ trong phiên).`,
      reply_markup: { inline_keyboard: [[{ text: lang === 'en' ? '🛑 Cancel Task' : lang === 'zh' ? '🛑 取消任务' : lang === 'ru' ? '🛑 Отменить' : '🛑 Hủy tác vụ', callback_data: 'cancel:active' }]] },
    });
    maybeUnlockReferral(cfg, chatId);
    return;
  }

  const nowMs = Date.now();
  const prevAt = lastDispatchByChat.get(String(chatId)) || 0;
  const warmInUse = !isRelay && (warmBusy || hasQueuedTasks);
  if (warmInUse || nowMs - prevAt < 4000) {
    await tgApi(cfg.botToken, 'editMessageText', {
      chat_id: chatId,
      message_id: statusMsgId,
      text: warmInUse
        ? '⏳ Máy ảo đang chạy. Vui lòng đợi tác vụ hiện tại hoàn tất để gửi yêu cầu này.'
        : '⏳ Đang khởi tạo phiên trước đó, vui lòng chờ vài giây rồi thử lại.',
      reply_markup: { inline_keyboard: [] },
    });
    return;
  }
  lastDispatchByChat.set(String(chatId), nowMs);

  if (!isAdminUser && !isRelay) {
    const usedBefore = dailySandboxCount.get(dk) || 0;
    if (usedBefore >= DAILY_SANDBOX_LIMIT) {
      await tgApi(cfg.botToken, 'editMessageText', {
        chat_id: chatId,
        message_id: statusMsgId,
        text: getT(lang).quotaHit(DAILY_SANDBOX_LIMIT),
        reply_markup: { inline_keyboard: [] },
      });
      return;
    }
    if (cfg.paidMode) {
      const nowCheck = Date.now();
      const activeVms = [...sessions.entries()].filter(([k, x]) => {
        if (!x || String(k) === String(chatId)) return false;
        expireActiveSandbox(x, nowCheck);
        return Boolean(x.activeRunId);
      }).length;
      if (activeVms >= MAX_CONCURRENT_VMS) {
        await tgApi(cfg.botToken, 'editMessageText', {
          chat_id: chatId,
          message_id: statusMsgId,
          text: '⏳ Hệ thống đang xử lý tối đa phiên song song. Vui lòng thử lại sau 1–2 phút (chưa tính lượt).',
          reply_markup: { inline_keyboard: [] },
        });
        return;
      }
      if (usedBefore >= DAILY_FREE_SANDBOX) {
        const bonus = consumeBonusTurn(chatId, 'sandbox');
        if (bonus.ok) {
          usedBonusSandbox = true;
        } else {
          const wCfg = getWalletConfig();
          const debit = debitWallet(chatId, wCfg.sandboxPriceVnd, `Sandbox: ${sanitizeFileName(fileName || 'task')}`, 'sandbox');
          if (!debit.ok) {
            await tgApi(cfg.botToken, 'editMessageText', {
              chat_id: chatId,
              message_id: statusMsgId,
              text: `⚡ ĐÃ HẾT ${DAILY_FREE_SANDBOX}/${DAILY_FREE_SANDBOX} LƯỢT MÁY ẢO MIỄN PHÍ HÔM NAY\n━━━━━━━━━━━━━━━━━━━━\n🔄 Reset tự động lúc 00:00 (GMT+7)\n🎁 Mời bạn bè (/ref) nhận ngay +${REF_REWARD_REFERRER_VM} lượt VM miễn phí\n💰 Hoặc mua thêm: ${formatVnd(debit.requiredVnd)} / lượt VM (Ví: ${formatVnd(debit.balanceVnd)})`,
              reply_markup: topupButtons(),
            });
            return;
          }
          chargedSandboxVnd = debit.chargedVnd;
        }
      }
    }
    dailySandboxCount.set(dk, usedBefore + 1);
  }

  // Only cancel any previous active run for this chat AFTER quota/payment succeeded
  if (!isRelay) {
    sess.warmVmRunId = '';
    sess.warmVmSeenAt = 0;
    sess.warmTaskCount = 0;
    sess.warmTaskQueue = [];
  }
  if (sess.activeRunId) {
    const oldRunId = String(sess.activeRunId);
    const oldStatusId = sess.activeStatusMsgId || 0;
    if (oldStatusId && oldStatusId !== statusMsgId) markStatusCancelled(oldStatusId);
    if (/^\d+$/.test(oldRunId)) {
      const oldRepo = sess.activeRepo || cfg.ghRepo;
      fetch(`https://api.github.com/repos/${oldRepo}/actions/runs/${oldRunId}/cancel`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${cfg.ghToken}`,
          'Accept': 'application/vnd.github+json',
          'User-Agent': 'crai-tg-bot',
        },
        signal: AbortSignal.timeout(8_000),
      }).catch(() => {});
    }
    if (oldStatusId && oldStatusId !== statusMsgId) {
      tgApi(cfg.botToken, 'editMessageText', {
        chat_id: chatId,
        message_id: oldStatusId,
        text: '🔄 Đã chuyển sang phiên xử lý mới.',
        reply_markup: { inline_keyboard: [] },
      }).catch(() => {});
    }
  }

  // Reserve concurrency slot synchronously before awaiting GitHub dispatch
  sess.activeRunId = pendingSentinel;
  sess.activeStatusMsgId = statusMsgId;
  sess.activeRunAt = Date.now();
  sess.sandboxReservations ??= {};
  for (const [id, entry] of Object.entries(sess.sandboxReservations)) {
    if (nowMs - entry.startedAt > SESSION_TTL_MS) delete sess.sandboxReservations[id];
  }
  const reservation = sess.sandboxReservations[statusMsgId] ??= {
    dailyKey: !isAdminUser && !isRelay ? dk : '',
    amount: chargedSandboxVnd,
    bonus: usedBonusSandbox,
  };
  Object.assign(reservation, { round: Number(relayRound) || 0, startedAt: nowMs, runId: '', isWin: isWinTask });

  const safePrimaryName = fileName ? sanitizeFileName(fileName) : '';
  const extraJson = Array.isArray(extraFiles) && extraFiles.length > 0
    ? JSON.stringify(extraFiles.slice(0, 14).map((f) => ({ file_id: f.fileId, file_name: sanitizeFileName(f.fileName) })))
    : '';
  const payloadBody = JSON.stringify({
    ref: 'main',
    inputs: {
      chat_id: String(chatId),
      status_msg_id: String(statusMsgId),
      file_id: String(fileId || ''),
      file_name: safePrimaryName,
      extra_files: extraJson,
      prompt: String(prompt || getT(lang).sandboxDefaultPrompt(safePrimaryName || 'file')).slice(0, 4000),
      model: String(model || '1'),
      lang: String(lang || 'vi'),
      relay_round: String(Number(relayRound) || 0),
    },
  });
  const candidates = pickOrderedWorkerRepos(cfg);
  let dispatchedRepo = '';
  let lastStatus = 0;
  let lastErrText = '';
  for (const repo of candidates) {
    const stat = getRepoStat(repo);
    const url = `https://api.github.com/repos/${repo}/actions/workflows/tg-agent.yml/dispatches`;
    reservation.repo = repo;
    sess.activeRepo = repo;
    saveSessionsNow();
    let r = null;
    try {
      r = await fetch(url, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${cfg.ghToken}`,
          'Accept': 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'User-Agent': 'crai-tg-bot',
        },
        body: payloadBody,
        signal: AbortSignal.timeout(15_000),
      });
    } catch (err) {
      lastErrText = err?.message || 'network_error';
      console.error(`[tg-bot] dispatch network error (${repo}):`, lastErrText);
    }
    if (r && r.ok) {
      dispatchedRepo = repo;
      stat.cooldownUntil = 0;
      stat.totalDispatched = (stat.totalDispatched || 0) + 1;
      stat.lastUsedAt = Date.now();
      break;
    }
    lastStatus = r?.status || 0;
    lastErrText = r ? await r.text().catch(() => '') : (lastErrText || 'network_error');
    console.error(`[tg-bot] dispatch failed HTTP ${lastStatus} (${repo}):`, lastErrText.slice(0, 300));
    stat.failures = (stat.failures || 0) + 1;
    stat.cooldownUntil = Date.now() + (lastStatus === 429 ? 120_000 : 300_000);
  }
  if (!dispatchedRepo) {
    const queuedTasks = sess.activeRunId === pendingSentinel ? (sess.warmTaskQueue || []) : [];
    if (sess.activeRunId === pendingSentinel) {
      sess.warmVmRunId = '';
      sess.warmVmSeenAt = 0;
      sess.warmTaskQueue = [];
      clearActiveSandbox(sess);
    }
    const refund = settleSandboxReservation(chatId, sess, statusMsgId, true);
    if (refund) await notifySandboxFailure(cfg, chatId, statusMsgId, refund);
    for (const task of queuedTasks) notifySandboxFailure(cfg, chatId, task.statusMsgId);
  } else {
    maybeUnlockReferral(cfg, chatId);
  }
}

function buildChatSystemPrompt(lang) {
  const t = getT(lang);
  return [
    'You are the CRAI AI assistant on Telegram.',
    `Always reply concisely, naturally, and directly in ${t.aiName}.`,
    'NEVER mention internal architecture, sandbox, bash/shell availability, server directories, /opt/crai, 9router, GitHub, or slash commands like /agent.',
    'If a file/APK is already in the conversation and the user asks to crack/cr/bypass/patch/mod/unlock or dịch ngược/xem mã nguồn/dump source/export source/lấy source/lấy file, that request is routed to the file workspace which returns real deliverable files — NEVER pretend a file was produced in chat and NEVER tell them to repeat a keyword when a file is already present.',
    'If no file has been uploaded yet and the user wants to analyze/patch/decompile one, simply ask them to send the file directly in this chat (or a working download link).',
    'NEVER use boilerplate greetings like "Hi! I\'m here and ready to help...".',
  ].join(' ');
}

function sanitizeReply(text) {
  return String(text || '')
    .replace(/\/opt\/crai[^\s`'",)]*/gi, '[private]')
    .replace(/\/root\/[^\s`'",)]*/gi, '[private]')
    .replace(/\/tmp\/crai-sandbox-work[^\s`'",)]*/gi, '[workspace]')
    .replace(/\b127\.0\.0\.1:\d+\b/g, '[internal]')
    .replace(/\b9router(?:-slim)?\b/gi, 'CRAI')
    .replace(/\bcrai-portal\b/gi, 'CRAI')
    .replace(/\b(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,})\b/g, '[redacted]')
    .trim();
}

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// Safe Markdown -> Telegram HTML converter (renders copyable code blocks, inline code, bold, headings)
function mdToTgHtml(md) {
  const blocks = [];
  let text = String(md || '');
  // 1. Extract fenced code blocks first so inner chars stay untouched
  text = text.replace(/```([a-zA-Z0-9_+-]*)\r?\n?([\s\S]*?)```/g, (_, lang, code) => {
    const idx = blocks.length;
    const cleanCode = escapeHtml(code.replace(/\n$/, ''));
    const cls = lang ? ` class="language-${escapeHtml(lang)}"` : '';
    blocks.push(`<pre><code${cls}>${cleanCode}</code></pre>`);
    return `\u0000BLOCK${idx}\u0000`;
  });
  // 2. Extract inline code
  text = text.replace(/`([^`\n]+)`/g, (_, code) => {
    const idx = blocks.length;
    blocks.push(`<code>${escapeHtml(code)}</code>`);
    return `\u0000BLOCK${idx}\u0000`;
  });
  // 3. Escape remaining HTML
  text = escapeHtml(text);
  // 4. Headings (# .. ###) -> bold
  text = text.replace(/^#{1,4}\s+(.+)$/gm, '<b>$1</b>');
  // 5. Bold (**text**)
  text = text.replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>');
  // 6. Restore code blocks
  text = text.replace(/\u0000BLOCK(\d+)\u0000/g, (_, i) => blocks[Number(i)] || '');
  return text;
}

async function tgSendFormatted(botToken, chatId, text, extra = {}) {
  const html = mdToTgHtml(text);
  if (html.length <= 4096) {
    const res = await tgApi(botToken, 'sendMessage', {
      chat_id: chatId,
      text: html,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      ...extra,
    });
    if (res?.ok) return res;
  }
  if (String(text || '').length <= 4096) {
    return await tgApi(botToken, 'sendMessage', {
      chat_id: chatId,
      text,
      disable_web_page_preview: true,
      ...extra,
    });
  }
  return await tgSendTextFile(botToken, chatId, 'response.md', String(text || ''), '📄 Nội dung đầy đủ (response.md)');
}

async function tgEditFormatted(botToken, chatId, messageId, text, extra = {}) {
  const html = mdToTgHtml(text);
  if (html.length <= 4096) {
    const res = await tgApi(botToken, 'editMessageText', {
      chat_id: chatId,
      message_id: messageId,
      text: html,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      ...extra,
    });
    if (res?.ok || String(res?.description || '').includes('message is not modified')) return res;
  }
  if (String(text || '').length <= 4096) {
    return await tgApi(botToken, 'editMessageText', {
      chat_id: chatId,
      message_id: messageId,
      text,
      disable_web_page_preview: true,
      ...extra,
    });
  }
  await tgSendTextFile(botToken, chatId, 'response.md', String(text || ''), '📄 Nội dung đầy đủ (response.md)');
  return await tgApi(botToken, 'editMessageText', {
    chat_id: chatId,
    message_id: messageId,
    text: `${String(text || '').slice(0, 320)}\n\n📄 Đã xuất nội dung đầy đủ vào tệp response.md bên dưới.`,
    disable_web_page_preview: true,
    ...extra,
  });
}

// Intent detection shared by follow-up routing + sandbox prompt enrichment.
// Accepts both accented Vietnamese and common unaccented typings.
const ARTIFACT_PATCH_INTENT_RE = /(?:\bcrack(?:ed|ing)?\b|\bcr\b|\bbypass\b|\bpatch(?:ed|ing)?\b|\bmod(?:ded|ding)?\b|\bunlock(?:ed|ing)?\b|\bhack(?:ed|ing)?\b|\bkeygen\b|b[ẻe]\s*kh[óo]a|m[ởo]\s*kh[óo]a|(?:^|[^a-zA-Z\u00C0-\u1EF9])vá(?:$|[^a-zA-Z\u00C0-\u1EF9]))/i;
const ARTIFACT_SOURCE_INTENT_RE = /(?:d[ịi]ch\s*ng[ưu][ợo]c|dich\s*nguoc|decompil(?:e|ed|er|ation)?|\bdump\b|\bexport\s+(?:source|code)\b|\bextract\s+(?:source|code)\b|\bsource\s*code\b|m[ãa]\s*ngu[ồo]n|ma\s*nguon|\bsource\b|decompiled|code_\d+\.java|\bsmali\b|xem\s+(?:m[ãa]\s*ngu[ồo]n|ma\s*nguon|source|code)|l[ấa]y\s+(?:source|code|m[ãa]\s*ngu[ồo]n|ma\s*nguon)|xu[ấa]t\s+(?:source|code|m[ãa]\s*ngu[ồo]n|ma\s*nguon)|zip\s+(?:source|code))/i;
const ARTIFACT_REQUEST_RE = /(?:gửi|xuất|lấy|đưa|đính kèm|tải|send|export|attach|give me)\s+[^\n?]{0,55}?(?:file|tệp|zip|source|mã nguồn|ma nguon|apk|exe|dll|msi|code|smali|java|decompiled)|(?:gửi lại|đóng gói|đóng gọi|nén\s+(?:thành\s+)?zip|package\b|zip\s+(?:it|up|source|code)|dump\s+source|export\s+source|lấy source|xuất source|xem mã nguồn|xem ma nguon|lấy file|lấy code|full source|source đầy đủ|mã nguồn đầy đủ|file zip)/i;
const ARTIFACT_CONTINUATION_RE = /(?:sửa tiếp|làm tiếp|tiếp tục|chạy lại|thử lại|build lại|ký lại|sửa lại|vá lại|patch đi|mod đi|unlock đi|crack đi|repack lại|build lại apk)/i;
const EXPLAINER_QUESTION_RE = /(?:tại sao|vì sao|sao lại|là gì|nghĩa là|giải thích|cho hỏi|hỏi chút|how (?:do|can|to)|\bwhat is\b|\bwhy\b)/i;

function enrichSandboxPrompt(prompt, activeFiles) {
  let finalPrompt = String(prompt || '');
  const files = Array.isArray(activeFiles) ? activeFiles : [];
  const fileNames = files.map((f) => String(f?.fileName || '')).join(' ');
  const isApkWork = /\.(?:apk|apks|xapk)$/i.test(fileNames);
  const wantsPatch = ARTIFACT_PATCH_INTENT_RE.test(finalPrompt);
  const wantsSource = ARTIFACT_SOURCE_INTENT_RE.test(finalPrompt);
  const wantsAttachment = !wantsPatch && !wantsSource && ARTIFACT_REQUEST_RE.test(finalPrompt);
  const isApkBuildOrPatch = isApkWork && wantsPatch;
  if (wantsPatch && !finalPrompt.includes('[CRAI_PATCH_POLICY]')) {
    const apkNote = isApkBuildOrPatch || /\.(?:apk|apks|xapk)\b/i.test(finalPrompt)
      ? ' Với APK: repack + zipalign + ký lại (.apk/.apks), chạy `apksigner verify` và `crai-emu test <file.apk> emu_test.png` (cài, mở app, logcat không crash; gửi ảnh `crai-emu snap` realtime qua send_file).'
      : '';
    finalPrompt += `\n\n[CRAI_PATCH_POLICY] KHÔNG được chỉ dịch ngược/dump rồi dừng. BẮT BUỘC: (1) tìm đúng điểm kiểm tra license/key/VIP/IAP/signature; (2) patch thật vào .so/.dex/.smali/binary; (3) build/repack/sign thành phẩm.${apkNote} (4) gửi qua send_file: file thành phẩm rời (.apk/.apks/.exe/...), PATCH_REPORT.md và .zip kèm source/patch script; kiểm tra thật trước khi gửi.`;
  }
  if (wantsSource && !finalPrompt.includes('[CRAI_SOURCE_POLICY]')) {
    finalPrompt += '\n\n[CRAI_SOURCE_POLICY] BẮT BUỘC trả file source thật qua send_file, KHÔNG trả lời suông: dịch ngược đầy đủ (jadx/apktool/ilspycmd/il2cppdumper/blutter tùy định dạng), đóng gói code (code_*.java, smali, decompiled/, resources) thành <basename>-source.zip (hoặc gửi trực tiếp các file code/smali/decompiled) kèm report tóm tắt; đảm bảo file/zip không rỗng.';
  }
  if (wantsAttachment && !finalPrompt.includes('[CRAI_ARTIFACT_POLICY]')) {
    finalPrompt += '\n\n[CRAI_ARTIFACT_POLICY] BẮT BUỘC gửi file/zip kết quả được yêu cầu qua send_file (kèm report nếu có); không được chỉ trả lời văn bản hoặc bỏ thiếu file.';
  }
  return finalPrompt;
}

function clearChatMediaGroupTimers(chatId) {
  const prefix = `${chatId}:`;
  for (const [k, entry] of mediaGroupTimers.entries()) {
    if (k.startsWith(prefix)) {
      clearTimeout(entry.timer);
      mediaGroupTimers.delete(k);
    }
  }
}

async function compactSessionHistory(s, force = false) {
  if (!s || !Array.isArray(s.messages)) return false;
  const totalChars = s.messages.reduce((sum, m) => sum + String(m?.content || '').length, 0);
  if (!force && s.messages.length <= MAX_HISTORY_TURNS && (totalChars <= 28_000 || s.messages.length <= 8)) return false;
  if (force && s.messages.length < 2) return false;
  if (s._compacting) return false;
  s._compacting = true;
  const origSessionId = s.sessionId;
  try {
    const keepCount = force ? Math.min(4, Math.max(0, s.messages.length - 2)) : 8;
    const olderLen = Math.max(0, s.messages.length - keepCount);
    const older = s.messages.slice(0, olderLen);
    if (older.length === 0) return false;
    const rKey = await getInternalRouterKey();
    const headers = { 'Content-Type': 'application/json' };
    if (rKey) headers['Authorization'] = `Bearer ${rKey}`;
    const prevBlock = s.rollingSummary ? `[EXISTING SUMMARY]\n${s.rollingSummary}\n\n` : '';
    const turnsBlock = older
      .map((m) => `${m.role === 'assistant' ? 'AI' : 'User'}: ${String(m.content || '').slice(0, 2500)}`)
      .join('\n\n')
      .slice(0, 24_000);
    const r = await fetch(`${ROUTER_URL}/v1/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: '1',
        stream: false,
        max_tokens: 900,
        messages: [
          {
            role: 'system',
            content: 'Compress the conversation & technical analysis history into a dense, factual rolling memory (max 3000 chars). Preserve exact filenames, package names, classes, methods, offsets, keys, URLs, VIP/license flags, emulator test outcomes, errors, deliverables, and user decisions. Omit filler.',
          },
          { role: 'user', content: `${prevBlock}[OLDER TURNS TO MERGE]\n${turnsBlock}` },
        ],
      }),
      signal: AbortSignal.timeout(18_000),
    });
    if (r.ok) {
      const j = await r.json().catch(() => null);
      const summary = j?.choices?.[0]?.message?.content?.trim();
      if (summary) {
        if (s.sessionId !== origSessionId) return false;
        s.rollingSummary = summary.slice(0, 4500);
        // Slice off only the compacted prefix so messages appended during the async LLM call are never lost
        s.messages = s.messages.slice(olderLen);
        scheduleSaveSessions();
        return true;
      }
    }
  } catch {} finally {
    s._compacting = false;
  }
  if (!force && s.messages.length > MAX_HISTORY_TURNS) {
    s.messages = s.messages.slice(-MAX_HISTORY_TURNS);
  }
  return false;
}

async function handleChatStream(cfg, chatId, userText, imageDataUrl = '') {
  const s = getSession(chatId);
  const startEpoch = Number(s.chatEpoch || 0);
  const t = getT(s.lang);
  if (s.busy) {
    if (Date.now() - (s.busySince || 0) < 190_000) {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.busy });
      return;
    }
    s.busy = false;
  }
  const lockId = Symbol('chat_lock');
  s.busy = lockId;
  s.busySince = Date.now();
  const chatDk = todayKey(chatId);
  let usedFreeChat = false;
  let usedBonusChat = false;
  let portalApiKey = '';
  let overallTimer = null;
  let msgId = null;
  let pushedUserMsg = false;
  let streamedAny = false;
  const rollbackUserMsg = () => {
    if (pushedUserMsg && Number(s.chatEpoch || 0) === startEpoch && s.messages[s.messages.length - 1]?.role === 'user') {
      s.messages.pop();
      scheduleSaveSessions();
    }
    pushedUserMsg = false;
  };
  const rollbackChat = () => {
    if (usedFreeChat) {
      const cur = dailyChatCount.get(chatDk) || 0;
      if (cur > 0) dailyChatCount.set(chatDk, cur - 1);
      usedFreeChat = false;
      scheduleSaveSessions();
    }
    if (usedBonusChat) {
      addBonusTurns(chatId, 1, 0);
      usedBonusChat = false;
    }
  };
  try {
    if (cfg.paidMode && !isTgAdmin(cfg, chatId)) {
      let portalLink = null;
      try {
        const portalPort = Number(process.env.PORT || 8080);
        const pkRes = await fetch(`http://127.0.0.1:${portalPort}/api/_internal/tg-chat-key?chat_id=${encodeURIComponent(String(chatId))}`, {
          signal: AbortSignal.timeout(4_000),
        });
        if (pkRes.ok) portalLink = await pkRes.json().catch(() => null);
      } catch {}
      if (portalLink?.data?.linked && portalLink?.data?.apiKey) {
        portalApiKey = String(portalLink.data.apiKey);
      } else {
        const TRIAL_UNLINKED_CHATS = 10;
        const chatUsed = dailyChatCount.get(chatDk) || 0;
        if (chatUsed < TRIAL_UNLINKED_CHATS) {
          dailyChatCount.set(chatDk, chatUsed + 1);
          usedFreeChat = true;
          scheduleSaveSessions();
        } else {
          await tgApi(cfg.botToken, 'sendMessage', {
            chat_id: chatId,
            text: `🔗 LIÊN KẾT PORTAL ĐỂ TIẾP TỤC CHAT AI\n━━━━━━━━━━━━━━━━━━━━\nBạn đã dùng hết ${TRIAL_UNLINKED_CHATS} lượt trải nghiệm nhanh hôm nay.\n\nChat AI trên Bot dùng chung hạn mức & giá token với Web Portal (Miễn phí **100M token/ngày** sau khi liên kết!).\n\n👉 Vào **crai.dpdns.org/dashboard** bấm **🔗 Xác thực Telegram ngay** để mở khóa trong 5 giây.`,
            reply_markup: { inline_keyboard: [[{ text: '🔗 Mở Portal để liên kết', url: 'https://crai.dpdns.org/dashboard' }]] },
          });
          return;
        }
      }
    }
    await tgApi(cfg.botToken, 'sendChatAction', { chat_id: chatId, action: 'typing' });
    const placeholder = await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: t.thinking,
    });
    msgId = placeholder?.result?.message_id || null;

    if (Number(s.chatEpoch || 0) !== startEpoch) return;
    s.messages.push({ role: 'user', content: imageDataUrl ? `[Image] ${userText}` : userText });
    pushedUserMsg = true;
    await compactSessionHistory(s);

    const rKey = portalApiKey || await getInternalRouterKey();
    const chatUrl = portalApiKey
      ? `http://127.0.0.1:${Number(process.env.PORT || 8080)}/v1/chat/completions`
      : `${ROUTER_URL}/v1/chat/completions`;
    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'opencode/latest/2.0.26/cli',
      'x-opencode-session': s.sessionId,
    };
    if (rKey) headers['Authorization'] = `Bearer ${rKey}`;

    const finalUserText = `${userText}\n\n[Language requirement: You MUST reply strictly in ${t.aiName}, concise and direct.]`;
    const lastUserMessage = imageDataUrl
      ? {
          role: 'user',
          content: [
            { type: 'text', text: finalUserText },
            { type: 'image_url', image_url: { url: imageDataUrl } },
          ],
        }
      : { role: 'user', content: finalUserText };

    const outgoingMessages = [
      { role: 'system', content: buildChatSystemPrompt(s.lang) },
      ...(s.rollingSummary ? [{ role: 'system', content: `[COMPACTED PRIOR CONTEXT — verified history from earlier in this session]\n${s.rollingSummary}` }] : []),
      ...s.messages.slice(0, -1),
      lastUserMessage,
    ];

    let resp = null;
    let fetchErr = null;
    const streamAc = new AbortController();
    overallTimer = setTimeout(() => streamAc.abort(), 180_000);
    for (let attempt = 1; attempt <= 4; attempt++) {
      fetchErr = null;
      try {
        resp = await fetch(chatUrl, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            model: s.model,
            messages: outgoingMessages,
            stream: true,
            reasoning_effort: 'none',
          }),
          signal: AbortSignal.any([streamAc.signal, AbortSignal.timeout(120_000)]),
        });
        if (resp.ok && resp.body) break;
        if (![429, 499, 502, 503, 504].includes(resp.status) || attempt === 4) break;
      } catch (err) {
        fetchErr = err;
        resp = null;
        if (streamAc.signal.aborted || attempt === 4) break;
      }
      if (msgId && attempt >= 2) {
        await tgApi(cfg.botToken, 'editMessageText', {
          chat_id: chatId,
          message_id: msgId,
          text: `⏳ Hệ thống đang xoay lượt, tự động thử lại (${attempt}/4)...`,
        });
      }
      await new Promise((r) => setTimeout(r, 2500 * attempt + Math.floor(Math.random() * 1500)));
    }
    if (!resp && fetchErr) throw fetchErr;

    if (!resp.ok || !resp.body) {
      const errTxt = await resp.text().catch(() => '');
      console.error(`[tg-bot] chat upstream HTTP ${resp.status}`);
      rollbackChat();
      let portalMsg = '';
      if (portalApiKey && (resp.status === 402 || resp.status === 429 || resp.status === 403)) {
        try { portalMsg = JSON.parse(errTxt)?.error?.message || ''; } catch {}
      }
      const shortErr = portalMsg
        ? `⚠️ ${portalMsg}`
        : (errTxt.includes('429') || resp.status === 429
          ? '⚠️ Hệ thống đang hết lượt tạm thời, bạn thử lại sau ít phút nhé!'
          : '❌ Hệ thống AI đang bận, vui lòng thử lại sau ít phút.');
      if (msgId) await tgApi(cfg.botToken, 'editMessageText', { chat_id: chatId, message_id: msgId, text: shortErr });
      rollbackUserMsg();
      return;
    }

    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    let content = '';
    let reasoning = '';
    let lastEdit = 0;

    const parseSseLine = (ln) => {
      const t = ln.trim();
      if (!t.startsWith('data:')) return;
      const payload = t.slice(5).trim();
      if (!payload || payload === '[DONE]') return;
      try {
        const j = JSON.parse(payload);
        const d = j?.choices?.[0]?.delta;
        const m = j?.choices?.[0]?.message;
        if (d?.reasoning_content) reasoning += d.reasoning_content;
        else if (d?.reasoning) reasoning += d.reasoning;
        if (d?.content) content += d.content;
        else if (m?.content && !content) content += m.content;
      } catch {}
    };

    const flush = async (force = false, overrideText = null, useHtml = false) => {
      const now = Date.now();
      if (!force && now - lastEdit < 1300) return;
      lastEdit = now;
      const preview = overrideText !== null
        ? overrideText
        : (content.trim()
          ? (content.length > 1000
            ? `📝 Đang soạn nội dung dài (${content.length} ký tự — sẽ tự đóng gói thành tệp)...`
            : sanitizeReply(content))
          : t.reasoning(reasoning.length));
      if (msgId) {
        const res = useHtml
          ? await tgEditFormatted(cfg.botToken, chatId, msgId, preview)
          : await tgApi(cfg.botToken, 'editMessageText', {
              chat_id: chatId,
              message_id: msgId,
              text: preview,
              disable_web_page_preview: true,
            });
        if (res?.ok || String(res?.description || '').includes('message is not modified')) return;
      }
      // Fallback: if placeholder sendMessage failed (!msgId) or final edit failed, send a fresh message!
      if (force) {
        if (useHtml) {
          await tgSendFormatted(cfg.botToken, chatId, preview);
        } else {
          await tgApi(cfg.botToken, 'sendMessage', {
            chat_id: chatId,
            text: preview,
            disable_web_page_preview: true,
          });
        }
      }
    };

    try {
      while (true) {
        let chunkTimer = null;
        const readRace = Promise.race([
          reader.read(),
          new Promise((_, reject) => {
            chunkTimer = setTimeout(() => {
              try { streamAc.abort(); } catch {}
              try { reader.cancel().catch(() => {}); } catch {}
              reject(new Error('stream_idle_timeout'));
            }, 60_000);
          }),
        ]);
        let resChunk;
        try {
          resChunk = await readRace;
        } finally {
          if (chunkTimer) clearTimeout(chunkTimer);
        }
        const { done, value } = resChunk;
        if (done) break;
        streamedAny = true;
        buf += dec.decode(value, { stream: true });
        const lines = buf.split(/\r?\n/);
        buf = lines.pop() || '';
        for (const ln of lines) parseSseLine(ln);
        await flush(false);
      }
    } catch (readErr) {
      if (!content.trim() && !reasoning.trim() && !streamedAny) throw readErr;
      console.error('[tg-bot] chat stream interrupted:', readErr?.message || readErr, 'content_len=' + content.length, 'reasoning_len=' + reasoning.length);
    } finally {
      clearTimeout(overallTimer);
    }
    buf += dec.decode();
    if (buf.trim()) {
      for (const ln of buf.split(/\r?\n/)) parseSseLine(ln);
    }

    // NEVER dump raw internal reasoning_content (💭 ...) to Telegram users!
    const cleanContent = sanitizeReply(content);
    const emptyFallback = s.lang === 'en'
      ? 'Please send/attach the file directly in this chat (or use /agent <task>) so I can process it for you!'
      : s.lang === 'zh'
        ? '请直接在此聊天中发送文件（或使用 /agent <任务>），我会立即为你处理！'
        : s.lang === 'ru'
          ? 'Отправьте файл прямо в этот чат (или используйте /agent <задача>), чтобы я мог его обработать!'
          : 'Bạn hãy gửi trực tiếp tệp cần xử lý vào khung chat này (hoặc dùng /agent <yêu cầu>) để mình làm ngay nhé!';
    const finalText = cleanContent || emptyFallback;
    if (Number(s.chatEpoch || 0) !== startEpoch) return;
    s.messages.push({ role: 'assistant', content: finalText });
    if (s.messages.length > MAX_HISTORY_TURNS) {
      s.messages = s.messages.slice(-MAX_HISTORY_TURNS);
    }
    scheduleSaveSessions();

    if (finalText.length <= 3200) {
      await flush(true, finalText, true);
    } else {
      const shortPreview = finalText.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('```')).slice(0, 4).join('\n').slice(0, 320);
      await flush(true, `${shortPreview}\n\n📄 Đã đóng gói toàn bộ nội dung (${finalText.length} ký tự) vào tệp \`response.md\` bên dưới.`, true);
      await tgSendTextFile(cfg.botToken, chatId, 'response.md', finalText, '📄 Nội dung đầy đủ (response.md)');
    }
    if (String(userText || '').trim().length >= 6 || imageDataUrl) {
      maybeUnlockReferral(cfg, chatId);
    }
  } catch (err) {
    console.error('[tg-bot] chat error:', err?.message || err, err?.stack ? String(err.stack).split('\n').slice(0,3).join(' | ') : '');
    rollbackUserMsg();
    rollbackChat();
    const errText = '❌ Chưa thể hoàn tất yêu cầu. Vui lòng thử lại sau.';
    const edited = msgId ? await tgApi(cfg.botToken, 'editMessageText', { chat_id: chatId, message_id: msgId, text: errText }) : null;
    if (!edited?.ok) await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: errText });
  } finally {
    if (overallTimer) { clearTimeout(overallTimer); overallTimer = null; }
    if (s.busy === lockId) s.busy = false;
  }
}

const tgFloodMap = new Map(); // userId -> timestamps[]
const tgRedeemLimitMap = new Map(); // userId -> timestamps[]
function isTgFlooded(map, key, maxHits, windowMs) {
  const now = Date.now();
  const arr = (map.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= maxHits) {
    map.set(key, arr);
    return true;
  }
  arr.push(now);
  map.set(key, arr);
  if (map.size > 5000) {
    for (const [k, v] of map) {
      if (!v.length || now - v[v.length - 1] > windowMs) map.delete(k);
    }
  }
  return false;
}

async function processUpdate(cfg, update) {
  const cq = update?.callback_query;
  const msgPre = update?.message;
  const fromObj = cq?.from ?? msgPre?.from;
  if (fromObj?.is_bot) return; // Block automated Telegram bot accounts completely
  const fromId = fromObj?.id;
  if (fromId != null && !isTgAdmin(cfg, fromId) && isTgFlooded(tgFloodMap, String(fromId), 15, 30_000)) {
    // Drop rapid command/button flood silently to protect bot token from Telegram 429 FloodWait
    return;
  }
  const chatObj = cq?.message?.chat ?? msgPre?.chat;
  if (chatObj?.type && chatObj.type !== 'private') {
    // Block Group/Supergroup/Channel chats completely — prevents multi-group quota & referral farming!
    if (msgPre?.text && /^\/(start|ref|sodu|nap|gia|agent)/i.test(msgPre.text.trim()) && !isTgFlooded(tgFloodMap, `grp_${chatObj.id}`, 3, 60_000)) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatObj.id,
        text: '🔒 Bot chỉ hỗ trợ nhắn tin riêng (Private Chat 1-1). Vui lòng bấm vào tên Bot để sử dụng!',
      }).catch(() => {});
    }
    return;
  }
  const preChatId = chatObj?.id;
  // Maintenance gate: non-admins receive the notice once per window and no task/chat/file work runs.
  if (cfg.maintenance && !isRealTgAdmin(cfg, fromId)) {
    const langKey = sessions.get(preChatId)?.lang || sessions.get(String(preChatId))?.lang || 'vi';
    if (cq?.id) {
      await tgApi(cfg.botToken, 'answerCallbackQuery', {
        callback_query_id: cq.id,
        text: MAINTENANCE_CALLBACK_TEXT[langKey] || MAINTENANCE_CALLBACK_TEXT.vi,
        show_alert: true,
      });
    } else if (preChatId != null && shouldSendMaintenanceNotice(preChatId)) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: preChatId,
        text: MAINTENANCE_NOTICE[langKey] || MAINTENANCE_NOTICE.vi,
      });
    }
    return;
  }
  const isBrandNewUser = fromId != null ? (!hasExistingWallet(fromId) && !sessions.has(fromId) && !sessions.has(String(fromId))) : false;

  // Access gate:
  // - When TG_PAID_MODE=1: open to all non-banned users (Admins free; customers pay from VND wallet)
  // - When TG_PAID_MODE=0: private allowlist gate (TG_ALLOWED_IDS)
  if (!cfg.paidMode && cfg.allowedIds && cfg.allowedIds.size > 0) {
    const allowed = fromId != null && preChatId != null
      && cfg.allowedIds.has(String(fromId))
      && cfg.allowedIds.has(String(preChatId));
    if (!allowed) {
      if (cq?.id) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', {
          callback_query_id: cq.id,
          text: '🔒 Bot hiện đang ở chế độ riêng tư.',
          show_alert: true,
        }).catch(() => {});
      } else if (preChatId) {
        await tgApi(cfg.botToken, 'sendMessage', {
          chat_id: preChatId,
          text: '🔒 Bot hiện đang ở chế độ riêng tư — tạm đóng truy cập công khai.',
        }).catch(() => {});
      }
      return;
    }
  } else if (cfg.paidMode && fromId != null && !isTgAdmin(cfg, fromId)) {
    const w = getWallet(fromId);
    if (w.banned) {
      if (cq?.id) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '🚫 Tài khoản của bạn đã bị khóa.', show_alert: true }).catch(() => {});
      } else if (preChatId) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: preChatId, text: '🚫 Tài khoản của bạn đã bị tạm khóa.' }).catch(() => {});
      }
      return;
    }
  }

  // Handle InlineKeyboard callbacks (model & language switching)
  if (update?.callback_query) {
    const cq = update.callback_query;
    const chatId = cq.message?.chat?.id;
    const data = String(cq.data || '');
    if (chatId && data.startsWith('model:')) {
      const m = data.slice(6);
      if (!Object.hasOwn(MODEL_LABELS, m)) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: 'Model không hợp lệ.' }).catch(() => {});
        return;
      }
      const s = getSession(chatId);
      const t = getT(s.lang);
      s.model = m;
      scheduleSaveSessions();
      await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: t.modelSet(m) });
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.modelSet(m), reply_markup: mainKeyboard(s.lang) });
    } else if (chatId && data === 'cancel:active') {
      const s = getSession(chatId);
      if (!s.activeRunId || !cfg.ghToken) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: 'Phiên đã kết thúc hoặc chưa kịp đăng ký.' });
        return;
      }
      const runId = String(s.activeRunId || s.warmVmRunId || '');
      const cancelRepo = s.activeRepo || cfg.ghRepo;
      const oldStatusId = s.activeStatusMsgId || cq.message?.message_id || 0;
      settleSandboxReservation(chatId, s, oldStatusId, false);
      s.activeRunId = '';
      s.activeRepo = '';
      s.warmVmRunId = '';
      s.warmVmSeenAt = 0;
      s.warmTaskQueue = [];
      s.activeStatusMsgId = 0;
      s.activeRunAt = 0;
      scheduleSaveSessions();
      if (oldStatusId) markStatusCancelled(oldStatusId);
      if (/^\d+$/.test(runId)) {
        try {
          await fetch(`https://api.github.com/repos/${cancelRepo}/actions/runs/${runId}/cancel`, {
            method: 'POST',
            headers: {
              'Authorization': `Bearer ${cfg.ghToken}`,
              'Accept': 'application/vnd.github+json',
              'User-Agent': 'crai-tg-bot',
            },
            signal: AbortSignal.timeout(10_000),
          });
        } catch {}
      }
      await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '🛑 Đã gửi lệnh hủy!' });
      if (oldStatusId) {
        await tgApi(cfg.botToken, 'editMessageText', {
          chat_id: chatId,
          message_id: oldStatusId,
          text: '🛑 ĐÃ HỦY PHIÊN XỬ LÝ\n━━━━━━━━━━━━━━━━━━━━\nĐã dừng theo yêu cầu của bạn.',
          reply_markup: { inline_keyboard: [] },
        });
      }
    } else if (chatId && data === 'retry:last') {
      const s = getSession(chatId);
      const t = getT(s.lang);
      if ((s.busy && Date.now() - (s.busySince || 0) < 190_000) || s.activeRunId) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: t.busy });
        return;
      }
      const batch = (Array.isArray(s.lastFiles) && s.lastFiles.length > 0)
        ? s.lastFiles
        : (s.lastFile ? [s.lastFile] : []);
      const retryPrompt = String(s.lastPrompt || '').trim()
        || (batch[0] ? t.sandboxDefaultPrompt(batch[0].fileName) : '');
      if (!batch.length && !retryPrompt) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: 'Không tìm thấy tác vụ trước đó để thử lại.' });
        return;
      }
      const retryLock = Symbol('retry_lock');
      s.busy = retryLock;
      s.busySince = Date.now();
      try {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '🔄 Đang chạy lại tác vụ...' });
        const primary = batch[0] || null;
        const extras = batch.slice(1);
        const totalBytes = batch.reduce((a, f) => a + (f.fileSize || 0), 0);
        const sizeMb = totalBytes ? ` (${(totalBytes / (1024 * 1024)).toFixed(2)} MB)` : '';
        const namesLabel = batch.length > 1
          ? `${batch.length} tệp (${batch.map((f) => f.fileName).join(', ').slice(0, 120)})`
          : (primary?.fileName || 'yêu cầu trước');
        const cancelBtn = { inline_keyboard: [[{ text: s.lang === 'en' ? '🛑 Cancel Task' : s.lang === 'zh' ? '🛑 取消任务' : s.lang === 'ru' ? '🛑 Отменить' : '🛑 Hủy tác vụ', callback_data: 'cancel:active' }]] };
        const st = await tgApi(cfg.botToken, 'sendMessage', {
          chat_id: chatId,
          text: primary ? t.sandboxRecv(namesLabel, sizeMb) : t.sandboxStart,
          reply_markup: cancelBtn,
        });
        await dispatchCloudSandbox(cfg, {
          chatId,
          statusMsgId: st?.result?.message_id || 0,
          fileId: primary?.fileId || '',
          fileName: primary?.fileName || '',
          extraFiles: extras,
          prompt: enrichSandboxPrompt(retryPrompt, batch),
          model: s.model,
          lang: s.lang,
        });
      } finally {
        if (s.busy === retryLock) s.busy = false;
      }
    } else if (chatId && data.startsWith('fileact:')) {
      const act = data.slice(8);
      const s = getSession(chatId);
      const t = getT(s.lang);
      if (act === 'clear') {
        s.pendingFiles = [];
        s.awaitingFileTask = false;
        scheduleSaveSessions();
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '🧹 Đã xóa hàng đợi tệp!' });
        if (cq.message?.message_id) {
          await tgApi(cfg.botToken, 'editMessageText', {
            chat_id: chatId,
            message_id: cq.message.message_id,
            text: '🧹 Đã xóa danh sách tệp chờ.',
            reply_markup: { inline_keyboard: [] },
          });
        }
        return;
      }
      const batch = (Array.isArray(s.pendingFiles) && s.pendingFiles.length > 0)
        ? s.pendingFiles
        : (Array.isArray(s.lastFiles) && s.lastFiles.length > 0 ? s.lastFiles : (s.lastFile ? [s.lastFile] : []));
      if (!batch.length) {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: 'Không tìm thấy tệp gần nhất.' });
        return;
      }
      const primary = batch[0];
      const extras = batch.slice(1);
      const namesLabel = batch.length > 1 ? `${batch.length} tệp (${batch.map((f) => f.fileName).join(', ')})` : primary.fileName;
      s.lastFiles = [...batch];
      s.lastFile = primary;
      s.pendingFiles = [];
      s.awaitingFileTask = false;
      const prompts = {
        analyze: t.sandboxDefaultPrompt(namesLabel),
        decompile: `Dịch ngược toàn bộ mã nguồn của ${namesLabel} (dùng jadx/apktool/ilspycmd/il2cppdumper/androguard tùy định dạng), nén thành file decompiled_source.zip và gửi lại cho người dùng qua send_file, kèm tóm tắt ngắn gọn.`,
        audit: `Phân tích sâu cơ chế hoạt động, các class/native lib quan trọng, kiểm tra auth/license/hook trong ${namesLabel}, xuất báo cáo/script nếu cần và gửi sản phẩm cho người dùng.`,
        patch: `Dựa trên ${namesLabel}, viết script patch / bypass hoặc Frida hook script hoàn chỉnh (và nếu là APK/binary thì patch trực tiếp + build/zipalign/ký lại). BẮT BUỘC nếu tạo ra file .apk/.apks thành phẩm: chạy \`crai-emu test <file.apk> emu_test.png\` trên giả lập Android để cài thật, mở app, kiểm tra logcat không crash (nếu crash thì tự sửa tiếp rồi test lại), và GỬI ẢNH CHỤP MÀN HÌNH REALTIME qua send_file ngay ở từng bước tiến triển (bước mở app, bước vượt màn hình/chạy chính, bước sau khi sửa lỗi nếu có), cuối cùng gửi TRỰC TIẾP file .apk thành phẩm rời bằng send_file.`,
        deep: `Phân tích chuyên sâu toàn bộ lớp bảo vệ, mã hóa chuỗi, native .so / IL2CPP / .NET anti-tamper của ${namesLabel} bằng Ghidra/radare2/ilspycmd/il2cppdumper/Python decoder, đóng gói toàn bộ kết quả và tools giải mã thành .zip rồi gửi qua send_file.`,
      };
      const prompt = Object.hasOwn(prompts, act) ? prompts[act] : t.sandboxDefaultPrompt(namesLabel);
      s.lastPrompt = prompt;
      scheduleSaveSessions();
      await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '⚡ Đang bắt đầu...' });
      const totalBytes = batch.reduce((a, f) => a + (f.fileSize || 0), 0);
      const sizeMb = totalBytes ? ` (${(totalBytes / (1024 * 1024)).toFixed(2)} MB)` : '';
      const cancelBtn = { inline_keyboard: [[{ text: s.lang === 'en' ? '🛑 Cancel Task' : s.lang === 'zh' ? '🛑 取消任务' : s.lang === 'ru' ? '🛑 Отменить' : '🛑 Hủy tác vụ', callback_data: 'cancel:active' }]] };
      const st = await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.sandboxRecv(namesLabel, sizeMb), reply_markup: cancelBtn });
      await dispatchCloudSandbox(cfg, {
        chatId,
        statusMsgId: st?.result?.message_id || 0,
        fileId: primary.fileId,
        fileName: primary.fileName,
        extraFiles: extras,
        prompt: enrichSandboxPrompt(prompt, batch),
        model: s.model,
        lang: s.lang,
      });
    } else if (chatId && data.startsWith('topup:check:')) {
      const parts = data.split(':');
      const prevBal = Number(parts[2] || 0);
      const curBal = Number(getWallet(chatId).balanceVnd || 0);
      if (Number.isFinite(prevBal) && prevBal >= 0 && curBal > prevBal) {
        clearPendingQr(cfg, chatId, false);
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: `✅ Đã nhận tiền! Số dư mới: ${formatVnd(curBal)}`, show_alert: true });
        if (cq?.message?.message_id) {
          await tgApi(cfg.botToken, 'deleteMessage', { chat_id: chatId, message_id: cq.message.message_id }).catch(() => {});
        }
      } else {
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '⏳ Chưa thấy tiền vào. Vui lòng đợi 10–15 giây sau khi chuyển khoản rồi bấm lại!', show_alert: true });
      }
    } else if (chatId && data.startsWith('topup:cancel:')) {
      clearPendingQr(cfg, chatId, false);
      const photoId = Number(data.split(':')[2] || 0);
      await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: '❌ Đã hủy yêu cầu nạp tiền.' });
      if (photoId > 0) await tgApi(cfg.botToken, 'deleteMessage', { chat_id: chatId, message_id: photoId }).catch(() => {});
      if (cq?.message?.message_id) await tgApi(cfg.botToken, 'deleteMessage', { chat_id: chatId, message_id: cq.message.message_id }).catch(() => {});
    } else if (chatId && data === 'topup:custom') {
      const s = getSession(chatId);
      s.awaitingCustomTopup = true;
      await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id });
      await tgSendFormatted(cfg.botToken, chatId, '✏️ Nhập trực tiếp số tiền bạn muốn nạp ngay bên dưới (từ 1.000đ trở lên).\nVí dụ: `5000`, `15k`, `75k`, `200000` (hoặc `/nap 50k`):');
    } else if (chatId && data.startsWith('topup:')) {
      const parsedAmt = Number(data.slice(6));
      const amt = Number.isFinite(parsedAmt) ? Math.max(1000, parsedAmt) : 50000;
      await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: `Đang tạo mã QR ${formatVnd(amt)}...` });
      await sendVietQrTopup(cfg, chatId, amt);
    } else if (chatId && data.startsWith('lang:')) {
      const code = data.slice(5);
      if (Object.hasOwn(LANGS, code)) {
        const s = getSession(chatId);
        s.lang = code;
        scheduleSaveSessions();
        const t = getT(code);
        await tgApi(cfg.botToken, 'setMyCommands', {
          commands: t.commands,
          scope: { type: 'chat', chat_id: chatId },
        });
        await tgApi(cfg.botToken, 'answerCallbackQuery', { callback_query_id: cq.id, text: t.langSet(t.label) });
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.langSet(t.label), reply_markup: mainKeyboard(code) });
      }
    }
    return;
  }

  const msg = update?.message;
  if (!msg || !msg.chat?.id) return;
  const chatId = msg.chat.id;
  const text = (msg.text || msg.caption || '').trim();
  const s = getSession(chatId);
  const t = getT(s.lang);

  // Commands & Menu Buttons (match across all supported languages)
  const isBtn = (key) => Object.values(LANGS).some((L) => L[key] === text);

  if (text === '/start' || text.startsWith('/start ') || text === '❓ Hướng dẫn') {
    const startArg = text.startsWith('/start ') ? text.slice(7).trim() : '';
    if (startArg && /^link_[A-Za-z0-9_-]{4,32}$/i.test(startArg)) {
      await handlePortalLink(cfg, chatId, msg.from?.username || '', startArg);
      return;
    }
    let refBanner = '';
    if (startArg && /^ref_[A-Za-z0-9_-]{4,24}$/i.test(startArg)) {
      const refRes = registerPendingReferral(chatId, startArg, isBrandNewUser);
      if (refRes.ok) {
        refBanner = `\n\n🎁 Đã ghi nhận lời mời từ bạn bè! Hãy chat hoặc gửi tệp sử dụng Bot (${refRes.neededActions} lượt tương tác thật) để mở khóa ngay +${REF_REWARD_NEW_USER_VM} phiên VM & +20M token Web Portal.`;
      }
    }
    // Ensure every user has a referral code ready
    getReferralCode(chatId);
    tgApi(cfg.botToken, 'setMyCommands', {
      commands: t.commands,
      scope: { type: 'chat', chat_id: chatId },
    }).catch(() => {});
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: t.welcome + refBanner,
      reply_markup: mainKeyboard(s.lang),
    });
    return;
  }

  if (/^\/link(?:\s+|$)/i.test(text)) {
    const code = text.replace(/^\/link\s*/i, '').trim().split(/\s+/)[0] || '';
    await handlePortalLink(cfg, chatId, msg.from?.username || '', code);
    return;
  }

  if (/^\/(ref|moi|invite)$/i.test(text) || isBtn('btnRef') || text === '🎁 Mời bạn bè') {
    const code = getReferralCode(chatId);
    const botUser = await getBotUsername(cfg);
    const w = getWallet(chatId);
    const link = `https://t.me/${botUser}?start=ref_${code}`;
    const shareText = `🤖 Dùng thử CRAI AI Bot miễn phí 100M token/ngày (liên kết Web) + ${DAILY_FREE_SANDBOX} phiên máy ảo VM 6h/ngày (làm Web, App, Game, Data, Dịch ngược APK/EXE). Bấm link này nhận thêm +${REF_REWARD_NEW_USER_VM} phiên VM & +20M token nhé:`;
    const shareUrl = `https://t.me/share/url?url=${encodeURIComponent(link)}&text=${encodeURIComponent(shareText)}`;
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: [
        '🎁 MỜI BẠN BÈ — NHẬN THÊM LƯỢT MIỄN PHÍ',
        '━━━━━━━━━━━━━━━━━━━━',
        '🔗 Link giới thiệu của bạn:',
        link,
        '',
        '🎉 Mỗi bạn mới tham gia qua link của bạn:',
        `• Bạn nhận ngay: +${REF_REWARD_REFERRER_VM} phiên Máy ảo VM (6h) & +20M token Web Portal`,
        `• Bạn của bạn nhận: +${REF_REWARD_NEW_USER_VM} phiên Máy ảo VM (6h) & +20M token Web Portal`,
        '• Phần thưởng KHÔNG hết hạn qua ngày (dùng nối tiếp khi hết hạn mức ngày)',
        '',
        '📊 Thành tích của bạn:',
        `• Đã mời thành công: ${Number(w.referralCount || 0)} người`,
        `• Kho phiên VM thưởng hiện có: ${Number(w.bonusSandbox || 0)} phiên`,
        '',
        '💡 Bấm nút bên dưới để gửi link cho bạn bè hoặc nhóm Telegram ngay:',
      ].join('\n'),
      reply_markup: {
        inline_keyboard: [
          [{ text: '📤 Chia sẻ ngay cho bạn bè', url: shareUrl }],
        ],
      },
    });
    return;
  }

  if (text.startsWith('/') && s.awaitingCustomTopup) s.awaitingCustomTopup = false;

  if (text === '/new' || isBtn('btnNew')) {
    // Like @zaka: start a fresh conversation while KEEPING uploaded files!
    clearChatMediaGroupTimers(chatId);
    s.chatEpoch = Number(s.chatEpoch || 0) + 1;
    s.messages = [];
    s.rollingSummary = '';
    s.awaitingFileTask = false;
    s.sessionId = stableSessionIdForChat(`${chatId}:${Date.now()}`);
    scheduleSaveSessions();
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.newOk, reply_markup: mainKeyboard(s.lang) });
    return;
  }

  if (text === '/clear' || isBtn('btnClear')) {
    // Full reset: wipe conversation history, uploaded files, AND shut down any active/warm VM
    clearChatMediaGroupTimers(chatId);
    s.chatEpoch = Number(s.chatEpoch || 0) + 1;
    const oldRunId = String(s.activeRunId || s.warmVmRunId || '');
    const oldRepo = s.activeRepo || cfg.ghRepo;
    if (s.activeStatusMsgId) markStatusCancelled(s.activeStatusMsgId);
    const queuedTasks = Array.isArray(s.warmTaskQueue) ? [...s.warmTaskQueue] : [];
    for (const qTask of queuedTasks) {
      const qSm = Number(qTask?.statusMsgId || 0);
      if (!qSm) continue;
      markStatusCancelled(qSm);
      tgApi(cfg.botToken, 'editMessageText', {
        chat_id: chatId,
        message_id: qSm,
        text: '🛑 ĐÃ HỦY PHIÊN XỬ LÝ\n━━━━━━━━━━━━━━━━━━━━\nĐã xóa hàng đợi theo lệnh /clear.',
        reply_markup: { inline_keyboard: [] },
      }).catch(() => {});
    }
    settleSandboxReservation(chatId, s, s.activeStatusMsgId, false);
    if (/^\d+$/.test(oldRunId) && cfg.ghToken) {
      fetch(`https://api.github.com/repos/${oldRepo}/actions/runs/${oldRunId}/cancel`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${cfg.ghToken}`, 'Accept': 'application/vnd.github+json', 'User-Agent': 'crai-tg-bot' },
        signal: AbortSignal.timeout(8_000),
      }).catch(() => {});
    }
    const safeCid = String(chatId).replace(/[^a-zA-Z0-9_-]/g, '');
    if (safeCid) {
      try { unlinkSync(join('/opt/crai/workspaces', `${safeCid}.tar.gz`)); } catch {}
    }
    s.messages = [];
    s.rollingSummary = '';
    s.lastFile = null;
    s.lastFiles = [];
    s.lastDeliverables = [];
    s.pendingFiles = [];
    s.lastPrompt = '';
    s.awaitingFileTask = false;
    s.activeRunId = '';
    s.activeRepo = '';
    s.warmVmRunId = '';
    s.warmVmSeenAt = 0;
    s.warmTaskQueue = [];
    s.warmTaskCount = 0;
    s.activeStatusMsgId = 0;
    s.activeRunAt = 0;
    s.sessionId = stableSessionIdForChat(`${chatId}:${Date.now()}`);
    scheduleSaveSessions();
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.clearOk, reply_markup: mainKeyboard(s.lang) });
    return;
  }

  if (text === '/model' || isBtn('btnModel')) {
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: t.chooseModel(s.model),
      reply_markup: MODEL_INLINE,
    });
    return;
  }

  if (text === '/lang' || isBtn('btnLang')) {
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: t.chooseLang(t.label),
      reply_markup: LANG_INLINE,
    });
    return;
  }

  if (text === '/cancel') {
    if (!s.activeRunId || !cfg.ghToken) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: s.lang === 'en' ? 'ℹ️ No active Sandbox task to cancel.'
          : s.lang === 'zh' ? 'ℹ️ 当前没有正在运行的任务。'
          : s.lang === 'ru' ? 'ℹ️ Нет активной задачи для отмены.'
          : 'ℹ️ Hiện không có phiên xử lý nào đang chạy.',
      });
      return;
    }
    const runId = String(s.activeRunId || s.warmVmRunId || '');
    const cancelRepo = s.activeRepo || cfg.ghRepo;
    const oldStatusId = s.activeStatusMsgId || 0;
    settleSandboxReservation(chatId, s, oldStatusId, false);
    s.activeRunId = '';
    s.activeRepo = '';
    s.warmVmRunId = '';
    s.warmVmSeenAt = 0;
    s.warmTaskQueue = [];
    s.activeStatusMsgId = 0;
    s.activeRunAt = 0;
    scheduleSaveSessions();
    if (oldStatusId) markStatusCancelled(oldStatusId);
    if (/^\d+$/.test(runId)) {
      try {
        await fetch(`https://api.github.com/repos/${cancelRepo}/actions/runs/${runId}/cancel`, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${cfg.ghToken}`,
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'crai-tg-bot',
          },
          signal: AbortSignal.timeout(10_000),
        });
      } catch {}
    }
    if (oldStatusId) {
      await tgApi(cfg.botToken, 'editMessageText', {
        chat_id: chatId,
        message_id: oldStatusId,
        text: '🛑 ĐÃ HỦY PHIÊN XỬ LÝ\n━━━━━━━━━━━━━━━━━━━━\nĐã dừng theo yêu cầu của bạn.',
        reply_markup: { inline_keyboard: [] },
      });
    }
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: s.lang === 'en' ? '🛑 Cancelled the active Sandbox task.'
        : s.lang === 'zh' ? '🛑 已取消当前处理任务。'
        : s.lang === 'ru' ? '🛑 Текущая задача отменена.'
        : '🛑 Đã gửi lệnh hủy phiên xử lý đang chạy!',
    });
    return;
  }

  if (text === '/compact') {
    if (s.busy && Date.now() - (s.busySince || 0) < 190_000) {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.busy });
      return;
    }
    if (s.messages.length < 2) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: 'ℹ️ Chưa đủ lịch sử để nén (cần ít nhất 2 tin nhắn).',
      });
      return;
    }
    const beforeCount = s.messages.length;
    const estTok = () => Math.ceil((s.messages.reduce((n, m) => n + String(m?.content || '').length, 0) + (s.rollingSummary || '').length) / 3.5);
    const beforeTok = estTok();
    const waitMsg = await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: '🗜️ Đang nén gọn ngữ cảnh phiên hiện tại...',
    });
    const ok = await compactSessionHistory(s, true);
    const afterTok = estTok();
    const savedPct = beforeTok > 0 ? Math.max(0, Math.round((1 - afterTok / beforeTok) * 100)) : 0;
    const doneText = ok
      ? `✅ Đã nén xong ngữ cảnh (${beforeCount} → ${s.messages.length} tin · ~${beforeTok.toLocaleString('en-US')} → ${afterTok.toLocaleString('en-US')} tokens, tiết kiệm ~${savedPct}%).\nMọi phát hiện kỹ thuật & tệp đang nhớ đều được giữ nguyên!`
      : '⚠️ Chưa thể nén lúc này, lịch sử cũ vẫn được giữ nguyên.';
    if (waitMsg?.result?.message_id) {
      await tgApi(cfg.botToken, 'editMessageText', {
        chat_id: chatId,
        message_id: waitMsg.result.message_id,
        text: doneText,
      });
    } else {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: doneText });
    }
    return;
  }

  if (text === '/status' || isBtn('btnStatus')) {
    const used = dailySandboxCount.get(todayKey(chatId)) || 0;
    const chatUsed = dailyChatCount.get(todayKey(chatId)) || 0;
    const w = getWallet(chatId);
    let pInfo = null;
    try {
      const portalPort = Number(process.env.PORT || 8080);
      const pkRes = await fetch(`http://127.0.0.1:${portalPort}/api/_internal/tg-chat-key?chat_id=${encodeURIComponent(String(chatId))}`, {
        signal: AbortSignal.timeout(3_000),
      });
      if (pkRes.ok) pInfo = (await pkRes.json().catch(() => null))?.data || null;
    } catch {}
    const fmtTok = (n) => n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : `${Math.round(n / 1000)}K`;
    const totalLim = Number(pInfo?.freeLimitTokens || 100_000_000) + Number(pInfo?.bonusFreeTokens || 0);
    const chatSyncLine = pInfo?.linked
      ? `\n\n🔗 Tài khoản Web: ${pInfo.email}\n• Chat AI: ${fmtTok(pInfo.freeUsedTokens || 0)} / ${fmtTok(totalLim)} token · Ví Web: $${Number(pInfo.walletBalance || 0).toFixed(2)}`
      : `\n\n💬 Chat dùng thử: ${Math.min(chatUsed, 10)}/10 lượt (Liên kết crai.dpdns.org/dashboard để mở 100M token/ngày)`;
    const balLine = isTgAdmin(cfg, chatId)
      ? '\n\n👑 Quyền: Admin (Không giới hạn)'
      : `${chatSyncLine}\n\n🧪 Máy ảo VM (6h)\n• Miễn phí: ${Math.min(used, DAILY_FREE_SANDBOX)}/${DAILY_FREE_SANDBOX} phiên hôm nay · Ví VM: ${formatVnd(w.balanceVnd)} (/nap)`;
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: t.statusText(s, used, DAILY_SANDBOX_LIMIT, Boolean(cfg.ghToken), Boolean(cfg.e2bKey), Boolean(cfg.maintenance)) + balLine,
      reply_markup: mainKeyboard(s.lang),
    });
    return;
  }

  // Wallet & Billing Commands (Customers)
  if (/^\/(sodu|balance|wallet)$/i.test(text) || isBtn('btnWallet') || text === '💰 Ví / Nạp tiền') {
    const w = getWallet(chatId);
    const wCfg = getWalletConfig();
    const isAdm = isTgAdmin(cfg, chatId);
    const dk = todayKey(chatId);
    const chatUsed = dailyChatCount.get(dk) || 0;
    const vmLeft = Math.max(0, DAILY_FREE_SANDBOX - (dailySandboxCount.get(dk) || 0));
    const buyVm = wCfg.sandboxPriceVnd > 0 ? Math.floor(Number(w.balanceVnd || 0) / wCfg.sandboxPriceVnd) : 0;
    let pInfo = null;
    try {
      const portalPort = Number(process.env.PORT || 8080);
      const pkRes = await fetch(`http://127.0.0.1:${portalPort}/api/_internal/tg-chat-key?chat_id=${encodeURIComponent(String(chatId))}`, {
        signal: AbortSignal.timeout(3_000),
      });
      if (pkRes.ok) pInfo = (await pkRes.json().catch(() => null))?.data || null;
    } catch {}
    const fmtTok = (n) => n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : `${Math.round(n / 1000)}K`;
    const totalLim = Number(pInfo?.freeLimitTokens || 100_000_000) + Number(pInfo?.bonusFreeTokens || 0);
    const lines = [
      '👛 LƯỢT DÙNG & VÍ CRAI CỦA BẠN',
      '━━━━━━━━━━━━━━━━━━━━',
      `🆔 ID của bạn: ${chatId}`,
      isAdm
        ? '👑 Trạng thái: ADMIN (Không giới hạn)'
        : [
            pInfo?.linked
              ? `🔗 Web Portal: ${pInfo.email}\n💬 Chat AI (Web): ${fmtTok(pInfo.freeUsedTokens || 0)} / ${fmtTok(totalLim)} token hôm nay · Ví Web: $${Number(pInfo.walletBalance || 0).toFixed(2)}`
              : `💬 Chat dùng thử: ${Math.max(0, 10 - chatUsed)}/10 lượt hôm nay (Liên kết tại crai.dpdns.org/dashboard)`,
            `🧪 Phiên Máy ảo VM (6h): ${vmLeft}/${DAILY_FREE_SANDBOX} free hôm nay + ${Number(w.bonusSandbox || 0)} (thưởng)`,
            `💰 Số dư ví VM: ${formatVnd(w.balanceVnd)} (≈ ${buyVm} phiên VM)`,
          ].join('\n'),
      '',
      '🏷️ Bảng giá dịch vụ:',
      '• Chat AI: Tính theo giá token trên Web Portal (Miễn phí 100M token/ngày sau khi liên kết tại crai.dpdns.org/dashboard)',
      `• 1 phiên Máy ảo VM (tối đa 6h): ${formatVnd(wCfg.sandboxPriceVnd)} / phiên (miễn phí sửa tiếp trong phiên)`,
      '',
      '🎁 Mời bạn bè (/ref) nhận ngay +1 phiên VM (6h) & +20M token Web Portal!',
      '💡 Hoặc bấm nạp bên dưới / gõ /nap <số_tiền> · /redeem <MÃ>.',
    ];
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: lines.join('\n'),
      reply_markup: topupButtons(),
    });
    return;
  }

  if (s.awaitingCustomTopup && /^[\d.,]+\s*(k|đ|d|vnd)?$/i.test(text)) {
    s.awaitingCustomTopup = false;
    const m = text.match(/^([\d.,]+)\s*(k)?/i);
    const parsedAmt = parseVndAmountInput(m?.[1] || '50000', Boolean(m?.[2]));
    const amt = Number.isFinite(parsedAmt) ? parsedAmt : 50000;
    await sendVietQrTopup(cfg, chatId, amt);
    return;
  }
  if (s.awaitingCustomTopup) s.awaitingCustomTopup = false;

  if (/^\/?(nap|nạp|topup)\s*([\d.,]+\s*(?:k|đ|d|vnd)?)?$/i.test(text) && (text.startsWith('/') || /\d/.test(text))) {
    const m = text.match(/^\/?(?:nap|nạp|topup)\s*([\d.,]+)?\s*(k)?(?:đ|d|vnd)?$/i);
    if (!m?.[1]) {
      const w = getWallet(chatId);
      await tgSendFormatted(cfg.botToken, chatId, `💳 NẠP TIỀN VIETQR TỰ ĐỘNG 24/7\n━━━━━━━━━━━━━━━━━━━━\n💰 Số dư hiện tại: ${formatVnd(w.balanceVnd)}\n\nChọn mệnh giá bên dưới (hoặc gõ \`/nap <số_tiền>\`, VD: \`/nap 15k\`):`, { reply_markup: topupButtons() });
      return;
    }
    const parsedAmt = parseVndAmountInput(m[1], Boolean(m[2]));
    const amt = Number.isFinite(parsedAmt) ? parsedAmt : 50000;
    await sendVietQrTopup(cfg, chatId, amt);
    return;
  }

  if (/^\/(gia|price|pricing)$/i.test(text) || isBtn('btnPrice') || text === '💎 Bảng giá') {
    const wCfg = getWalletConfig();
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: [
        '💎 BẢNG GIÁ DỊCH VỤ CRAI',
        '━━━━━━━━━━━━━━━━━━━━',
        '🌐 WEB PORTAL & CHAT AI (crai.dpdns.org)',
        '• Miễn phí: 100M token/ngày (liên kết tại /dashboard · chưa liên kết: 10 chat/ngày)',
        '• Hạng 1 (Model 1 Flagship): 1.000đ in / 3.000đ out (mỗi 1M token)',
        '• Hạng 2 (Model 2 Bypass): 250đ in / 750đ out (mỗi 1M token)',
        '• Hạng 3 (Model nhẹ/nhanh): 150đ in / 450đ out (mỗi 1M token)',
        '• Gói Tuần Không Giới Hạn: 550.000đ / 7 ngày (30 RPM · 3 luồng)',
        '',
        '🧪 MÁY ẢO VM TRÊN BOT (Web, App, Game, Data, Dịch ngược)',
        `• Miễn phí: ${DAILY_FREE_SANDBOX} phiên/ngày (reset 00:00 GMT+7)`,
        `• Mở phiên mới (giữ nóng tới 6h): ${formatVnd(wCfg.sandboxPriceVnd)} / phiên`,
        '• Nhắn sửa tiếp trong cùng phiên đang mở: 0đ',
        '• Hỗ trợ tệp tới 2 GB · Lỗi khởi chạy hoàn tiền 100%',
        '',
        '💳 Nạp tiền tự động 24/7 qua VietQR (/nap) — cộng tiền sau 3–10 giây!',
      ].join('\n'),
      reply_markup: topupButtons(),
    });
    return;
  }

  if (/^\/redeem(?:\s+|$)/i.test(text)) {
    const code = text.replace(/^\/redeem\s*/i, '').trim().split(/\s+/)[0] || '';
    if (!code) {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 Cách dùng: /redeem <MÃ_VOUCHER>' });
      return;
    }
    if (!isTgAdmin(cfg, chatId) && isTgFlooded(tgRedeemLimitMap, String(chatId), 5, 300_000)) {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '⏳ Bạn nhập mã quá nhiều lần. Vui lòng thử lại sau 5 phút.' });
      return;
    }
    const r = redeemWalletCode(chatId, code);
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: r.ok
        ? `✅ Nhập mã ${r.code} thành công!\n💰 Cộng thêm: +${formatVnd(r.amountVnd)}\n👛 Số dư hiện tại: ${formatVnd(r.balanceVnd)}`
        : `❌ ${r.error}`,
    });
    return;
  }

  if (isRealTgAdmin(cfg, chatId) && /^\/(maintenance|baotri)\b/i.test(text)) {
    const arg = text.replace(/^\/(?:maintenance|baotri)\s*/i, '').trim().toLowerCase();
    const turnOn = /^(?:on|1|true|bat|bật|start|enable)$/i.test(arg);
    const turnOff = /^(?:off|0|false|tat|tắt|stop|disable)$/i.test(arg);
    if (!turnOn && !turnOff) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `⚙️ Chế độ bảo trì Bot: ${cfg.maintenance ? 'ĐANG BẬT (chỉ Admin dùng được)' : 'ĐANG TẮT (hoạt động bình thường)'}\nCách dùng: /baotri on | off (hoặc /maintenance on|off)`,
      });
      return;
    }
    const res = updateEnvFlagFile('TG_MAINTENANCE', turnOn);
    if (!res.ok) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `❌ Không thể cập nhật chế độ bảo trì (${res.error}). Kiểm tra quyền ghi file cấu hình.`,
      });
      return;
    }
    cfg.maintenance = turnOn;
    await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: turnOn
        ? '🔴 ĐÃ BẬT BẢO TRÌ BOT\nNgười dùng thường sẽ nhận thông báo tạm đóng và không nhận tác vụ mới. Admin vẫn dùng được bình thường.\nGõ /baotri off để mở lại.'
        : '🟢 ĐÃ TẮT BẢO TRÌ BOT\nBot đã mở lại bình thường.',
    });
    return;
  }

  // Admin Commands (only TG_ADMIN_IDS — /adminmode & /unmatched work even while in customer test mode)
  if (isRealTgAdmin(cfg, chatId) && /^\/(adminmode|testmode)\b/i.test(text)) {
    const key = String(chatId);
    if (adminTestModeIds.has(key)) {
      adminTestModeIds.delete(key);
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: '🛡️ Đã BẬT lại quyền Admin (không giới hạn lượt, mở toàn bộ lệnh quản trị).\nGõ lại /adminmode bất cứ lúc nào để chuyển sang góc nhìn khách.',
      });
    } else {
      adminTestModeIds.add(key);
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: '🧪 Đã chuyển sang chế độ TEST NHƯ KHÁCH THƯỜNG (tính giới hạn 50 Chat / 5 VM & trừ ví bình thường).\nGõ lại /adminmode để bật lại quyền Admin.',
      });
    }
    return;
  }

  if (isRealTgAdmin(cfg, chatId) && /^\/unmatched\b/i.test(text)) {
    let list = [];
    try {
      const dbRaw = JSON.parse(readFileSync('/opt/crai/portal/_state/portal.json', 'utf8'));
      list = Array.isArray(dbRaw.unmatchedTransfers) ? dbRaw.unmatchedTransfers.slice(0, 10) : [];
    } catch {}
    if (!list.length) {
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: '✅ Không có giao dịch chuyển khoản nào bị lệch mã chưa khớp.',
      });
      return;
    }
    const lines = ['⚠️ GIAO DỊCH CHƯA KHỚP MÃ (10 gần nhất)', '━━━━━━━━━━━━━━━━━━━━'];
    for (const u of list) {
      const dt = String(u.createdAt || '').slice(0, 16).replace('T', ' ');
      lines.push(`• +${formatVnd(u.amountVnd)} | Ref: ${u.refId}`);
      lines.push(`  ND: ${String(u.content || '(trống)').slice(0, 90)}`);
      lines.push(`  ${dt} UTC — ${u.reason || ''}`);
    }
    lines.push('', '💡 Cộng tay cho khách Bot: /addbal <chatId> <số_tiền>');
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: lines.join('\n') });
    return;
  }

  if (isTgAdmin(cfg, chatId) && /^\/(addbal|addturns|genkey|setprice|setbank|ban|unban|stats)\b/i.test(text)) {
    const parts = text.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    if (cmd === '/addturns') {
      const targetId = parts[1];
      const dChat = Number(parts[2] || 0);
      const dVm = Number(parts[3] || 0);
      if (!targetId || !Number.isFinite(dChat) || !Number.isFinite(dVm) || (!dChat && !dVm)) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 /addturns <chatId> <lượt_chat> <lượt_vm>\nVD: /addturns 123456 50 10' });
        return;
      }
      const r = addBonusTurns(targetId, dChat, dVm);
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `✅ Đã cộng lượt cho ${targetId}: +${dChat} Chat, +${dVm} VM → Kho thưởng: ${r.bonusChat} Chat · ${r.bonusSandbox} VM`,
      });
      if (String(targetId) !== String(chatId)) {
        tgApi(cfg.botToken, 'sendMessage', {
          chat_id: targetId,
          text: `🎁 Admin đã tặng bạn +${dChat} lượt Chat & +${dVm} lượt Máy ảo VM!\n📦 Kho lượt thưởng hiện có: ${r.bonusChat} Chat · ${r.bonusSandbox} VM`,
        }).catch(() => {});
      }
      return;
    }
    if (cmd === '/addbal') {
      const targetId = parts[1];
      const delta = Number(parts[2]);
      if (!targetId || !Number.isFinite(delta) || delta === 0) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 /addbal <chatId> <số_tiền_VND> (âm để trừ)' });
        return;
      }
      const r = creditWallet(targetId, delta, `Admin adjustment by ${chatId}`);
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `✅ Đã cập nhật ví ${targetId}: ${delta > 0 ? '+' : ''}${formatVnd(delta)} → Số dư mới: ${formatVnd(r.balanceVnd)}`,
      });
      if (delta > 0 && String(targetId) !== String(chatId)) {
        tgApi(cfg.botToken, 'sendMessage', {
          chat_id: targetId,
          text: `✅ Admin đã cộng +${formatVnd(delta)} vào ví của bạn.\n👛 Số dư hiện tại: ${formatVnd(r.balanceVnd)}`,
        }).catch(() => {});
      }
      return;
    }
    if (cmd === '/genkey') {
      const amt = Number(parts[1]);
      const uses = Number(parts[2] || 1);
      if (!Number.isFinite(amt) || Math.round(amt) <= 0 || !Number.isFinite(uses) || uses < 1) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 /genkey <số_tiền_VND> [số_lượt_dùng]' });
        return;
      }
      const k = createRedeemCode(amt, uses);
      if (!k) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '❌ Không thể tạo mã nạp (tham số không hợp lệ).' });
        return;
      }
      await tgSendFormatted(cfg.botToken, chatId, `🎟️ Đã tạo mã nạp:\n\`${k.code}\`\n💰 Mệnh giá: ${formatVnd(k.amountVnd)}\n🔁 Lượt dùng: ${k.maxUses}`);
      return;
    }
    if (cmd === '/setprice') {
      // Chat AI tính theo token trên Web Portal — Bot chỉ đặt giá phiên Máy ảo VM.
      const sbP = Number(parts[1]);
      if (!Number.isFinite(sbP) || sbP < 0) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 /setprice <giá_VM_phiên_VND>\nVD: /setprice 10000\n(Chat AI tính theo token Web Portal — không đặt giá qua Bot.)' });
        return;
      }
      const updated = setWalletConfig({ sandboxPriceVnd: sbP });
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `✅ Đã cập nhật giá Máy ảo VM:\n• ${formatVnd(updated.sandboxPriceVnd)}/phiên (${DAILY_FREE_SANDBOX} phiên free/ngày)\n• Chat AI: tính theo token trên Web Portal (không dùng giá VND trên Bot)`,
      });
      return;
    }
    if (cmd === '/setbank') {
      const bankId = parts[1];
      const bankAccount = parts[2];
      const bankName = parts.slice(3).join(' ');
      if (!bankId || !bankAccount) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 /setbank <BANK_ID> <STK> <TEN_CHU_TK>\nVD: /setbank MB 0123456789 NGUYEN VAN A' });
        return;
      }
      const updated = setWalletConfig({ bankId, bankAccount, bankName });
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: `✅ Đã lưu tài khoản VietQR (dùng chung cho cả Bot & Web Portal):\n🏦 ${updated.bankId} · ${updated.bankAccount}${updated.bankName ? `\n👤 ${updated.bankName}` : ''}`,
      });
      return;
    }
    if (cmd === '/ban' || cmd === '/unban') {
      const targetId = parts[1];
      if (!targetId) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: `💡 ${cmd} <chatId>` });
        return;
      }
      setBanned(targetId, cmd === '/ban');
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: cmd === '/ban' ? `🚫 Đã khóa tài khoản ${targetId}.` : `✅ Đã mở khóa tài khoản ${targetId}.`,
      });
      return;
    }
    if (cmd === '/stats') {
      const st = getWalletStats();
      const activeVms = [...sessions.values()].filter((x) => x && x.activeRunId).length;
      await tgApi(cfg.botToken, 'sendMessage', {
        chat_id: chatId,
        text: [
          '📈 THỐNG KÊ KINH DOANH CRAI BOT',
          '━━━━━━━━━━━━━━━━━━━━',
          `👥 Tổng user: ${st.totalUsers} (Đã nạp: ${st.paidUsers})`,
          `💰 Tổng đã nạp: ${formatVnd(st.totalDepositedVnd)}`,
          `🔥 Tổng đã tiêu: ${formatVnd(st.totalSpentVnd)}`,
          `👛 Tổng số dư tồn: ${formatVnd(st.totalBalanceVnd)}`,
          `💬 Lượt chat: ${st.totalChats} · 🧪 Sandbox: ${st.totalSandboxes}`,
          `⚡ Sandbox đang chạy: ${activeVms}/${MAX_CONCURRENT_VMS}`,
          `🎟️ Mã redeem còn hạn: ${st.activeRedeemCodes}`,
          `🏷️ Giá: VM ${formatVnd(st.config.sandboxPriceVnd)}/phiên (${DAILY_FREE_SANDBOX} free/ngày) · Chat = token Web Portal`,
          `🛠️ Bảo trì Bot: ${cfg.maintenance ? 'ĐANG BẬT (chỉ Admin)' : 'Tắt'}`,
          `🏦 VietQR: ${st.config.bankId ? `${st.config.bankId} ${st.config.bankAccount}` : 'Chưa cấu hình (/setbank)'}`,
        ].join('\n'),
      });
      return;
    }
  }

  // Photo / Screenshot upload -> read from local Bot API & send as multimodal vision chat!
  if (Array.isArray(msg.photo) && msg.photo.length > 0) {
    const best = msg.photo[msg.photo.length - 1];
    const photoPrompt = text || (s.lang === 'en'
      ? 'Analyze this image/screenshot in detail (text, errors, code, or UI shown) and explain concisely.'
      : s.lang === 'zh'
        ? '请详细分析这张图片/截图中的内容（文字、报错、代码或界面）并简洁说明。'
        : s.lang === 'ru'
          ? 'Подробно проанализируй это изображение/скриншот (текст, ошибки, код или интерфейс) и кратко объясни.'
          : 'Hãy đọc và phân tích chi tiết ảnh/chụp màn hình này (nội dung, lỗi, code hoặc giao diện) và giải thích ngắn gọn.');
    try {
      const info = await tgApi(cfg.botToken, 'getFile', { file_id: best.file_id });
      const fp = info?.result?.file_path || '';
      let imgBuf = null;
      if (fp.startsWith(TG_LOCAL_ROOT + '/') && !fp.includes('..')) {
        imgBuf = readFileSync(fp);
      } else if (fp) {
        const fr = await fetch(`${cfg.apiBase}/file/bot${cfg.botToken}/${fp}`, { signal: AbortSignal.timeout(30_000) });
        if (fr.ok) imgBuf = Buffer.from(await fr.arrayBuffer());
      }
      if (imgBuf && imgBuf.length <= 10 * 1024 * 1024) {
        s.lastFile = { fileId: best.file_id, fileName: 'screenshot.jpg', fileSize: imgBuf.length };
        scheduleSaveSessions();
        const dataUrl = `data:image/jpeg;base64,${imgBuf.toString('base64')}`;
        await handleChatStream(cfg, chatId, photoPrompt, dataUrl);
        return;
      }
    } catch (err) {
      console.error('[tg-bot] photo read err:', err?.message || err);
    }
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '⚠️ Không đọc được ảnh này, bạn thử gửi lại hoặc gửi dạng File nhé!' });
    return;
  }

  // Unified attachment normalization: accepts ANY Telegram file format (document, video, audio, voice, animation) up to 2 GB!
  const doc = msg.document
    || (msg.video ? { file_id: msg.video.file_id, file_name: msg.video.file_name || 'video.mp4', file_size: msg.video.file_size || 0 } : null)
    || (msg.audio ? { file_id: msg.audio.file_id, file_name: msg.audio.file_name || 'audio.mp3', file_size: msg.audio.file_size || 0 } : null)
    || (msg.voice ? { file_id: msg.voice.file_id, file_name: 'voice.ogg', file_size: msg.voice.file_size || 0 } : null)
    || (msg.animation ? { file_id: msg.animation.file_id, file_name: msg.animation.file_name || 'animation.mp4', file_size: msg.animation.file_size || 0 } : null);
  const isForwarded = Boolean(msg.forward_origin || msg.forward_date || msg.forward_from || msg.forward_from_chat);
  // Buffer Split-APK / multi-file media_group albums with caption so all files arrive before dispatching
  if (doc && msg.media_group_id) {
    if (doc.file_size > MAX_TG_FILE_BYTES) {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.fileTooBig });
      return;
    }
    const item = { fileId: doc.file_id, fileName: sanitizeFileName(doc.file_name), fileSize: doc.file_size || 0 };
    if (!Array.isArray(s.pendingFiles)) s.pendingFiles = [];
    if (!s.pendingFiles.some((f) => f.fileId === item.fileId)) {
      s.pendingFiles.push(item);
      if (s.pendingFiles.length > 15) s.pendingFiles = s.pendingFiles.slice(-15);
    }
    s.lastFile = item;
    s.lastFiles = [...s.pendingFiles];
    s.lastDeliverables = [];
    if (!text) s.awaitingFileTask = true;
    scheduleSaveSessions();
    const mgKey = `${chatId}:${msg.media_group_id}`;
    const existingMg = mediaGroupTimers.get(mgKey);
    const entry = existingMg || { caption: '', startedAt: Date.now(), timer: null };
    if (text) entry.caption = text;
    if (entry.timer) clearTimeout(entry.timer);
    const remainingCap = Math.max(0, 2500 - (Date.now() - entry.startedAt));
    const delayMs = Math.min(700, remainingCap);
    entry.timer = setTimeout(async () => {
      mediaGroupTimers.delete(mgKey);
      const batch = [...(s.pendingFiles || [])];
      if (!batch.length) return;
      if (entry.caption) {
        s.pendingFiles = [];
        s.awaitingFileTask = false;
        s.lastPrompt = entry.caption;
        scheduleSaveSessions();
        const primaryFile = batch[0];
        const extraFiles = batch.slice(1);
        const displayLabel = batch.length > 1 ? `${batch.length} tệp (${batch.map((f) => f.fileName).join(', ')})` : primaryFile.fileName;
        const totalBytes = batch.reduce((a, f) => a + (f.fileSize || 0), 0);
        const sizeMb = totalBytes ? ` (${(totalBytes / (1024 * 1024)).toFixed(2)} MB)` : '';
        const cancelBtn = { inline_keyboard: [[{ text: s.lang === 'en' ? '🛑 Cancel Task' : s.lang === 'zh' ? '🛑 取消任务' : s.lang === 'ru' ? '🛑 Отменить' : '🛑 Hủy tác vụ', callback_data: 'cancel:active' }]] };
        const st = await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.sandboxRecv(displayLabel, sizeMb), reply_markup: cancelBtn });
        await dispatchCloudSandbox(cfg, {
          chatId,
          statusMsgId: st?.result?.message_id || 0,
          fileId: primaryFile.fileId,
          fileName: primaryFile.fileName,
          extraFiles,
          prompt: enrichSandboxPrompt(entry.caption, batch),
          model: s.model,
          lang: s.lang,
        });
      } else {
        s.awaitingFileTask = true;
        scheduleSaveSessions();
        const listLines = batch.map((f, i) => `${i + 1}. 📄 ${f.fileName}${f.fileSize ? ` (${(f.fileSize / (1024 * 1024)).toFixed(2)} MB)` : ''}`).join('\n');
        await tgApi(cfg.botToken, 'sendMessage', {
          chat_id: chatId,
          text: `📥 ĐÃ NHẬN ${batch.length} TỆP\n━━━━━━━━━━━━━━━━━━━━\n${listLines}\n\nNhắn trực tiếp yêu cầu hoặc chọn nhanh bên dưới:`,
          reply_markup: {
            inline_keyboard: [
              [
                { text: '🔍 Phân tích chi tiết', callback_data: 'fileact:analyze' },
                { text: '📦 Dịch ngược (.zip)', callback_data: 'fileact:decompile' },
              ],
              [
                { text: '🛠️ Soi cơ chế / Auth / Hook', callback_data: 'fileact:audit' },
                { text: '🧹 Xóa hàng đợi', callback_data: 'fileact:clear' },
              ],
            ],
          },
        });
      }
    }, delayMs);
    mediaGroupTimers.set(mgKey, entry);
    return;
  }
  if (doc && (!text || isForwarded)) {
    if (doc.file_size > MAX_TG_FILE_BYTES) {
      await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.fileTooBig });
      return;
    }
    const item = { fileId: doc.file_id, fileName: sanitizeFileName(doc.file_name), fileSize: doc.file_size || 0 };
    if (!Array.isArray(s.pendingFiles)) s.pendingFiles = [];
    if (!s.pendingFiles.some((f) => f.fileId === item.fileId)) {
      s.pendingFiles.push(item);
      if (s.pendingFiles.length > 15) s.pendingFiles = s.pendingFiles.slice(-15);
    }
    s.lastFile = item;
    s.lastFiles = [...s.pendingFiles];
    s.lastDeliverables = [];
    s.awaitingFileTask = true;
    scheduleSaveSessions();
    const listLines = s.pendingFiles.map((f, i) => {
      const mb = f.fileSize ? ` (${(f.fileSize / (1024 * 1024)).toFixed(2)} MB)` : '';
      return s.pendingFiles.length > 1 ? `${i + 1}. 📄 ${f.fileName}${mb}` : `📄 ${f.fileName}${mb}`;
    }).join('\n');
    const multiHint = s.pendingFiles.length < 15
      ? (s.lang === 'en' ? '\n(You can send more files up to 15 before starting)' : s.lang === 'zh' ? '\n（可继续发送最多 15 个文件一起处理）' : s.lang === 'ru' ? '\n(Можно добавить еще до 15 файлов)' : '\n(Có thể gửi thêm tối đa 15 tệp — hỗ trợ full Split APK)')
      : '';
    const askText = s.lang === 'en'
      ? `📥 FILE RECEIVED (${s.pendingFiles.length}/15)\n━━━━━━━━━━━━━━━━━━━━\n${listLines}${multiHint}\n\nReply with your instructions or pick a quick action:`
      : s.lang === 'zh'
        ? `📥 已接收文件 (${s.pendingFiles.length}/15)\n━━━━━━━━━━━━━━━━━━━━\n${listLines}${multiHint}\n\n请直接回复操作要求，或点击下方快捷按钮：`
        : s.lang === 'ru'
          ? `📥 ФАЙЛ ПОЛУЧЕН (${s.pendingFiles.length}/15)\n━━━━━━━━━━━━━━━━━━━━\n${listLines}${multiHint}\n\nНапишите задачу или выберите быстрое действие:`
          : `📥 ĐÃ NHẬN TỆP (${s.pendingFiles.length}/15)\n━━━━━━━━━━━━━━━━━━━━\n${listLines}${multiHint}\n\nNhắn trực tiếp yêu cầu hoặc chọn nhanh bên dưới:`;
    const kbRows = [
      [
        { text: s.lang === 'en' ? '🔍 Analyze' : s.lang === 'zh' ? '🔍 详细分析' : s.lang === 'ru' ? '🔍 Анализ' : '🔍 Phân tích chi tiết', callback_data: 'fileact:analyze' },
        { text: s.lang === 'en' ? '📦 Decompile (.zip)' : s.lang === 'zh' ? '📦 反编译源码 (.zip)' : s.lang === 'ru' ? '📦 Декомпиляция (.zip)' : '📦 Dịch ngược (.zip)', callback_data: 'fileact:decompile' },
      ],
      [
        { text: s.lang === 'en' ? '🛠️ Deep Audit / Auth' : s.lang === 'zh' ? '🛠️ 深度审计/校验' : s.lang === 'ru' ? '🛠️ Аудит / Auth' : '🛠️ Soi cơ chế / Auth / Hook', callback_data: 'fileact:audit' },
      ],
    ];
    if (s.pendingFiles.length > 1) {
      kbRows[1].push({ text: s.lang === 'en' ? '🧹 Clear queue' : s.lang === 'zh' ? '🧹 清空队列' : s.lang === 'ru' ? '🧹 Очистить' : '🧹 Xóa hàng đợi', callback_data: 'fileact:clear' });
    }
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: askText, reply_markup: { inline_keyboard: kbRows } });
    return;
  }

  // Document WITH caption OR /agent command OR direct file URL OR multi-file project/package build OR awaiting/resume/follow-up
  const isAgentCmd = /^\/agent(?:\s+([\s\S]+))?$/i.test(text);
  const hasFreshQueue = Boolean(s.pendingFiles?.length);
  const hasWarmWorkspace = hasLiveWarmVm(s) || Boolean(s.warmVmRunId && s.activeRunId === s.warmVmRunId);
  const hasSessionFiles = Boolean(s.lastFile || s.lastFiles?.length || s.lastDeliverables?.length);
  const hasSandboxContext = hasWarmWorkspace || hasSessionFiles || hasFreshQueue;
  if (isAgentCmd && !text.slice(7).trim() && !hasSandboxContext) {
    await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: '💡 Cách dùng: /agent <yêu cầu> (hoặc gửi kèm tệp trước rồi gõ /agent)' });
    return;
  }
  const isPlainText = !doc && !text.startsWith('/');
  const isFileUrl = isPlainText
    && /https?:\/\/[^\s]+(?:pixeldrain\.com|gofile\.io|catbox\.moe|drive\.google\.com|mediafire\.com|mega\.nz|github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+|gitlab\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+|transfer\.sh|tmpfiles\.org|0x0\.st|\.(?:apk|xapk|zip|7z|rar|exe|dll|so|dex|ipa|tar\.gz|bin)(?:[?#][^\s]*)?(?:\s|$))/i.test(text);
  const isProjectBuildTask = isPlainText && !isFileUrl && text.length >= 12
    && /(tạo bộ|viết bộ|tạo skill|bộ skill|tạo project|dựng project|tạo web|làm web|dựng web|viết web|build web|tạo website|làm website|dựng website|tạo trang web|làm trang web|làm app|tạo app|dựng app|làm game|tạo game|viết game|viết tool|tạo tool|đóng gói exe|build exe|phân tích excel|vẽ biểu đồ|xuất pdf|báo cáo pdf|tự test|tự kiểm tra.*web|chụp ảnh.*web|playwright|đóng gói.*zip|nén.*zip|xuất.*zip|tạo.*zip|build.*apk|tạo.*apk|viết.*script.*test|tạo gói|package.*zip)/i.test(text);
  const isResumeCmd = isPlainText && hasSandboxContext
    && /^(tiếp|làm tiếp|tiếp tục|chạy lại|thử lại|continue|resume|retry)[.!]?$/i.test(text);
  const requestsArtifact = ARTIFACT_REQUEST_RE.test(text);
  const requestsContinuation = ARTIFACT_CONTINUATION_RE.test(text);
  const hasArtifactIntent = ARTIFACT_PATCH_INTENT_RE.test(text) || ARTIFACT_SOURCE_INTENT_RE.test(text);
  const hasArtifactActionIntent = hasArtifactIntent && !EXPLAINER_QUESTION_RE.test(text);
  const hasExplicitActionIntent = hasArtifactActionIntent || requestsArtifact || requestsContinuation;
  const isQuestionOnly = !hasExplicitActionIntent && (/(?:tại sao|vì sao|sao lại|sao không|sao ko|là gì|là sao|nghĩa là|giải thích|cho hỏi|hỏi chút|tóm tắt|kết quả sao|tình hình sao|có khả thi|có cách nào|làm sao để|how (?:do|can|to)|\bwhat is\b|\bwhy\b)/i.test(text)
    || /(?:xong|được|đc|dc)\s*(?:chưa|chuqa|chua)[?!.]*$/i.test(text)
    || (!requestsArtifact && !requestsContinuation && /(?:được|đc|dc)\s*(?:ko|không|k\b|nhỉ)|\?$|^(?:có|đã)\s+.+\s+(?:chưa|không)[.!]?$/i.test(text)));
  const isNegatedTask = /^(?:đừng|khỏi|không cần|chưa cần|do not|don't)\s/i.test(text);
  const canFollowUp = isPlainText && !isFileUrl && !isQuestionOnly && !isNegatedTask && hasSandboxContext;
  const isAwaitingReply = canFollowUp && !isProjectBuildTask && Boolean(s.awaitingFileTask) && Boolean(text);
  const isFollowUpFileTask = canFollowUp && (hasExplicitActionIntent
    || /(bung|giải nén|trích xuất|sửa file|sửa tệp|sửa apk|mod lại|mod đi|thành apk|ra apk|repack|build apk|assemble|zipalign|apksigner|sign apk|apktool|jadx|extract|rebuild|unpack|phân tích lại|quét bug|quét lỗi|tìm bug|tìm lỗi|rà soát lỗi|audit|review code)/i.test(text));
  const hasStandaloneArtifactIntent = hasExplicitActionIntent && !isNegatedTask && !EXPLAINER_QUESTION_RE.test(text);

  if (doc || isAgentCmd || isFileUrl || (isProjectBuildTask && !isQuestionOnly && !isNegatedTask) || isAwaitingReply || isResumeCmd || isFollowUpFileTask || hasStandaloneArtifactIntent) {
    let activeFiles = [];
    if (doc) {
      if (doc.file_size > MAX_TG_FILE_BYTES) {
        await tgApi(cfg.botToken, 'sendMessage', { chat_id: chatId, text: t.fileTooBig });
        return;
      }
      const item = { fileId: doc.file_id, fileName: sanitizeFileName(doc.file_name), fileSize: doc.file_size || 0 };
      activeFiles = [...(Array.isArray(s.pendingFiles) ? s.pendingFiles : []), item].slice(-15);
      s.lastFile = item;
      s.lastFiles = [...activeFiles];
      s.lastDeliverables = [];
      s.pendingFiles = [];
    } else if ((isAgentCmd && !isFileUrl) || isAwaitingReply || isResumeCmd || isFollowUpFileTask) {
      const baseFiles = hasFreshQueue
        ? [...s.pendingFiles]
        : (Array.isArray(s.lastFiles) && s.lastFiles.length > 0 ? [...s.lastFiles] : (s.lastFile ? [s.lastFile] : []));
      // Workspace Continuity: ONLY attach previous run's deliverables on follow-ups (never when user just uploaded fresh files!)
      const delivs = (!hasFreshQueue && !isAwaitingReply && Array.isArray(s.lastDeliverables)) ? s.lastDeliverables : [];
      const seen = new Set(baseFiles.map((f) => f.fileId));
      activeFiles = [...baseFiles];
      for (const d of delivs) {
        if (d?.fileId && !seen.has(d.fileId)) {
          seen.add(d.fileId);
          activeFiles.push(d);
        }
      }
      activeFiles = activeFiles.slice(0, 15);
      s.lastFiles = [...baseFiles];
      s.pendingFiles = [];
    }
    s.awaitingFileTask = false;
    scheduleSaveSessions();

    const primaryFile = activeFiles[0] || null;
    const extraFiles = activeFiles.slice(1);
    const followUpRunId = hasWarmWorkspace && !doc && !hasFreshQueue && !isFileUrl ? s.warmVmRunId : '';
    const fileName = primaryFile?.fileName || '';
    const displayLabel = activeFiles.length > 1
      ? `${activeFiles.length} tệp (${activeFiles.map((f) => f.fileName).join(', ')})`
      : fileName;
    const totalBytes = activeFiles.reduce((a, f) => a + (f.fileSize || 0), 0);
    const sizeMb = totalBytes ? ` (${(totalBytes / (1024 * 1024)).toFixed(2)} MB)` : '';
    const prompt = isAgentCmd
      ? text.slice(7).trim()
      : (isResumeCmd
        ? (s.lastPrompt || t.sandboxDefaultPrompt(displayLabel))
        : (text || t.sandboxDefaultPrompt(displayLabel)));
    if (prompt) s.lastPrompt = prompt;
    scheduleSaveSessions();

    const cancelBtn = { inline_keyboard: [[{ text: s.lang === 'en' ? '🛑 Cancel Task' : s.lang === 'zh' ? '🛑 取消任务' : s.lang === 'ru' ? '🛑 Отменить' : '🛑 Hủy tác vụ', callback_data: 'cancel:active' }]] };
    const st = await tgApi(cfg.botToken, 'sendMessage', {
      chat_id: chatId,
      text: primaryFile ? t.sandboxRecv(displayLabel, sizeMb) : t.sandboxStart,
      reply_markup: cancelBtn,
    });
    const statusMsgId = st?.result?.message_id || 0;

    const finalPrompt = enrichSandboxPrompt(prompt, activeFiles);
    await dispatchCloudSandbox(cfg, {
      chatId,
      statusMsgId,
      fileId: primaryFile?.fileId || '',
      fileName,
      extraFiles,
      followUpRunId,
      prompt: finalPrompt,
      model: s.model,
      lang: s.lang,
    });
    return;
  }

  if (!text) return;
  await handleChatStream(cfg, chatId, text);
}

export function handleTelegramWebhook(req, res) {
  const url = req.url || '';
  const cfg = loadEnvFile();
  const isAuthRunner = () => {
    const auth = String(req.headers.authorization || '');
    return Boolean(cfg.botToken) && safeEq(auth, `Bearer ${cfg.botToken}`);
  };

  // 1. Authenticated RPC proxy from Sandbox runner -> Local Telegram Bot API (supports 2 GB)
  if (req.method === 'POST' && url.startsWith('/api/telegram/rpc/')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const method = url.slice('/api/telegram/rpc/'.length).split('?')[0].replace(/[^a-zA-Z0-9_]/g, '');
    if (!ALLOWED_RPC_METHODS.has(method)) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"method_not_allowed"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > 4 * 1024 * 1024) { tooLarge = true; return; }
      chunks.push(c);
    });
    req.on('end', async () => {
      if (tooLarge) {
        res.writeHead(413, { 'content-type': 'application/json' });
        res.end('{"ok":false,"error":"payload_too_large"}');
        return;
      }
      try {
        const bodyBuf = Buffer.concat(chunks);
        const r = await fetch(`${cfg.apiBase}/bot${cfg.botToken}/${method}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: bodyBuf,
          signal: AbortSignal.timeout(60_000),
        });
        const txt = await r.text();
        res.writeHead(r.status, { 'content-type': 'application/json' });
        res.end(txt);
      } catch (err) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, description: 'rpc_error' }));
      }
    });
    return true;
  }

  // 2. Authenticated 2 GB file stream download from Local Bot API -> Sandbox (auto-deletes from VPS right after!)
  if (req.method === 'GET' && url.startsWith('/api/telegram/file')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    (async () => {
      try {
        const parsed = new URL(url, 'http://localhost');
        const fileId = (parsed.searchParams.get('file_id') || '').trim();
        if (!fileId) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end('{"ok":false,"error":"missing_file_id"}');
          return;
        }
        const infoRes = await fetch(`${cfg.apiBase}/bot${cfg.botToken}/getFile`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file_id: fileId }),
          signal: AbortSignal.timeout(180_000),
        });
        const info = await infoRes.json();
        const fp = info?.result?.file_path || '';
        if (!info?.ok || !fp) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, description: info?.description || 'getFile failed' }));
          return;
        }
        // Local mode returns absolute path under /opt/crai/tg-bot-api/
        if (fp.startsWith(TG_LOCAL_ROOT + '/') && !fp.includes('..')) {
          if (tgFileIdToLocalPath.has(fileId)) tgFileIdToLocalPath.delete(fileId);
          while (tgFileIdToLocalPath.size >= 2000) {
            const oldestKey = tgFileIdToLocalPath.keys().next().value;
            if (oldestKey === undefined) break;
            tgFileIdToLocalPath.delete(oldestKey);
          }
          tgFileIdToLocalPath.set(fileId, fp);
          const st = statSync(fp);
          res.writeHead(200, {
            'content-type': 'application/octet-stream',
            'content-length': String(st.size),
            'x-tg-file-name': encodeURIComponent(basename(fp)),
          });
          const rs = createReadStream(fp);
          rs.on('error', () => { try { rs.destroy(); } catch {} try { if (!res.writableEnded) res.end(); } catch {} });
          res.on('close', () => { try { if (!rs.destroyed) rs.destroy(); } catch {} });
          rs.pipe(res);
          return;
        }
        // Fallback: remote HTTP file download
        const dlAc = new AbortController();
        const dlTimer = setTimeout(() => dlAc.abort(), 600_000);
        res.on('close', () => { try { dlAc.abort(); } catch {} });
        try {
          const fr = await fetch(`${cfg.apiBase}/file/bot${cfg.botToken}/${fp}`, { signal: dlAc.signal });
          if (!fr.ok || !fr.body) {
            res.writeHead(fr.status || 502);
            res.end('download_failed');
            return;
          }
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          for await (const chunk of fr.body) {
            if (res.destroyed || res.writableEnded) break;
            if (!res.write(chunk)) {
              await new Promise((resolve) => {
                const onDone = () => {
                  res.off('drain', onDone);
                  res.off('close', onDone);
                  resolve();
                };
                res.once('drain', onDone);
                res.once('close', onDone);
              });
            }
          }
          if (!res.writableEnded) res.end();
        } finally {
          clearTimeout(dlTimer);
        }
      } catch (err) {
        if (!res.headersSent) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, description: 'file_stream_error' }));
        } else {
          try { res.end(); } catch {}
        }
      }
    })();
    return true;
  }

  // 3. Authenticated chunked upload (up to 2 GB, bypasses Cloudflare 100 MB single-POST cap)
  if (req.method === 'POST' && url.startsWith('/api/telegram/upload-chunk')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const parsed = new URL(url, 'http://localhost');
    const uid = (parsed.searchParams.get('id') || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (uid.length < 8 || uid.length > 64) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"bad_id"}');
      return true;
    }
    const prev = uploadChunkQueues.get(uid) || Promise.resolve();
    let release;
    const gate = new Promise((r) => { release = r; });
    const next = prev.then(() => gate, () => gate);
    uploadChunkQueues.set(uid, next);
    const runChunk = async () => {
      try {
        if (req.destroyed || req.aborted) {
          if (uploadChunkQueues.get(uid) === next) uploadChunkQueues.delete(uid);
          release();
          return;
        }
        mkdirSync(TG_LOCAL_TMP, { recursive: true });
        const tmpPath = join(TG_LOCAL_TMP, `up_${uid}.bin`);
        let existingSize = 0;
        try { existingSize = statSync(tmpPath).size; } catch {}
        const MAX_CHUNK_BYTES = 100 * 1024 * 1024;
        let tmpUnlinked = false;
        const cleanupTmp = () => {
          if (tmpUnlinked) return;
          tmpUnlinked = true;
          try { unlinkSync(tmpPath); } catch {}
        };
        const ws = createWriteStream(tmpPath, { flags: 'a' });
        let bytes = 0;
        let aborted = false;
        let settled = false;
        const done = () => {
          if (settled) return;
          settled = true;
          if (uploadChunkQueues.get(uid) === next) uploadChunkQueues.delete(uid);
          release();
        };
        const abortChunk = () => {
          if (aborted) return;
          aborted = true;
          try { req.unpipe(ws); } catch {}
          const finishAbort = () => { cleanupTmp(); done(); };
          if (ws.closed) finishAbort();
          else {
            ws.once('close', finishAbort);
            try { ws.destroy(); } catch { finishAbort(); }
          }
        };
        req.on('aborted', abortChunk);
        req.on('error', abortChunk);
        req.on('data', (c) => {
          if (aborted) return;
          bytes += c.length;
          if (bytes > MAX_CHUNK_BYTES || existingSize + bytes > MAX_TG_FILE_BYTES) {
            aborted = true;
            try { req.unpipe(ws); } catch {}
            const finishTooLarge = () => { cleanupTmp(); done(); };
            if (ws.closed) finishTooLarge();
            else {
              ws.once('close', finishTooLarge);
              try { ws.destroy(); } catch { finishTooLarge(); }
            }
            if (!res.headersSent) {
              res.writeHead(413, { 'content-type': 'application/json' });
              res.end('{"ok":false,"error":"file_too_large"}');
            }
            try { req.destroy(); } catch {}
          }
        });
        req.on('close', () => {
          if (!aborted && !req.complete) abortChunk();
        });
        req.pipe(ws);
        ws.on('finish', () => {
          done();
          if (aborted || res.headersSent) return;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, bytes }));
        });
        ws.on('error', () => {
          done();
          if (aborted || res.headersSent) return;
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'write_err' }));
        });
        ws.on('close', done);
      } catch (err) {
        if (uploadChunkQueues.get(uid) === next) uploadChunkQueues.delete(uid);
        release();
        if (!res.headersSent) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'chunk_err' }));
        }
      }
    };
    prev.then(runChunk, runChunk).catch(() => {});
    return true;
  }

  // 4. Finalize chunked upload -> sendDocument via local file:// (up to 2 GB) -> immediately unlink temp file!
  if (req.method === 'POST' && url.startsWith('/api/telegram/upload-finish')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size <= 256 * 1024) chunks.push(c); });
    req.on('end', async () => {
      let finalPath = '';
      let namedDir = '';
      let tmpPath = '';
      try {
        const j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const uid = String(j?.id || '').replace(/[^a-zA-Z0-9_-]/g, '');
        const chatId = j?.chat_id;
        const safeName = sanitizeFileName(j?.filename || 'output.bin');
        const caption = String(j?.caption || '').slice(0, 1000);
        if (uid.length < 8 || uid.length > 64 || !chatId) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end('{"ok":false,"error":"missing_params"}');
          return;
        }
        tmpPath = join(TG_LOCAL_TMP, `up_${uid}.bin`);
        namedDir = join(TG_LOCAL_TMP, `job_${uid}`);
        let tmpStat = null;
        try { tmpStat = statSync(tmpPath); } catch {}
        if (!tmpStat || !tmpStat.isFile()) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end('{"ok":false,"error":"tmp_missing"}');
          return;
        }
        mkdirSync(namedDir, { recursive: true });
        finalPath = join(namedDir, safeName);
        if (statSync(namedDir).isDirectory() === false) throw new Error('bad_dir');
        renameSync(tmpPath, finalPath);
        tmpPath = '';
        const st = statSync(finalPath);
        const isInlinePhoto = /\.(png|jpe?g|webp)$/i.test(safeName) && st.size > 0 && st.size <= 10 * 1024 * 1024;
        let out = { ok: false };
        if (isInlinePhoto) {
          try {
            const rp = await fetch(`${cfg.apiBase}/bot${cfg.botToken}/sendPhoto`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                chat_id: chatId,
                caption,
                photo: `file://${finalPath}`,
              }),
              signal: AbortSignal.timeout(60_000),
            });
            out = await rp.json().catch(() => ({ ok: false }));
          } catch {}
          if (!out?.ok) {
            try {
              const fdP = new FormData();
              fdP.append('chat_id', String(chatId));
              if (caption) fdP.append('caption', caption);
              fdP.append('photo', await openAsBlob(finalPath), safeName);
              const rp2 = await fetch(`${cfg.apiBase}/bot${cfg.botToken}/sendPhoto`, {
                method: 'POST',
                body: fdP,
                signal: AbortSignal.timeout(60_000),
              });
              out = await rp2.json().catch(() => ({ ok: false }));
            } catch {}
          }
        }
        if (!out?.ok) {
          try {
            const r = await fetch(`${cfg.apiBase}/bot${cfg.botToken}/sendDocument`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                chat_id: chatId,
                caption,
                document: `file://${finalPath}`,
              }),
              signal: AbortSignal.timeout(600_000),
            });
            out = await r.json().catch(() => ({ ok: false }));
          } catch {}
        }
        // Fallback to zero-copy multipart stream (openAsBlob) if file:// fails
        if (!out?.ok) {
          console.error('[tg-bot] upload-finish file:// failed, falling back to multipart:', JSON.stringify(out));
          const fd = new FormData();
          fd.append('chat_id', String(chatId));
          if (caption) fd.append('caption', caption);
          fd.append('document', await openAsBlob(finalPath), safeName);
          const r2 = await fetch(`${cfg.apiBase}/bot${cfg.botToken}/sendDocument`, {
            method: 'POST',
            body: fd,
            signal: AbortSignal.timeout(600_000),
          });
          out = await r2.json().catch(() => ({ ok: false }));
          if (!out?.ok) console.error('[tg-bot] upload-finish multipart failed:', JSON.stringify(out));
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ...out, bytes: st.size }));
      } catch (err) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, description: 'upload_finish_err' }));
      } finally {
        if (tmpPath) { try { unlinkSync(tmpPath); } catch {} }
        if (namedDir) {
          try { rmSync(namedDir, { recursive: true, force: true }); } catch {}
        }
      }
    });
    return true;
  }

  // 5. Server-side private skill search API (7,430 skills stay 100% on VPS; NEVER downloaded to sandbox VM)
  if (req.method === 'GET' && url.startsWith('/api/telegram/skills-tar')) {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end('{"ok":false,"error":"bulk_download_disabled"}');
    return true;
  }

  if (req.method === 'POST' && url.startsWith('/api/telegram/skills-query')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size <= 64 * 1024) chunks.push(c); });
    req.on('end', () => {
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        const result = queryPrivateSkills({
          fileName: String(body.fileName || '').slice(0, 300),
          prompt: String(body.prompt || body.query || '').slice(0, 1200),
          minScore: Math.max(5, Math.min(20, Number(body.minScore || 9))),
          maxChars: Math.max(4000, Math.min(36_000, Number(body.maxChars || 32_000))),
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, count: result.count, text: result.text }));
      } catch {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true,"count":0,"text":""}');
      }
    });
    return true;
  }

  // 6. Authenticated realtime learned-skills recall & distillation store
  if (req.method === 'GET' && url.startsWith('/api/telegram/learned-skills')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const parsed = new URL(url, 'http://localhost');
    const q = parsed.searchParams.get('q') || '';
    const picked = queryLearnedSkills(q, 3);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, total: learnedSkills.length, skills: picked }));
    return true;
  }

  if (req.method === 'POST' && url.startsWith('/api/telegram/learned-skills')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size <= 64 * 1024) chunks.push(c); });
    req.on('end', () => {
      try {
        const j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const id = String(j?.id || '').toLowerCase().replace(/[^a-z0-9_-]/g, '-').replace(/-+/g, '-').slice(0, 60);
        const title = String(j?.title || id).trim().slice(0, 120);
        const content = String(j?.content || '').trim().slice(0, 2500);
        const tags = Array.isArray(j?.tags)
          ? j.tags.map((t) => String(t).toLowerCase().trim()).filter(Boolean).slice(0, 12)
          : [];
        if (id.length >= 3 && content.length >= 80) {
          const now = Date.now();
          const idx = learnedSkills.findIndex((s) => s.id === id);
          if (idx >= 0) {
            learnedSkills[idx] = { ...learnedSkills[idx], title, tags, content, updatedAt: now };
          } else {
            learnedSkills.unshift({ id, title, tags, content, updatedAt: now, hits: 0 });
            if (learnedSkills.length > MAX_LEARNED_SKILLS) {
              learnedSkills.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
              learnedSkills.splice(MAX_LEARNED_SKILLS);
            }
          }
          saveLearnedSkills();
          console.log(`[tg-bot] learned skill saved: ${id} (total=${learnedSkills.length})`);
        }
      } catch {}
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, total: learnedSkills.length }));
    });
    return true;
  }

  // Internal endpoint for Sandbox runner to fetch the linked user's own Portal API key in memory (never exposed in GH inputs)
  if (req.method === 'GET' && url.startsWith('/api/telegram/sandbox-api-key')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const u = new URL(req.url || '/', 'http://localhost');
    const cidRaw = String(u.searchParams.get('chat_id') || '').trim();
    if (!cidRaw) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{"ok":false}');
      return true;
    }
    const portalPort = Number(process.env.PORT || 8080);
    fetch(`http://127.0.0.1:${portalPort}/api/_internal/tg-chat-key?chat_id=${encodeURIComponent(cidRaw)}`, {
      signal: AbortSignal.timeout(4_000),
    })
      .then((r) => r.json().catch(() => null))
      .then((j) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        if (j?.data?.linked && j?.data?.apiKey) {
          res.end(JSON.stringify({ ok: true, linked: true, apiKey: j.data.apiKey }));
        } else {
          res.end('{"ok":true,"linked":false}');
        }
      })
      .catch(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true,"linked":false}');
      });
    return true;
  }

  // Internal/admin status endpoint for Multi-Repo Worker Pool coordinator
  if (req.method === 'GET' && url.startsWith('/api/telegram/pool-status')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const counts = countActiveRunsByRepo();
    const now = Date.now();
    const repos = pickOrderedWorkerRepos(cfg).map((repo) => {
      const st = getRepoStat(repo);
      return {
        repo,
        activeRuns: counts.get(repo) || 0,
        totalDispatched: st.totalDispatched || 0,
        failures: st.failures || 0,
        cooldownRemainingMs: Math.max(0, (st.cooldownUntil || 0) - now),
      };
    });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, repos }));
    return true;
  }

  // Internal callback from Sandbox runner to register active run_id (enables /cancel)
  if (req.method === 'POST' && url.startsWith('/api/telegram/sandbox-register')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size <= 32 * 1024) chunks.push(c); });
    req.on('end', () => {
      let wasCancelled = false;
      try {
        const j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const rid = String(j?.run_id || '').trim();
        const smid = Number(j?.status_msg_id || 0);
        if (j?.chat_id && /^\d{1,20}$/.test(rid)) {
          const s = getSession(Number(j.chat_id) || j.chat_id);
          const reservation = s.sandboxReservations?.[smid];
          if (!smid || smid !== s.activeStatusMsgId ||
              (reservation && (reservation.round !== Number(j.relay_round || 0) ||
                (j.repo && reservation.repo !== j.repo) || (reservation.runId && reservation.runId !== rid)))) {
            wasCancelled = true;
            if (cfg.ghToken) {
              const cancelRepo = (cfg.ghRepos.includes(j.repo) || j.repo === cfg.ghRepo) ? j.repo : (s.activeRepo || cfg.ghRepo);
              fetch(`https://api.github.com/repos/${cancelRepo}/actions/runs/${rid}/cancel`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${cfg.ghToken}`, 'Accept': 'application/vnd.github+json', 'User-Agent': 'crai-tg-bot' },
                signal: AbortSignal.timeout(8_000),
              }).catch(() => {});
            }
          } else {
            s.activeRunId = rid;
            s.warmVmRunId = rid;
            s.warmVmSeenAt = Date.now();
            s.warmVmIsWin = j.is_win ?? reservation?.isWin ?? false;
            s.activeStatusMsgId = smid;
            s.activeRunAt = Date.now();
            if (reservation) reservation.runId = rid;
            saveSessionsNow();
          }
        }
      } catch {}
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: !wasCancelled, cancelled: wasCancelled }));
    });
    return true;
  }

  // Internal callback from Cloud Sandbox runner to read prior chat & analysis memory for seamless multi-turn continuity
  if (req.method === 'GET' && url.startsWith('/api/telegram/sandbox-memory')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    try {
      const u = new URL(req.url || '/', 'http://localhost');
      const cidRaw = u.searchParams.get('chat_id') || '';
      const s = cidRaw ? getSession(Number(cidRaw) || cidRaw) : null;
      const msgs = Array.isArray(s?.messages) ? s.messages.slice(-10) : [];
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, summary: s?.rollingSummary || '', messages: msgs, lastFile: s?.lastFile?.fileName || '' }));
    } catch {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true,"messages":[]}');
    }
    return true;
  }

  // Internal Warm VM poll & heartbeat endpoint (keeps VM alive between tasks until idle/time timeout)
  if (url.startsWith('/api/telegram/sandbox-poll')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    if (req.method === 'GET') {
      const u = new URL(req.url || '/', 'http://localhost');
      const cidRaw = u.searchParams.get('chat_id') || '';
      const rid = String(u.searchParams.get('run_id') || '').trim();
      const isWin = u.searchParams.get('is_win') === '1';
      if (!cidRaw || !rid) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end('{"ok":false}');
        return true;
      }
      const s = getSession(Number(cidRaw) || cidRaw);
      if (String(s.warmVmRunId || s.activeRunId || '') !== rid) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true,"stop":true}');
        return true;
      }
      s.warmVmRunId = rid;
      s.warmVmSeenAt = Date.now();
      s.warmVmIsWin = isWin;
      if (Array.isArray(s.warmTaskQueue) && s.warmTaskQueue.length > 0) {
        let task = null;
        while (s.warmTaskQueue.length > 0) {
          const cand = s.warmTaskQueue.shift();
          const candSm = Number(cand?.statusMsgId || 0);
          if (candSm && !cancelledStatusMsgs.has(candSm)) {
            task = cand;
            break;
          }
        }
        if (task) {
          s.activeRunId = rid;
          s.activeStatusMsgId = Number(task.statusMsgId || 0);
          s.activeRunAt = Date.now();
          scheduleSaveSessions();
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, task }));
          return true;
        }
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true,"idle":true}');
      return true;
    }
    if (req.method === 'POST') {
      const chunks = [];
      let size = 0;
      req.on('data', (c) => { size += c.length; if (size <= 16 * 1024) chunks.push(c); });
      req.on('end', () => {
        try {
          const j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (j?.chat_id) {
            const s = getSession(Number(j.chat_id) || j.chat_id);
            if (!j.run_id || String(s.warmVmRunId) === String(j.run_id)) {
              s.warmVmRunId = '';
              s.warmVmSeenAt = 0;
              s.warmTaskQueue = [];
              if (String(s.activeRunId) === String(j.run_id)) clearActiveSandbox(s);
              scheduleSaveSessions();
            }
          }
        } catch {}
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
      return true;
    }
    return false;
  }

  // Internal callback from Cloud Sandbox runner to persist/restore workspace tarball across auto-relay chunks
  if (url.startsWith('/api/telegram/sandbox-workspace')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const wsDir = '/opt/crai/workspaces';
    try { mkdirSync(wsDir, { recursive: true }); } catch {}
    const u = new URL(req.url || '/', 'http://localhost');
    const safeCid = String(u.searchParams.get('chat_id') || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeCid) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"missing_chat_id"}');
      return true;
    }
    const wsFile = join(wsDir, `${safeCid}.tar.gz`);
    if (req.method === 'GET') {
      try {
        const st = statSync(wsFile);
        if (Date.now() - st.mtimeMs > 24 * 3600_000) {
          try { unlinkSync(wsFile); } catch {}
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end('{"ok":false,"error":"expired"}');
          return true;
        }
        res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': st.size });
        const rs = createReadStream(wsFile);
        rs.on('error', () => {
          if (!res.headersSent) res.writeHead(404, { 'content-type': 'application/json' });
          try { res.end('{"ok":false,"error":"read_failed"}'); } catch {}
        });
        rs.pipe(res);
      } catch {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end('{"ok":false,"error":"not_found"}');
      }
      return true;
    }
    if (req.method === 'DELETE') {
      try { unlinkSync(wsFile); } catch {}
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
      return true;
    }
    if (req.method === 'POST') {
      const MAX_WS = 80 * 1024 * 1024;
      const chunks = [];
      let size = 0;
      let tooBig = false;
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_WS) { tooBig = true; return; }
        chunks.push(c);
      });
      req.on('end', () => {
        if (tooBig) {
          res.writeHead(413, { 'content-type': 'application/json' });
          res.end('{"ok":false,"error":"too_large"}');
          return;
        }
        try {
          // Prune stale workspaces > 24h opportunistically
          const now = Date.now();
          for (const f of readdirSync(wsDir)) {
            try {
              const fp = join(wsDir, f);
              if (now - statSync(fp).mtimeMs > 24 * 3600_000) unlinkSync(fp);
            } catch {}
          }
          const tmp = `${wsFile}.tmp.${Date.now()}`;
          writeFileSync(tmp, Buffer.concat(chunks));
          renameSync(tmp, wsFile);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, size }));
        } catch (e) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: e?.message || 'write_failed' }));
        }
      });
      return true;
    }
    return false;
  }

  // Internal callback from Cloud Sandbox runner to trigger seamless auto-relay continuation
  if (req.method === 'POST' && url.startsWith('/api/telegram/sandbox-relay')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size <= 64 * 1024) chunks.push(c); });
    req.on('end', async () => {
      try {
        const j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const chatId = Number(j?.chat_id) || j?.chat_id;
        const smid = Number(j?.status_msg_id || 0);
        const nextRound = Number(j?.relay_round || 1);
        const MAX_RELAY_ROUNDS = 12;
        const s = chatId ? getSession(chatId) : null;
        if (!s || !smid || nextRound > MAX_RELAY_ROUNDS ||
            s.activeStatusMsgId !== smid || String(s.activeRunId) !== String(j.run_id)) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: false, stopped: true }));
          return;
        }
        s.warmVmRunId = '';
        s.warmVmSeenAt = 0;
        const queuedTasks = s.warmTaskQueue || [];
        s.warmTaskQueue = [];
        s.warmTaskCount = 0;
        clearActiveSandbox(s);
        scheduleSaveSessions();
        for (const { statusMsgId } of queuedTasks) {
          settleSandboxReservation(chatId, s, statusMsgId, true);
          tgApi(cfg.botToken, 'editMessageText', {
            chat_id: chatId,
            message_id: statusMsgId,
            text: '⚠️ Tác vụ đang chờ đã dừng vì máy ảo chuyển chặng. Đã hoàn lượt, vui lòng gửi lại yêu cầu.',
            reply_markup: { inline_keyboard: [] },
          }).catch(() => {});
        }
        lastDispatchByChat.delete(String(chatId));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, relay_round: nextRound }));
        dispatchCloudSandbox(cfg, {
          chatId,
          statusMsgId: smid,
          fileName: String(j.file_name || ''),
          prompt: String(j?.prompt || s.lastPrompt || 'Tiếp tục hoàn thành công việc còn lại trong workspace.'),
          model: String(j?.model || s.model || '1'),
          lang: String(j?.lang || s.lang || 'vi'),
          relayRound: nextRound,
        }).catch(() => {});
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end('{"ok":false}');
      }
    });
    return true;
  }

  // Internal callback from Cloud Sandbox runner to save analysis report into chat memory (or clear activeRunId on error)
  if (req.method === 'POST' && url.startsWith('/api/telegram/sandbox-memory')) {
    if (!isAuthRunner()) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{"ok":false,"error":"forbidden"}');
      return true;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size <= 512 * 1024) chunks.push(c); });
    req.on('end', () => {
      try {
        const j = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (j?.chat_id) {
          const chatId = Number(j.chat_id) || j.chat_id;
          const s = getSession(chatId);
          const smid = Number(j.status_msg_id || 0);
          const rid = String(j.run_id || '');
          const reservation = s.sandboxReservations?.[smid];
          const matchesReservation = reservation && reservation.round === Number(j.relay_round || 0) &&
            (!j.repo || reservation.repo === j.repo) && (!reservation.runId || reservation.runId === rid);
          if (j.worker_failed === true) {
            const failedActive = Boolean(rid && s.activeRunId === rid) ||
              (matchesReservation && smid === s.activeStatusMsgId && String(s.activeRunId).startsWith('pending:'));
            const failedWarm = Boolean(rid && s.warmVmRunId === rid);
            const failedStatus = failedActive ? s.activeStatusMsgId : 0;
            const queuedStatuses = failedActive || failedWarm ? (s.warmTaskQueue || []).map((task) => task.statusMsgId) : [];
            if (failedActive || failedWarm) {
              s.warmVmRunId = '';
              s.warmVmSeenAt = 0;
              s.warmTaskQueue = [];
              if (failedActive) clearActiveSandbox(s);
              else if (!s.activeRunId) s.activeRepo = '';
              for (const qStatus of queuedStatuses) settleSandboxReservation(chatId, s, qStatus, true);
            }
            const refund = matchesReservation ? settleSandboxReservation(chatId, s, smid, true) : null;
            scheduleSaveSessions();
            for (const status of new Set([refund ? smid : 0, failedStatus, ...queuedStatuses])) {
              notifySandboxFailure(cfg, chatId, status, status === smid ? refund : null);
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end('{"ok":true}');
            return;
          }
          if (!j.relaying && !String(j.report || '').startsWith('[AUTO-RELAY ')) {
            if (String(s.activeRunId) === rid && rid && (!smid || s.activeStatusMsgId === smid)) {
              s.warmVmSeenAt = Date.now();
              clearActiveSandbox(s);
            }
            if (matchesReservation && j.report) settleSandboxReservation(chatId, s, smid, false);
          }
          if (Array.isArray(j?.deliverables) && j.deliverables.length > 0) {
            s.lastDeliverables = j.deliverables
              .filter((d) => d?.fileId && d?.fileName)
              .slice(-3)
              .map((d) => ({ fileId: String(d.fileId), fileName: String(d.fileName), fileSize: Number(d.fileSize || 0) }));
          }
          if (j?.report) {
            s.messages.push({ role: 'user', content: `[File đã gửi lên Sandbox: ${j.file_name || 'file'}] ${j.prompt || ''}` });
            s.messages.push({ role: 'assistant', content: String(j.report).slice(0, 6000) });
            if (typeof MAX_HISTORY_TURNS === 'number' && s.messages.length > MAX_HISTORY_TURNS) {
              s.messages.splice(0, s.messages.length - MAX_HISTORY_TURNS);
            }
            compactSessionHistory(s).catch(() => {});
          }
          scheduleSaveSessions();
        }
      } catch {}
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    return true;
  }

  if (req.method !== 'POST' || !url.startsWith('/api/telegram/webhook')) return false;

  if (!cfg.botToken) {
    res.writeHead(503, { 'content-type': 'application/json' });
    res.end('{"ok":false,"error":"bot_not_configured"}');
    return true;
  }
  if (!cfg.webhookSecret) {
    res.writeHead(503, { 'content-type': 'application/json' });
    res.end('{"ok":false,"error":"webhook_secret_not_configured"}');
    return true;
  }
  const hdr = String(req.headers['x-telegram-bot-api-secret-token'] || '');
  if (!safeEq(hdr, cfg.webhookSecret)) {
    res.writeHead(403, { 'content-type': 'application/json' });
    res.end('{"ok":false,"error":"forbidden"}');
    return true;
  }

  const chunks = [];
  let size = 0;
  req.on('data', (c) => {
    size += c.length;
    if (size <= 2 * 1024 * 1024) chunks.push(c);
  });
  req.on('end', () => {
    // Always ACK Telegram immediately so webhook never times out or retries
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
    try {
      const update = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      processUpdate(cfg, update).catch((err) => console.error('[tg-bot] error:', err?.message || err));
    } catch {}
  });
  return true;
}
