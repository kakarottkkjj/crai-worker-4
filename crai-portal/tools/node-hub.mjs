import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import zlib from 'node:zlib';

const BASE_PORT = 40501;
const MAX_NODES = 5000;
const MAX_SLOTS = 33;
const MAX_PER_IP = 8;
const BAN_MS = 5 * 60_000;
const BAN_FILE = '/tmp/crai-node-bans.json';
const NODE_TOKEN = process.env.CRAI_NODE_TOKEN || 'crai-node-v1-public';
const NODE_SECRET = process.env.CRAI_NODE_SECRET || crypto.createHash('sha256').update(NODE_TOKEN + ':hmac-v1').digest('hex');
const TOKEN_TTL_SEC = 7 * 86400;
const ALLOWED_TARGET_HASH = crypto.createHash('sha256').update('opencode.ai:443').digest('hex');
const MIRROR_DIR = new URL('../assets/u/', import.meta.url);

function makeNodeToken() {
  const ts = Math.floor(Date.now() / 1000).toString(36);
  const sig = crypto.createHmac('sha256', NODE_SECRET).update(ts).digest('hex').slice(0, 24);
  return `${ts}.${sig}`;
}

function verifyNodeToken(tok) {
  if (!tok) return false;
  if (tok === NODE_TOKEN) return true;
  const parts = String(tok).split('.');
  if (parts.length !== 2) return false;
  const [ts, sig] = parts;
  const issued = parseInt(ts, 36);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(issued) || nowSec - issued < -300 || nowSec - issued > TOKEN_TTL_SEC) return false;
  const expected = crypto.createHmac('sha256', NODE_SECRET).update(ts).digest('hex').slice(0, 24);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Map<port, { port, slotIdx, ip, socket, streams:Map<id,net.Socket>, connectedAt:number, meta:{ okCount:number, failStreak:number, lastRotateAt:number } }>
const activeNodes = new Map();
// Map<ip, bannedUntilMs>
const bannedIps = new Map();

function probeSlot(port, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let settled = false;
    let rawSock = null;
    let tlsSock = null;
    const done = (ok) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { tlsSock?.destroy(); } catch {}
      try { rawSock?.destroy(); } catch {}
      resolve(ok);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    rawSock = net.connect(port, '127.0.0.1', () => {
      rawSock.write('CONNECT opencode.ai:443 HTTP/1.1\r\nHost: opencode.ai:443\r\n\r\n');
    });
    let hdr = '';
    const onData = (chunk) => {
      if (hdr.length + chunk.length > 4096) return done(false);
      hdr += chunk.toString('latin1');
      if (!hdr.includes('\r\n\r\n')) return;
      rawSock.removeListener('data', onData);
      if (!/^HTTP\/1\.[01]\s+200\b/i.test(hdr)) return done(false);
      tlsSock = tls.connect({ socket: rawSock, servername: 'opencode.ai', rejectUnauthorized: true }, () => done(true));
      tlsSock.on('error', () => done(false));
    };
    rawSock.on('data', onData);
    rawSock.on('error', () => done(false));
    rawSock.on('close', () => done(false));
  });
}
try {
  if (fs.existsSync(BAN_FILE)) {
    const raw = JSON.parse(fs.readFileSync(BAN_FILE, 'utf8'));
    const now = Date.now();
    for (const [ip, until] of Object.entries(raw || {})) {
      if (Number(until) > now) bannedIps.set(ip, Number(until));
    }
  }
} catch {}

function banIp(ip) {
  const now = Date.now();
  bannedIps.set(ip, now + BAN_MS);
  try {
    const obj = {};
    for (const [k, v] of bannedIps.entries()) {
      if (v > now) obj[k] = v;
      else bannedIps.delete(k);
    }
    fs.writeFileSync(BAN_FILE, JSON.stringify(obj));
  } catch {}
}

const closingPorts = new Set();

function allocPorts(count) {
  const ports = [];
  for (let i = 0; i < MAX_NODES && ports.length < count; i++) {
    const p = BASE_PORT + i;
    if (!activeNodes.has(p) && !closingPorts.has(p)) ports.push(p);
  }
  return ports;
}

function countIp(ip) {
  const seen = new Set();
  for (const node of activeNodes.values()) {
    if (node.ip === ip) seen.add(node.socket);
  }
  return seen.size;
}

// Minimal RFC 6455 binary frame codec (server <-> client)
function encodeWsFrame(buf, opcode = 0x02) {
  const len = buf.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.allocUnsafe(2);
    hdr[0] = 0x80 | opcode;
    hdr[1] = len;
  } else if (len < 65536) {
    hdr = Buffer.allocUnsafe(4);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.allocUnsafe(10);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return len ? Buffer.concat([hdr, buf]) : hdr;
}

const MAX_WS_FRAME = 1024 * 1024;
const MAX_WS_BUF = 2 * 1024 * 1024;

function parseWsFrames(state, chunk, onFrame) {
  if (state.buf.length + chunk.length > MAX_WS_BUF) return false;
  state.buf = state.buf.length ? Buffer.concat([state.buf, chunk]) : chunk;
  while (state.buf.length >= 2) {
    const b0 = state.buf[0];
    const b1 = state.buf[1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let off = 2;
    if (len === 126) {
      if (state.buf.length < 4) break;
      len = state.buf.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (state.buf.length < 10) break;
      const bigLen = state.buf.readBigUInt64BE(2);
      if (bigLen > BigInt(MAX_WS_FRAME)) return false;
      len = Number(bigLen);
      off = 10;
    }
    if (!Number.isSafeInteger(len) || len < 0 || len > MAX_WS_FRAME) return false;
    if ((opcode & 0x08) !== 0 && (len > 125 || !fin)) return false;
    const maskLen = masked ? 4 : 0;
    if (state.buf.length < off + maskLen + len) break;
    let payload = state.buf.subarray(off + maskLen, off + maskLen + len);
    if (masked) {
      const mask = state.buf.subarray(off, off + 4);
      const out = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
      payload = out;
    }
    state.buf = state.buf.subarray(off + maskLen + len);
    if ((opcode & 0x08) !== 0) {
      if (onFrame(opcode, payload) === false) return false;
    } else if (opcode !== 0x00) {
      if (state.fragOpcode != null) return false;
      if (fin) {
        if (onFrame(opcode, payload) === false) return false;
      } else {
        state.fragOpcode = opcode;
        state.fragChunks = [payload];
        state.fragLen = payload.length;
      }
    } else {
      if (state.fragOpcode == null) return false;
      if ((state.fragLen || 0) + payload.length > MAX_WS_FRAME) return false;
      state.fragChunks.push(payload);
      state.fragLen += payload.length;
      if (fin) {
        const fullOpcode = state.fragOpcode;
        const fullPayload = Buffer.concat(state.fragChunks, state.fragLen);
        state.fragOpcode = null;
        state.fragChunks = null;
        state.fragLen = 0;
        if (onFrame(fullOpcode, fullPayload) === false) return false;
      }
    }
  }
  return true;
}

// App mux frame inside WS binary payload: [type:1][id:4BE][payload]
// type: 1=OPEN(connect target), 2=DATA, 3=CLOSE, 4=PING
function sendMux(wsSock, type, id, payload = Buffer.alloc(0)) {
  if (wsSock.destroyed || !wsSock.writable) return;
  const msg = Buffer.allocUnsafe(5 + payload.length);
  msg[0] = type;
  msg.writeUInt32BE(id >>> 0, 1);
  if (payload.length) payload.copy(msg, 5);
  try { wsSock.write(encodeWsFrame(msg, 0x02)); } catch {}
}

// Encrypted & obfuscated Termux/Node contributor client (zero plaintext target domain).
function buildEncryptedClientJs(sessionToken) {
  const inner = `
const tls = require('tls');
const net = require('net');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile, spawn } = require('child_process');

const TARGET_HASH = ${JSON.stringify(ALLOWED_TARGET_HASH)};
const WS_HOST = 'crai.dpdns.org';
const CURRENT_VER = ${JSON.stringify(CLIENT_VER)};
const IS_TERMUX = Boolean(process.env.TERMUX_VERSION || fs.existsSync('/data/data/com.termux'));

function scoreDeviceSlots() {
  const totalGb = os.totalmem() / (1024 * 1024 * 1024);
  const freeMb = os.freemem() / (1024 * 1024);
  const cpus = os.cpus() || [];
  const cores = cpus.length || 2;
  const maxMhz = cpus.reduce((m, c) => Math.max(m, c?.speed || 0), 0);

  const t0 = Date.now();
  let iters = 0;
  let acc = Buffer.from('bench');
  while (Date.now() - t0 < 20) {
    acc = crypto.createHash('sha256').update(acc).digest();
    iters++;
  }

  const totalScore = totalGb >= 5.5 ? 45 : totalGb >= 3.4 ? 35 : totalGb >= 2.5 ? 22 : 10;
  const freeScore = freeMb >= 1000 ? 20 : freeMb >= 300 ? 15 : freeMb >= 100 ? 10 : 4;
  const cpuScore = Math.min(12, Math.round(cores * 1.5)) + (maxMhz >= 2000 ? 8 : maxMhz >= 1400 ? 5 : 2);
  const benchScore = iters >= 10000 ? 15 : iters >= 5000 ? 11 : iters >= 2000 ? 7 : 3;
  const score = totalScore + freeScore + cpuScore + benchScore;
  const slots = score >= 75 ? 32 : score >= 50 ? 24 : score >= 32 ? 16 : 8;
  return { score, slots };
}

const BENCH = process.env.CRAI_SLOTS != null
  ? { score: null, slots: Math.min(32, Math.max(0, Number(process.env.CRAI_SLOTS) || 0)) }
  : scoreDeviceSlots();
const TARGET_SLOTS = BENCH.slots;
const BASE_LOCAL_PORT = 41001;
let PROXY_PORTS = String(process.env.CRAI_PROXY_PORTS || '')
  .split(',')
  .map((s) => Number(s.trim()))
  .filter((n) => n > 0 && n < 65536);
function hasGlobalIpv6() {
  try {
    const ifs = os.networkInterfaces();
    for (const list of Object.values(ifs)) {
      for (const a of list || []) {
        if (a.family === 'IPv6' && !a.internal && !/^fe80:/i.test(a.address) && !/^f[cd]/i.test(a.address)) return true;
      }
    }
  } catch {}
  return false;
}
const HAS_V6 = hasGlobalIpv6();
let SOCKS_MODE = process.env.CRAI_WARP === '1' && PROXY_PORTS.length === 0;
let SLOTS = PROXY_PORTS.length > 0 ? Math.min(33, 1 + PROXY_PORTS.length) : (SOCKS_MODE ? 1 : (HAS_V6 ? 2 : 1));
let WS_PATH = '/ws/node?t=' + encodeURIComponent(${JSON.stringify(sessionToken)}) + '&slots=' + SLOTS;
const slotProcs = new Map();
const slotMeta = new Map();
const extRotAt = new Map();
let usqueBinPath = '';
let usqueDirPath = '';
let shuttingDown = false;
let poolNeedsRetry = false;
let poolIniting = false;
let activeWsSock = null;

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

function runUsque(args, timeoutMs = 25000) {
  return new Promise((resolve) => {
    execFile(usqueBinPath, args, { timeout: timeoutMs, windowsHide: true }, (err) => resolve(!err));
  });
}

function waitPort(port, ms = 6000) {
  const deadline = Date.now() + ms;
  return new Promise((resolve) => {
    const check = () => {
      const s = net.connect(port, '127.0.0.1');
      s.once('connect', () => { s.destroy(); resolve(true); });
      s.once('error', () => {
        s.destroy();
        if (Date.now() >= deadline) resolve(false);
        else setTimeout(check, 200);
      });
    };
    check();
  });
}

function spawnSlot(idx, prof, port) {
  if (shuttingDown || !fs.existsSync(prof) || !usqueBinPath) return;
  const prev = slotProcs.get(idx);
  if (prev) { try { prev.kill(); } catch {} }
  const c = spawn(usqueBinPath, ['socks', '-c', prof, '-b', '127.0.0.1', '-p', String(port), '-F', '--http2', '--always-reconnect', '-d', '2606:4700:4700::1111'], {
    stdio: 'ignore',
    windowsHide: true
  });
  slotProcs.set(idx, c);
  slotMeta.set(idx, { prof, port, lastRotateAt: slotMeta.get(idx)?.lastRotateAt || 0, rotating: false });
  c.on('exit', () => {
    if (slotProcs.get(idx) === c) slotProcs.delete(idx);
    const m = slotMeta.get(idx);
    if (!shuttingDown && (!m || !m.rotating)) setTimeout(() => spawnSlot(idx, prof, port), 1500);
  });
}

async function rotateLocalSlot(slotIdx) {
  if (!SOCKS_MODE || slotIdx <= 0 || slotIdx > PROXY_PORTS.length) return;
  const port = PROXY_PORTS[slotIdx - 1];
  const idx = port - BASE_LOCAL_PORT + 1;
  const m = slotMeta.get(idx);
  if (!m) {
    if (process.env.CRAI_ROTATE_URL) {
      const now = Date.now();
      if (now - (extRotAt.get(slotIdx) || 0) < 12000) return;
      extRotAt.set(slotIdx, now);
      try {
        const u = new URL(process.env.CRAI_ROTATE_URL);
        const body = JSON.stringify({ action: 'refresh-slot', slot: slotIdx, port });
        const req = http.request({
          hostname: u.hostname,
          port: u.port || 80,
          path: u.pathname,
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
          timeout: 5000,
        });
        req.on('error', () => {});
        req.end(body);
      } catch {}
    }
    return;
  }
  if (m.rotating || Date.now() - m.lastRotateAt < 8000) return;
  m.rotating = true;
  m.lastRotateAt = Date.now();
  const tmpProf = m.prof + '.new';
  try { fs.unlinkSync(tmpProf); } catch {}
  const regOk = await runUsque(['register', '-a', '-n', 'crai-' + idx, '-c', tmpProf], 15000);
  const prev = slotProcs.get(idx);
  if (prev) { try { prev.kill(); } catch {} slotProcs.delete(idx); }
  await sleep(120);
  if (regOk && fs.existsSync(tmpProf) && fs.statSync(tmpProf).size > 0) {
    try { fs.renameSync(tmpProf, m.prof); } catch {}
  } else {
    try { fs.unlinkSync(tmpProf); } catch {}
    await runUsque(['enroll', '-r', '-c', m.prof], 15000);
  }
  m.rotating = false;
  spawnSlot(idx, m.prof, m.port);
  await waitPort(m.port, 4000);
}

async function initPool() {
  if (!SOCKS_MODE || TARGET_SLOTS === 0 || poolIniting) return;
  const bin = process.env.CRAI_USQUE_BIN || path.join(os.homedir(), '.crai-node', process.platform === 'win32' ? 'usque.exe' : 'usque');
  if (!fs.existsSync(bin)) { SOCKS_MODE = false; return; }
  poolIniting = true;
  try {
    usqueBinPath = bin;
    usqueDirPath = path.dirname(bin);
    if (BENCH.score !== null) {
      console.log('Danh gia thiet bi: ' + BENCH.score + '/100 diem -> ' + TARGET_SLOTS + ' luong.');
    }
    const WAVE = 4;
    const readyPorts = [];
    for (let start = 1; start <= TARGET_SLOTS; start += WAVE) {
      if (start > 1 && os.freemem() < 120 * 1024 * 1024) break;
      const end = Math.min(TARGET_SLOTS, start + WAVE - 1);
      const waveIdxs = [];
      for (let i = start; i <= end; i++) waveIdxs.push(i);
      await Promise.all(waveIdxs.map(async (i) => {
        const prof = path.join(usqueDirPath, 'p' + i + '.json');
        if (!fs.existsSync(prof) || fs.statSync(prof).size === 0) {
          for (let a = 1; a <= 3; a++) {
            if (await runUsque(['register', '-a', '-n', 'crai-' + i, '-c', prof], 25000) && fs.existsSync(prof)) break;
            await sleep(2500 * a);
          }
        }
        if (fs.existsSync(prof) && fs.statSync(prof).size > 0) {
          const port = BASE_LOCAL_PORT + i - 1;
          spawnSlot(i, prof, port);
          if (await waitPort(port, 6000)) readyPorts.push(port);
        }
      }));
      process.stdout.write('\\rDang chuan bi luong mang (' + end + '/' + TARGET_SLOTS + ')...   ');
      if (end < TARGET_SLOTS) await sleep(400);
    }
    process.stdout.write('\\n');
    if (readyPorts.length > 0) {
      readyPorts.sort((a, b) => a - b);
      PROXY_PORTS = readyPorts;
      SLOTS = Math.min(33, Math.max(1, 1 + PROXY_PORTS.length));
      WS_PATH = '/ws/node?t=' + encodeURIComponent(${JSON.stringify(sessionToken)}) + '&slots=' + SLOTS;
      poolNeedsRetry = false;
    } else {
      poolNeedsRetry = true;
    }
  } finally {
    poolIniting = false;
  }
}

setInterval(async () => {
  if (shuttingDown || !SOCKS_MODE) return;
  for (const [idx, m] of slotMeta.entries()) {
    if (m.rotating) continue;
    if (!(await waitPort(m.port, 1500))) {
      spawnSlot(idx, m.prof, m.port);
    }
  }
}, 30000).unref();

function cleanupAll() {
  shuttingDown = true;
  for (const c of slotProcs.values()) { try { c.kill(); } catch {} }
  slotProcs.clear();
}
process.on('SIGINT', () => { cleanupAll(); process.exit(0); });
process.on('SIGTERM', () => { cleanupAll(); process.exit(0); });
process.on('exit', cleanupAll);

function wsMaskFrame(buf, opcode = 0x02) {
  const len = buf.length;
  const mask = crypto.randomBytes(4);
  let hdr;
  if (len < 126) {
    hdr = Buffer.allocUnsafe(6);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 0x80 | len;
    mask.copy(hdr, 2);
  } else if (len < 65536) {
    hdr = Buffer.allocUnsafe(8);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 0x80 | 126;
    hdr.writeUInt16BE(len, 2);
    mask.copy(hdr, 4);
  } else {
    hdr = Buffer.allocUnsafe(14);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 0x80 | 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
    mask.copy(hdr, 10);
  }
  const out = Buffer.allocUnsafe(hdr.length + len);
  hdr.copy(out, 0);
  for (let i = 0; i < len; i++) out[hdr.length + i] = buf[i] ^ mask[i & 3];
  return out;
}

function connectOnce() {
  return new Promise((resolve) => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = tls.connect({ host: WS_HOST, port: 443, servername: WS_HOST });
    activeWsSock = sock;
    const streams = new Map();
    const pausedRemotes = new Set();
    let upgraded = false;
    let rawBuf = Buffer.alloc(0);
    let fragBuf = Buffer.alloc(0);
    let fragOpcode = 0;

    sock.on('drain', () => {
      for (const r of pausedRemotes) {
        if (!r.destroyed) r.resume();
      }
      pausedRemotes.clear();
    });

    const sendMux = (type, id, payload = Buffer.alloc(0)) => {
      if (sock.destroyed || !sock.writable || !upgraded) return;
      if (type === 2 && payload.length > 524288) {
        for (let off = 0; off < payload.length; off += 524288) {
          sendMux(2, id, payload.subarray(off, Math.min(off + 524288, payload.length)));
        }
        return;
      }
      const msg = Buffer.allocUnsafe(5 + payload.length);
      msg[0] = type;
      msg.writeUInt32BE(id >>> 0, 1);
      if (payload.length) payload.copy(msg, 5);
      try { sock.write(wsMaskFrame(msg, 0x02)); } catch {}
    };

    const sendRemoteData = (remote, id, d) => {
      if (sock.writableLength > 4 * 1024 * 1024 && !remote.destroyed) {
        remote.pause();
        pausedRemotes.add(remote);
      }
      sendMux(2, id, d);
    };

    const drop = (id) => {
      const e = streams.get(id);
      if (!e) return;
      streams.delete(id);
      try { e.s?.destroy(); } catch {}
      sendMux(3, id);
    };

    sock.once('secureConnect', () => {
      try { sock.setKeepAlive(true, 15000); } catch {}
      sock.write(
        'GET ' + WS_PATH + ' HTTP/1.1\\r\\n' +
        'Host: ' + WS_HOST + '\\r\\n' +
        'Upgrade: websocket\\r\\n' +
        'Connection: Upgrade\\r\\n' +
        'Sec-WebSocket-Key: ' + key + '\\r\\n' +
        'Sec-WebSocket-Version: 13\\r\\n\\r\\n'
      );
    });

    let lastRxAt = Date.now();
    const hb = setInterval(() => {
      if (sock.destroyed) return;
      if (Date.now() - lastRxAt > 45000) {
        try { sock.destroy(); } catch {}
        return;
      }
      if (upgraded) {
        try { sock.write(wsMaskFrame(Buffer.alloc(0), 0x09)); } catch {}
      }
    }, 15000);

    sock.on('data', (chunk) => {
      lastRxAt = Date.now();
      if (rawBuf.length + chunk.length > 2 * 1024 * 1024) { sock.destroy(); return; }
      rawBuf = rawBuf.length ? Buffer.concat([rawBuf, chunk]) : chunk;
      if (!upgraded) {
        const end = rawBuf.indexOf('\\r\\n\\r\\n');
        if (end === -1) return;
        const hdr = rawBuf.subarray(0, end).toString('latin1');
        if (/^HTTP\\/1\\.[01]\\s+403\\b/i.test(hdr)) { sock.destroy(); cleanupAll(); process.exit(42); }
        if (!/^HTTP\\/1\\.1 101 /i.test(hdr)) { sock.destroy(); return; }
        upgraded = true;
        rawBuf = rawBuf.subarray(end + 4);
        console.log('Da ket noi thanh cong (' + SLOTS + ' luong)! Cam on ban da ho tro server.');
        if (IS_TERMUX) console.log('Meo Android: bam "Acquire wakelock" tren thong bao Termux & tat Tiet kiem pin cho Termux de chay ngam ben bi.');
        console.log('(Giu cua so nay mo; nhan Ctrl+C de dung bat ky luc nao)');
        if (poolNeedsRetry && !poolIniting) {
          initPool().then(() => {
            if (PROXY_PORTS.length > 0 && !sock.destroyed) sock.destroy();
          }).catch(() => {});
        }
      }
      while (rawBuf.length >= 2) {
        const b0 = rawBuf[0], b1 = rawBuf[1];
        const fin = (b0 & 0x80) !== 0;
        let opcode = b0 & 0x0f;
        let len = b1 & 0x7f, off = 2;
        if (len === 126) { if (rawBuf.length < 4) break; len = rawBuf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (rawBuf.length < 10) break; len = Number(rawBuf.readBigUInt64BE(2)); off = 10; }
        if (!Number.isSafeInteger(len) || len < 0 || len > 1024 * 1024) { sock.destroy(); return; }
        if (rawBuf.length < off + len) break;
        let payload = rawBuf.subarray(off, off + len);
        rawBuf = rawBuf.subarray(off + len);
        if (opcode === 0x08) { sock.destroy(); return; }
        if (opcode === 0x09) { try { sock.write(wsMaskFrame(payload, 0x0a)); } catch {} continue; }
        if (opcode === 0x00) {
          if (!fragOpcode) continue;
          if (fragBuf.length + payload.length > 1024 * 1024) { sock.destroy(); return; }
          fragBuf = Buffer.concat([fragBuf, payload]);
          if (!fin) continue;
          payload = fragBuf;
          opcode = fragOpcode;
          fragBuf = Buffer.alloc(0);
          fragOpcode = 0;
        } else if (!fin && (opcode === 0x01 || opcode === 0x02)) {
          fragOpcode = opcode;
          fragBuf = payload;
          continue;
        }
        if (opcode !== 0x02 || payload.length < 5) continue;

        const type = payload[0];
        const id = payload.readUInt32BE(1);
        const body = payload.subarray(5);

        if (type === 1) {
          const slotIdx = body.length ? body[0] : 0;
          streams.set(id, { s: null, buf: Buffer.alloc(0), pending: [], ok: false, connected: false, slotIdx });
        } else if (type === 2) {
          const e = streams.get(id);
          if (!e) continue;
          if (e.ok) {
            if (e.connected) {
              if (e.s && !e.s.destroyed && e.s.writable) { try { e.s.write(body); } catch { drop(id); } }
              else { drop(id); }
            } else if (e.pending.length < 64) {
              e.pending.push(body);
            } else {
              drop(id);
            }
            continue;
          }
          e.buf = e.buf.length ? Buffer.concat([e.buf, body]) : body;
          if (e.buf.length > 4096) { drop(id); continue; }
          const hend = e.buf.indexOf('\\r\\n\\r\\n');
          if (hend === -1) continue;
          const head = e.buf.subarray(0, hend + 4).toString('latin1');
          const m = head.match(/^CONNECT ([^:\\s]+):(\\d+) HTTP\\/1\\.[01]\\r?\\n/i);
          if (!m) { drop(id); continue; }
          const hp = m[1].toLowerCase() + ':' + m[2];
          if (crypto.createHash('sha256').update(hp).digest('hex') !== TARGET_HASH) { drop(id); continue; }
          e.ok = true;
          const pPort = e.slotIdx > 0 ? PROXY_PORTS[e.slotIdx - 1] : 0;
          if (pPort && SOCKS_MODE) {
            const rest = e.buf.subarray(hend + 4);
            e.buf = Buffer.alloc(0);
            const remote = net.connect(pPort, '127.0.0.1');
            e.s = remote;
            let step = 0;
            let sbuf = Buffer.alloc(0);
            const hBuf = Buffer.from(m[1]);
            const tPort = Number(m[2]);
            const close = () => drop(id);
            remote.once('connect', () => {
              remote.write(Buffer.from([0x05, 0x01, 0x00]));
            });
            remote.on('data', (d) => {
              if (step === 2) { sendRemoteData(remote, id, d); return; }
              sbuf = sbuf.length ? Buffer.concat([sbuf, d]) : d;
              if (step === 0) {
                if (sbuf.length < 2) return;
                if (sbuf[0] !== 0x05 || sbuf[1] !== 0x00) { close(); return; }
                sbuf = sbuf.subarray(2);
                step = 1;
                const req = Buffer.allocUnsafe(7 + hBuf.length);
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = hBuf.length;
                hBuf.copy(req, 5);
                req.writeUInt16BE(tPort, 5 + hBuf.length);
                remote.write(req);
              }
              if (step === 1) {
                if (sbuf.length < 5) return;
                const atyp = sbuf[3];
                const need = atyp === 1 ? 10 : atyp === 4 ? 22 : atyp === 3 ? 7 + sbuf[4] : 0;
                if (!need) { close(); return; }
                if (sbuf.length < need) return;
                if (sbuf[0] !== 0x05 || sbuf[1] !== 0x00) { close(); return; }
                const tail = sbuf.subarray(need);
                sbuf = Buffer.alloc(0);
                step = 2;
                e.connected = true;
                sendMux(2, id, Buffer.from('HTTP/1.1 200 Connection Established\\r\\n\\r\\n'));
                if (rest.length && !remote.destroyed) remote.write(rest);
                for (const p of e.pending) { if (!remote.destroyed) remote.write(p); }
                e.pending.length = 0;
                if (tail.length) sendMux(2, id, tail);
              }
            });
            remote.on('end', close);
            remote.on('close', close);
            remote.on('error', close);
          } else if (pPort) {
            const fullReq = e.buf;
            e.buf = Buffer.alloc(0);
            const remote = net.connect(pPort, '127.0.0.1');
            e.s = remote;
            remote.once('connect', () => {
              e.connected = true;
              if (!remote.destroyed) {
                remote.write(fullReq);
                for (const p of e.pending) remote.write(p);
              }
              e.pending.length = 0;
            });
            remote.on('data', (d) => sendRemoteData(remote, id, d));
            const close = () => drop(id);
            remote.on('end', close);
            remote.on('close', close);
            remote.on('error', close);
          } else {
            const rest = e.buf.subarray(hend + 4);
            e.buf = Buffer.alloc(0);
            const fam = (!SOCKS_MODE && PROXY_PORTS.length === 0 && HAS_V6) ? (e.slotIdx === 1 ? 6 : 4) : 0;
            const remote = fam ? net.connect({ port: Number(m[2]), host: m[1], family: fam }) : net.connect(Number(m[2]), m[1]);
            e.s = remote;
            remote.once('connect', () => {
              e.connected = true;
              sendMux(2, id, Buffer.from('HTTP/1.1 200 Connection Established\\r\\n\\r\\n'));
              if (rest.length && !remote.destroyed) remote.write(rest);
              for (const p of e.pending) { if (!remote.destroyed) remote.write(p); }
              e.pending.length = 0;
            });
            remote.on('data', (d) => sendRemoteData(remote, id, d));
            const close = () => drop(id);
            remote.on('end', close);
            remote.on('close', close);
            remote.on('error', close);
          }
        } else if (type === 3) {
          const e = streams.get(id);
          if (e) { streams.delete(id); try { e.s?.destroy(); } catch {} }
        } else if (type === 4) {
          const slotIdx = body.length ? body[0] : 0;
          if (slotIdx > 0) rotateLocalSlot(slotIdx).catch(() => {});
        }
      }
    });

    const cleanup = () => {
      clearInterval(hb);
      for (const e of streams.values()) { try { e.s?.destroy(); } catch {} }
      streams.clear();
      resolve();
    };
    sock.on('error', () => {});
    sock.on('close', cleanup);
  });
}

setInterval(() => {
  if (shuttingDown) return;
  const req = https.get('https://' + WS_HOST + '/n.ver', { timeout: 8000 }, (res) => {
    if (res.statusCode !== 200) { res.resume(); return; }
    let d = '';
    res.on('data', (c) => { if (d.length < 64) d += c; });
    res.on('end', () => {
      const v = d.trim();
      if (/^[a-f0-9]{12}$/.test(v) && v !== CURRENT_VER) {
        console.log('Phat hien ban cap nhat moi, dang tu nang cap...');
        cleanupAll();
        process.exit(42);
      }
    });
  });
  req.on('error', () => {});
  req.on('timeout', () => { try { req.destroy(); } catch {} });
}, 300000).unref();

(async () => {
  await initPool();
  console.log('Dang ket noi toi may chu (' + SLOTS + ' luong)...');
  while (true) {
    await connectOnce();
    await new Promise((r) => setTimeout(r, 3000));
  }
})();
`;
  const wrapLayer = (src) => {
    const key = crypto.randomBytes(32);
    const mask = crypto.randomBytes(32);
    const xkey = Buffer.allocUnsafe(32);
    for (let i = 0; i < 32; i++) xkey[i] = key[i] ^ mask[i];
    const iv = crypto.randomBytes(12);
    const compressed = zlib.deflateRawSync(Buffer.from(src, 'utf8'), { level: 9 });
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const enc = Buffer.concat([cipher.update(compressed), cipher.final()]);
    const tag = cipher.getAuthTag();
    const v = (n) => '_' + n + crypto.randomBytes(2).toString('hex');
    const [vc, vz, vk, vm, vi, vt, vd, vx, vs, vj] = ['a','b','c','d','e','f','g','h','i','j'].map(v);
    return `if((process.execArgv||[]).some(x=>/inspect|debug/i.test(x)))process.exit(0);const ${vc}=require('crypto'),${vz}=require('zlib');const ${vk}=Buffer.from('${xkey.toString('base64')}','base64'),${vm}=Buffer.from('${mask.toString('base64')}','base64'),${vi}=Buffer.from('${iv.toString('base64')}','base64'),${vt}=Buffer.from('${tag.toString('base64')}','base64'),${vd}=Buffer.from('${enc.toString('base64')}','base64');for(let ${vj}=0;${vj}<32;${vj}++)${vk}[${vj}]^=${vm}[${vj}];const ${vx}=${vc}.createDecipheriv('aes-256-gcm',${vk},${vi});${vx}.setAuthTag(${vt});const ${vs}=${vz}.inflateRawSync(Buffer.concat([${vx}.update(${vd}),${vx}.final()])).toString('utf8');new Function('require',${vs})(require);\n`;
  };
  return wrapLayer(wrapLayer(inner));
}

const CLIENT_VER = crypto.createHash('sha256').update(buildEncryptedClientJs.toString()).digest('hex').slice(0, 12);
let cachedClient = { at: 0, js: '' };
function getEncryptedClientJs() {
  const now = Date.now();
  if (!cachedClient.js || now - cachedClient.at > 3600_000) {
    cachedClient = { at: now, js: buildEncryptedClientJs(makeNodeToken()) };
  }
  return cachedClient.js;
}

const NODE_PS1 = `$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dir = Join-Path $env:USERPROFILE '.crai-node'
$startupVbs = Join-Path ([Environment]::GetFolderPath('Startup')) 'crai-node.vbs'
if ($env:CRAI_UNINSTALL -eq '1' -or ($args -contains '-uninstall') -or ($args -contains '--uninstall') -or ($args -contains '-remove') -or ($args -contains '--remove')) {
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*crai-node*' -and $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Get-Process -Name 'usque' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '*crai-node*' } | Stop-Process -Force -ErrorAction SilentlyContinue
  Remove-Item -Path $startupVbs -Force -ErrorAction SilentlyContinue
  Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host 'Da go bo hoan toan va dung dong gop. Cam on ban da ho tro!'
  exit 0
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Host 'Dang cai dat Node.js...'
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements | Out-Null
    $env:Path = [System.Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path','User')
  } else {
    Write-Host 'Vui long cai Node.js LTS truoc: https://nodejs.org'
    exit 1
  }
}
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$uExe = Join-Path $dir 'usque.exe'
if (-not (Test-Path $uExe)) {
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'windows_arm64' } else { 'windows_amd64' }
  $asset = "usque_4.2.1_\${arch}.zip"
  $zip = Join-Path $dir 'u.zip'
  Write-Host 'Dang tai cong cu ho tro mang...'
  try { Invoke-WebRequest -UseBasicParsing -Uri "https://crai.dpdns.org/u/$asset" -OutFile $zip -TimeoutSec 60 } catch {
    try { Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/Diniboy1123/usque/releases/download/v4.2.1/$asset" -OutFile $zip -TimeoutSec 60 } catch {}
  }
  if ((Test-Path $zip) -and ((Get-Item $zip).Length -gt 0)) {
    Expand-Archive -Path $zip -DestinationPath $dir -Force
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
  }
}
$tmp = Join-Path $dir 'crai.js'
$runner = @'
$ErrorActionPreference = 'Continue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dir = Join-Path $env:USERPROFILE '.crai-node'
$pidFile = Join-Path $dir 'run.pid'
if (Test-Path $pidFile) {
  $oldPid = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
  if ($oldPid -and ($oldPid -ne "$PID")) { Stop-Process -Id ([int]$oldPid) -Force -ErrorAction SilentlyContinue }
}
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { ($_.CommandLine -like '*crai-node*crai.js*') -or ($_.Name -eq 'usque.exe' -and $_.ExecutablePath -like '*crai-node*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Set-Content -Path $pidFile -Value $PID -Encoding ASCII
$tmp = Join-Path $dir 'crai.js'
$uExe = Join-Path $dir 'usque.exe'
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'windows_arm64' } else { 'windows_amd64' }
$asset = "usque_4.2.1_\${arch}.zip"
while ($true) {
  if (-not (Test-Path $uExe)) {
    $zip = Join-Path $dir 'u.zip'
    try { Invoke-WebRequest -UseBasicParsing -Uri "https://crai.dpdns.org/u/$asset" -OutFile $zip -TimeoutSec 60 } catch {}
    if ((Test-Path $zip) -and ((Get-Item $zip).Length -gt 0)) {
      Expand-Archive -Path $zip -DestinationPath $dir -Force -ErrorAction SilentlyContinue
      Remove-Item $zip -Force -ErrorAction SilentlyContinue
    }
  }
  try { Invoke-WebRequest -UseBasicParsing -Uri 'https://crai.dpdns.org/n.js' -OutFile "$tmp.new" -TimeoutSec 30; Move-Item -Force "$tmp.new" $tmp } catch {}
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'usque.exe' -and $_.ExecutablePath -like '*crai-node*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  if ((Test-Path $tmp) -and ((Get-Item $tmp).Length -gt 0)) {
    node $tmp
    if ($LASTEXITCODE -eq 42) { Start-Sleep -Seconds 1; continue }
  }
  Start-Sleep -Seconds 5
}
'@
$runPs1 = Join-Path $dir 'run.ps1'
Set-Content -Path $runPs1 -Value $runner -Encoding UTF8
$vbs = 'CreateObject("WScript.Shell").Run "powershell -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File """ & CreateObject("WScript.Shell").ExpandEnvironmentStrings("%USERPROFILE%\\.crai-node\\run.ps1") & """", 0, False'
Set-Content -Path $startupVbs -Value $vbs -Encoding ASCII
if ($env:CRAI_BG -eq '1' -or ($args -contains '-bg') -or ($args -contains '--bg')) {
  Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',$runPs1
  Write-Host "Da bat che do chay ngam! (File: $runPs1)"
  exit 0
}
& $runPs1
`;
const NODE_SH = `#!/usr/bin/env bash
set -e
DIR="$HOME/.crai-node"
UNINSTALL="\${CRAI_UNINSTALL:-0}"
BG="\${CRAI_BG:-0}"
for a in "$@"; do
  case "$a" in
    --uninstall|-uninstall|--remove|-remove) UNINSTALL=1 ;;
    --bg|-bg) BG=1 ;;
  esac
done

if [ "$UNINSTALL" = "1" ]; then
  pkill -f "\\.crai-node/(run\\.sh|crai\\.js|usque)" >/dev/null 2>&1 || true
  rm -f "$HOME/.termux/boot/crai-node.sh" 2>/dev/null || true
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [ -f "$rc" ]; then
      (grep -v '# crai-node$' "$rc" > "$rc.tmp" 2>/dev/null || [ $? -eq 1 ]) && mv -f "$rc.tmp" "$rc" || rm -f "$rc.tmp"
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now crai-node.service >/dev/null 2>&1 || true
    rm -f "$HOME/.config/systemd/user/crai-node.service" 2>/dev/null || true
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  if command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v '\\.crai-node/run\\.sh') | crontab - 2>/dev/null || true
  fi
  if [ -f "$HOME/Library/LaunchAgents/com.crai.node.plist" ]; then
    launchctl unload "$HOME/Library/LaunchAgents/com.crai.node.plist" >/dev/null 2>&1 || true
    rm -f "$HOME/Library/LaunchAgents/com.crai.node.plist" 2>/dev/null || true
  fi
  command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock >/dev/null 2>&1 || true
  rm -rf "$DIR"
  echo "Da go bo hoan toan va dung dong gop. Cam on ban da ho tro!"
  exit 0
fi

if ! node -v >/dev/null 2>&1 || ! curl -V >/dev/null 2>&1 || ! command -v unzip >/dev/null 2>&1; then
  echo "Dang cai dat cong cu can thiet..."
  if [ -n "\${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux ]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get full-upgrade -y -o Dpkg::Options::=--force-confold >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold nodejs-lts curl unzip >/dev/null 2>&1 || true
    if ! node -v >/dev/null 2>&1; then
      yes | pkg install -y nodejs-lts curl unzip >/dev/null 2>&1 || true
    fi
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -y >/dev/null 2>&1 && sudo apt-get install -y nodejs curl unzip >/dev/null 2>&1
  fi
  if ! node -v >/dev/null 2>&1; then
    echo "Loi: Chua cai duoc Node.js! Hay thu: pkg update -y && pkg install -y nodejs-lts"
    exit 1
  fi
fi

mkdir -p "$DIR"

USQUE_VER="4.2.1"
OS=$(uname -s)
ARCH=$(uname -m)
ASSET=""
if [ -n "\${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux ]; then
  [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ] && ASSET="usque_\${USQUE_VER}_android_arm64.zip"
elif [ "$OS" = "Linux" ]; then
  case "$ARCH" in
    x86_64|amd64) ASSET="usque_\${USQUE_VER}_linux_amd64.zip" ;;
    aarch64|arm64) ASSET="usque_\${USQUE_VER}_linux_arm64.zip" ;;
    armv7l) ASSET="usque_\${USQUE_VER}_linux_armv7.zip" ;;
  esac
elif [ "$OS" = "Darwin" ]; then
  case "$ARCH" in
    arm64) ASSET="usque_\${USQUE_VER}_darwin_arm64.zip" ;;
    x86_64) ASSET="usque_\${USQUE_VER}_darwin_amd64.zip" ;;
  esac
fi

if [ -n "$ASSET" ]; then
  printf '%s' "$ASSET" > "$DIR/asset.txt"
fi
if [ -n "$ASSET" ] && command -v unzip >/dev/null 2>&1 && [ ! -x "$DIR/usque" ]; then
  echo "Dang tai cong cu ho tro mang..."
  curl -sSL --connect-timeout 10 --max-time 60 "https://crai.dpdns.org/u/$ASSET" -o "$DIR/u.zip" \
    || curl -sSL --connect-timeout 10 --max-time 60 "https://github.com/Diniboy1123/usque/releases/download/v\${USQUE_VER}/$ASSET" -o "$DIR/u.zip" || true
  if [ -s "$DIR/u.zip" ]; then
    unzip -oq -j "$DIR/u.zip" -d "$DIR" >/dev/null 2>&1 || true
    chmod +x "$DIR/usque" >/dev/null 2>&1 || true
  fi
  rm -f "$DIR/u.zip"
fi

if [ -n "\${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux ]; then
  mkdir -p "$HOME/.termux/boot" 2>/dev/null || true
  cat > "$HOME/.termux/boot/crai-node.sh" << 'EOF'
#!/data/data/com.termux/files/usr/bin/bash
termux-wake-lock >/dev/null 2>&1 || true
([ -s "$HOME/.crai-node/run.pid" ] && kill -0 "$(cat "$HOME/.crai-node/run.pid")" 2>/dev/null) || nohup bash "$HOME/.crai-node/run.sh" >"$HOME/.crai-node/node.log" 2>&1 </dev/null &
EOF
  chmod +x "$HOME/.termux/boot/crai-node.sh" 2>/dev/null || true
  HOOK='([ -s "$HOME/.crai-node/run.pid" ] && kill -0 "$(cat "$HOME/.crai-node/run.pid")" 2>/dev/null) || nohup bash "$HOME/.crai-node/run.sh" >"$HOME/.crai-node/node.log" 2>&1 </dev/null & # crai-node'
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    touch "$rc" 2>/dev/null || true
    grep -q '# crai-node$' "$rc" 2>/dev/null || printf '%s\\n' "$HOOK" >> "$rc"
  done
elif [ "$OS" = "Linux" ]; then
  if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/systemd/user"
    cat > "$HOME/.config/systemd/user/crai-node.service" << EOF
[Unit]
Description=CRAI Node
After=network-online.target

[Service]
ExecStart=/usr/bin/env bash $DIR/run.sh
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user enable crai-node.service >/dev/null 2>&1 || true
  elif command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v '\\.crai-node/run\\.sh'; echo "@reboot nohup bash $DIR/run.sh >$DIR/node.log 2>&1 </dev/null &") | crontab - 2>/dev/null || true
  fi
elif [ "$OS" = "Darwin" ]; then
  mkdir -p "$HOME/Library/LaunchAgents"
  cat > "$HOME/Library/LaunchAgents/com.crai.node.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.crai.node</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>$DIR/run.sh</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF
fi

cat > "$DIR/run.sh" << 'RUNEOF'
#!/usr/bin/env bash
DIR="$HOME/.crai-node"
T="$DIR/crai.js"
PIDFILE="$DIR/run.pid"
if [ -s "$PIDFILE" ]; then
  OLD=$(cat "$PIDFILE" 2>/dev/null || true)
  if [ -n "$OLD" ] && [ "$OLD" != "$$" ] && kill -0 "$OLD" 2>/dev/null; then
    kill "$OLD" >/dev/null 2>&1 || true
    sleep 1
  fi
fi
command -v pkill >/dev/null 2>&1 && pkill -f "\\.crai-node/(crai\\.js|usque)" >/dev/null 2>&1 || true
echo "$$" > "$PIDFILE"

STOP=0
cleanup() {
  rm -f "$PIDFILE"
  command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock >/dev/null 2>&1 || true
}
trap 'STOP=1; cleanup; exit 0' INT TERM EXIT
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock >/dev/null 2>&1 || true
while [ "$STOP" -eq 0 ]; do
  if [ ! -x "$DIR/usque" ] && [ -s "$DIR/asset.txt" ] && command -v unzip >/dev/null 2>&1; then
    ASSET=$(cat "$DIR/asset.txt" 2>/dev/null || true)
    if [ -n "$ASSET" ]; then
      curl -sSL --connect-timeout 10 --max-time 60 "https://crai.dpdns.org/u/$ASSET" -o "$DIR/u.zip" 2>/dev/null || true
      if [ -s "$DIR/u.zip" ]; then
        unzip -oq -j "$DIR/u.zip" -d "$DIR" >/dev/null 2>&1 || true
        chmod +x "$DIR/usque" >/dev/null 2>&1 || true
      fi
      rm -f "$DIR/u.zip"
    fi
  fi
  curl -sSL --connect-timeout 10 --max-time 30 https://crai.dpdns.org/n.js -o "$T.new" 2>/dev/null && mv -f "$T.new" "$T" || true
  command -v pkill >/dev/null 2>&1 && pkill -f "\\.crai-node/usque" >/dev/null 2>&1 || true
  RC=0
  if [ -s "$T" ]; then
    node "$T" || RC=$?
  fi
  [ "$STOP" -eq 1 ] && break
  if [ "$RC" -eq 42 ]; then
    sleep 1
  else
    sleep 5
  fi
done
RUNEOF
chmod +x "$DIR/run.sh"

if [ "$OS" = "Darwin" ]; then
  launchctl unload "$HOME/Library/LaunchAgents/com.crai.node.plist" >/dev/null 2>&1 || true
  launchctl load "$HOME/Library/LaunchAgents/com.crai.node.plist" >/dev/null 2>&1 && LAUNCHD_LOADED=1 || true
fi
if [ "\${LAUNCHD_LOADED:-0}" = "1" ]; then
  echo "Da bat che do chay ngam qua LaunchAgent! (Log: $DIR/node.log)"
  exit 0
fi
if [ "$BG" = "1" ]; then
  nohup bash "$DIR/run.sh" >"$DIR/node.log" 2>&1 </dev/null &
  echo "Da bat che do chay ngam! (Log: $DIR/node.log)"
  exit 0
fi
exec bash "$DIR/run.sh"
`;

export function handleNodeHubHttp(req, res) {
  let u;
  try { u = new URL(req.url || '/', 'http://localhost'); } catch {
    res.writeHead(400, { 'content-type': 'text/plain' });
    res.end('bad request');
    return true;
  }
  const reqPath = u.pathname;
  const isDirectLocal = () => {
    const ra = req.socket?.remoteAddress || '';
    const isLoop = ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1';
    return isLoop && !req.headers['cf-connecting-ip'] && !req.headers['x-forwarded-for'] && !req.headers['forwarded'];
  };
  if (reqPath === '/internal/nodes') {
    if (!isDirectLocal()) {
      res.writeHead(403, { 'content-type': 'text/plain' });
      res.end('forbidden');
      return true;
    }
    const nowMs = Date.now();
    const nodes = [...activeNodes.entries()]
      .filter(([, n]) => n.healthy && !(n.deadUntil && n.deadUntil > nowMs))
      .map(([p]) => `http://127.0.0.1:${p}`);
    const bySock = new Map();
    for (const n of activeNodes.values()) {
      let info = bySock.get(n.socket);
      if (!info) {
        info = { ip: n.ip, slots: 0, healthySlots: 0, okCount: 0, uptimeSec: Math.round((nowMs - n.connectedAt) / 1000) };
        bySock.set(n.socket, info);
      }
      info.slots++;
      if (n.healthy && !(n.deadUntil && n.deadUntil > nowMs)) info.healthySlots++;
      info.okCount += n.meta?.okCount || 0;
    }
    const payload = u.searchParams.get('detail') === '1'
      ? { count: nodes.length, devices: bySock.size, nodes, list: [...bySock.values()] }
      : { count: nodes.length, devices: bySock.size, nodes };
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(payload));
    return true;
  }
  if (reqPath === '/internal/nodes/report') {
    if (!isDirectLocal()) {
      res.writeHead(403, { 'content-type': 'text/plain' });
      res.end('forbidden');
      return true;
    }
    const port = Number(u.searchParams.get('port'));
    const reason = u.searchParams.get('reason') || '';
    const node = activeNodes.get(port);
    if (node && reason === '429' && node.slotIdx > 0) {
      const now = Date.now();
      if (now - node.meta.lastRotateAt > 8000) {
        node.meta.lastRotateAt = now;
        sendMux(node.socket, 4, 0, Buffer.from([node.slotIdx]));
      }
    } else if (node && reason === 'dead') {
      const now = Date.now();
      node.deadUntil = now + 120_000;
      node.meta.failStreak++;
      if (node.slotIdx > 0 && now - node.meta.lastRotateAt > 8000) {
        node.meta.lastRotateAt = now;
        sendMux(node.socket, 4, 0, Buffer.from([node.slotIdx]));
      }
      if (node.meta.failStreak >= 5 && node.meta.okCount === 0) {
        const ipSlots = [...activeNodes.values()].filter((n) => n.ip === node.ip);
        const deviceHasOk = ipSlots.some((n) => n.meta.okCount > 0);
        const allFailing = ipSlots.every((n) => n.meta.failStreak >= 5 || n.deadUntil > now);
        if (!deviceHasOk && allFailing) {
          banIp(node.ip);
          try { node.socket.destroy(); } catch {}
        }
      }
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end('{"ok":true}');
    return true;
  }
  if (reqPath.startsWith('/u/')) {
    const fname = reqPath.slice(3);
    if (!/^usque_4\.2\.1_[a-z0-9_]+\.zip$/.test(fname)) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
      return true;
    }
    const fpath = new URL(fname, MIRROR_DIR);
    let st;
    try {
      st = fs.statSync(fpath);
    } catch {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
      return true;
    }
    res.writeHead(200, { 'content-type': 'application/zip', 'content-length': st.size, 'cache-control': 'public, max-age=86400' });
    const rs = fs.createReadStream(fpath);
    rs.on('error', () => { try { res.destroy(); } catch {} });
    res.on('close', () => { if (!rs.destroyed) rs.destroy(); });
    rs.pipe(res);
    return true;
  }
  if (reqPath === '/node.sh') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(NODE_SH);
    return true;
  }
  if (reqPath === '/remove.sh') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end('#!/usr/bin/env bash\ncurl -sSL https://crai.dpdns.org/node.sh | CRAI_UNINSTALL=1 bash -s -- --uninstall\n');
    return true;
  }
  if (reqPath === '/node.ps1') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(NODE_PS1);
    return true;
  }
  if (reqPath === '/remove.ps1') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end("$env:CRAI_UNINSTALL='1'; irm https://crai.dpdns.org/node.ps1 | iex\n");
    return true;
  }
  if (reqPath === '/n.ver') {
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(CLIENT_VER);
    return true;
  }
  if (reqPath === '/n.js') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' });
    res.end(getEncryptedClientJs());
    return true;
  }
  return false;
}

export function attachNodeHub(server) {
  server.on('upgrade', (req, socket) => {
    socket.on('error', () => { try { socket.destroy(); } catch {} });
    let u;
    try { u = new URL(req.url || '/', 'http://localhost'); } catch {
      socket.destroy();
      return;
    }
    if (u.pathname !== '/ws/node') {
      socket.destroy();
      return;
    }
    if (!verifyNodeToken(u.searchParams.get('t'))) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }
    const ra = String(req.socket?.remoteAddress || '').replace(/^::ffff:/i, '');
    const isLoopPeer = ra === '127.0.0.1' || ra === '::1';
    const clientIp = (isLoopPeer && req.headers['cf-connecting-ip'])
      ? String(req.headers['cf-connecting-ip']).trim()
      : ra;
    const banUntil = bannedIps.get(clientIp) || 0;
    if (banUntil > Date.now()) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }
    if (banUntil) bannedIps.delete(clientIp);
    if (countIp(clientIp) >= MAX_PER_IP) {
      socket.write('HTTP/1.1 429 Too Many Connections\r\n\r\n');
      socket.destroy();
      return;
    }
    const reqSlots = Math.min(MAX_SLOTS, Math.max(1, Number(u.searchParams.get('slots')) || 1));
    const wsKey = req.headers['sec-websocket-key'];
    const ports = allocPorts(reqSlots);
    if (!wsKey || ports.length === 0) {
      socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
      socket.destroy();
      return;
    }

    const accept = crypto.createHash('sha1').update(String(wsKey) + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    const sharedStreams = new Map();
    const pausedClients = new Set();
    const state = { nextId: 1 };
    const servers = [];
    socket.on('drain', () => {
      for (const c of pausedClients) {
        if (!c.destroyed) c.resume();
      }
      pausedClients.clear();
    });

    for (let slotIdx = 0; slotIdx < ports.length; slotIdx++) {
      const port = ports[slotIdx];
      const node = { port, slotIdx, ip: clientIp, socket, streams: sharedStreams, connectedAt: Date.now(), healthy: false, deadUntil: 0, meta: { okCount: 0, failStreak: 0, lastRotateAt: 0 } };
      activeNodes.set(port, node);

      const proxySrv = net.createServer((clientSock) => {
        const id = state.nextId++;
        sharedStreams.set(id, { sock: clientSock, node });
        sendMux(socket, 1, id, Buffer.from([slotIdx]));
        clientSock.on('data', (d) => {
          if (socket.writableLength > 4 * 1024 * 1024 && !clientSock.destroyed) {
            clientSock.pause();
            pausedClients.add(clientSock);
          }
          for (let off = 0; off < d.length; off += 524288) {
            sendMux(socket, 2, id, d.subarray(off, Math.min(off + 524288, d.length)));
          }
        });
        const closeClient = () => {
          if (sharedStreams.delete(id)) sendMux(socket, 3, id);
        };
        clientSock.on('end', closeClient);
        clientSock.on('close', closeClient);
        clientSock.on('error', closeClient);
      });
      proxySrv.on('error', () => { try { socket.destroy(); } catch {} });
      proxySrv.listen(port, '127.0.0.1');
      servers.push(proxySrv);
    }

    const wsState = { buf: Buffer.alloc(0) };
    let lastRxAt = Date.now();
    const wsHb = setInterval(() => {
      if (socket.destroyed) return;
      if (Date.now() - lastRxAt > 50000) { try { socket.destroy(); } catch {} return; }
      try { socket.write(encodeWsFrame(Buffer.alloc(0), 0x09)); } catch {}
    }, 20000);
    socket.on('data', (chunk) => {
      lastRxAt = Date.now();
      const okFrame = parseWsFrames(wsState, chunk, (opcode, payload) => {
        if (opcode === 0x08) { try { socket.destroy(); } catch {} return false; }
        if (opcode === 0x09) {
          if (socket.writableLength > MAX_WS_BUF) { try { socket.destroy(); } catch {} return false; }
          try { socket.write(encodeWsFrame(payload, 0x0a)); } catch {}
          return;
        }
        if (opcode !== 0x02 || payload.length < 5) return;
        const type = payload[0];
        const id = payload.readUInt32BE(1);
        const body = payload.subarray(5);
        const entry = sharedStreams.get(id);
        const s = entry?.sock;
        if (type === 2 && s && !s.destroyed && s.writable) {
          if (s.writableLength > 2 * 1024 * 1024) { sharedStreams.delete(id); try { s.destroy(); } catch {} return; }
          try { s.write(body); } catch { sharedStreams.delete(id); s.destroy(); }
        } else if (type === 3 && entry) {
          sharedStreams.delete(id);
          try { s.destroy(); } catch {}
        }
      });
      if (!okFrame) { try { socket.destroy(); } catch {} }
    });

    const runHealthCheck = async () => {
      if (socket.destroyed) return;
      for (let i = 0; i < ports.length; i += 4) {
        if (socket.destroyed) return;
        const batch = ports.slice(i, i + 4);
        await Promise.all(batch.map(async (p) => {
          const n = activeNodes.get(p);
          if (!n || socket.destroyed) return;
          const ok = await probeSlot(p, 4000);
          if (socket.destroyed) return;
          n.healthy = ok;
          if (ok) {
            n.deadUntil = 0;
            n.meta.okCount++;
            n.meta.failStreak = 0;
          } else if (n.slotIdx > 0 && Date.now() - n.meta.lastRotateAt > 30_000) {
            n.meta.lastRotateAt = Date.now();
            sendMux(socket, 4, 0, Buffer.from([n.slotIdx]));
          }
        }));
      }
    };
    const hcInitTimer = setTimeout(runHealthCheck, 1500);
    const hcTimer = setInterval(runHealthCheck, 60_000);

    const cleanup = () => {
      clearTimeout(hcInitTimer);
      clearInterval(wsHb);
      clearInterval(hcTimer);
      for (const entry of sharedStreams.values()) { try { entry.sock?.destroy(); } catch {} }
      if (socket.writable && !socket.destroyed) {
        for (const id of sharedStreams.keys()) {
          try { sendMux(socket, 3, id); } catch {}
        }
      }
      sharedStreams.clear();
      for (let i = 0; i < ports.length; i++) {
        const port = ports[i];
        const srv = servers[i];
        closingPorts.add(port);
        activeNodes.delete(port);
        if (srv) {
          try { srv.close(() => closingPorts.delete(port)); } catch { closingPorts.delete(port); }
        } else {
          closingPorts.delete(port);
        }
      }
      console.log(`[node-hub] disconnected ports=${ports.join(',')} ip=${clientIp} active=${activeNodes.size}`);
    };
    socket.on('error', () => {});
    socket.on('close', cleanup);
    console.log(`[node-hub] connected ports=${ports.join(',')} slots=${ports.length} ip=${clientIp} active=${activeNodes.size}`);
  });
}
