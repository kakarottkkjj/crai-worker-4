// CRAI Telegram MCP bridge for dsh (DeepSeek Harness) agent runtime.
// Line-delimited JSON-RPC 2.0 over stdin/stdout; logs go to stderr only.
// Exposes send_file / update_status / update_todo to the dsh agent inside the warm VM.

import { open, lstat, stat, appendFile, readFile, mkdir, writeFile } from 'node:fs/promises';
import { existsSync, realpathSync, lstatSync } from 'node:fs';
import { resolve, basename, dirname, sep, relative } from 'node:path';
import { randomBytes } from 'node:crypto';

const IS_WIN = process.platform === 'win32';
const WORK_DIR = resolve(process.env.CRAI_WORK_DIR || (IS_WIN ? 'C:\\crai-work' : '/tmp/crai-sandbox-work'));
const TG_PROXY_BASE = (process.env.TG_PROXY_BASE || 'https://crai.dpdns.org/api/telegram').replace(/\/+$/, '');
const CAP = process.env.CRAI_TG_CAP || '';
const CHAT_ID = process.env.TG_CHAT_ID || '';
const STATUS_MSG_ID = Number(process.env.TG_STATUS_MSG_ID || 0);
const SENT_LOG = (process.env.CRAI_TG_SENT_LOG || '').trim();
const TODO_FILE = (process.env.CRAI_TODO_FILE || '').trim();
const CHUNK_SIZE = 32 * 1024 * 1024;
const MAX_TG_FILE_BYTES = 2000 * 1024 * 1024; // must match bot MAX_TG_FILE_BYTES / Local Bot API 2 GB cap
const UPLOAD_ATTEMPTS = 3;            // per chunk / per finish: total attempts on network error, 429, 5xx
const UPLOAD_SIZE_REPAIRS = 3;        // finish 409 size_mismatch -> resend remaining bytes -> retry finish
const UPLOAD_OFFSET_FIXES = 8;        // 409 offset_mismatch -> reset offset -> reread (loop guard)
const UPLOAD_FINISHING_RETRIES = 6;   // 409 finishing -> backoff retry (per chunk / per finish)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const backoffMs = (attempt) => Math.min(4000, 300 * attempt);
const PROTOCOL_VERSIONS = new Set(['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05', '2024-10-07']);
const DEFAULT_PROTOCOL_VERSION = '2025-06-18';

function safeWorkPath(p) {
  const raw = String(p || '.').trim();
  const canonRoot = existsSync(WORK_DIR) ? realpathSync(WORK_DIR) : resolve(WORK_DIR);
  const normCmp = (s) => (IS_WIN ? s.toLowerCase() : s);
  const rootPrefix = canonRoot.endsWith(sep) ? canonRoot : canonRoot + sep;
  const workPrefix = WORK_DIR.endsWith(sep) ? WORK_DIR : WORK_DIR + sep;
  const rawNorm = IS_WIN ? raw.replace(/\//g, '\\') : raw;
  const rawCmp = normCmp(rawNorm);
  const target = (
    rawCmp === normCmp(WORK_DIR)
    || rawCmp.startsWith(normCmp(workPrefix))
    || rawCmp === normCmp(canonRoot)
    || rawCmp.startsWith(normCmp(rootPrefix))
  )
    ? resolve(rawNorm)
    : resolve(canonRoot, raw.replace(/^[/\\]+/, ''));
  const targetCmp = normCmp(target);
  const canonCmp = normCmp(canonRoot);
  const rootPrefixCmp = normCmp(rootPrefix);
  if (targetCmp !== canonCmp && !targetCmp.startsWith(rootPrefixCmp)) {
    throw new Error('Path must stay inside workspace');
  }
  let cur = target;
  while (true) {
    let lst = null;
    try { lst = lstatSync(cur); } catch {}
    if (lst) {
      if (lst.isSymbolicLink()) throw new Error('Symlinks are not allowed inside workspace tools');
      const realCur = realpathSync(cur);
      const realCmp = normCmp(realCur);
      if (realCmp !== canonCmp && !realCmp.startsWith(rootPrefixCmp)) {
        throw new Error('Resolved path escapes workspace');
      }
      return cur === target ? realCur : target;
    }
    const parent = dirname(cur);
    if (parent === cur || normCmp(parent) === canonCmp) break;
    cur = parent;
  }
  return target;
}

async function appendSent(entry) {
  if (!SENT_LOG) return;
  try { await appendFile(SENT_LOG, JSON.stringify(entry) + '\n', 'utf8'); } catch {}
}

async function tgRpc(method, body) {
  if (!CAP) return { ok: false, error: 'missing run capability' };
  try {
    const r = await fetch(`${TG_PROXY_BASE}/rpc/${method}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${CAP}`,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(30_000),
    });
    return await r.json().catch(() => ({ ok: false }));
  } catch (e) {
    return { ok: false, error: String(e?.message || e) };
  }
}

async function sendFile(args) {
  if (!CAP || !CHAT_ID) return { isError: true, text: 'Telegram delivery is not configured in this environment.' };
  let abs;
  try { abs = safeWorkPath(args?.path); }
  catch (err) { return { isError: true, text: `Tool error: ${err?.message || String(err)}` }; }
  let st;
  try { st = await stat(abs); } catch { return { isError: true, text: `Tool error: file not found: ${args?.path}` }; }
  if (!st.isFile() || st.size === 0) return { isError: true, text: 'No non-empty result file to send.' };
  if (st.size > MAX_TG_FILE_BYTES) {
    return { isError: true, text: `File too large (${st.size} bytes; upload limit is ${MAX_TG_FILE_BYTES} bytes).` };
  }
  const fn = basename(abs);
  const rel = relative(resolve(WORK_DIR), abs);
  const relPath = rel && !rel.startsWith('..') ? rel.replace(/\\/g, '/') : fn;
  const caption = String(args?.caption || '').slice(0, 1000);
  const uid = randomBytes(12).toString('hex');
  const fh = await open(abs, 'r');
  try {
    let offset = 0;
    let sizeRepairs = 0;
    uploadLoop: while (true) {
      let offsetFixes = 0;
      chunkLoop: while (offset < st.size) {
        const len = Math.min(CHUNK_SIZE, st.size - offset);
        const buf = Buffer.alloc(len);
        let filled = 0;
        while (filled < len) {
          const { bytesRead } = await fh.read(buf, filled, len - filled, offset + filled);
          if (!bytesRead) return { isError: true, text: 'Result file changed before upload completed.' };
          filled += bytesRead;
        }
        let attempt = 1;
        let finishingWaits = 0;
        for (;;) {
          let cr;
          try {
            cr = await fetch(`${TG_PROXY_BASE}/upload-chunk?id=${uid}&offset=${offset}`, {
              method: 'POST',
              headers: {
                'Authorization': `Bearer ${CAP}`,
                'Content-Type': 'application/octet-stream',
              },
              body: buf,
              signal: AbortSignal.timeout(180_000),
            });
          } catch (e) {
            if (attempt >= UPLOAD_ATTEMPTS) return { isError: true, text: `Upload failed: ${String(e?.message || e)}` };
            await sleep(backoffMs(attempt++));
            continue;
          }
          if (cr.status === 413) return { isError: true, text: 'File too large (server rejected upload with HTTP 413).' };
          let j = null;
          if (cr.ok || cr.status === 409) { try { j = await cr.json(); } catch {} }
          if (cr.status === 409) {
            if (j?.error === 'offset_mismatch') {
              const expected = Number(j.expected);
              if (Number.isInteger(expected) && expected >= 0 && expected <= st.size && expected !== offset && offsetFixes < UPLOAD_OFFSET_FIXES) {
                offsetFixes++;
                offset = expected;
                continue chunkLoop;
              }
              return { isError: true, text: `Upload offset mismatch (server expected ${String(j.expected)}).` };
            }
            if (j?.error === 'finishing') {
              if (finishingWaits < UPLOAD_FINISHING_RETRIES) {
                finishingWaits++;
                await sleep(500 * finishingWaits);
                continue;
              }
              return { isError: true, text: 'Upload is still finishing on the server. Try again shortly.' };
            }
            return { isError: true, text: `Failed to upload file (HTTP 409${j?.error ? ' ' + j.error : ''}).` };
          }
          if (cr.status === 429 || cr.status >= 500) {
            if (attempt >= UPLOAD_ATTEMPTS) return { isError: true, text: `Failed to upload file (HTTP ${cr.status}).` };
            await sleep(backoffMs(attempt++));
            continue;
          }
          if (!cr.ok) return { isError: true, text: `Failed to upload file (HTTP ${cr.status}).` };
          if (!j || j.ok !== true) return { isError: true, text: 'Upload response was not ok.' };
          if (Number.isFinite(j.size)) {
            if (j.size <= offset || j.size > st.size) return { isError: true, text: 'Upload server reported an unexpected size.' };
            offset = j.size;
          } else {
            // Bot older than upload v2: no size in the reply, keep the append-at-end arithmetic.
            offset += len;
          }
          break;
        }
      }

      let attempt = 1;
      let finishingWaits = 0;
      for (;;) {
        let fr;
        try {
          fr = await fetch(`${TG_PROXY_BASE}/upload-finish`, {
            method: 'POST',
            headers: {
              'Authorization': `Bearer ${CAP}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({
              id: uid,
              chat_id: CHAT_ID,
              filename: fn,
              caption,
              size: st.size,
            }),
            signal: AbortSignal.timeout(600_000),
          });
        } catch (e) {
          if (attempt >= UPLOAD_ATTEMPTS) return { isError: true, text: `Send finish failed: ${String(e?.message || e)}` };
          await sleep(backoffMs(attempt++));
          continue;
        }
        if (fr.status === 409) {
          let j = null;
          try { j = await fr.json(); } catch {}
          if (j?.error === 'size_mismatch') {
            const actual = Number(j.actual);
            if (Number.isInteger(actual) && actual >= 0 && actual < st.size && sizeRepairs < UPLOAD_SIZE_REPAIRS) {
              sizeRepairs++;
              offset = actual;
              continue uploadLoop;
            }
            return { isError: true, text: `Upload size mismatch (server has ${String(j.actual)} of ${st.size} bytes).` };
          }
          if (j?.error === 'finishing') {
            if (finishingWaits < UPLOAD_FINISHING_RETRIES) {
              finishingWaits++;
              await sleep(500 * finishingWaits);
              continue;
            }
            return { isError: true, text: 'Upload is still finishing on the server. Try again shortly.' };
          }
          if (j?.error === 'already_finished') return { isError: true, text: 'Upload was already finished on the server.' };
          return { isError: true, text: `Failed to send file (HTTP 409${j?.error ? ' ' + j.error : ''}).` };
        }
        if (fr.status === 429 || fr.status >= 500) {
          if (attempt >= UPLOAD_ATTEMPTS) return { isError: true, text: `Failed to send file (HTTP ${fr.status}).` };
          await sleep(backoffMs(attempt++));
          continue;
        }
        const j = await fr.json().catch(() => ({ ok: false }));
        const photoArr = Array.isArray(j?.result?.photo) ? j.result.photo : [];
        const docId = j?.result?.document?.file_id || photoArr[photoArr.length - 1]?.file_id;
        if (fr.ok && j?.ok === true && typeof docId === 'string' && docId.trim()) {
          await appendSent({ fileId: docId, fileName: fn, fileSize: st.size, relPath, ts: Date.now() });
          return { text: `Sent ${fn} (${st.size} bytes) to Telegram.` };
        }
        return { isError: true, text: `Failed to send file (HTTP ${fr.status}).` };
      }
    }
  } catch (e) {
    return { isError: true, text: `Upload failed: ${String(e?.message || e)}` };
  } finally {
    await fh.close().catch(() => {});
  }
}

async function updateStatus(args) {
  if (!CAP || !CHAT_ID || !STATUS_MSG_ID) return { isError: true, text: 'Status message not configured.' };
  const text = String(args?.text || '').trim();
  if (!text) return { isError: true, text: 'Empty status text.' };
  const r = await tgRpc('editMessageText', {
    chat_id: CHAT_ID,
    message_id: STATUS_MSG_ID,
    text: text.slice(0, 3900),
    disable_web_page_preview: true,
  });
  if (r?.ok === false) return { isError: true, text: `Status update failed: ${String(r?.description || r?.error || 'unknown')}` };
  return { text: 'Status updated.' };
}

async function updateTodo(args) {
  const items = Array.isArray(args?.todos) ? args.todos : [];
  const normalized = items.slice(0, 100).map((i) => ({
    content: String(i?.content ?? i?.title ?? '').slice(0, 300),
    status: ['pending', 'in_progress', 'completed'].includes(i?.status)
      ? i.status
      : (i?.status === 'done' ? 'completed' : 'pending'),
  })).filter((i) => i.content);
  if (TODO_FILE) {
    try {
      await mkdir(dirname(TODO_FILE), { recursive: true });
      await writeFile(TODO_FILE, JSON.stringify(normalized), 'utf8');
    } catch {}
  }
  const done = normalized.filter((i) => i.status === 'completed').length;
  return { text: `Todos updated (${done}/${normalized.length} completed).` };
}

// ---- Web tools (keyless: DuckDuckGo HTML search + Jina Reader fetch) ----
const WEB_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';
async function webSearch(args) {
  const q = String(args?.query || '').trim().slice(0, 240);
  if (!q) return { text: 'Tool error: empty query', isError: true };
  const out = [];
  try {
    const r = await fetch(`https://html.duckduckgo.com/html/?q=${encodeURIComponent(q)}`, {
      headers: { 'User-Agent': WEB_UA, 'Accept-Language': 'en-US,en;q=0.9' },
      signal: AbortSignal.timeout(15000),
    });
    if (r.ok) {
      const html = await r.text();
      const re = /<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
      let m;
      while ((m = re.exec(html)) && out.length < 8) {
        let href = m[1].replace(/&amp;/g, '&');
        const uddg = href.match(/[?&]uddg=([^&]+)/);
        if (uddg) { try { href = decodeURIComponent(uddg[1]); } catch {} }
        const title = m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
        const tail = html.slice(m.index, m.index + 2500);
        const sm = tail.match(/class="result__snippet"[^>]*>([\s\S]*?)<\/(?:a|div)>/i);
        const snip = sm ? sm[1].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim().slice(0, 300) : '';
        if (title && href) out.push(`${out.length + 1}. ${title}\n${href}${snip ? '\n' + snip : ''}`);
      }
    }
  } catch {}
  if (!out.length) return { text: `No web results for: ${q}` };
  return { text: `Web search results for "${q}":\n\n` + out.join('\n\n') };
}
async function webFetch(args) {
  const url = String(args?.url || '').trim();
  if (!/^https?:\/\//i.test(url)) return { text: 'Tool error: url must start with http:// or https://', isError: true };
  try {
    const r = await fetch(`https://r.jina.ai/${url}`, { headers: { 'User-Agent': WEB_UA }, signal: AbortSignal.timeout(25000) });
    if (r.ok) { const t = await r.text(); if (t && t.trim().length > 30) return { text: t.trim().slice(0, 12000) }; }
  } catch {}
  try {
    const r = await fetch(url, { headers: { 'User-Agent': WEB_UA }, signal: AbortSignal.timeout(20000) });
    const html = await r.text();
    const txt = html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    return { text: txt.slice(0, 12000) || 'Empty page' };
  } catch (e) {
    return { text: `Fetch failed: ${String(e?.message || e).slice(0, 200)}`, isError: true };
  }
}

const TOOLS = [
  {
    name: 'send_file',
    description: 'Upload a file from the workspace to the Telegram chat. Use relative paths inside the workspace (e.g. "out_bundle/result.zip"). Always call this to deliver finished artifacts, patched binaries, source zips, screenshots, and reports to the user.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'File path inside the workspace (relative to workspace root).' },
        caption: { type: 'string', description: 'Optional short caption for Telegram.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'update_status',
    description: 'Update the live Telegram progress status message with a short line.',
    inputSchema: {
      type: 'object',
      properties: { text: { type: 'string', description: 'Short progress status text.' } },
      required: ['text'],
    },
  },
  {
    name: 'update_todo',
    description: 'Publish/replace the visible task todo list shown in Telegram progress.',
    inputSchema: {
      type: 'object',
      properties: {
        todos: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              content: { type: 'string' },
              status: { type: 'string', enum: ['pending', 'in_progress', 'completed'] },
            },
            required: ['content', 'status'],
          },
        },
      },
    required: ['todos'],
  },
},
{
  name: 'web_search',
  description: 'Search the live internet (DuckDuckGo) for up-to-date docs, APIs, error messages, CVEs, packer/library details. Prefer this over guessing.',
  inputSchema: { type: 'object', properties: { query: { type: 'string', description: 'Concise search query' } }, required: ['query'] },
},
{
  name: 'web_fetch',
  description: 'Fetch a public webpage / docs page / GitHub README as clean Markdown text (Jina Reader, fallback plain HTML strip, up to 12KB).',
  inputSchema: { type: 'object', properties: { url: { type: 'string', description: 'Public http:// or https:// URL' } }, required: ['url'] },
},
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function reply(id, result) {
  send({ jsonrpc: '2.0', id, result });
}

function replyError(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

async function handle(msg) {
  if (!msg || typeof msg !== 'object') return;
  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
  const method = String(msg.method || '');
  if (!method) {
    if (hasId) replyError(msg.id, -32600, 'Invalid Request');
    return;
  }
  if (!hasId && method.startsWith('notifications/')) return;
  try {
    if (method === 'initialize') {
      const requested = String(msg.params?.protocolVersion || '');
      const protocolVersion = PROTOCOL_VERSIONS.has(requested) ? requested : DEFAULT_PROTOCOL_VERSION;
      reply(msg.id, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'crai-tg', version: '1.0.0' },
      });
      return;
    }
    if (method === 'ping') {
      reply(msg.id, {});
      return;
    }
    if (method === 'tools/list') {
      reply(msg.id, { tools: TOOLS });
      return;
    }
    if (method === 'tools/call') {
      const name = String(msg.params?.name || '');
      const args = msg.params?.arguments && typeof msg.params.arguments === 'object' ? msg.params.arguments : {};
      let out;
  if (name === 'send_file') out = await sendFile(args);
  else if (name === 'update_status') out = await updateStatus(args);
  else if (name === 'update_todo') out = await updateTodo(args);
  else if (name === 'web_search') out = await webSearch(args);
  else if (name === 'web_fetch') out = await webFetch(args);
  else {
        reply(msg.id, { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true });
        return;
      }
      const res = { content: [{ type: 'text', text: String(out?.text || '') }] };
      if (out?.isError) res.isError = true;
      reply(msg.id, res);
      return;
    }
    if (method === 'resources/list') {
      reply(msg.id, { resources: [] });
      return;
    }
    if (method === 'prompts/list') {
      reply(msg.id, { prompts: [] });
      return;
    }
    if (hasId) replyError(msg.id, -32601, `Method not found: ${method}`);
  } catch (err) {
    if (hasId) replyError(msg.id, -32603, `Internal error: ${String(err?.message || err)}`);
  }
}

let buffer = '';
const MAX_LINE = 16 * 1024 * 1024;
// V-17: track in-flight handlers so stdin 'end' (dsh closing the pipe at turn
// end) does not cut an upload/response short. Exit only once they drain.
const pendingHandlers = new Set();
const END_DRAIN_MS = 25_000;
let discardingOversizedLine = false;
let ending = false;

function trackHandler(promise) {
  const p = Promise.resolve(promise)
    .catch((e) => console.error('[tg-mcp] handler error', e?.message || e))
    .finally(() => pendingHandlers.delete(p));
  pendingHandlers.add(p);
  return p;
}

function handleLine(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line) return;
  if (line.length > MAX_LINE) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Message too large' } });
    return;
  }
  let msg;
  try { msg = JSON.parse(line); } catch {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }
  trackHandler(handle(msg));
}

process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  let data = chunk;
  if (discardingOversizedLine) {
    // Drop the rest of an already-rejected oversized line up to its newline.
    const nl = data.indexOf('\n');
    if (nl < 0) return;
    discardingOversizedLine = false;
    data = data.slice(nl + 1);
    if (!data) return;
  }
  buffer += data;
  let idx;
  while ((idx = buffer.indexOf('\n')) >= 0) {
    handleLine(buffer.slice(0, idx));
    buffer = buffer.slice(idx + 1);
  }
  // V-17: enforce MAX_LINE while accumulating, not only after a newline arrives.
  if (buffer.length > MAX_LINE) {
    buffer = '';
    discardingOversizedLine = true;
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Message too large' } });
  }
});
process.stdin.on('end', async () => {
  if (ending) return;
  ending = true;
  // A final unterminated line (bounded by the accumulation check above).
  if (buffer.trim()) {
    const rest = buffer;
    buffer = '';
    handleLine(rest);
  }
  const deadline = Date.now() + END_DRAIN_MS;
  while (pendingHandlers.size > 0 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
  if (pendingHandlers.size > 0) {
    console.error(`[tg-mcp] stdin ended with ${pendingHandlers.size} handler(s) still pending after ${END_DRAIN_MS}ms`);
  }
  // Make sure queued stdout writes are flushed before exiting.
  await new Promise((resolveFlush) => {
    try { process.stdout.write('', () => resolveFlush()); } catch { resolveFlush(); }
  });
  process.exit(0);
});
process.stdin.on('error', () => process.exit(0));
