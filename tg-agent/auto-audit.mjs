// Autonomous background source-code auditor for cracksteam456/crai-stack.
// Runs on push, pull requests, and a schedule via GitHub Actions.
// Only notifies admin on Telegram if a real syntax error or CRITICAL/HIGH bug is found (low-interruption DSH style).

import { readFileSync, existsSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve } from 'node:path';

const execFileAsync = promisify(execFile);
const API_KEY = process.env.CRAI_API_KEY || '';
const API_BASE = (process.env.CRAI_API_BASE || 'https://crai.dpdns.org/v1').replace(/\/+$/, '');
const BOT_TOKEN = process.env.TG_BOT_TOKEN || '';
const ADMIN_CHAT_ID = process.env.TG_ADMIN_CHAT_ID || '6641316653';
const REPO_ROOT = resolve(process.cwd());

function readNumbered(specs) {
  const out = [];
  for (const item of specs) {
    const [rel, start, end] = Array.isArray(item) ? item : [item, 1, 999999];
    const fp = resolve(REPO_ROOT, rel);
    if (!existsSync(fp)) continue;
    const lines = readFileSync(fp, 'utf8').split(/\r?\n/);
    const s = Math.max(1, start);
    const e = Math.min(lines.length, end);
    const blk = [`=== ${rel} (lines ${s}-${e} of ${lines.length}) ===`];
    for (let i = s; i <= e; i++) blk.push(`${i}: ${lines[i - 1]}`);
    out.push(blk.join('\n'));
  }
  return out.join('\n\n');
}

async function runStaticChecks() {
  const failures = [];
  const jsFiles = [
    'crai-portal/tools/serve.mjs',
    'crai-portal/tools/mock-api.mjs',
    'crai-portal/tools/tg-bot.mjs',
    'crai-portal/tools/tg-wallet.mjs',
    'crai-portal/tools/qr.mjs',
    'crai-portal/tools/node-hub.mjs',
    'tg-agent/runner.mjs',
    'tg-agent/shell-isolation.mjs',
    'tg-agent/delivery-status.mjs',
  ];
  for (const f of jsFiles) {
    if (!existsSync(resolve(REPO_ROOT, f))) continue;
    try {
      await execFileAsync('node', ['--check', f], { cwd: REPO_ROOT, timeout: 10_000 });
    } catch (e) {
      failures.push(`Syntax error in ${f}: ${String(e.stderr || e.message).slice(0, 200)}`);
    }
  }
  if (existsSync(resolve(REPO_ROOT, 'crai-portal/tools/mail-pay-watcher.py'))) {
    try {
      await execFileAsync('python3', ['-m', 'py_compile', 'crai-portal/tools/mail-pay-watcher.py'], { cwd: REPO_ROOT, timeout: 10_000 });
    } catch (e) {
      failures.push(`Python syntax error in mail-pay-watcher.py: ${String(e.stderr || e.message).slice(0, 200)}`);
    }
  }
  return failures;
}

async function auditWorker(name, specs) {
  const code = readNumbered(specs);
  if (!code) throw new Error(`${name}: no source files found`);
  const prompt = [
    `You are an automated principal security & full-stack auditor (${name}).`,
    'Trace cross-file interactions and report ONLY concrete, high-confidence CRITICAL or HIGH bugs (runtime crashes, HTTP 500, auth/billing bypass, Warm VM/Relay desync, silent failures).',
    'Keep each summary under 30 words. Report at most 10 bugs.',
    'If clean, return {"bugs":[]}. Output ONLY raw JSON (no markdown, no prose before or after): {"bugs":[{"severity":"CRITICAL|HIGH","file":"...","line":123,"summary":"..."}]}',
    '',
    code,
  ].join('\n');

  try {
    const r = await fetch(`${API_BASE}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${API_KEY}`,
        'User-Agent': 'opencode/latest/2.0.26/cli',
      },
      body: JSON.stringify({
        model: '1',
        stream: false,
        max_tokens: 8192,
        reasoning_effort: 'none',
        messages: [{ role: 'user', content: prompt }],
      }),
      signal: AbortSignal.timeout(180_000),
    });
    if (!r.ok) throw new Error(`audit API returned HTTP ${r.status}`);
    const j = await r.json();
    let txt = String(j?.choices?.[0]?.message?.content || '').trim();
    if (!txt) throw new Error(`audit API returned empty content (finish=${j?.choices?.[0]?.finish_reason || '?'})`);
    txt = txt.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();
    let parsed;
    try {
      parsed = JSON.parse(txt);
    } catch {
      const firstBrace = txt.indexOf('{');
      let end = -1;
      if (firstBrace !== -1) {
        let depth = 0;
        let inStr = false;
        let esc = false;
        for (let i = firstBrace; i < txt.length; i++) {
          const ch = txt[i];
          if (inStr) {
            if (esc) esc = false;
            else if (ch === '\\') esc = true;
            else if (ch === '"') inStr = false;
            continue;
          }
          if (ch === '"') { inStr = true; continue; }
          if (ch === '{') depth++;
          else if (ch === '}') {
            depth--;
            if (depth === 0) { end = i; break; }
          }
        }
      }
      if (end > firstBrace) {
        try { parsed = JSON.parse(txt.slice(firstBrace, end + 1)); } catch {}
      }
      if (!parsed) {
        // Model output was truncated before closing the JSON object; salvage any complete bug objects.
        const salvaged = [];
        const re = /\{\s*"severity"\s*:\s*"(CRITICAL|HIGH)"\s*,\s*"file"\s*:\s*"((?:[^"\\]|\\.)*)"\s*,\s*"line"\s*:\s*(\d+)\s*,\s*"summary"\s*:\s*"((?:[^"\\]|\\.)*)"\s*\}/g;
        for (const m of txt.matchAll(re)) {
          try {
            salvaged.push({ severity: m[1], file: JSON.parse(`"${m[2]}"`), line: Number(m[3]), summary: JSON.parse(`"${m[4]}"`) });
          } catch {}
        }
        if (salvaged.length === 0) throw new Error(`audit response is not valid JSON (len=${txt.length}, head=${JSON.stringify(txt.slice(0, 120))})`);
        parsed = { bugs: salvaged };
      }
    }
    if (!Array.isArray(parsed?.bugs)) throw new Error('audit response must contain a bugs array');
    return parsed.bugs.filter((b) => b && (b.severity === 'CRITICAL' || b.severity === 'HIGH'));
  } catch (err) {
    throw new Error(`${name}: ${err?.message || err}`, { cause: err });
  }
}

async function notifyAdmin(text) {
  if (!BOT_TOKEN || !ADMIN_CHAT_ID) return;
  await fetch('https://crai.dpdns.org/api/telegram/rpc/sendMessage', {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${BOT_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: ADMIN_CHAT_ID, text: text.slice(0, 3900) }),
    signal: AbortSignal.timeout(10_000),
  }).catch(() => {});
}

async function main() {
  const staticErrors = await runStaticChecks();
  for (const error of staticErrors) console.error(error);
  if (!API_KEY) throw new Error('CRAI_API_KEY is required for the API audit');
  const workers = [
    ['W1: Bot <-> Runner Warm VM & Pool', [['crai-portal/tools/tg-bot.mjs', 1180, 1450], ['crai-portal/tools/tg-bot.mjs', 3330, 3850], ['tg-agent/runner.mjs', 1310, 1980]]],
    ['W2: Portal Auth, Billing & TG Link', [['crai-portal/tools/mock-api.mjs', 300, 380], ['crai-portal/tools/mock-api.mjs', 1690, 1880], ['crai-portal/tools/mock-api.mjs', 2435, 2530]]],
    ['W3: Serve, Admin & Wallet', ['crai-portal/tools/serve.mjs', 'crai-portal/tools/tg-wallet.mjs']],
    ['W4: Runner Tools & Workflow', [['tg-agent/runner.mjs', 1, 1310], ['.github/workflows/tg-agent.yml', 1, 130], ['.github/workflows/tg-agent.yml', 900, 1100]]],
  ];
  const results = await Promise.all(workers.map(([n, s]) => auditWorker(n, s)));
  const allBugs = results.flat();
  console.log(`Auto-Audit complete: staticErrors=${staticErrors.length}, aiBugs=${allBugs.length}`);

  if (staticErrors.length > 0 || allBugs.length > 0) {
    const lines = [
      '🚨 AUTO-AUDIT PHÁT HIỆN LỖI (crai-stack)',
      '━━━━━━━━━━━━━━━━━━━━',
      ...staticErrors.map((e) => `• [STATIC] ${e}`),
      ...allBugs.slice(0, 12).map((b) => `• [${b.severity}] ${b.file}:${b.line} — ${b.summary}`),
    ];
    await notifyAdmin(lines.join('\n'));
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('auto-audit error:', err?.message || err);
  process.exit(1);
});
