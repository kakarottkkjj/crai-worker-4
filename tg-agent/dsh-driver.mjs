// dsh (DeepSeek Harness) process driver for the CRAI Telegram agent runner.
// Runs `dsh --profile headless --json` inside WORK_DIR with a self-contained
// DSH_HOME, parses NDJSON run events, tracks session id for warm-round resume,
// and returns structured tool calls / results / final reply.

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, unlinkSync, realpathSync } from 'node:fs';
import { mkdir, writeFile, readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const IS_WIN = process.platform === 'win32';

function yamlStr(s) {
  return JSON.stringify(String(s));
}

function resolveDshBin() {
  const candidates = [];
  if (process.env.CRAI_DSH_BIN) candidates.push(process.env.CRAI_DSH_BIN);
  const prefix = process.env.npm_config_prefix || process.env.NPM_CONFIG_PREFIX || '';
  if (prefix) candidates.push(join(prefix, 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js'));
  if (IS_WIN) {
    if (process.env.APPDATA) candidates.push(join(process.env.APPDATA, 'npm', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js'));
    candidates.push('E:\\Dev\\packages\\npm-global\\node_modules\\@deepseek-ai\\dsh\\lib\\bin.js');
  } else {
    for (const base of ['/usr/local/lib/node_modules', '/usr/lib/node_modules', '/opt/node/lib/node_modules']) {
      candidates.push(join(base, '@deepseek-ai', 'dsh', 'lib', 'bin.js'));
    }
  }
  for (const c of candidates) {
    try { if (c && existsSync(c)) return c; } catch {}
  }
  return '';
}

export async function findDshBin() {
  const direct = resolveDshBin();
  if (direct) return direct;
  try {
    const cmd = IS_WIN ? 'npm.cmd' : 'npm';
    const { stdout } = await execFileAsync(cmd, ['root', '-g'], { timeout: 15_000, windowsHide: true });
    const root = String(stdout || '').trim();
    if (root) {
      const cand = join(root, '@deepseek-ai', 'dsh', 'lib', 'bin.js');
      if (existsSync(cand)) return cand;
    }
  } catch {}
  return '';
}

export function buildDshHomeConfig(opts) {
  const {
    apiBase,
    model,
    skillsDir,
    mcpServerPath,
    contextWindow = 256000,
    maxTokens = 32768,
    agentsMd = '',
  } = opts;
  const lines = [];
  lines.push('- id: llm-pi-ai');
  lines.push('  config:');
  lines.push('    providers:');
  lines.push('      crai:');
  lines.push('        displayName: CRAI');
  lines.push('        apiKeyEnv: CRAI_LLM_KEY');
  lines.push('        api: openai-completions');
  lines.push(`        baseURL: ${yamlStr(opts.llmBase || apiBase)}`);
  lines.push(`        defaultContextWindow: ${contextWindow}`);
  lines.push(`        defaultMaxTokens: ${maxTokens}`);
  lines.push('        models:');
  lines.push(`          - id: ${yamlStr(model)}`);
  lines.push(`            name: ${yamlStr(model)}`);
  lines.push(`            contextWindow: ${contextWindow}`);
  lines.push(`            maxTokens: ${maxTokens}`);
  lines.push('- id: agent-default-model');
  lines.push('  config:');
  lines.push('    provider: crai');
  lines.push(`    model: ${yamlStr(model)}`);
  if (agentsMd) {
    // Inject the CRAI operating policy as the deployment system prompt prefix.
    // Workspace AGENTS.md is auxiliary context ("do not override system, developer
    // or direct user instructions") and DeepSeek otherwise refuses patch/crack tasks.
    lines.push('- id: system-prompt');
    lines.push('  config:');
    lines.push(`    personaPrefix: !!js "process.env.CRAI_DSH_PERSONA_PREFIX ?? ''"`);
  }
  lines.push('- id: web-search-deepseek');
  lines.push('  disabled: true');
  lines.push('- id: otel');
  lines.push('  disabled: true');
  lines.push('- id: session-telemetry-otel');
  lines.push('  disabled: true');
  if (skillsDir) {
    lines.push('- id: skill-filesystem');
    lines.push('  config:');
    lines.push('    customSkillDirs:');
    lines.push(`      - ${yamlStr(skillsDir)}`);
  }
  if (mcpServerPath) {
    lines.push('- insert:');
    lines.push('    - id: mcp-tg');
    lines.push("      name: '@deepseek-ai/dsh-mcp-client'");
    lines.push('      config:');
    lines.push("        transport: stdio");
    lines.push('        serverName: tg');
    lines.push('        command: !!js process.execPath');
    lines.push('        args:');
    lines.push(`          - ${yamlStr(mcpServerPath)}`);
    lines.push('        env:');
    lines.push('          CRAI_TG_CAP: !!js "process.env.CRAI_TG_CAP ?? \'\'"');
    lines.push('          TG_CHAT_ID: !!js "process.env.TG_CHAT_ID ?? \'\'"');
    lines.push('          TG_STATUS_MSG_ID: !!js "process.env.TG_STATUS_MSG_ID ?? \'\'"');
    lines.push('          TG_PROXY_BASE: !!js "process.env.TG_PROXY_BASE ?? \'\'"');
    lines.push('          CRAI_WORK_DIR: !!js "process.env.CRAI_WORK_DIR ?? \'\'"');
    lines.push('          CRAI_TG_SENT_LOG: !!js "process.env.CRAI_TG_SENT_LOG ?? \'\'"');
    lines.push('          CRAI_TODO_FILE: !!js "process.env.CRAI_TODO_FILE ?? \'\'"');
    lines.push('        toolCallTimeoutMs: 900000');
    lines.push('        startupTimeoutMs: 20000');
    lines.push('        closeTimeoutMs: 3000');
    // V-07: fail the turn fast (clear mcp-client(tg) error) when the tg MCP
    // bridge cannot start, instead of silently running without send_file.
    lines.push('        failOnStartupError: true');
  }
  return lines.join('\n') + '\n';
}

export async function writeDshHome(dshHome, opts) {
  const profileDir = join(dshHome, 'profiles', 'headless');
  await mkdir(profileDir, { recursive: true });
  await writeFile(join(profileDir, 'cordis.yml'), '[]\n', 'utf8');
  await writeFile(join(profileDir, 'package.json'), JSON.stringify({
    name: 'dsh-profile-headless',
    private: true,
    dependencies: {},
    dsh: { profile: { bundles: ['@deepseek-ai/dsh-base', '@deepseek-ai/dsh-headless'] } },
  }, null, 2) + '\n', 'utf8');
  await writeFile(join(profileDir, 'pnpm-workspace.yaml'), 'packages:\n  - .\n\nnodeLinker: hoisted\nautoInstallPeers: false\n', 'utf8');
  await writeFile(join(profileDir, 'cordis.patch.yml'), buildDshHomeConfig(opts), 'utf8');
  const agentsMd = String(opts.agentsMd || '').trim();
  if (agentsMd) {
    await writeFile(join(dshHome, 'AGENTS.md'), agentsMd + '\n', 'utf8');
    await writeFile(join(profileDir, 'AGENTS.md'), agentsMd + '\n', 'utf8').catch(() => {});
  } else {
    for (const p of [join(dshHome, 'AGENTS.md'), join(profileDir, 'AGENTS.md')]) {
      try { unlinkSync(p); } catch {}
    }
  }
}

function readSessionFile(sessionFile) {
  try {
    if (!sessionFile || !existsSync(sessionFile)) return '';
    const s = String(readFileSync(sessionFile, 'utf8') || '').trim();
    return /^[A-Za-z0-9._:-]{4,200}$/.test(s) ? s : '';
  } catch { return ''; }
}

function killTree(child) {
  if (!child) return;
  try {
    if (IS_WIN && child.pid) {
      execFileAsync('taskkill', ['/F', '/T', '/PID', String(child.pid)]).catch(() => {});
    } else if (!IS_WIN && child.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    }
  } catch {}
  try { child.kill('SIGKILL'); } catch {}
}

export async function runDshTurn(opts) {
  const {
    dshBin,
    dshHome,
    cwd,
    prompt,
    env,
    sessionId = '',
    permissionMode = 'danger-full-access',
    timeoutMs = 4_000_000,
    onEvent = null,
    signal = null,
    launch = null,
    // Test hooks only; production defaults are the tuned values.
    closeGraceMs = 8000,
    minTimeoutMs = 10_000,
  } = opts;
  return await new Promise((resolveDone) => {
    if (signal?.aborted) {
      resolveDone({
        ok: false, completed: false, exitCode: -1, sessionId, aborted: true,
        finalReply: '', finalReason: null, timedOut: false,
        toolCalls: [], toolResults: [], todos: null, errors: ['aborted'],
        stderrTail: '', spawnError: '', killed: false, eventCount: 0, pid: 0,
      });
      return;
    }
    const args = [dshBin, '--profile', 'headless', '--json', '--permission-mode', permissionMode, '--approval-policy', 'never'];
    if (sessionId) args.push('--session-id', sessionId);
    let child;
    try {
      const spawnOpts = {
        cwd,
        env,
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: !IS_WIN,
        windowsHide: true,
      };
      // Linux runner passes a `launch(cmd, args, opts)` that wraps the command in
      // `sudo -n -u nobody -- /usr/bin/env -i ...`. Windows keeps the plain spawn.
      child = typeof launch === 'function'
        ? launch(process.execPath, args, spawnOpts)
        : spawn(process.execPath, args, spawnOpts);
      if (!child) throw new Error('dsh launch returned no child process');
    } catch (e) {
      resolveDone({
        ok: false, completed: false, exitCode: -1, sessionId, aborted: false,
        finalReply: '', finalReason: null, timedOut: false,
        toolCalls: [], toolResults: [], todos: null, errors: [String(e?.message || e)],
        stderrTail: '', spawnError: String(e?.message || e), killed: false, eventCount: 0, pid: 0,
      });
      return;
    }
    const childPid = Number(child.pid) || 0;
    child.stdin.on('error', () => {});
    const toolCalls = [];
    const toolResults = [];
    const errors = [];
    let todoState = null;
    let newSessionId = '';
    let finalReply = '';
    let finalReason = null;
    let sawFinal = false;
    let timedOut = false;
    let stdoutBuf = '';
    let stderrBuf = '';
    const MAX_STDERR = 16_000;
    let settled = false;
    let timer = null;
    let closeGrace = null;
    // V-19: pending tool calls keyed by callId (a stale/mismatched result can no
    // longer decrement an unrelated call). Cleared when the terminal `final` arrives.
    const activeCalls = new Set();
    let lastStdoutAt = Date.now();
    let idleWatch = null;
    let aborted = false;
    let killed = false;
    // Progress events only: dsh emits a terminal {type:'error'} event for a
    // missing resume session, so error events must not block the V-16 retry.
    let eventCount = 0;

    // V-19: absorb a trailing partial chunk before settling so a final/error
    // event written just before timeout/closeGrace is not lost.
    const flushStdout = () => {
      if (!stdoutBuf) return;
      const rest = stdoutBuf;
      stdoutBuf = '';
      for (const line of rest.split('\n')) processLine(line);
    };

    const killChild = () => {
      killed = true;
      killTree(child);
    };

    const onAbort = () => {
      if (settled) return;
      aborted = true;
      killChild();
      finish(-1);
    };

    const finish = (exitCode, spawnError = '') => {
      if (settled) return;
      flushStdout();
      settled = true;
      if (signal) signal.removeEventListener('abort', onAbort);
      if (timer) clearTimeout(timer);
      if (closeGrace) clearTimeout(closeGrace);
      if (idleWatch) clearInterval(idleWatch);
      resolveDone({
        // V-19: a child we had to kill is never ok, even if it exits with code 0.
        ok: exitCode === 0 && !timedOut && !aborted && !killed,
        completed: finalReason?.kind === 'completed' && !timedOut && !aborted,
        exitCode,
        aborted,
        killed,
        eventCount,
        pid: childPid,
        sessionId: newSessionId || sessionId,
        finalReply: String(finalReply || '').trim(),
        finalReason: finalReason || null,
        timedOut,
        toolCalls,
        toolResults,
        todos: todoState,
        errors,
        stderrTail: stderrBuf.slice(-8000),
        spawnError,
      });
    };

    const handleEvent = (ev) => {
      if (!ev || typeof ev !== 'object') return;
      if (ev.type !== 'error') eventCount++;
      if (ev.sessionId && typeof ev.sessionId === 'string') {
        if (!newSessionId) newSessionId = ev.sessionId;
      }
      if (ev.type === 'tool_call') {
        const tc = {
          callId: String(ev.callId || ''),
          tool: String(ev.tool || ''),
          input: ev.input && typeof ev.input === 'object' ? ev.input : {},
        };
        toolCalls.push(tc);
        activeCalls.add(tc.callId);
        if (/todo_write$/i.test(tc.tool) && Array.isArray(tc.input?.todos)) todoState = tc.input.todos;
      } else if (ev.type === 'tool_result') {
        const rid = String(ev.callId || '');
        toolResults.push({
          callId: rid,
          status: String(ev.status || ''),
          result: typeof ev.result === 'string' ? ev.result : JSON.stringify(ev.result ?? ''),
          error: ev.error ?? null,
        });
        activeCalls.delete(rid);
      } else if (ev.type === 'final') {
        sawFinal = true;
        // V-19: final ends the turn; calls without a tool_result (dsh only emits
        // results for append surfaces) are stale and must not block closeGrace.
        activeCalls.clear();
        if (typeof ev.text === 'string') finalReply = ev.text;
        if (ev.reason !== undefined) finalReason = ev.reason;
      } else if (ev.type === 'error') {
        errors.push(String(ev.message || 'unknown dsh error'));
      }
      if (onEvent) {
        try { onEvent(ev); } catch {}
      }
    };

    const processLine = (line) => {
      const s = line.trim();
      if (!s) return;
      if (!s.startsWith('{')) return;
      let ev;
      try { ev = JSON.parse(s); } catch { return; }
      handleEvent(ev);
    };

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      lastStdoutAt = Date.now();
      stdoutBuf += chunk;
      if (stdoutBuf.length > 24 * 1024 * 1024) {
        stdoutBuf = stdoutBuf.slice(-8 * 1024 * 1024);
      }
      let idx;
      while ((idx = stdoutBuf.indexOf('\n')) >= 0) {
        const line = stdoutBuf.slice(0, idx);
        stdoutBuf = stdoutBuf.slice(idx + 1);
        processLine(line);
      }
      if (sawFinal && !closeGrace) {
        if (activeCalls.size === 0) {
          closeGrace = setTimeout(() => {
            killChild();
            finish(0);
          }, closeGraceMs);
        }
      }
    });
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk;
      if (stderrBuf.length > MAX_STDERR * 2) stderrBuf = stderrBuf.slice(-MAX_STDERR);
    });
    child.on('error', (err) => {
      finish(-1, String(err?.message || err));
    });
    child.on('close', (code) => {
      flushStdout();
      finish(typeof code === 'number' ? code : -1);
    });

    // If stdout goes silent after a final event (lingering child/hung tool), reap cleanly.
    idleWatch = setInterval(() => {
      if (sawFinal && !closeGrace && Date.now() - lastStdoutAt > 45_000) {
        killChild();
        finish(0);
      }
    }, 5000);
    idleWatch.unref?.();

    timer = setTimeout(() => {
      timedOut = true;
      killChild();
      errors.push(`dsh timed out after ${Math.round(timeoutMs / 1000)}s`);
      setTimeout(() => finish(-1), 3000);
    }, Math.max(minTimeoutMs, timeoutMs));

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
      if (signal.aborted) { onAbort(); return; }
    }
    try {
      child.stdin.end(String(prompt || ''), 'utf8', (err) => {
        if (err) finish(-1, String(err));
      });
    } catch (e) {
      finish(-1, String(e?.message || e));
    }
  });
}

export async function runDshTask(opts) {
  const {
    dshBin,
    dshHome,
    cwd,
    prompt,
    env,
    sessionFile = '',
    permissionMode = 'danger-full-access',
    timeoutMs = 4_000_000,
    onEvent = null,
    signal = null,
    launch = null,
  } = opts;
  let sid = readSessionFile(sessionFile);
  const startedAt = Date.now();
  let res = await runDshTurn({ dshBin, dshHome, cwd, prompt, env, sessionId: sid, permissionMode, timeoutMs, onEvent, signal, launch });
  // V-16: retry with a fresh session ONLY when dsh itself rejected the resumed
  // session ("does not exist"), nothing ran (no tool calls, no progress events)
  // and only with the time that is actually left in the budget.
  const retryPlan = signal?.aborted ? null : planResumeRetry(sid, res, { timeoutMs, elapsedMs: Date.now() - startedAt });
  if (retryPlan) {
    console.error(`[dsh] dsh.resume_retry sid=${sid} remaining_ms=${retryPlan.remainingMs}`);
    try { if (sessionFile && existsSync(sessionFile)) unlinkSync(sessionFile); } catch {}
    sid = '';
    res = await runDshTurn({ dshBin, dshHome, cwd, prompt, env, sessionId: '', permissionMode, timeoutMs: retryPlan.remainingMs, onEvent, signal, launch });
  }
  if (res.sessionId && sessionFile && !res.aborted && !signal?.aborted) {
    try {
      await mkdir(dirname(sessionFile), { recursive: true });
      await writeFile(sessionFile, res.sessionId.trim() + '\n', 'utf8');
    } catch {}
  }
  return res;
}

export function buildDshEnv(baseEnv, toolEnv) {
  const env = { ...baseEnv, ...toolEnv };
  return env;
}

// ---------------------------------------------------------------------------
// Batch B reliability helpers (pure; no I/O of their own)
// ---------------------------------------------------------------------------

// V-16: retry the turn without --session-id only when dsh rejected the resumed
// session itself: non-zero exit with no spawn error, no tool calls, no progress
// events (a terminal {type:'error'} event is not progress) and stderr/errors
// matching "does not exist".
export function shouldRetryResume(res) {
  if (!res || typeof res !== 'object') return false;
  if (res.spawnError) return false;
  if (res.completed || res.aborted || res.timedOut) return false;
  if (res.exitCode === 0) return false;
  if ((res.toolCalls?.length || 0) !== 0) return false;
  if ((res.eventCount || 0) !== 0) return false;
  const errTxt = `${res.stderrTail || ''}\n${(res.errors || []).join('\n')}`;
  return /does not exist/i.test(errTxt);
}

// V-16: remaining budget for the fresh-session retry; null when nothing is left
// (never hand the retry a second full timeoutMs).
export function planResumeRetry(sid, res, { timeoutMs = 0, elapsedMs = 0 } = {}) {
  if (!sid || !shouldRetryResume(res)) return null;
  const remainingMs = Math.max(0, Number(timeoutMs) - Math.max(0, Number(elapsedMs) || 0));
  return remainingMs > 10_000 ? { remainingMs } : null;
}

// V-09: kill the detached DSH process group (sudo + dsh + children) before the
// workspace is tarred for relay. POSIX only; returns whether a signal was sent.
export function killDshGroup(pid) {
  const n = Number(pid);
  if (IS_WIN || !Number.isInteger(n) || n <= 1) return false;
  try { process.kill(-n, 'SIGKILL'); return true; } catch { return false; }
}

// V-09: relay whenever the turn did not complete normally, a stopping condition
// fired and the relay-round cap is not reached — regardless of filesSent.
export function shouldRelay({
  completedNormally = false, aborted = false, timeBudgetHit = false,
  stepCount = 0, maxSteps = 100, hasPendingTodos = false,
  relayRound = 0, maxRelayRounds = 12,
} = {}) {
  if (completedNormally || aborted) return false;
  if (relayRound >= maxRelayRounds) return false;
  return Boolean(timeBudgetHit || stepCount >= maxSteps || hasPendingTodos);
}

// V-08: incremental reader for the tg-mcp-server sent log. The runner keeps a
// byte cursor (no truncation; the MCP child keeps appending), a trailing
// partial line stays pending until its newline arrives, and entries are
// deduped by fileId (same name + new fileId = a new, valid send).
export function createSentLogReader() {
  const state = { offset: 0, pending: '', seen: new Set() };
  return {
    get offset() { return state.offset; },
    get pending() { return state.pending; },
    reset() { state.offset = 0; state.pending = ''; state.seen.clear(); },
    advance(bytes) { state.offset += Math.max(0, Number(bytes) || 0); },
    consume(chunk) {
      state.pending += chunk;
      const out = [];
      let idx;
      while ((idx = state.pending.indexOf('\n')) >= 0) {
        const line = state.pending.slice(0, idx).replace(/\r$/, '').trim();
        state.pending = state.pending.slice(idx + 1);
        if (!line) continue;
        let e;
        try { e = JSON.parse(line); } catch { continue; }
        if (!e || typeof e !== 'object' || !e.fileName) continue;
        const fn = String(e.fileName);
        const id = e.fileId ? String(e.fileId) : '';
        const key = id ? `id:${id}` : `name:${fn}`;
        if (state.seen.has(key)) continue;
        state.seen.add(key);
        out.push({
          fileId: id,
          fileName: fn,
          fileSize: Number(e.fileSize || 0),
          relPath: e.relPath ? String(e.relPath) : fn,
        });
      }
      return out;
    },
  };
}
