import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const sudo = '/usr/bin/sudo';
const nobodyUid = '65534';
const unavailable = () => new Error('Không thể xác nhận cô lập sandbox. Không chạy lệnh.');
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

// `/usr/bin/env -i K=V ...` args. Values travel as single argv entries and never
// touch a shell, so spaces/quotes/metacharacters need no quoting or escaping.
function envArgs(env) {
  if (env === undefined || env === null) return [];
  if (typeof env !== 'object' || Array.isArray(env)) {
    throw new Error('shell-isolation: env must be a plain object');
  }
  const out = [];
  for (const [key, raw] of Object.entries(env)) {
    if (raw === undefined || raw === null) continue;
    if (!ENV_KEY_RE.test(key)) throw new Error(`shell-isolation: invalid env key: ${key.slice(0, 40)}`);
    const value = String(raw);
    if (value.includes('\0')) throw new Error(`shell-isolation: NUL byte in env value for ${key}`);
    out.push(`${key}=${value}`);
  }
  return out;
}

function checkedArgv(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new Error('shell-isolation: argv must be a non-empty array');
  }
  return argv.map((part) => {
    const s = String(part);
    if (s.includes('\0')) throw new Error('shell-isolation: NUL byte in argv');
    return s;
  });
}

function checkedPath(path) {
  const s = typeof path === 'string' ? path : '';
  if (!s || s.includes('\0')) throw new Error('shell-isolation: invalid path');
  return s;
}

export function createShellIsolation({ cwd, env }, {
  exec = execFileAsync, launch = spawn, parentUid = process.getuid?.(),
} = {}) {
  const prefix = ['-n', '-u', 'nobody', '--', '/usr/bin/env', '-i',
    ...Object.entries(env).map(([key, value]) => `${key}=${value}`)];
  let verified = false;
  const requireVerified = () => { if (!verified) throw unavailable(); };
  const sudoExec = (args, timeout = 30_000) => exec(sudo, args, { cwd, env: {}, timeout });
  return {
    async verify() {
      verified = false;
      try {
        if (!Number.isInteger(parentUid) || String(parentUid) === nobodyUid) throw unavailable();
        const { stdout } = await exec(sudo, [...prefix, '/usr/bin/id', '-u'], {
          cwd, env: {}, timeout: 5_000,
        });
        if (stdout.trim() !== nobodyUid) throw unavailable();
        verified = true;
      } catch {
        throw unavailable();
      }
    },
    isVerified: () => verified,
    spawnBash(command, stdio, jobTag = '') {
      requireVerified();
      if (jobTag && !/^[a-zA-Z0-9_-]+$/.test(jobTag)) throw unavailable();
      const tagEnv = jobTag ? [`CRAI_JOB_ID=${jobTag}`] : [];
      return launch(sudo, [...prefix, ...tagEnv, '/bin/bash', '-c', `umask 000; ${command}`], {
        cwd, env: {}, stdio,
      });
    },
    // Run an arbitrary argv (e.g. node + dsh bin) as nobody with ONLY the env
    // supplied here. The fixed shell env (BASH_ENV) is deliberately not reused.
    spawnAsNobody(argv, { cwd: spawnCwd, env: spawnEnv = {}, stdio = 'pipe', detached = false } = {}) {
      requireVerified();
      const cleanArgv = checkedArgv(argv);
      const envPrefix = envArgs(spawnEnv);
      return launch(sudo, [
        '-n', '-u', 'nobody', '--', '/usr/bin/env', '-i', ...envPrefix, ...cleanArgv,
      ], {
        cwd: spawnCwd ?? cwd,
        env: {},
        stdio,
        detached,
      });
    },
    // Hand a path tree (e.g. the fresh DSH_HOME) to nobody. Verified-only: never
    // runs sudo on a path when isolation could not be established.
    async chownNobody(path) {
      requireVerified();
      return await sudoExec(['-n', '/usr/bin/chown', '-R', `${nobodyUid}:${nobodyUid}`, '--', checkedPath(path)]);
    },
    // Best-effort cleanup for trees the runner can no longer remove itself
    // (a 0700 directory owned by nobody).
    async removeTree(path) {
      requireVerified();
      return await sudoExec(['-n', '/usr/bin/rm', '-rf', '--', checkedPath(path)]);
    },
    killJob(jobTag) {
      if (!verified || !jobTag || !/^[a-zA-Z0-9_-]+$/.test(jobTag)) return;
      exec(sudo, ['-n', '-u', 'nobody', '--', '/bin/bash', '-c',
        `for p in /proc/[0-9]*; do tr '\\0' '\\n' < "$p/environ" 2>/dev/null | grep -qx "CRAI_JOB_ID=${jobTag}" && kill -9 "\${p##*/}" 2>/dev/null; done; true`,
      ], { cwd, env: {}, timeout: 5_000 }).catch(() => {});
    },
  };
}
