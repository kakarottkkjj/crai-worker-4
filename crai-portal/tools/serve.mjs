// Tiny static server for the mirror. Clean-URL aware:
//   /models            -> site/models/index.html
//   /models/x          -> site/models/x/index.html
//   /_next/...         -> site/_next/...
// SPA fallback is disabled on purpose: each route has its own HTML.

import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { readFile, stat, mkdir, writeFile, realpath } from 'node:fs/promises';
import { join, extname, resolve, sep, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiHandler } from './mock-api.mjs';
import { attachNodeHub, handleNodeHubHttp } from './node-hub.mjs';
import { handleTelegramWebhook } from './tg-bot.mjs';
import { renderDashboardPage } from './dash-shell.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', process.argv[3] || 'site');
const REAL_ROOT = await realpath(ROOT);
const REAL_DASH = await realpath(resolve(ROOT, 'dashboard')).catch(() => null);
const PORT = Number(process.argv[2] || 8080);
const api = createApiHandler({ root: ROOT });

// Bumped whenever the rebrand pass rewrites chunk contents. Cloudflare holds the
// first copies of /_next/static/chunks/* with `max-age=31536000, immutable`, and
// the browser holds the same, so a plain re-upload is invisible to both. The
// query is the only lever that reaches the origin: appending it to the entry
// script also sets TURBOPACK_ASSET_SUFFIX, so every lazily loaded chunk inherits
// the same fresh key. Raise this string to publish a new rebrand.
const ASSET_VER = 'crai3';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.xml': 'application/xml',
  '.txt': 'text/plain; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.map': 'application/json',
};

async function exists(p) {
  try { const s = await stat(p); return s.isFile(); } catch { return false; }
}

function insideLexicalRoot(target) {
  const abs = resolve(target);
  return abs === ROOT || abs.startsWith(ROOT + sep);
}

async function resolveRealInsideRoot(target) {
  try {
    const rf = await realpath(target);
    const rr = REAL_ROOT.toLowerCase();
    const rfl = rf.toLowerCase();
    if (rfl === rr || rfl.startsWith(rr + sep)) return rf;
  } catch {}
  return null;
}

async function resolveFile(urlPath) {
  let p;
  try { p = decodeURIComponent(urlPath.split('?')[0].split('#')[0]); } catch { return null; }
  const rel = p.replace(/^[/\\]+/, '');
  if (!rel && p !== '/') return null;
  if (/^(?:_state|_api|_failed\.json|_routes\.json)(?:[/\\]|$)/i.test(rel) || /(?:^|[/\\])\./.test(rel)) return null;
  const base = resolve(ROOT, rel);
  if (!insideLexicalRoot(base)) return null;
  const candidates = [];
  // Windows cannot store `:` in a path segment, so the mirrored tree writes
  // the vendor's `:free` route as `<name>_free`. The client router still emits
  // the colon form; map it here instead of rewriting every href.
  const colonFree = p.includes(':free') ? p.replace(/:free(?=\/|$)/g, '_free') : null;
  if (colonFree) {
    const alt = resolve(ROOT, colonFree.replace(/^[/\\]+/, ''));
    if (insideLexicalRoot(alt)) {
      candidates.push(alt);
      candidates.push(join(alt, 'index.html'));
      candidates.push(alt + '.html');
    }
  }
  if (p.endsWith('/')) candidates.push(join(base, 'index.html'));
  else {
    candidates.push(base);
    candidates.push(join(base, 'index.html'));
    candidates.push(base + '.html');
  }
  for (const c of candidates) {
    if (insideLexicalRoot(c) && await exists(c)) {
      const rf = await resolveRealInsideRoot(c);
      if (rf) return rf;
    }
  }
  return null;
}

const IMG_EXT = new Set(['.png', '.jpg', '.jpeg', '.webp', '.avif', '.gif', '.svg', '.ico']);

async function serveImageProxy(req, res) {
  const u = new URL(req.url || '/', 'http://localhost');
  const target = u.searchParams.get('url');
  if (!target) { res.writeHead(400); res.end('missing url'); return; }
  let file = null;
  try {
    if (/^https?:\/\//i.test(target)) {
      const tu = new URL(target);
      const rel = decodeURIComponent(tu.pathname).replace(/^[/\\]+/, '');
      if (rel.includes(':') || rel.includes('\\') || /(?:^|\/)\.\.(?:\/|$)/.test(rel)) throw new Error('bad path');
      file = resolve(ROOT, 'cdn', tu.hostname, rel);
    } else {
      const rel = decodeURIComponent(target).replace(/^[/\\]+/, '');
      if (rel.includes(':') || rel.includes('\\') || /(?:^|\/)\.\.(?:\/|$)/.test(rel)) throw new Error('bad path');
      file = resolve(ROOT, rel);
    }
  } catch { res.writeHead(400); res.end('bad url'); return; }
  const realImg = file && insideLexicalRoot(file) && IMG_EXT.has(extname(file).toLowerCase()) && await exists(file)
    ? await resolveRealInsideRoot(file)
    : null;
  if (realImg) {
    const body = await readFile(realImg);
    const type = MIME[extname(realImg).toLowerCase()] || 'application/octet-stream';
    res.writeHead(200, {
      'content-type': type,
      'cache-control': 'no-cache',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'content-security-policy': "sandbox; default-src 'none'",
    });
    res.end(body);
    return;
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
  res.end('image not found');
}

let webClosedCache = { val: false, at: 0 };
function isWebClosed() {
  if (process.env.CRAI_WEB_CLOSED === '1') return true;
  if (Date.now() - webClosedCache.at < 5000) return webClosedCache.val;
  let closed = false;
  try {
    const raw = readFileSync('/opt/crai/.tg.env', 'utf8');
    closed = /^\s*CRAI_WEB_CLOSED\s*=\s*['"]?1['"]?\s*$/m.test(raw);
  } catch {}
  webClosedCache = { val: closed, at: Date.now() };
  return closed;
}

const server = createServer(async (req, res) => {
  if (req.headers['x-forwarded-proto'] === 'https' || req.socket?.encrypted) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  try {
    if (handleNodeHubHttp(req, res)) return;
    if (handleTelegramWebhook(req, res)) return;
    if (isWebClosed()) {
      let normPath = '/';
      try { normPath = new URL(req.url || '/', 'http://localhost').pathname; } catch {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
        res.end('Bad Request');
        return;
      }
      const cleanPath = normPath.replace(/\/+$/, '') || '/';
      const isApiProxy = cleanPath === '/v1' || cleanPath.startsWith('/v1/') || cleanPath.startsWith('/v1beta') || cleanPath.startsWith('/responses') || cleanPath === '/api/v1/billing/webhook' || cleanPath === '/admin' || cleanPath.startsWith('/api/_crai-admin/') || cleanPath.startsWith('/images/logo/');
      if (!isApiProxy) {
        if (normPath.startsWith('/api/')) {
          res.writeHead(503, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
          res.end(JSON.stringify({ success: false, statusCode: 503, message: 'Service closed to public' }));
        } else {
          res.writeHead(503, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
          res.end('<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Private Mode</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0a0b;color:#e4e4e7;font-family:system-ui,-apple-system,sans-serif;text-align:center;padding:24px}.box{max-width:420px;padding:28px 24px;border:1px solid #27272a;border-radius:14px;background:#111114}h1{margin:0 0 10px;font-size:20px}p{margin:0;color:#a1a1aa;font-size:14px;line-height:1.6}</style></head><body><div class="box"><h1>🔒 Private Mode</h1><p>Hệ thống tạm đóng truy cập công khai.</p></div></body></html>');
        }
        return;
      }
    }
    if ((req.url || '').startsWith('/__ingest')) {
      const ra = req.socket?.remoteAddress || '';
      const isDirectLocal = (ra === '127.0.0.1' || ra === '::1' || ra === '::ffff:127.0.0.1')
        && !req.headers['cf-connecting-ip'] && !req.headers['x-forwarded-for'] && !req.headers['forwarded'];
      if (process.env.ENABLE_INGEST !== '1' || !isDirectLocal) {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('forbidden');
        return;
      }
      const u = new URL(req.url || '/', 'http://localhost');
      const name = (u.searchParams.get('name') || 'capture').replace(/[^a-z0-9._-]/gi, '_');
      const chunks = [];
      let size = 0;
      for await (const c of req) {
        size += c.length;
        if (size > 4 * 1024 * 1024) { res.writeHead(413); res.end('too large'); return; }
        chunks.push(c);
      }
      const dir = join(HERE, '_capture');
      await mkdir(dir, { recursive: true });
      await writeFile(join(dir, name + '.json'), Buffer.concat(chunks));
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
      return;
    }
    if ((req.url || '').replace(/\/+$/, '') === '/geo') {
      // Geo hint used for currency/payment defaults. Mirror the origin's VN
      // answer so pricing and checkout UI stay consistent with the capture.
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache' });
      res.end('{"vn":true}');
      return;
    }
    if ((req.url || '').replace(/\/+$/, '') === '/dashboard/events') {
      res.writeHead(302, { location: '/dashboard', 'cache-control': 'no-cache' });
      res.end();
      return;
    }
    if ((req.url || '').split('?')[0].replace(/\/+$/, '') === '/admin') {
      const adminHtml = await readFile(join(HERE, 'admin.html'));
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-cache',
        'x-frame-options': 'DENY',
        'content-security-policy': "frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      });
      res.end(adminHtml);
      return;
    }
    const reqCleanPath = (req.url || '').split('?')[0];
    if (reqCleanPath === '/_crai-embed/status-embed.js' || reqCleanPath === '/_crai-embed/cli-embed.js') {
      const fname = reqCleanPath.endsWith('cli-embed.js') ? 'cli-embed.js' : 'status-embed.js';
      const js = await readFile(join(HERE, fname), 'utf8').catch(() => '');
      res.writeHead(js ? 200 : 404, { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-cache' });
      res.end(js || '/* not found */');
      return;
    }
    if ((req.url || '').startsWith('/_tracker-noop')) {
      // Trackers/captcha were rewritten to this path. Return an empty script so
      // the browser never reaches Google/Cloudflare/hCaptcha.
      res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-cache' });
      res.end('/* local no-op */');
      return;
    }
    if ((req.url || '').startsWith('/_next/image')) {
      await serveImageProxy(req, res);
      return;
    }
    let reqNormPath = '/';
    try { reqNormPath = new URL(req.url || '/', 'http://localhost').pathname; } catch { res.writeHead(400); res.end('bad url'); return; }
    if (reqNormPath.startsWith('/api/') || reqNormPath === '/v1' || reqNormPath.startsWith('/v1/') || reqNormPath.startsWith('/v1beta') || reqNormPath.startsWith('/responses')) {
      const u = new URL(req.url || '/', 'http://localhost');
      await api(req, res, u);
      return;
    }
    let reqPathOnly;
    try {
      reqPathOnly = decodeURIComponent(new URL(req.url || '/', 'http://localhost').pathname)
        .replace(/\\/g, '/')
        .replace(/\/+$/, '') || '/';
    } catch { res.writeHead(400); res.end('bad url'); return; }
    const reqPathLower = reqPathOnly.toLowerCase();
    const mappedPath = reqPathLower === '/cli' ? '/status' : (req.url || '/');
    const file = await resolveFile(mappedPath);
    const isDashPath = reqPathLower === '/dashboard' || reqPathLower.startsWith('/dashboard/');
    const realDashLower = REAL_DASH ? REAL_DASH.toLowerCase() : null;
    const isDashFile = Boolean(
      file && realDashLower &&
      (file.toLowerCase() === realDashLower || file.toLowerCase().startsWith(realDashLower + sep))
    );
    let sessionUser = null;
    if (isDashPath || isDashFile) {
      sessionUser = await api.getSessionUser(req);
      if (!sessionUser) {
        res.writeHead(302, { location: '/login?next=' + encodeURIComponent(reqPathOnly), 'cache-control': 'no-cache' });
        res.end();
        return;
      }
    }
    if (reqPathLower === '/dashboard/status' || reqPathLower === '/dashboard/cli') {
      const html = renderDashboardPage(reqPathLower === '/dashboard/cli' ? 'cli' : 'status', sessionUser, ASSET_VER);
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-cache',
        'x-frame-options': 'DENY',
        'content-security-policy': "frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      });
      res.end(html);
      return;
    }
    if (!file) {
      const nf = join(ROOT, '404', 'index.html');
      const sec = { 'cache-control': 'no-cache', 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' };
      if (await exists(nf)) {
        res.writeHead(404, { 'content-type': 'text/html; charset=utf-8', ...sec });
        res.end(await readFile(nf));
      } else {
        res.writeHead(404, { 'content-type': 'text/plain', ...sec });
        res.end('404 ' + req.url);
      }
      return;
    }
    let body = await readFile(file);
    const ext = extname(file).toLowerCase();
    const type = MIME[ext] || 'application/octet-stream';
    const headers = {
      'content-type': type,
      'cache-control': 'no-cache',
      'x-frame-options': 'DENY',
      'content-security-policy': "frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
    };
    if (/[\\/]sw\.js$/i.test(file)) headers['service-worker-allowed'] = '/';
    if (ext === '.html') {
      // inject SW registration in <head> so cross-origin CDN assets resolve to
      // the local mirror. Head nodes are not hydrated, so this is safe.
      const reg = '<script>(function(){try{if("serviceWorker" in navigator){window.addEventListener("load",function(){navigator.serviceWorker.register("/sw.js").catch(function(){})})}}catch(e){}})();</script>';
      let text = body.toString('utf8');
      // Cache-bust every immutable /_next/static/ URL. Cloudflare and the browser
      // both pinned the first rebrand-era copies for a year; a query string is a
      // different cache key, and because the turbopack runtime derives
      // TURBOPACK_ASSET_SUFFIX from its own script src (query included), every
      // lazily imported chunk inherits the same fresh key automatically.
      text = text.replace(/(\/_next\/static\/[^"'\\\s>]+)(?=["'\\\s>])/g, (m) =>
        /\?(?:v=)?[A-Za-z0-9._-]+$/.test(m) ? m : m + '?v=' + ASSET_VER
      );
      /* crai-status-sync:v2 */
      const statusPath = (new URL(req.url || '/', 'http://localhost').pathname.replace(/\/+$/, '') || '/').toLowerCase();
      if (statusPath === '/status') {
        const embedJs = await readFile(join(HERE, 'status-embed.js'), 'utf8').catch(() => '');
        if (embedJs) {
          text = text.replace(/<\/body\s*>/i, match => `<script id="crai-status-embed">${embedJs}</script>${match}`);
        }
      } else if (statusPath === '/cli') {
        const cliJs = await readFile(join(HERE, 'cli-embed.js'), 'utf8').catch(() => '');
        if (cliJs) {
          text = text.replace(/<\/body\s*>/i, match => `<script id="crai-cli-embed">${cliJs}</script>${match}`);
        }
      } else if (!text.includes('id="crai-embed-loader"')) {
        const embedLoader = `<script id="crai-embed-loader">(function(){var v=${JSON.stringify(ASSET_VER)};function chk(){var p=location.pathname.replace(/\\/+$/,'').toLowerCase()||'/';if(p==='/status'&&!window.__craiStatusEmbedLoaded&&!document.getElementById('crai-status-embed')){var s=document.createElement('script');s.id='crai-status-embed';s.src='/_crai-embed/status-embed.js?v='+encodeURIComponent(v);document.body.appendChild(s);}else if(p==='/cli'&&!window.__craiCliEmbedLoaded&&!document.getElementById('crai-cli-embed')){var c=document.createElement('script');c.id='crai-cli-embed';c.src='/_crai-embed/cli-embed.js?v='+encodeURIComponent(v);document.body.appendChild(c);}}['pushState','replaceState'].forEach(function(m){var orig=history[m];if(typeof orig==='function'){history[m]=function(){var r=orig.apply(this,arguments);setTimeout(chk,0);return r;};}});window.addEventListener('popstate',chk);chk();})();</script>`;
        text = text.replace(/<\/body\s*>/i, match => embedLoader + match);
      }
      if (statusPath !== '/status' && !text.includes('id="crai-status-nav-sync"')) {
        const statusNav = "<script id=\"crai-status-nav-sync\">(function mountStatusLinks() {\n  const isDash = location.pathname.indexOf('/dashboard') === 0;\n  const status = isDash ? '/dashboard/status' : '/status';\n  const cliPath = isDash ? '/dashboard/cli' : '/cli';\n  const normalize = path => path.replace(/\\/+$/, '') || '/';\n  const svgNS = 'http://www.w3.org/2000/svg';\n\n  function anchorPath(anchor) {\n    try {\n      const url = new URL(anchor.getAttribute('href'), location.href);\n      return url.origin === location.origin ? normalize(url.pathname) : '';\n    } catch {\n      return '';\n    }\n  }\n\n  function hasStatus(container) {\n    return [...container.querySelectorAll('a[href]')]\n      .some(anchor => { const p = anchorPath(anchor); return p === '/status' || p === '/dashboard/status'; });\n  }\n\n  function addLink(ref) {\n    if (ref.closest('footer')) return;\n\n    const parent = ref.parentElement;\n    if (!parent) return;\n\n    const wrapper = ref.closest('li, div');\n    const inMain = ref.closest('nav[aria-label=\"Main\"]');\n    const directNav = parent.matches('nav');\n    const singleLinkWrapper = !directNav && wrapper &&\n      (!inMain || inMain.contains(wrapper)) &&\n      wrapper.querySelectorAll('a').length === 1\n      ? wrapper\n      : null;\n\n    const insertionPoint = singleLinkWrapper || ref;\n    const container = insertionPoint.parentElement;\n    if (!container || hasStatus(container)) return;\n\n    // Nếu ref có một lớp bọc riêng, kiểm tra cả nhóm chứa lớp bọc đó.\n    // Không dò cao hơn nhóm để tránh nút desktop chặn nút trong drawer.\n    if (parent !== container && hasStatus(parent)) return;\n    if (!singleLinkWrapper && !directNav &&\n        parent.querySelectorAll('a[href]').length === 1 &&\n        parent.parentElement && hasStatus(parent.parentElement)) return;\n\n    const cloned = insertionPoint.cloneNode(true);\n    const link = singleLinkWrapper ? cloned.querySelector('a') : cloned;\n    link.setAttribute('href', status);\n    for (const attr of ['target', 'rel', 'aria-current', 'aria-label', 'title']) {\n      link.removeAttribute(attr);\n    }\n    if (normalize(location.pathname) === status) link.setAttribute('aria-current', 'page');\n\n    // Tránh nhân đôi ID khi clone wrapper, badge hoặc icon.\n    cloned.removeAttribute('id');\n    for (const el of cloned.querySelectorAll('[id]')) el.removeAttribute('id');\n\n    for (const el of [...cloned.querySelectorAll('*')].reverse()) {\n      if (el !== link && !el.contains(link) &&\n          /^new$/i.test(el.textContent.trim()) && !el.closest('svg')) {\n        el.remove();\n      }\n    }\n\n    const vietnamese = /tài\\s+liệu|mô\\s+hình/i.test(ref.textContent) ||\n      /^vi(?:-|$)/i.test(document.documentElement.lang);\n    const english = /\\b(?:docs|documentation|models)\\b/i.test(ref.textContent);\n    const label = !directNav && vietnamese && !english ? 'Trạng thái' : 'Status';\n\n    for (const svg of link.querySelectorAll('svg')) {\n      const pulse = document.createElementNS(svgNS, 'polyline');\n      pulse.setAttribute('points', '22 12 18 12 15 21 9 3 6 12 2 12');\n      svg.setAttribute('viewBox', '0 0 24 24');\n      svg.setAttribute('fill', 'none');\n      svg.setAttribute('stroke', 'currentColor');\n      svg.setAttribute('stroke-width', '2');\n      svg.setAttribute('stroke-linecap', 'round');\n      svg.setAttribute('stroke-linejoin', 'round');\n      svg.setAttribute('aria-hidden', 'true');\n      svg.replaceChildren(pulse);\n    }\n\n    // Chỉ thay text, giữ nguyên span và các class bố cục của menu.\n    const walker = document.createTreeWalker(link, NodeFilter.SHOW_TEXT);\n    let wroteLabel = false;\n    for (let node = walker.nextNode(); node; node = walker.nextNode()) {\n      if (!node.nodeValue.trim() || node.parentElement?.closest('svg')) continue;\n      if (/^new$/i.test(node.nodeValue.trim())) {\n        node.nodeValue = '';\n        continue;\n      }\n      node.nodeValue = wroteLabel ? '' : label;\n      wroteLabel = true;\n    }\n    if (!wroteLabel) link.append(document.createTextNode(label));\n\n    insertionPoint.after(cloned);\n    if (![...container.querySelectorAll('a[href]')].some(a => { const p = anchorPath(a); return p === '/cli' || p === '/dashboard/cli'; })) {\n      const cliClone = cloned.cloneNode(true);\n      const cliLink = singleLinkWrapper ? cliClone.querySelector('a') : cliClone;\n      cliLink.setAttribute('href', cliPath);\n      if (normalize(location.pathname) === cliPath) cliLink.setAttribute('aria-current', 'page');\n      else cliLink.removeAttribute('aria-current');\n      const cliLabel = !directNav && vietnamese && !english ? 'Gắn CLI' : 'CLI';\n      const w2 = document.createTreeWalker(cliLink, NodeFilter.SHOW_TEXT);\n      let wrote2 = false;\n      for (let n2 = w2.nextNode(); n2; n2 = w2.nextNode()) {\n        if (!n2.nodeValue.trim() || n2.parentElement?.closest('svg')) continue;\n        n2.nodeValue = wrote2 ? '' : cliLabel;\n        wrote2 = true;\n      }\n      if (!wrote2) cliLink.append(document.createTextNode(cliLabel));\n      for (const svg of cliLink.querySelectorAll('svg')) {\n        const p1 = document.createElementNS(svgNS, 'polyline');\n        p1.setAttribute('points', '4 17 10 11 4 5');\n        const l1 = document.createElementNS(svgNS, 'line');\n        l1.setAttribute('x1', '12'); l1.setAttribute('y1', '19'); l1.setAttribute('x2', '20'); l1.setAttribute('y2', '19');\n        svg.replaceChildren(p1, l1);\n      }\n      cloned.after(cliClone);\n    }\n  }\n\n  function isHydrated() {\n    const el = document.querySelector('main') || document.body.firstElementChild;\n    if (!el) return false;\n    return Object.keys(el).some(k => k.indexOf('__reactFiber$') === 0 || k.indexOf('__reactContainer$') === 0);\n  }\n\n  function sync() {\n    if (normalize(location.pathname) === '/status') return;\n    if (!isHydrated()) return;\n\n    const docs = [...document.querySelectorAll('a[href]')]\n      .filter(anchor => !anchor.closest('footer') && anchorPath(anchor) === '/docs');\n    for (const ref of docs) addLink(ref);\n\n    for (const nav of document.querySelectorAll('nav[aria-label=\"Main\"]')) {\n      if (nav.closest('footer') || docs.some(ref => nav.contains(ref))) continue;\n      const ref = [...nav.querySelectorAll('a[href]')]\n        .find(anchor => anchorPath(anchor) === '/models');\n      if (ref) addLink(ref);\n    }\n  }\n\n  let pending = false;\n  function schedule() {\n    if (pending) return;\n    pending = true;\n    requestAnimationFrame(() => {\n      pending = false;\n      sync();\n    });\n  }\n\n  new MutationObserver(schedule).observe(document.body, {\n    childList: true,\n    subtree: true,\n    attributes: true,\n    attributeFilter: ['href', 'aria-label', 'lang'],\n    characterData: true,\n  });\n\n  let ticks = 0;\n  const timer = setInterval(() => {\n    schedule();\n    if (++ticks === 10) clearInterval(timer);\n  }, 800);\n\n  schedule();\n})();</script>";
        text = text.replace(/<\/body\s*>/i, match => statusNav + match);
      }
      const uiCss =
        '<style id="xk-ui-fix">' +
        '.seg-item[aria-selected="true"],.seg-item[aria-pressed="true"],.seg-item[aria-checked="true"],.seg-item.is-active,' +
        'button.mk-hs-surface[aria-pressed="true"],button.mk-hs-surface[aria-selected="true"],' +
        '.mk-hs-taskslot button[aria-pressed="true"],.mk-hs-taskslot button[aria-selected="true"],' +
        '[class*="mk-hs"] button[aria-pressed="true"],[class*="mk-hs"] button[aria-selected="true"]{' +
        'background-color:#22c55e !important;color:#052e16 !important;}' +
        'button[type="submit"].bg-emerald-500,a.bg-emerald-500,button.bg-emerald-500,' +
        'button[type="submit"].bg-green-500,a.bg-green-500,button.bg-green-500{' +
        'color:#052e16 !important;font-weight:600;}' +
        '::placeholder{color:#9aa3ab !important;opacity:1;}' +
        '</style>';
      if (text.includes('<head')) text = text.replace(/<head([^>]*)>/i, (_, attrs) => '<head' + attrs + '>' + reg + uiCss);

      // Auth bridge. The real login is a Next.js server action (needs the
      // origin's Node backend) and the social buttons hardcode
      // window.location.assign("https://api.crai.dpdns.org/api/v1/auth/<provider>").
      // Both leave the offline mirror. On /login and /register we intercept the
      // click/submit in the capture phase (before React's root listener) and
      // perform a local mock sign-in: set the flag and go to /dashboard, which
      // already renders the captured signed-in shell.
      const p = new URL(req.url || '/', 'http://localhost').pathname.replace(/\/+$/, '') || '/';
      if (p === '/login' || p === '/register') {
        const bridge =
          '<script>(function(){' +
          'var showErr=function(msg){var el=document.getElementById("xk-9r-err");if(!el){el=document.createElement("div");el.id="xk-9r-err";el.style.cssText="position:fixed;bottom:16px;right:16px;z-index:99999;background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:10px 14px;border-radius:10px;font:13px/1.4 sans-serif;max-width:360px";document.body.appendChild(el)}el.textContent=msg;setTimeout(function(){if(el)el.remove()},5000)};' +
          'var submitAuth=async function(form){' +
          'var mode=location.pathname.indexOf("/register")>=0?"register":"login";' +
          'var emailIn=form.querySelector("input[type=email],input[name=email]");' +
          'var passIn=form.querySelector("input[type=password],input[name=password]");' +
          'var textIn=form.querySelector("input[name=name],input[name=displayName]");' +
          'var email=emailIn?emailIn.value.trim():"";var password=passIn?passIn.value:"";var name=textIn?textIn.value.trim():"";' +
          'if(!email||!password){showErr("Please enter email and password");return;}' +
          'try{var r=await fetch("/api/v1/auth/"+mode,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:email,password:password,name:name})});' +
          'var j=await r.json();' +
          'if(mode==="login"&&r.status===403&&/2fa/i.test(j.message||"")){' +
          'var old2=document.getElementById("xk-login-2fa-modal");if(old2)old2.remove();' +
          'var ov2=document.createElement("div");ov2.id="xk-login-2fa-modal";' +
          'ov2.style.cssText="position:fixed;inset:0;z-index:99999;background:rgba(0,0,0,0.75);display:flex;align-items:center;justify-content:center;padding:16px";' +
          'ov2.innerHTML="<div style=\\"background:#111413;border:1px solid #27272a;border-radius:14px;padding:20px;max-width:380px;width:100%;color:#f4f4f5;font-family:sans-serif\\">' +
          '<div style=\\"font-size:16px;font-weight:600;margin-bottom:6px\\">Two-factor authentication</div>' +
          '<div style=\\"font-size:13px;color:#a1a1aa;margin-bottom:14px\\">Enter your 6-digit authenticator code or 8-character backup code.</div>' +
          '<input id=\\"xk-login-2fa-code\\" type=\\"text\\" autocomplete=\\"one-time-code\\" placeholder=\\"123456 or backup code\\" style=\\"width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #3f3f46;background:#09090b;color:#fff;font-size:14px;margin-bottom:8px\\" />' +
          '<div id=\\"xk-login-2fa-err\\" style=\\"display:none;color:#f87171;font-size:12px;margin-bottom:10px\\"></div>' +
          '<div style=\\"display:flex;gap:8px;justify-content:flex-end;margin-top:8px\\">' +
          '<button id=\\"xk-login-2fa-cancel\\" type=\\"button\\" style=\\"padding:8px 14px;border-radius:8px;border:1px solid #3f3f46;background:transparent;color:#e4e4e7;cursor:pointer\\">Cancel</button>' +
          '<button id=\\"xk-login-2fa-go\\" type=\\"button\\" style=\\"padding:8px 14px;border-radius:8px;border:none;background:#22c55e;color:#052e16;font-weight:600;cursor:pointer\\">Verify &amp; Sign in</button>' +
          '</div></div>";' +
          'document.body.appendChild(ov2);' +
          'var cIn=document.getElementById("xk-login-2fa-code"),cErr=document.getElementById("xk-login-2fa-err"),cGo=document.getElementById("xk-login-2fa-go"),cCan=document.getElementById("xk-login-2fa-cancel");' +
          'if(cIn)cIn.focus();' +
          'cCan.onclick=function(){ov2.remove();};' +
          'var verify2fa=async function(){' +
          'var code=cIn?cIn.value.trim():"";if(!code){cErr.textContent="Enter 2FA or backup code";cErr.style.display="block";return;}' +
          'cGo.disabled=true;cErr.style.display="none";' +
          'try{var r2=await fetch("/api/v1/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:email,password:password,totpCode:code})});' +
          'var j2=await r2.json().catch(function(){return{};});' +
          'if(!r2.ok||!j2.success||!j2.data||!j2.data.user){cErr.textContent=j2.message||"Invalid 2FA code";cErr.style.display="block";cGo.disabled=false;return;}' +
          'try{localStorage.setItem("xk_mock_auth","1")}catch(e){};' +
          'var nx=new URLSearchParams(location.search).get("next")||"/dashboard";var sn="/dashboard";try{if(nx&&!/[\\x00-\\x1f\\x7f\\\\]/.test(nx)&&nx.startsWith("/")&&!nx.startsWith("//")){var nu=new URL(nx,location.origin);if(nu.origin===location.origin)sn=nu.pathname+nu.search+nu.hash;}}catch(e){}location.assign(sn);' +
          '}catch(ex){cErr.textContent="Cannot reach CRAI server";cErr.style.display="block";cGo.disabled=false;}' +
          '};' +
          'cGo.onclick=verify2fa;' +
          'if(cIn)cIn.onkeydown=function(ke){if(ke.key==="Enter"){ke.preventDefault();verify2fa();}};' +
          'return;}' +
          'if(!r.ok||!j.success||!j.data||!j.data.user){showErr(j.message||"Please check your details or sign in");return;}' +
          'try{localStorage.setItem("xk_mock_auth","1")}catch(e){};' +
          'var next=new URLSearchParams(location.search).get("next")||"/dashboard";var safeNext="/dashboard";try{if(next&&!/[\\x00-\\x1f\\x7f\\\\]/.test(next)&&next.startsWith("/")&&!next.startsWith("//")){var nu2=new URL(next,location.origin);if(nu2.origin===location.origin)safeNext=nu2.pathname+nu2.search+nu2.hash;}}catch(e){}location.assign(safeNext);' +
          '}catch(err){showErr("Cannot reach CRAI server");}' +
          '};' +
          'var social=function(el){var b=el&&el.closest?el.closest("button,a"):null;if(!b)return false;' +
          'var t=(b.innerText||"").toLowerCase();' +
          'return /google|github|apple|continue with|ti\\u1ebfp t\\u1ee5c v\\u1edbi/.test(t)&&!/sign in|\\u0111\\u0103ng nh\\u1eadp|create account|\\u0111\\u0103ng k\\u00fd/.test(t)};' +
          'document.addEventListener("click",function(e){if(social(e.target)){e.preventDefault();e.stopImmediatePropagation();showErr("Please sign in with Email & Password")}},true);' +
          'document.addEventListener("submit",function(e){e.preventDefault();e.stopImmediatePropagation();submitAuth(e.target)},true);' +
          '})();</script>';
        if (text.includes('<head')) text = text.replace(/<head([^>]*)>/i, '<head$1>' + bridge);
      }
      if (p === '/login' || p === '/register' || p.startsWith('/dashboard')) {
        const uiSync =
          '<script>(function(){' +
          'var tidy=function(){try{' +
          // Never touch the DOM before React has hydrated this tree. Any textContent /
          // innerHTML / node removal earlier than that is a React #418 mismatch, and a
          // #418 on a live shell makes the error boundary take the whole page over.
          'var hyd=function(){var el=document.querySelector("main")||document.body.firstElementChild;if(!el)return false;var k=Object.keys(el);for(var i=0;i<k.length;i++){if(k[i].indexOf("__reactFiber$")===0||k[i].indexOf("__reactContainer$")===0)return true;}return false;};' +
          'if(!hyd())return;' +
          'if(location.pathname.indexOf("/login")===0||location.pathname.indexOf("/register")===0){' +
          'document.querySelectorAll("button,a").forEach(function(el){' +
          'var t=(el.innerText||"").trim().toLowerCase();' +
          'if(/^(continue with google|github|apple|ti\\u1ebfp t\\u1ee5c v\\u1edbi google)$/.test(t)||t.indexOf("referral code")>=0||t.indexOf("m\\u00e3 gi\\u1edbi thi\\u1ec7u")>=0||t.indexOf("forgot password")>=0||t.indexOf("qu\\u00ean m\\u1eadt kh\\u1ea9u")>=0){el.style.display="none";}' +
          '});' +
          'document.querySelectorAll("h1,h2").forEach(function(el){' +
          'if((el.textContent||"").indexOf("Code with Claude")>=0){el.innerHTML="AI Gateway &amp; Portal <span class=\\"text-emerald-400\\">by CRAI.</span>";}' +
          '});' +
          'document.querySelectorAll("div,span,p,li").forEach(function(el){' +
          'if(el.children.length===0){' +
          'var txt=(el.textContent||"").trim();' +
          'if(txt==="or"||txt==="ho\\u1eb7c"){var p=el.parentElement;if(p&&p.querySelectorAll("div").length<=3)p.style.display="none";}' +
          'else if(txt==="// CRAI")el.textContent="// CRAI AI PORTAL";' +
          'else if(txt.indexOf("Protected by hCaptcha")>=0){var pp=el.closest("p,div");if(pp)pp.style.display="none";}' +
          'else if(txt.indexOf("38 free models")>=0)el.textContent="39 live AI models · 100M tokens free/day";' +
          'else if(txt.indexOf("Plans from $5/mo")>=0)el.textContent="Free 100M tokens/day · PAYG 1.000đ/3.000đ · 250đ/750đ · 150đ/450đ mỗi 1M token · Gói 7 ngày 550.000đ";' +
          'else if(txt.indexOf("Sign in to CRAI")>=0)el.textContent="Manage API keys, usage logs, and AI chat in one portal";' +
          'else if(txt.indexOf("GPT-6.2 Astra is now")>=0)el.textContent="39 live models with up to 1M context window";' +
          'else if(txt.indexOf("GPT-6.2 Sol is now")>=0)el.textContent="Combo #1 smart route active";' +
          'else if(txt.indexOf("GPT-6.1 Terra is now")>=0)el.textContent="OpenAI & Anthropic SDK compatible /v1 API";' +
          '}' +
          '});' +
          '}' +
          'if(location.pathname.indexOf("/dashboard")===0){' +
          'document.querySelectorAll("a[href=\\"/dashboard/download\\"]").forEach(function(el){el.style.display="none";});' +
          'document.querySelectorAll("div").forEach(function(el){' +
          'var t=el.innerText||"";' +
          'if(t.indexOf("Claude models run only in CRAI Code")>=0&&el.offsetHeight>40&&el.offsetHeight<260&&el.querySelector("a[href*=\\"/download\\"]")){el.style.display="none";}' +
          '});' +
          'if(location.pathname.indexOf("/dashboard/settings")===0&&!window.__xk2faInit){' +
          'window.__xk2faInit=true;var _xk2faPw="",_xk2faBypass=false,_xk2faT=null;' +
          'var set2faPw=function(v){_xk2faPw=v||"";if(_xk2faT)clearTimeout(_xk2faT);if(_xk2faPw)_xk2faT=setTimeout(function(){_xk2faPw="";},60000);};' +
          'window.addEventListener("pagehide",function(){set2faPw("");});' +
          'var origFetch=window.fetch;' +
          'window.fetch=function(input,init){' +
          'try{var u=typeof input==="string"?input:(input&&input.url)||"";var uu=new URL(u,location.origin);' +
          'if(uu.origin===location.origin&&init&&String(init.method||"GET").toUpperCase()==="POST"&&(/\\/api\\/v1\\/settings\\/2fa\\/(setup|enable)$/.test(uu.pathname))&&_xk2faPw){' +
          'var b={};try{b=JSON.parse(init.body||"{}")}catch(e){b={}}' +
          'if(!b.currentPassword){b.currentPassword=_xk2faPw;init=Object.assign({},init,{body:JSON.stringify(b)});}' +
          'if(/\\/enable$/.test(uu.pathname)){return origFetch.call(this,input,init).then(function(r){if(r.ok)set2faPw("");return r;});}' +
          '}}catch(e){}' +
          'return origFetch.call(this,input,init);' +
          '};' +
          'document.addEventListener("click",function(e){' +
          'if(_xk2faBypass)return;' +
          'var btn=e.target&&e.target.closest?e.target.closest("button"):null;if(!btn)return;' +
          'var bt=(btn.innerText||"").trim().toLowerCase();' +
          'if(/^(set up 2fa|enable 2fa|b\\u1eadt 2fa|thi\\u1ebft l\\u1eadp 2fa)$/.test(bt)&&!_xk2faPw){' +
          'e.preventDefault();e.stopImmediatePropagation();' +
          'var old=document.getElementById("xk-2fa-pw-modal");if(old)old.remove();' +
          'var ov=document.createElement("div");ov.id="xk-2fa-pw-modal";' +
          'ov.style.cssText="position:fixed;inset:0;z-index:99999;background:rgba(0,0,0,0.72);display:flex;align-items:center;justify-content:center;padding:16px";' +
          'ov.innerHTML="<div style=\\"background:#111413;border:1px solid #27272a;border-radius:14px;padding:20px;max-width:380px;width:100%;color:#f4f4f5;font-family:sans-serif\\">' +
          '<div style=\\"font-size:16px;font-weight:600;margin-bottom:6px\\">Verify your password</div>' +
          '<div style=\\"font-size:13px;color:#a1a1aa;margin-bottom:14px\\">Enter your current password to continue 2FA setup.</div>' +
          '<input id=\\"xk-2fa-pw-in\\" type=\\"password\\" placeholder=\\"Current password\\" style=\\"width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #3f3f46;background:#09090b;color:#fff;font-size:14px;margin-bottom:8px\\" />' +
          '<div id=\\"xk-2fa-pw-err\\" style=\\"display:none;color:#f87171;font-size:12px;margin-bottom:10px\\"></div>' +
          '<div style=\\"display:flex;gap:8px;justify-content:flex-end;margin-top:8px\\">' +
          '<button id=\\"xk-2fa-pw-cancel\\" type=\\"button\\" style=\\"padding:8px 14px;border-radius:8px;border:1px solid #3f3f46;background:transparent;color:#e4e4e7;cursor:pointer\\">Cancel</button>' +
          '<button id=\\"xk-2fa-pw-go\\" type=\\"button\\" style=\\"padding:8px 14px;border-radius:8px;border:none;background:#22c55e;color:#052e16;font-weight:600;cursor:pointer\\">Continue</button>' +
          '</div></div>";' +
          'document.body.appendChild(ov);' +
          'var inp=document.getElementById("xk-2fa-pw-in"),errEl=document.getElementById("xk-2fa-pw-err"),go=document.getElementById("xk-2fa-pw-go"),can=document.getElementById("xk-2fa-pw-cancel");' +
          'if(inp)inp.focus();' +
          'can.onclick=function(){set2faPw("");ov.remove();};' +
          'var submitPw=async function(){' +
          'var pw=inp?inp.value:"";if(!pw){errEl.textContent="Current password required";errEl.style.display="block";return;}' +
          'go.disabled=true;errEl.style.display="none";' +
          'try{var r=await origFetch("/api/v1/settings/2fa/setup",{method:"POST",headers:{"content-type":"application/json"},credentials:"same-origin",body:JSON.stringify({currentPassword:pw})});' +
          'var j=await r.json().catch(function(){return{};});' +
          'if(!r.ok||!j.success){errEl.textContent=j.message||"Invalid password";errEl.style.display="block";go.disabled=false;return;}' +
          'set2faPw(pw);ov.remove();_xk2faBypass=true;btn.click();_xk2faBypass=false;' +
          '}catch(ex){errEl.textContent="Request failed";errEl.style.display="block";go.disabled=false;}' +
          '};' +
          'go.onclick=submitPw;' +
          'if(inp)inp.onkeydown=function(ke){if(ke.key==="Enter"){ke.preventDefault();submitPw();}};' +
          '}' +
          '},true);' +
          '}' +
          'document.querySelectorAll("[role=dialog]").forEach(function(dlg){' +
          'var dt=dlg.innerText||"";' +
          'if((dt.indexOf("What\\u2019s new")>=0||dt.indexOf("What\'s new")>=0)){' +
          // never remove or click: a node removed before hydration finishes is a #418 mismatch
          'dlg.style.display="none";' +
          'try{localStorage.setItem("xk.whatsnew.seen","1");}catch(e){}' +
          '}' +
          '});' +
          'if(location.pathname.indexOf("/dashboard/billing")!==0){var oldVc=document.getElementById("xk-vietqr-card");if(oldVc)oldVc.remove();var oldRc=document.getElementById("xk-redeem-card");if(oldRc)oldRc.remove();}' +
          'if(location.pathname.indexOf("/dashboard/billing")===0&&!document.getElementById("xk-vietqr-card")){' +
          'var mainElQ=document.querySelector("main")||document.body;' +
          'if(mainElQ){' +
          'var vc=document.createElement("div");vc.id="xk-vietqr-card";' +
          'vc.style.cssText="margin:16px 0;padding:20px;border-radius:14px;border:1px solid #27272a;background:#0d1110;color:#f4f4f5";' +
          'vc.innerHTML="<div style=\\"display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px\\">' +
          '<div><div style=\\"font-size:16px;font-weight:700;color:#4ade80\\">💳 Nạp tiền tự động VietQR & Gói Token (VND)</div>' +
          '<div style=\\"font-size:13px;color:#a1a1aa;margin-top:2px\\">Hạng 1 (1M ctx): 1.000đ/3.000đ · Hạng 2 (Bypass/NVIDIA): 250đ/750đ · Hạng 3 (Nhẹ): 150đ/450đ mỗi 1M token · Gói 7 ngày: 550.000đ</div></div>' +
          '<div id=\\"xk-vnd-bal\\" style=\\"font-size:14px;font-weight:700;padding:6px 12px;border-radius:8px;background:#14532d;color:#bbf7d0\\">Đang tải số dư...</div></div>' +
          '<div id=\\"xk-pkg-grid\\" style=\\"display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin-bottom:14px\\">' +
          '<button data-amt=\\"50000\\" class=\\"xk-pkg\\" style=\\"padding:12px;border-radius:10px;border:1px solid #27272a;background:#111615;color:#fff;cursor:pointer;text-align:left\\"><div style=\\"font-size:16px;font-weight:700\\">50.000đ</div><div style=\\"font-size:12px;color:#4ade80;margin-top:2px\\">~150–250M token</div></button>' +
          '<button data-amt=\\"100000\\" class=\\"xk-pkg\\" style=\\"padding:12px;border-radius:10px;border:1px solid #27272a;background:#111615;color:#fff;cursor:pointer;text-align:left\\"><div style=\\"font-size:16px;font-weight:700\\">100.000đ</div><div style=\\"font-size:12px;color:#4ade80;margin-top:2px\\">~300–500M token</div></button>' +
          '<button data-amt=\\"200000\\" class=\\"xk-pkg\\" style=\\"padding:12px;border-radius:10px;border:1px solid #27272a;background:#111615;color:#fff;cursor:pointer;text-align:left\\"><div style=\\"font-size:16px;font-weight:700\\">200.000đ</div><div style=\\"font-size:12px;color:#4ade80;margin-top:2px\\">~600M–1B token</div></button>' +
          '<button data-amt=\\"400000\\" class=\\"xk-pkg\\" style=\\"padding:12px;border-radius:10px;border:1px solid #27272a;background:#111615;color:#fff;cursor:pointer;text-align:left\\"><div style=\\"font-size:16px;font-weight:700\\">400.000đ</div><div style=\\"font-size:12px;color:#4ade80;margin-top:2px\\">~1.2B–2B token</div></button>' +
          '<button data-amt=\\"550000\\" class=\\"xk-pkg\\" style=\\"padding:12px;border-radius:10px;border:1px solid #22c55e;background:#0f1f17;color:#fff;cursor:pointer;text-align:left\\"><div style=\\"font-size:16px;font-weight:700;color:#4ade80\\">550.000đ</div><div style=\\"font-size:12px;color:#bbf7d0;margin-top:2px\\">Không giới hạn · 7 ngày</div></button>' +
          '</div>' +
          '<div id=\\"xk-qr-box\\" style=\\"display:none;padding:14px;border-radius:10px;border:1px solid #27272a;background:#09090b;gap:16px;align-items:center;flex-wrap:wrap\\"></div>' +
          '<div style=\\"margin-top:12px;display:flex;gap:10px;flex-wrap:wrap;align-items:center\\">' +
          '<button id=\\"xk-buy-wk\\" type=\\"button\\" style=\\"padding:9px 14px;border-radius:8px;border:none;background:#22c55e;color:#052e16;font-weight:700;cursor:pointer;font-size:13px\\">⚡ Kích hoạt Gói Không giới hạn 7 ngày (550.000đ từ ví)</button>' +
          '<span id=\\"xk-wk-msg\\" style=\\"font-size:13px;color:#a1a1aa\\"></span></div>";' +
          'mainElQ.insertBefore(vc,mainElQ.firstChild);' +
          'var qrBox=document.getElementById("xk-qr-box"),balEl=document.getElementById("xk-vnd-bal"),wkBtn=document.getElementById("xk-buy-wk"),wkMsg=document.getElementById("xk-wk-msg");' +
          'var pollT=null,cdT=null;' +
          'var stopTimers=function(){if(pollT){clearInterval(pollT);pollT=null;}if(cdT){clearInterval(cdT);cdT=null;}};' +
          'var renderOrder=function(d){' +
          'stopTimers();qrBox.style.display="flex";' +
          'if(balEl&&d.balanceVnd!=null)balEl.textContent="Số dư ví: "+Number(d.balanceVnd||0).toLocaleString("vi-VN")+"đ";' +
          'if(!d.configured||(!d.qrSvg&&!d.qrUrl)){qrBox.innerHTML="<div style=\\"color:#fbbf24;font-size:13px\\">Hệ thống chưa cấu hình tài khoản ngân hàng VietQR (Admin vào Hệ thống → VietQR).</div>";return;}' +
          'var escQ=function(s){return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/\x27/g,"&#39;");};' +
          'var rawImg=String(d.qrSvg||d.qrUrl||"");' +
          'var imgSrc=/^(?:data:image\\/svg\\+xml;|https:\\/\\/img\\.vietqr\\.io\\/)/i.test(rawImg)?rawImg:"";' +
          'qrBox.innerHTML=(imgSrc?"<img src=\\""+escQ(imgSrc)+"\\" alt=\\"VietQR\\" style=\\"width:196px;height:196px;border-radius:10px;background:#fff;padding:6px\\" />":"")+' +
          '"<div style=\\"flex:1;min-width:220px;font-size:13px;line-height:1.75\\">' +
          '<div style=\\"color:#4ade80;font-weight:700\\">📦 "+escQ(d.label)+"</div>' +
          '<div><b>Ngân hàng:</b> "+escQ(d.bankId)+" · <code style=\\"color:#4ade80\\">"+escQ(d.bankAccount)+"</code></div>"+' +
          '(d.bankOwner?"<div><b>Chủ TK:</b> "+escQ(d.bankOwner)+"</div>":"")+' +
          '"<div><b>Số tiền:</b> <span style=\\"color:#4ade80;font-weight:700\\">"+Number(d.amountVnd||0).toLocaleString("vi-VN")+"đ</span></div>' +
          '<div><b>Nội dung CK:</b> <code style=\\"padding:3px 7px;border-radius:5px;background:#18181b;color:#facc15;font-weight:700\\">"+escQ(d.memo)+"</code></div>' +
          '<div id=\\"xk-ord-st\\" style=\\"margin-top:6px;padding:6px 10px;border-radius:7px;background:#14211a;color:#bbf7d0;font-weight:600\\">⏳ Đang chờ thanh toán · Còn <span id=\\"xk-cd\\">15:00</span></div></div>";' +
          'var stEl0=document.getElementById("xk-ord-st");' +
          'if(d.status==="paid"){if(stEl0){stEl0.style.background="#14532d";stEl0.style.color="#4ade80";stEl0.textContent="✅ Thanh toán thành công (+"+Number(d.paidAmountVnd||d.amountVnd).toLocaleString("vi-VN")+"đ)!";}return;}' +
          'if(d.status==="expired"){if(stEl0){stEl0.style.background="#2b1616";stEl0.style.color="#fca5a5";stEl0.textContent="⌛ Đơn đã hết hạn 15 phút — bấm chọn gói để tạo mã mới.";}return;}' +
          'var expMs=Date.parse(d.expiresAt||"")||(Date.now()+900000);' +
          'cdT=setInterval(function(){if(!vc.isConnected){stopTimers();return;}var rem=Math.max(0,Math.floor((expMs-Date.now())/1000));var el=document.getElementById("xk-cd");if(el){var mm=String(Math.floor(rem/60)).padStart(2,"0"),ss=String(rem%60).padStart(2,"0");el.textContent=mm+":"+ss;}if(rem<=0)stopTimers();},1000);' +
          'pollT=setInterval(async function(){if(!vc.isConnected){stopTimers();return;}try{var pr=await fetch("/api/v1/billing/order/"+encodeURIComponent(d.orderCode),{credentials:"same-origin"});var pj=await pr.json().catch(function(){return{};});var od=pj&&pj.data;if(!od)return;var stEl=document.getElementById("xk-ord-st");if(od.status==="paid"){stopTimers();if(balEl)balEl.textContent="Số dư ví: "+Number(od.balanceVnd||0).toLocaleString("vi-VN")+"đ";if(stEl){stEl.style.background="#14532d";stEl.style.color="#4ade80";stEl.textContent="✅ Thanh toán thành công (+"+Number(od.paidAmountVnd||od.amountVnd).toLocaleString("vi-VN")+"đ)! Đang cập nhật...";}setTimeout(function(){location.reload();},1500);}else if(od.status==="expired"){stopTimers();if(stEl){stEl.style.background="#2b1616";stEl.style.color="#fca5a5";stEl.textContent="⌛ Đơn đã hết hạn 15 phút — bấm chọn gói để tạo mã mới.";}}}catch(e){}},3000);' +
          '};' +
          'var createOrder=async function(amt,ptype){' +
          'stopTimers();qrBox.style.display="flex";qrBox.innerHTML="<div style=\\"font-size:13px;color:#a1a1aa\\">⏳ Đang tạo mã đơn VietQR riêng...</div>";' +
          'try{var r=await fetch("/api/v1/billing/order",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({amountVnd:amt,productType:ptype||"wallet"})});var j=await r.json().catch(function(){return{};});' +
          'if(!r.ok||!j.success||!j.data){qrBox.innerHTML="<div style=\\"color:#f87171;font-size:13px\\">Vui lòng đăng nhập lại để tạo đơn thanh toán.</div>";return;}' +
          'renderOrder(j.data);' +
          '}catch(e){qrBox.innerHTML="<div style=\\"color:#f87171;font-size:13px\\">Lỗi tạo đơn VietQR.</div>";}' +
          '};' +
          'var initOrd=new URLSearchParams(location.search).get("order");' +
          'if(initOrd){' +
          'qrBox.style.display="flex";qrBox.innerHTML="<div style=\\"font-size:13px;color:#a1a1aa\\">⏳ Đang tải thông tin đơn VietQR...</div>";' +
          'fetch("/api/v1/billing/order/"+encodeURIComponent(initOrd),{credentials:"same-origin"}).then(function(r){return r.json().catch(function(){return{};}).then(function(j){return{ok:r.ok,j:j};});}).then(function(res){if(!res.ok||!res.j||!res.j.success||!res.j.data){qrBox.innerHTML="<div style=\\"color:#f87171;font-size:13px\\">Không tìm thấy đơn thanh toán hoặc phiên đăng nhập đã hết hạn.</div>";return;}renderOrder(res.j.data);}).catch(function(){qrBox.innerHTML="<div style=\\"color:#f87171;font-size:13px\\">Lỗi tải đơn VietQR.</div>";});' +
          '}' +
          'vc.querySelectorAll(".xk-pkg").forEach(function(b){b.onclick=function(){var a=Number(b.getAttribute("data-amt")||50000);createOrder(a,a===550000?"weekly_unlimited":"wallet");};});' +
          'fetch("/api/v1/billing/vietqr?amount=50000",{credentials:"same-origin"}).then(function(r){return r.json();}).then(function(j){if(j&&j.data&&balEl)balEl.textContent="Số dư ví: "+Number(j.data.balanceVnd||0).toLocaleString("vi-VN")+"đ";}).catch(function(){});' +
          'if(wkBtn)wkBtn.onclick=async function(){' +
          'wkBtn.disabled=true;wkMsg.textContent="Đang xử lý...";' +
          'try{var cr=await fetch("/api/v1/billing/checkout/balance",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({planId:"weekly_unlimited"})});' +
          'var cj=await cr.json().catch(function(){return{};});' +
          'if(!cr.ok||!cj.success){wkMsg.style.color="#f87171";wkMsg.textContent=cj.message||"Số dư ví chưa đủ 550.000đ — vui lòng nạp VietQR trước!";wkBtn.disabled=false;return;}' +
          'wkMsg.style.color="#4ade80";wkMsg.textContent="✅ Đã kích hoạt Gói Không giới hạn 7 ngày!";setTimeout(function(){location.reload();},1000);' +
          '}catch(ex){wkMsg.style.color="#f87171";wkMsg.textContent="Lỗi kết nối.";wkBtn.disabled=false;}' +
          '};' +
          '}' +
          '}' +
          'if(location.pathname.indexOf("/dashboard/billing")===0&&!document.getElementById("xk-redeem-card")){' +
          'var mainEl=document.querySelector("main")||document.body;' +
          'if(mainEl){' +
          'var rc=document.createElement("div");rc.id="xk-redeem-card";' +
          'rc.style.cssText="margin:16px 0;padding:18px;border-radius:12px;border:1px solid #27272a;background:#111413;color:#f4f4f5";' +
          'rc.innerHTML="<div style=\\"font-size:15px;font-weight:600;margin-bottom:4px\\">Redeem code</div>' +
          '<div style=\\"font-size:13px;color:#a1a1aa;margin-bottom:12px\\">Apply a promo or top-up code to your wallet balance.</div>' +
          '<div style=\\"display:flex;gap:8px;flex-wrap:wrap;align-items:center\\">' +
          '<input id=\\"xk-redeem-input\\" type=\\"text\\" placeholder=\\"Enter redeem code (e.g. TEST12)\\" style=\\"flex:1;min-width:200px;padding:9px 12px;border-radius:8px;border:1px solid #3f3f46;background:#09090b;color:#fff;font-size:14px\\" />' +
          '<button id=\\"xk-redeem-btn\\" type=\\"button\\" style=\\"padding:9px 16px;border-radius:8px;border:none;background:#22c55e;color:#052e16;font-weight:600;cursor:pointer\\">Redeem</button>' +
          '</div><div id=\\"xk-redeem-msg\\" style=\\"display:none;font-size:13px;margin-top:8px\\"></div>";' +
          'mainEl.insertBefore(rc,mainEl.firstChild);' +
          'var rIn=document.getElementById("xk-redeem-input"),rBtn=document.getElementById("xk-redeem-btn"),rMsg=document.getElementById("xk-redeem-msg");' +
          'var doRedeem=async function(){' +
          'var code=rIn?rIn.value.trim():"";if(!code){rMsg.style.color="#f87171";rMsg.textContent="Enter a redeem code";rMsg.style.display="block";return;}' +
          'rBtn.disabled=true;rMsg.style.display="none";' +
          'try{var rr=await fetch("/api/v1/billing/redeem",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({code:code})});' +
          'var rj=await rr.json().catch(function(){return{};});' +
          'if(!rr.ok||!rj.success){rMsg.style.color="#f87171";rMsg.textContent=rj.message||"Invalid redeem code";rMsg.style.display="block";rBtn.disabled=false;return;}' +
          'rMsg.style.color="#4ade80";rMsg.textContent="Redeemed $"+rj.data.amountUsd+" — Balance: $"+rj.data.balanceUsd;rMsg.style.display="block";rBtn.disabled=false;if(rIn)rIn.value="";' +
          'setTimeout(function(){location.reload();},900);' +
          '}catch(ex){rMsg.style.color="#f87171";rMsg.textContent="Request failed";rMsg.style.display="block";rBtn.disabled=false;}' +
          '};' +
          'rBtn.onclick=doRedeem;if(rIn)rIn.onkeydown=function(ke){if(ke.key==="Enter"){ke.preventDefault();doRedeem();}};' +
          '}' +
          '}' +
          'if(location.pathname.indexOf("/dashboard/settings")===0&&!document.getElementById("xk-2fa-codes-card")){' +
          'var sec=document.getElementById("security");' +
          'if(sec){' +
          // sit right under the authenticator block, not at the bottom of the section
          'var tfaBtn=Array.prototype.find.call(sec.querySelectorAll("button"),function(b){return /2fa|two-factor|authenticator|x\\u00e1c th\\u1ef1c/i.test((b.innerText||""))});' +
          'var tfaBox=tfaBtn?tfaBtn.closest("div.rounded-xl"):null;' +
          'var card=document.createElement("div");card.id="xk-2fa-codes-card";' +
          'card.style.cssText="margin-top:16px;padding:20px;border:1px solid #27272a;border-radius:12px;color:#f4f4f5;scroll-margin-top:24px";' +
          'card.innerHTML="<div style=\\"display:flex;align-items:flex-start;justify-content:space-between;gap:16px\\">' +
          '<div><div style=\\"font-size:14px;font-weight:600\\">Backup codes</div>' +
          '<div id=\\"xk-2fa-codes-left\\" style=\\"font-size:12px;color:#a1a1aa;margin-top:2px\\">Checking…</div></div>' +
          '<button id=\\"xk-2fa-regen-btn\\" type=\\"button\\" style=\\"padding:7px 14px;border-radius:8px;border:1px solid #3f3f46;background:transparent;color:#e4e4e7;font-size:13px;cursor:pointer\\">Regenerate</button>' +
          '</div><div id=\\"xk-2fa-regen-body\\" style=\\"display:none;margin-top:14px\\"></div>";' +
          'if(tfaBox&&tfaBox.parentElement)tfaBox.parentElement.insertBefore(card,tfaBox.nextSibling);else sec.appendChild(card);' +
          'var leftEl=document.getElementById("xk-2fa-codes-left"),rBtn=document.getElementById("xk-2fa-regen-btn"),rBody=document.getElementById("xk-2fa-regen-body");' +
          'var st=null;' +
          'var paint=function(){' +
          'if(!st||!st.totpEnabled){leftEl.textContent="Enable 2FA first.";rBtn.style.display="none";return;}' +
          'var n=st.backupCodesRemaining||0;' +
          'leftEl.textContent=n+" of 8 unused"+(n<=2?" — running low, regenerate now":"");' +
          'rBtn.style.display="";' +
          '};' +
          'fetch("/api/v1/settings/2fa",{credentials:"same-origin"}).then(function(r){return r.json()}).then(function(j){if(j&&j.data){st=j.data;paint();}}).catch(function(){leftEl.textContent="Could not load 2FA state";});' +
          'rBtn.onclick=function(){' +
          'rBody.style.display="block";' +
          'rBody.innerHTML="<div style=\\"font-size:12px;color:#a1a1aa;margin-bottom:8px\\">Confirm with a current authenticator code or one unused backup code. All old backup codes are invalidated.</div>' +
          '<div style=\\"display:flex;gap:8px;flex-wrap:wrap;align-items:center\\">' +
          '<input id=\\"xk-2fa-regen-code\\" type=\\"text\\" autocomplete=\\"one-time-code\\" placeholder=\\"123456 or backup code\\" style=\\"flex:1;min-width:200px;padding:9px 12px;border-radius:8px;border:1px solid #3f3f46;background:#09090b;color:#fff;font-size:14px\\" />' +
          '<button id=\\"xk-2fa-regen-go\\" type=\\"button\\" style=\\"padding:9px 16px;border-radius:8px;border:none;background:#22c55e;color:#052e16;font-weight:600;cursor:pointer\\">Generate</button>' +
          '<button id=\\"xk-2fa-regen-cancel\\" type=\\"button\\" style=\\"padding:9px 14px;border-radius:8px;border:1px solid #3f3f46;background:transparent;color:#e4e4e7;cursor:pointer\\">Cancel</button>' +
          '</div><div id=\\"xk-2fa-regen-msg\\" style=\\"display:none;font-size:13px;margin-top:10px\\"></div>";' +
          'var gIn=document.getElementById("xk-2fa-regen-code"),gGo=document.getElementById("xk-2fa-regen-go"),gCan=document.getElementById("xk-2fa-regen-cancel"),gMsg=document.getElementById("xk-2fa-regen-msg");' +
          'if(gIn)gIn.focus();' +
          'gCan.onclick=function(){rBody.style.display="none";rBody.innerHTML="";};' +
          'var doRegen=async function(){' +
          'var code=gIn?gIn.value.trim():"";' +
          'if(!code){gMsg.style.color="#f87171";gMsg.textContent="Enter a 2FA or backup code";gMsg.style.display="block";return;}' +
          'gGo.disabled=true;gMsg.style.display="none";' +
          'try{var rr=await fetch("/api/v1/settings/2fa/backup-codes/regenerate",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({code:code})});' +
          'var rj=await rr.json().catch(function(){return{};});' +
          'if(!rr.ok||!rj.success){gMsg.style.color="#f87171";gMsg.textContent=rj.message||"Could not regenerate";gMsg.style.display="block";gGo.disabled=false;return;}' +
          'var codes=rj.data.backupCodes||[];' +
          'if(st)st.backupCodesRemaining=codes.length;paint();' +
          'rBody.innerHTML="<div style=\\"font-size:12px;color:#a1a1aa;margin-bottom:8px\\">Save these now — they are shown once.</div>' +
          '<pre style=\\"margin:0;padding:12px;border-radius:8px;background:#09090b;border:1px solid #27272a;font-size:13px;line-height:1.7;color:#e4e4e7\\">"+codes.join("\\n")+"</pre>";' +
          '}catch(ex){gMsg.style.color="#f87171";gMsg.textContent="Request failed";gMsg.style.display="block";gGo.disabled=false;}' +
          '};' +
          'gGo.onclick=doRegen;if(gIn)gIn.onkeydown=function(ke){if(ke.key==="Enter"){ke.preventDefault();doRegen();}};' +
          '};' +
          '}' +
          '}' +
          'if(location.pathname.indexOf("/dashboard")===0){' +
          'var stripNew=function(){' +
          'document.querySelectorAll("a[href=\\"/dashboard/announcements\\"],a[href=\\"/dashboard/affiliate\\"]").forEach(function(a){' +
          'a.querySelectorAll("span").forEach(function(sp){if((sp.textContent||"").trim()==="New"||(sp.textContent||"").trim()==="M\\u1edbi")sp.style.display="none";});' +
          '});' +
          '};' +
          'if(!window.__xkAnnStateFetched){' +
          'window.__xkAnnStateFetched=true;' +
          'fetch("/api/v1/announcements/state",{credentials:"same-origin"}).then(function(r){return r.json()}).then(function(j){' +
          'if(j&&j.data&&j.data.hasUnread)return;' +
          'window.__xkAnnCleared=true;stripNew();' +
          'setTimeout(stripNew,600);setTimeout(stripNew,1800);' +
          '}).catch(function(){});' +
          '}' +
          'if(location.pathname.indexOf("/dashboard/announcements")===0&&!window.__xkAnnReadSent){' +
          'window.__xkAnnReadSent=true;window.__xkAnnCleared=true;' +
          'fetch("/api/v1/announcements/read",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:"{}"}).then(function(){stripNew();setTimeout(stripNew,800);}).catch(function(){});' +
          '}else if(window.__xkAnnCleared){stripNew();}' +
          '}' +
          'if(location.pathname.indexOf("/dashboard")===0){' +
          'var seenGreet=false;' +
          'document.querySelectorAll("main h1,main h2").forEach(function(h){' +
          'var ht=(h.textContent||"").trim();' +
          'if(ht.indexOf("Xin ch\\u00e0o")===0||ht.indexOf("Welcome back")===0||ht.indexOf("Hello,")===0){' +
          'if(!seenGreet){seenGreet=true;}else{var w=h.parentElement;if(w&&(w.innerText||"").length<180){w.style.display="none";}else{h.style.display="none";}}' +
          '}' +
          '});' +
          'var pDash=location.pathname.replace(/\\/+$/,"")||"/";' +
          'if(pDash!=="/dashboard"){var oldTg=document.getElementById("xk-tg-verify-card");if(oldTg)oldTg.remove();}' +
          'var renderTgBox=function(d){' +
          'if(!d||pDash!=="/dashboard")return;' +
          'var m=document.querySelector("main")||document.body;if(!m||document.getElementById("xk-tg-verify-card"))return;' +
          'var h1=m.querySelector("h1");var host=(h1&&h1.parentElement&&h1.parentElement.parentElement&&m.contains(h1.parentElement.parentElement))?h1.parentElement.parentElement:m;' +
          'if(host!==m){var cs=getComputedStyle(host);if(cs.display==="flex"&&cs.flexDirection!=="column"&&host.parentElement&&m.contains(host.parentElement))host=host.parentElement;}' +
          'var box=document.createElement("div");box.id="xk-tg-verify-card";' +
          'if(d.verified){' +
          'box.style.cssText="margin:0 0 14px 0;padding:10px 14px;border-radius:12px;border:1px solid rgba(34,197,94,0.35);background:rgba(34,197,94,0.08);color:#86efac;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;font-size:13px";' +
          'var un=d.username?" (@"+String(d.username).replace(/[<>&"]/g,"")+")":"";' +
          'box.innerHTML="<span><b>✅ Đã xác thực Telegram"+un+"</b> · Đã mở khóa hạn mức Free 100M token/ngày</span>";' +
          'host.insertBefore(box,host.firstChild);return;' +
          '}' +
          'if(!d.linkCode)return;' +
          'box.style.cssText="margin:0 0 14px 0;padding:14px 16px;border-radius:12px;border:1px solid rgba(250,204,21,0.35);background:rgba(250,204,21,0.08);color:#fef08a;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;font-size:13px";' +
          'var bot=encodeURIComponent(String(d.botUsername||"CrackSteam_BypassBot"));var lc=encodeURIComponent("link_"+String(d.linkCode));' +
          'box.innerHTML="<div><b>🔒 Xác thực Telegram để mở khóa Free 100M token/ngày</b><div style=\\"color:#d4d4d8;margin-top:3px\\">Liên kết tài khoản Telegram để kích hoạt gói Free. Mã: <code style=\\"color:#4ade80;font-weight:700\\">/link "+String(d.linkCode).replace(/[<>&"]/g,"")+"</code></div></div>"+' +
          '"<div style=\\"display:flex;gap:8px;align-items:center\\"><a href=\\"https://t.me/"+bot+"?start="+lc+"\\" style=\\"padding:7px 14px;border-radius:8px;background:#22c55e;color:#052e16;font-weight:700;text-decoration:none\\">🔗 Xác thực Telegram ngay</a>"+' +
          '"<button type=\\"button\\" id=\\"xk-tg-recheck\\" style=\\"padding:7px 12px;border-radius:8px;border:1px solid #3f3f46;background:#18181b;color:#e4e4e7;cursor:pointer\\">🔄 Kiểm tra lại</button></div>";' +
          'host.insertBefore(box,host.firstChild);' +
          'var btn=document.getElementById("xk-tg-recheck");if(btn)btn.onclick=function(){location.reload();};' +
          'if(!window.__xkTgPoll){window.__xkTgPoll=setInterval(function(){fetch("/api/v1/me/telegram/status",{credentials:"same-origin"}).then(function(r){return r.json();}).then(function(pj){if(pj&&pj.data&&pj.data.verified){clearInterval(window.__xkTgPoll);window.__xkTgData=pj.data;var el=document.getElementById("xk-tg-verify-card");if(el){el.style.borderColor="rgba(34,197,94,0.5)";el.style.background="rgba(34,197,94,0.12)";el.style.color="#86efac";el.innerHTML="<b>✅ Đã xác thực Telegram thành công! Đang mở khóa...</b>";}setTimeout(function(){location.reload();},1000);}}).catch(function(){});},3000);}' +
          '};' +
          'if(window.__xkTgData){renderTgBox(window.__xkTgData);}' +
          'else if(!window.__xkTgGateDone){' +
          'window.__xkTgGateDone=true;' +
          'fetch("/api/v1/me/telegram/status",{credentials:"same-origin"}).then(function(r){return r.json();}).then(function(j){window.__xkTgData=j&&j.data;renderTgBox(window.__xkTgData);setTimeout(function(){renderTgBox(window.__xkTgData);},500);setTimeout(function(){renderTgBox(window.__xkTgData);},1500);}).catch(function(){});' +
          '}' +
          '}' +
          'if(location.pathname.indexOf("/dashboard/chat")===0){' +
          'document.querySelectorAll("button,[role=tab]").forEach(function(el){' +
          'var t=(el.innerText||"").trim();' +
          'if(t==="Speech"||t==="Images"){el.style.display="none";}' +
          '});' +
          '}' +
          'if(location.pathname.indexOf("/dashboard/pricing")===0){' +
          'document.querySelectorAll("li,p,span,div").forEach(function(el){' +
          'if(el.children.length===0){' +
          'var txt=(el.textContent||"").trim();' +
          'if(txt.indexOf("Claude: in CRAI Code")>=0||txt==="CRAI Code desktop + CLI"){var li=el.closest("li")||el;li.style.display="none";}' +
          'else if(txt==="Try CRAI Code and free models.")el.textContent="Free 100M tokens/day · 39 live AI models on CRAI.";' +
          'else if(txt.indexOf("38 free models")>=0)el.textContent="39 live CRAI models · 100M tokens free/day · PAYG 1.000đ/3.000đ · 250đ/750đ · 150đ/450đ mỗi 1M · Gói 7 ngày 550.000đ";' +
          'else if(txt.indexOf("tokens a day")>=0)el.textContent="Free 100M tokens/day · PAYG 1.000đ/3.000đ · 250đ/750đ · 150đ/450đ mỗi 1M · Gói 7 ngày 550.000đ";' +
          'else if(txt.indexOf("sales@crai.dpdns.org")>=0||txt.indexOf("more than $1,000 a month")>=0){var sec=el.closest("[aria-label=Enterprise],section,div.rounded-xl,div.rounded-2xl");if(sec&&sec.innerText.indexOf("Contact sales")>=0&&sec.innerText.length<600)sec.style.display="none";}' +
          '}' +
          '});' +
          '}' +
          '}' +
          '}catch(e){}};' +
          'window.addEventListener("load",function(){tidy();setTimeout(tidy,250);setTimeout(tidy,900);setTimeout(tidy,1800);' +
          'try{var mo=new MutationObserver(function(){tidy();});mo.observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:["src"]});}catch(e){}' +
          '});' +
          '})();</script>';
        if (text.includes('<head')) text = text.replace(/<head([^>]*)>/i, (_, attrs) => '<head' + attrs + '>' + uiSync);

        // The usage page bakes its 30-day range label into the prerendered HTML at
        // build time ("Nov 6, 2026 – Dec 5, 2026"). The client recomputes that label
        // from `new Date()` while hydrating, so one day later the text differs and
        // React throws #418 args[]=text, which hands the page to the error boundary.
        // Re-render the label for today so the markup matches the hydration render.
        if (p === '/dashboard/api/usage') {
          const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
          const label = (d) => `${MON[d.getMonth()]} ${d.getDate()}, ${d.getFullYear()}`;
          const now = new Date();
          const from = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 29);
          const fresh = `${label(from)} \u2013 ${label(now)}`;
          text = text.replace(/[A-Z][a-z]{2} \d{1,2}, \d{4} \u2013 [A-Z][a-z]{2} \d{1,2}, \d{4}/g, fresh);
        }
      }
      if (sessionUser) {
        // Only touch the avatar attribute. Rewriting email/name text here changes the
        // pre-rendered payload length and produces a React #418 hydration mismatch on
        // pages whose shell already carries the member string (e.g. /dashboard/api/usage).
        // Use the avatar from the authenticated session and leave the rendered text intact.
        const clean = (s) => String(s || '').replace(/[<>&"'\\\r\n\u2028\u2029]/g, '');
        text = text.replace(/\\"avatarUrl\\":\\"[^"]*\\"/g, `\\"avatarUrl\\":${sessionUser.avatarUrl ? '\\"' + clean(sessionUser.avatarUrl) + '\\"' : 'null'}`);
      }
      body = Buffer.from(text, 'utf8');
    }
    res.writeHead(200, headers);
    res.end(body);
  } catch (e) {
    console.error('[serve]', e);
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
    }
    if (!res.writableEnded) res.end(res.headersSent ? '' : 'Internal Server Error');
  }
});

attachNodeHub(server);

// Outlast cloudflared's 90s keep-alive pool to avoid ECONNRESET between requests.
server.keepAliveTimeout = 120_000;
server.headersTimeout = 125_000;
// Limit the time to receive a request. SSE responses use the proxy's own timeout.
server.requestTimeout = 300_000;

server.listen(PORT, () => {
  console.log(`serving ${ROOT}`);
  console.log(`http://localhost:${PORT}`);
});
