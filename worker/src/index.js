// EnduroWorx media Worker
//  POST /upload?job=<jobId>&ext=<jpg|mp4|mov|...>   (staff only: Firebase ID token in Authorization: Bearer ...)
//        body = the file. Returns {key, url}.
//  POST /bin  {keys:[...]}  (staff only) moves files to bin/, where they're removed for good after 30 days
//  GET  /m/<key>   serves the file to anyone with the link (keys are long and random). Supports Range for video.
//        Also serves invoice PDFs (inv/<36 hex>/<invoice no>.pdf, made by POST /qb/pdf).
//  Cron (wrangler.toml [triggers]): 23:30 and 01:30 SA time, starts the nightly backup in the
//        enduroworx-backups repo (needs the secret GH_BACKUP_TOKEN: fine-grained, that repo only, Actions read & write).
//  /qb/...  QuickBooks Online link: see src/qb.js
// Clean-up is done by R2 lifecycle rules (worker/lifecycle.json): img/ and vid/ 2 years, bin/ 30 days; sto/ kept.
import {handleQb, nightlyItemSync} from './qb.js';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const VIDEO = new Set(['mp4','mov','m4v','webm']);
const KEY_RE = /^(jobs|img|vid|sto)\/[A-Za-z0-9_-]+\/[a-z0-9]+-[a-z0-9]+\.[a-z0-9]+$/;
const INV_RE = /^inv\/[a-f0-9]{36}\/[A-Za-z0-9-]{1,24}\.pdf$/;
const TYPES = {jpg:'image/jpeg', jpeg:'image/jpeg', png:'image/png', webp:'image/webp', heic:'image/heic',
               mp4:'video/mp4', mov:'video/quicktime', m4v:'video/x-m4v', webm:'video/webm', pdf:'application/pdf'};
const PDF_MAX = 2 * 1024 * 1024;   // PDFs in a job's Photos section: up to 2 MB
let jwksCache = null;

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(startNightlyBackup(env));
    ctx.waitUntil(nightlyItemSync(env));
  },
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = corsHeaders(req, env);
    if (req.method === 'OPTIONS') return new Response(null, {status: 204, headers: cors});
    try {
      if (req.method === 'POST' && url.pathname === '/upload') return await upload(req, env, url, cors);
      if (req.method === 'POST' && url.pathname === '/bin') return await bin(req, env, cors);
      if ((req.method === 'GET' || req.method === 'HEAD') && url.pathname.startsWith('/m/')) return await serve(req, env, url);
      if (url.pathname.startsWith('/qb/')) return await handleQb(req, env, url, cors, () => verifyStaff(req, env));
      if (url.pathname === '/') return new Response('EnduroWorx media', {headers: cors});
      return json({error: 'Not found'}, 404, cors);
    } catch (e) {
      return json({error: e.message || 'Error'}, e.status || 500, cors);
    }
  }
};

function corsHeaders(req, env) {
  const origin = req.headers.get('Origin') || '';
  const ok = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const h = {'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Authorization, Content-Type',
             'Access-Control-Max-Age': '86400', 'Vary': 'Origin'};
  if (ok.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) h['Access-Control-Allow-Origin'] = origin;
  return h;
}
const json = (o, status, headers) => new Response(JSON.stringify(o), {status, headers: {...headers, 'Content-Type': 'application/json'}});
const fail = (msg, status) => Object.assign(new Error(msg), {status});

async function upload(req, env, url, cors) {
  const who = await verifyStaff(req, env);
  const job = url.searchParams.get('job') || '';
  const ext = (url.searchParams.get('ext') || '').toLowerCase();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(job)) throw fail('Bad job id', 400);
  if (!TYPES[ext]) throw fail('That file type is not allowed', 415);
  const max = Number(env.MAX_MB || 95) * 1024 * 1024;
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > max) throw fail(`File too big (max ${env.MAX_MB || 95} MB)`, 413);
  if (ext === 'pdf' && len > PDF_MAX) throw fail('PDF too big (max 2 MB)', 413);
  // Stored bikes' files (group=sto) go under sto/, which has no clean-up rule: kept as long as the storage record.
  // Job videos (and their preview pictures, group=vid) go under vid/, everything else under img/ (both 2 years).
  const g = url.searchParams.get('group');
  const group = g === 'sto' ? 'sto' : VIDEO.has(ext) || g === 'vid' ? 'vid' : 'img';
  const key = `${group}/${job}/${Date.now().toString(36)}-${rand(16)}.${ext}`;
  const obj = await env.MEDIA.put(key, req.body, {
    httpMetadata: {contentType: TYPES[ext], cacheControl: 'public, max-age=31536000, immutable'},
    customMetadata: {by: who, job}
  });
  if (obj.size > max) { await env.MEDIA.delete(key); throw fail('File too big', 413); }
  if (ext === 'pdf' && obj.size > PDF_MAX) { await env.MEDIA.delete(key); throw fail('PDF too big (max 2 MB)', 413); }
  return json({key, url: `${url.origin}/m/${key}`, size: obj.size}, 200, cors);
}

async function bin(req, env, cors) {
  const who = await verifyStaff(req, env);
  let keys = [];
  try { keys = (await req.json()).keys || []; } catch (e) {}
  keys = keys.filter(k => typeof k === 'string' && KEY_RE.test(k)).slice(0, 10);
  let moved = 0;
  for (const k of keys) {
    const obj = await env.MEDIA.get(k);
    if (!obj) continue;
    await env.MEDIA.put('bin/' + k, obj.body, {httpMetadata: obj.httpMetadata, customMetadata: {...obj.customMetadata, binnedBy: who}});
    await env.MEDIA.delete(k);
    moved++;
  }
  return json({moved}, 200, cors);
}

async function serve(req, env, url) {
  const key = decodeURIComponent(url.pathname.slice(3));
  if (!KEY_RE.test(key) && !INV_RE.test(key)) return new Response('Not found', {status: 404});
  const range = req.headers.get('Range');
  const obj = await env.MEDIA.get(key, range ? {range: req.headers} : {});
  if (!obj) return new Response('Not found', {status: 404});
  const h = new Headers();
  obj.writeHttpMetadata(h);
  h.set('ETag', obj.httpEtag);
  h.set('Accept-Ranges', 'bytes');
  h.set('Access-Control-Allow-Origin', '*');
  if (range && obj.range) {
    const start = obj.range.offset ?? 0, end = start + (obj.range.length ?? obj.size - start) - 1;
    h.set('Content-Range', `bytes ${start}-${end}/${obj.size}`);
    h.set('Content-Length', String(end - start + 1));
    return new Response(req.method === 'HEAD' ? null : obj.body, {status: 206, headers: h});
  }
  h.set('Content-Length', String(obj.size));
  return new Response(req.method === 'HEAD' ? null : obj.body, {headers: h});
}

function rand(n) {
  const a = crypto.getRandomValues(new Uint8Array(n));
  return [...a].map(b => (b % 36).toString(36)).join('');
}

// ---- Firebase ID token check (same rules as firestore.rules isStaff) ----
async function verifyStaff(req, env) {
  const tok = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  if (!tok) throw fail('Sign in first', 401);
  const [h64, p64, s64] = tok.split('.');
  if (!s64) throw fail('Bad sign-in token', 401);
  const head = JSON.parse(b64text(h64)), p = JSON.parse(b64text(p64));
  const pid = env.FIREBASE_PROJECT_ID, now = Date.now() / 1000;
  if (head.alg !== 'RS256') throw fail('Bad sign-in token', 401);
  if (p.aud !== pid || p.iss !== `https://securetoken.google.com/${pid}`) throw fail('Bad sign-in token', 401);
  if (!(p.exp > now - 60) || !(p.iat < now + 300)) throw fail('Sign-in expired, refresh the page', 401);
  const key = await publicKey(head.kid, env);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64bytes(s64), new TextEncoder().encode(`${h64}.${p64}`));
  if (!ok) throw fail('Bad sign-in token', 401);
  const staff = (env.STAFF || '').split(',').map(s => s.trim());
  const email = p.email_verified === true ? String(p.email || '').toLowerCase() : '';
  const phone = p.phone_number || '';
  if (!(email && staff.includes(email)) && !(phone && staff.includes(phone))) throw fail('Staff only', 403);
  return email || phone;
}
async function publicKey(kid, env) {
  if (!jwksCache || jwksCache.until < Date.now() || !jwksCache.keys[kid]) {
    const r = env.JWKS_OVERRIDE ? {ok: true, json: async () => JSON.parse(env.JWKS_OVERRIDE)} : await fetch(JWKS_URL);
    if (!r.ok) throw fail('Could not check sign-in', 503);
    const {keys} = await r.json(), out = {};
    for (const k of keys) out[k.kid] = await crypto.subtle.importKey('jwk', k, {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'}, false, ['verify']);
    jwksCache = {keys: out, until: Date.now() + 3600e3};
  }
  const k = jwksCache.keys[kid];
  if (!k) throw fail('Bad sign-in token', 401);
  return k;
}
function b64bytes(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); const b = atob(s + '='.repeat((4 - s.length % 4) % 4)); return Uint8Array.from(b, c => c.charCodeAt(0)); }
function b64text(s) { return new TextDecoder().decode(b64bytes(s)); }

// Starts the nightly backup workflow (GitHub's own schedule runs hours late; Cloudflare's is on time).
// The workflow skips itself if the night's backup already ran, so the 01:30 call is just a retry.
async function startNightlyBackup(env) {
  if (!env.GH_BACKUP_TOKEN) throw new Error('Nightly backup not started: the GH_BACKUP_TOKEN secret is missing');
  const url = `https://api.github.com/repos/${env.BACKUP_REPO}/actions/workflows/nightly-backup.yml/dispatches`;
  let last = '';
  for (let attempt = 1; attempt <= 3; attempt++) {
    const r = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.GH_BACKUP_TOKEN}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'enduroworx-media-worker',
      },
      body: JSON.stringify({ref: 'main', inputs: {reason: 'night'}}),
    });
    if (r.status === 204) { console.log('Nightly backup started'); return; }
    last = `${r.status} ${await r.text()}`;
    if (r.status === 401 || r.status === 403 || r.status === 404) break;   // bad/expired token: retrying won't help
    await new Promise(res => setTimeout(res, 20000));
  }
  throw new Error(`Nightly backup not started. GitHub said: ${last}`);
}
