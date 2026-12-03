// QuickBooks Online link (Erik's books)
//  POST /qb/connect     {return}  (staff)  -> {url}: open it to log in to QuickBooks and allow access
//  GET  /qb/callback    Intuit sends the browser back here; we keep the login and return to the app (?qb=connected)
//  GET  /qb/status      (staff)  connected?, company name, sandbox/production, last parts-list sync
//  POST /qb/disconnect  (staff)  revokes the login and deletes it and the synced products list
//  POST /qb/invoice     (staff)  {jobNo, customer:{name,email,cell}, bike, lines:[{kind:'labour'|'part'|'storage', desc, qty, rate}], dueDays,
//                                 title?, note?}   (title/note: storage invoices, e.g. "Storage Nov 2026 · KTM 690")
//                       -> creates the invoice (and the customer if new). Safe to repeat: an existing invoice with the
//                          same number (EW-1001, or a storage number like ST2611-K7F3Q2) is returned instead of a second one.
//  POST /qb/pdf        (staff)  {id, docNumber} -> {url}: QuickBooks' own PDF of the invoice (Erik's invoice style:
//                                 logo, bank details), kept at a fixed unguessable /m/inv/... address for the customer.
//                                 Calling it again refreshes the same address with the latest copy.
//  GET  /qb/errors      (staff)  -> {errors:[{t, where, status, code, detail, tid}]}: the last 200 QuickBooks errors (for support)
//  GET  /qb/items       (staff)  the products/services list from the nightly sync
//  POST /qb/sync        (staff)  sync the products/services list now
//  Cron: the 23:30 run syncs the products list (01:30 retries only if 23:30 didn't work).
//
// Keys (Worker secrets, uploaded from GitHub secrets by the deploy workflow):
//   QB_CLIENT_ID_DEV / QB_CLIENT_SECRET_DEV    used while QB_ENV = "sandbox" (wrangler.toml)
//   QB_CLIENT_ID_PROD / QB_CLIENT_SECRET_PROD  used once QB_ENV = "production"
// The QuickBooks login is kept in R2 at qb/connection.json. /m/ never serves qb/, and no clean-up rule touches it.

const AUTH_URL = 'https://appcenter.intuit.com/connect/oauth2';
const TOKEN_URL = 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer';
const REVOKE_URL = 'https://developer.api.intuit.com/v2/oauth2/tokens/revoke';
const SCOPE = 'com.intuit.quickbooks.accounting';
const MINOR = '75';
const CONN_KEY = 'qb/connection.json';
const ITEMS_KEY = 'qb/items.json';
const RETURN_PATHS = ['/', '/index.html', '/preview', '/preview.html', '/alternative', '/alternative.html'];

const json = (o, status, headers) => new Response(JSON.stringify(o), {status, headers: {...headers, 'Content-Type': 'application/json'}});
const fail = (msg, status) => Object.assign(new Error(msg), {status});
const enc = s => new TextEncoder().encode(s);
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(atob(s + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)); };
const round2 = n => Math.round((n + Number.EPSILON) * 100) / 100;
// QuickBooks query strings: 'O\'Brien'
const q = s => `'${String(s).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
const saDate = (plusDays = 0) => new Date(Date.now() + plusDays * 864e5).toLocaleDateString('en-CA', {timeZone: 'Africa/Johannesburg'});

function cfg(env) {
  const prod = env.QB_ENV === 'production';
  const id = prod ? env.QB_CLIENT_ID_PROD : env.QB_CLIENT_ID_DEV;
  const secret = prod ? env.QB_CLIENT_SECRET_PROD : env.QB_CLIENT_SECRET_DEV;
  return {
    prod, mode: prod ? 'production' : 'sandbox', id, secret, keys: !!(id && secret),
    api: prod ? 'https://quickbooks.api.intuit.com' : 'https://sandbox-quickbooks.api.intuit.com',
    web: prod ? 'https://qbo.intuit.com' : 'https://app.sandbox.qbo.intuit.com',
    labour: env.QB_LABOUR_ITEM || 'Labour',
    parts: env.QB_PARTS_ITEM || 'Bike Parts',
    storage: env.QB_STORAGE_ITEM || 'Storage',
  };
}
function needKeys(c) {
  if (!c.keys) throw fail(`QuickBooks isn't set up yet: the ${c.prod ? 'production' : 'development'} keys are missing`, 503);
  return c;
}

export async function handleQb(req, env, url, cors, verifyStaff) {
  const p = url.pathname, m = req.method;
  if (m === 'GET' && p === '/qb/callback') return callback(env, url);
  const who = await verifyStaff();
  if (m === 'POST' && p === '/qb/connect') return json(await connectUrl(req, env, url, who), 200, cors);
  if (m === 'GET' && p === '/qb/status') return json(await status(env), 200, cors);
  if (m === 'POST' && p === '/qb/disconnect') return json(await disconnect(env), 200, cors);
  if (m === 'POST' && p === '/qb/invoice') return json(await createInvoice(req, env, who), 200, cors);
  if (m === 'POST' && p === '/qb/pdf') return json(await invoicePdf(req, env, url), 200, cors);
  if (m === 'GET' && p === '/qb/errors') return json(await errorLog(env), 200, cors);
  if (m === 'GET' && p === '/qb/items') {
    const o = await env.MEDIA.get(ITEMS_KEY);
    return json(o ? await o.json() : {syncedAt: 0, items: []}, 200, cors);
  }
  if (m === 'POST' && p === '/qb/sync') return json(await syncItems(env), 200, cors);
  return json({error: 'Not found'}, 404, cors);
}

// ---------- Connecting (OAuth) ----------
async function hmacKey(c) {
  return crypto.subtle.importKey('raw', enc(c.secret), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign', 'verify']);
}
function returnUrl(env, raw) {
  let u;
  try { u = new URL(raw); } catch (e) { throw fail('Bad return address', 400); }
  const ok = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const local = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(u.origin);
  if (!ok.includes(u.origin) && !local) throw fail('Bad return address', 400);
  if (!RETURN_PATHS.includes(u.pathname)) throw fail('Bad return address', 400);
  return u.origin + u.pathname;
}
async function connectUrl(req, env, url, who) {
  const c = needKeys(cfg(env));
  let body = {};
  try { body = await req.json(); } catch (e) {}
  const ret = returnUrl(env, body.return || '');
  const data = b64url(enc(JSON.stringify({by: who, ret, exp: Date.now() + 15 * 60e3, mode: c.mode})));
  const sig = b64url(await crypto.subtle.sign('HMAC', await hmacKey(c), enc(data)));
  const u = new URL(AUTH_URL);
  u.search = new URLSearchParams({client_id: c.id, response_type: 'code', scope: SCOPE,
                                  redirect_uri: `${url.origin}/qb/callback`, state: `${data}.${sig}`}).toString();
  return {url: u.toString()};
}
async function callback(env, url) {
  const c = cfg(env);
  const page = (msg, status = 400) => new Response(
    `<!doctype html><meta name="viewport" content="width=device-width"><title>QuickBooks</title>
<body style="font-family:system-ui;padding:24px;max-width:520px"><h2>QuickBooks</h2><p>${msg.replace(/</g, '&lt;')}</p>
<p>Close this tab and go back to the job board.</p></body>`, {status, headers: {'Content-Type': 'text/html; charset=utf-8'}});
  if (!c.keys) return page('QuickBooks keys are not set up on the server yet.', 503);
  const [data, sig] = (url.searchParams.get('state') || '').split('.');
  let st = null;
  try {
    if (data && sig && await crypto.subtle.verify('HMAC', await hmacKey(c), unb64url(sig), enc(data)))
      st = JSON.parse(new TextDecoder().decode(unb64url(data)));
  } catch (e) {}
  if (!st || st.exp < Date.now() || st.mode !== c.mode) return page('This QuickBooks link has expired. Start again from the job board.');
  const back = (qs) => Response.redirect(`${st.ret}?${new URLSearchParams(qs)}`, 302);
  const err = url.searchParams.get('error');
  if (err) return back({qb: 'error', msg: err === 'access_denied' ? 'QuickBooks access was not allowed' : err});
  const code = url.searchParams.get('code'), realmId = url.searchParams.get('realmId');
  if (!code || !realmId) return back({qb: 'error', msg: 'QuickBooks did not send a login code'});
  try {
    const t = await tokenCall(c, {grant_type: 'authorization_code', code, redirect_uri: `${url.origin}/qb/callback`}, env);
    const conn = {mode: c.mode, realmId, connectedAt: Date.now(), connectedBy: st.by, ...tokenFields(t)};
    // Company name, and whether custom invoice numbers are on (needed for EW-1001 to be the invoice number)
    const info = await api(env, c, conn, 'GET', `companyinfo/${realmId}`);
    conn.company = info.CompanyInfo?.CompanyName || '';
    conn.country = info.CompanyInfo?.Country || '';
    try {
      const pref = await api(env, c, conn, 'GET', 'preferences');
      conn.customNumbers = pref.Preferences?.SalesFormsPrefs?.CustomTxnNumbers === true;
    } catch (e) { conn.customNumbers = null; }
    await saveConn(env, conn);
    return back({qb: 'connected'});
  } catch (e) {
    return back({qb: 'error', msg: e.message || 'Could not connect to QuickBooks'});
  }
}

// ---------- Tokens ----------
function tokenFields(t) {
  const now = Date.now();
  return {access: t.access_token, accessExp: now + (t.expires_in || 3600) * 1000,
          refresh: t.refresh_token, refreshExp: now + (t.x_refresh_token_expires_in || 8640000) * 1000};
}
async function tokenCall(c, params, env) {
  const r = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: {Authorization: 'Basic ' + btoa(`${c.id}:${c.secret}`), Accept: 'application/json',
              'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams(params).toString(),
  });
  const t = await r.json().catch(() => ({}));
  if (!r.ok || !t.access_token) {
    if (env) await logError(env, {where: `token ${params.grant_type}`, status: r.status, code: t.error || '', tid: r.headers.get('intuit_tid') || ''});
    if (t.error === 'invalid_grant') throw fail('The QuickBooks login has expired. Tap "Connect to QuickBooks" again.', 409);
    throw fail(`QuickBooks login failed (${t.error || r.status})`, 502);
  }
  return t;
}
async function saveConn(env, conn) {
  await env.MEDIA.put(CONN_KEY, JSON.stringify(conn), {httpMetadata: {contentType: 'application/json', cacheControl: 'no-store'}});
}
async function loadConn(env, c) {
  const o = await env.MEDIA.get(CONN_KEY);
  const conn = o ? await o.json() : null;
  return conn && conn.mode === c.mode ? conn : null;
}
async function getConn(env, c) {
  needKeys(c);
  const conn = await loadConn(env, c);
  if (!conn) throw fail('QuickBooks is not connected yet', 409);
  if (conn.accessExp < Date.now() + 120e3) await refresh(env, c, conn);
  return conn;
}
async function refresh(env, c, conn) {
  const t = await tokenCall(c, {grant_type: 'refresh_token', refresh_token: conn.refresh}, env);
  Object.assign(conn, tokenFields(t));
  await saveConn(env, conn);
}

// ---------- QuickBooks API ----------
async function api(env, c, conn, method, path, body, retried) {
  const u = `${c.api}/v3/company/${conn.realmId}/${path}${path.includes('?') ? '&' : '?'}minorversion=${MINOR}`;
  const r = await fetch(u, {
    method,
    headers: {Authorization: `Bearer ${conn.access}`, Accept: 'application/json', ...(body ? {'Content-Type': 'application/json'} : {})},
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401 && !retried) { await refresh(env, c, conn); return api(env, c, conn, method, path, body, true); }
  const o = await r.json().catch(() => ({}));
  if (!r.ok || o.Fault) {
    const e = o.Fault?.Error?.[0] || {}, tid = r.headers.get('intuit_tid') || '';
    await logError(env, {where: `${method} ${path.split('?')[0]}`, status: r.status, code: String(e.code || ''), detail: e.Detail || e.Message || '', tid});
    const err = fail(`${e.Detail || e.Message || `QuickBooks error ${r.status}`}${tid ? ` (QuickBooks ref ${tid})` : ''}`, r.status === 429 ? 429 : 502);
    err.qbCode = String(e.code || '');
    throw err;
  }
  return o;
}
async function query(env, c, conn, sql) {
  return (await api(env, c, conn, 'GET', `query?query=${encodeURIComponent(sql)}`)).QueryResponse || {};
}

// ---------- Status / disconnect ----------
async function status(env) {
  const c = cfg(env);
  const conn = c.keys ? await loadConn(env, c) : null;
  const io = await env.MEDIA.head(ITEMS_KEY);
  let items = null;
  if (io) { const o = await env.MEDIA.get(ITEMS_KEY); const d = await o.json(); items = {syncedAt: d.syncedAt, count: d.items.length}; }
  return {
    mode: c.mode, keys: c.keys, connected: !!conn,
    ...(conn ? {company: conn.company, country: conn.country, connectedAt: conn.connectedAt, connectedBy: conn.connectedBy,
                customNumbers: conn.customNumbers, loginExpires: conn.refreshExp} : {}),
    items,
  };
}
async function disconnect(env) {
  const c = cfg(env);
  const conn = c.keys ? await loadConn(env, c) : null;
  if (conn) {
    await fetch(REVOKE_URL, {
      method: 'POST',
      headers: {Authorization: 'Basic ' + btoa(`${c.id}:${c.secret}`), Accept: 'application/json', 'Content-Type': 'application/json'},
      body: JSON.stringify({token: conn.refresh}),
    }).catch(() => {});
  }
  // Intuit terms (s8.2(f)): delete QuickBooks data within 30 days of disconnecting, so the products list goes too
  await env.MEDIA.delete(CONN_KEY);
  await env.MEDIA.delete(ITEMS_KEY);
  return {connected: false};
}

// ---------- Send an invoice ----------
const cleanName = s => String(s || '').replace(/[:\t\r\n]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 100);

async function createInvoice(req, env, who) {
  let b;
  try { b = await req.json(); } catch (e) { throw fail('Bad request', 400); }
  const docNo = String(b.jobNo || '');
  if (!/^[A-Z0-9][A-Z0-9-]{2,20}$/.test(docNo)) throw fail('This job has no job number yet', 400);
  const name = cleanName(b.customer?.name);
  if (!name) throw fail('This job has no customer name', 400);
  const lines = Array.isArray(b.lines) ? b.lines : [];
  if (!lines.length) throw fail('Nothing to invoice: add parts or labour first', 400);
  if (lines.length > 200) throw fail('Too many lines', 400);
  for (const l of lines) {
    if (!['labour', 'part', 'storage'].includes(l.kind) || !Number.isFinite(+l.qty) || !Number.isFinite(+l.rate) || +l.qty <= 0)
      throw fail('A parts or labour line is not right (check quantity and price)', 400);
    if (l.item != null && !/^\d{1,20}$/.test(String(l.item))) throw fail('A line has a bad QuickBooks item', 400);
  }
  const dueDays = Math.min(Math.max(parseInt(b.dueDays ?? 7, 10) || 0, 0), 120);

  const c = cfg(env), conn = await getConn(env, c);

  // Already sent? (double tap, or sent from another phone) -> hand back the one that's there
  const dup = (await query(env, c, conn, `select Id, DocNumber, TotalAmt from Invoice where DocNumber = ${q(docNo)}`)).Invoice?.[0];
  if (dup) return {already: true, id: dup.Id, docNumber: dup.DocNumber, total: dup.TotalAmt, link: `${c.web}/app/invoice?txnId=${dup.Id}`};

  // Lines picked from the QuickBooks list carry that item's Id: use it if it still exists and is active,
  // otherwise fall back to the general item for the line's kind ("labour", "Bike Parts", storage)
  const picked = [...new Set(lines.map(l => l.item).filter(Boolean).map(String))];
  const live = new Set(picked.length ? ((await query(env, c, conn,
    `select Id from Item where Active = true and Id in (${picked.map(q).join(', ')})`)).Item || []).map(i => String(i.Id)) : []);
  const lineItem = l => l.item && live.has(String(l.item)) ? String(l.item) : null;
  const items = await itemRefs(env, c, conn, [...new Set(lines.filter(l => !lineItem(l)).map(l => l.kind))]);
  const cust = await customerRef(env, c, conn, name, b.customer);

  const inv = {
    DocNumber: docNo,
    TxnDate: saDate(0),
    DueDate: saDate(dueDays),
    CustomerRef: {value: cust.id},
    PrivateNote: `${b.title ? String(b.title).slice(0, 300) : `Job ${docNo}${b.bike ? ` · ${String(b.bike).slice(0, 200)}` : ''}`} · sent from the job board by ${who}`.slice(0, 4000),
    CustomerMemo: {value: (b.note ? String(b.note) : `${b.bike ? String(b.bike).slice(0, 200) + ' · ' : ''}Job ${docNo}. Thank you for riding with Enduroworx!`).slice(0, 1000)},
    Line: lines.map(l => {
      const qty = +l.qty, rate = round2(+l.rate);
      return {
        DetailType: 'SalesItemLineDetail',
        Amount: round2(qty * rate),
        Description: String(l.desc || '').slice(0, 4000),
        SalesItemLineDetail: {ItemRef: {value: lineItem(l) || items[l.kind]}, Qty: qty, UnitPrice: rate},
      };
    }),
  };
  const email = String(b.customer?.email || '').trim();
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) inv.BillEmail = {Address: email};

  let made;
  try {
    made = (await api(env, c, conn, 'POST', 'invoice', inv)).Invoice;
  } catch (e) {
    if (e.qbCode === '6140') {   // duplicate number (made a moment ago from another tap)
      const again = (await query(env, c, conn, `select Id, DocNumber, TotalAmt from Invoice where DocNumber = ${q(docNo)}`)).Invoice?.[0];
      if (again) return {already: true, id: again.Id, docNumber: again.DocNumber, total: again.TotalAmt, link: `${c.web}/app/invoice?txnId=${again.Id}`};
    }
    throw e;
  }
  return {
    id: made.Id, docNumber: made.DocNumber, total: made.TotalAmt, customerCreated: cust.created,
    link: `${c.web}/app/invoice?txnId=${made.Id}`,
    // If custom transaction numbers are off in QuickBooks, it gives its own number instead of EW-1001
    ...(made.DocNumber !== docNo ? {warning: `QuickBooks numbered this invoice ${made.DocNumber || '(blank)'}, not ${docNo}. Turn on "Custom transaction numbers" in QuickBooks (Settings → Account and settings → Sales).`} : {}),
  };
}

// ---------- Error log (for Intuit support): R2 qb/errors.json, newest first, last 200 ----------
// Keeps Intuit's intuit_tid for each failed call. Never holds tokens or customer details beyond QuickBooks' own message.
const ERRORS_KEY = 'qb/errors.json';
async function logError(env, e) {
  try {
    console.error('QuickBooks error', JSON.stringify(e));
    const o = await env.MEDIA.get(ERRORS_KEY), list = o ? await o.json() : [];
    list.unshift({t: new Date().toISOString(), ...e, detail: String(e.detail || '').slice(0, 300)});
    await env.MEDIA.put(ERRORS_KEY, JSON.stringify(list.slice(0, 200)), {httpMetadata: {contentType: 'application/json', cacheControl: 'no-store'}});
  } catch (x) { console.error('Could not save QuickBooks error log', x); }
}
async function errorLog(env) {
  const o = await env.MEDIA.get(ERRORS_KEY);
  return {errors: o ? await o.json() : []};
}

// ---------- Invoice PDF for the customer ----------
// The address comes from a keyed hash of the invoice id, so it can't be guessed and stays the same when refreshed.
async function invoicePdf(req, env, url) {
  let b;
  try { b = await req.json(); } catch (e) { throw fail('Bad request', 400); }
  const id = String(b.id || ''), doc = String(b.docNumber || '');
  if (!/^\d{1,20}$/.test(id)) throw fail('Bad invoice id', 400);
  if (!/^[A-Za-z0-9-]{1,24}$/.test(doc)) throw fail('Bad invoice number', 400);
  const c = cfg(env), conn = await getConn(env, c);
  const pdf = await pdfCall(env, c, conn, id);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(c), enc(`invoice-pdf:${conn.realmId}:${id}`)));
  const key = `inv/${[...sig.slice(0, 18)].map(x => x.toString(16).padStart(2, '0')).join('')}/${doc}.pdf`;
  await env.MEDIA.put(key, pdf, {httpMetadata: {contentType: 'application/pdf', cacheControl: 'no-cache', contentDisposition: `inline; filename="${doc}.pdf"`}});
  return {url: `${url.origin}/m/${key}`, at: Date.now()};
}
async function pdfCall(env, c, conn, id, retried) {
  const r = await fetch(`${c.api}/v3/company/${conn.realmId}/invoice/${id}/pdf?minorversion=${MINOR}`,
    {headers: {Authorization: `Bearer ${conn.access}`, Accept: 'application/pdf'}});
  if (r.status === 401 && !retried) { await refresh(env, c, conn); return pdfCall(env, c, conn, id, true); }
  if (!r.ok) {
    const tid = r.headers.get('intuit_tid') || '';
    await logError(env, {where: `GET invoice/${id}/pdf`, status: r.status, tid});
    throw fail(`QuickBooks couldn't make the invoice PDF (${r.status})${tid ? ` (QuickBooks ref ${tid})` : ''}`, 502);
  }
  const buf = await r.arrayBuffer();
  if (!buf.byteLength) throw fail('QuickBooks sent an empty PDF', 502);
  return buf;
}

// QuickBooks product for each line kind: labour -> "Labour", part -> "Bike Parts", storage -> "Storage"
async function itemRefs(env, c, conn, kinds) {
  if (!kinds.length) return {};
  const nameOf = {labour: c.labour, part: c.parts, storage: c.storage};
  const want = kinds.map(k => [k, nameOf[k]]);
  const found = (await query(env, c, conn, `select Id, Name from Item where Name in (${want.map(([, n]) => q(n)).join(', ')})`)).Item || [];
  const byName = n => found.find(i => i.Name.toLowerCase() === n.toLowerCase())?.Id;
  const out = Object.fromEntries(want.map(([k, n]) => [k, byName(n)]));
  for (const [k, n] of want) {
    if (out[k]) continue;
    // In the test company only, add the missing product so testing can start straight away
    if (c.prod) throw fail(`There is no product/service called "${n}" in QuickBooks`, 409);
    const acc = (await query(env, c, conn, `select Id from Account where AccountType = 'Income' maxresults 1`)).Account?.[0];
    if (!acc) throw fail('The QuickBooks test company has no income account', 409);
    out[k] = (await api(env, c, conn, 'POST', 'item', {Name: n, Type: 'Service', IncomeAccountRef: {value: acc.Id}})).Item.Id;
  }
  return out;
}

async function customerRef(env, c, conn, name, cu = {}) {
  const found = (await query(env, c, conn, `select Id, DisplayName from Customer where DisplayName = ${q(name)}`)).Customer?.[0];
  if (found) return {id: found.Id, created: false};
  const body = {DisplayName: name};
  const email = String(cu.email || '').trim(), cell = String(cu.cell || '').trim();
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) body.PrimaryEmailAddr = {Address: email};
  if (cell) body.Mobile = {FreeFormNumber: cell.slice(0, 30)};
  try {
    return {id: (await api(env, c, conn, 'POST', 'customer', body)).Customer.Id, created: true};
  } catch (e) {
    if (e.qbCode === '6240')
      throw fail(`"${name}" is already used in QuickBooks for a supplier, employee or inactive customer. Change the name on the job slightly and try again.`, 409);
    throw e;
  }
}

// ---------- Products / services list ----------
export async function syncItems(env) {
  const c = cfg(env), conn = await getConn(env, c);
  const all = [];
  for (let start = 1; start < 20000; start += 1000) {
    const page = (await query(env, c, conn, `select * from Item where Active = true startposition ${start} maxresults 1000`)).Item || [];
    all.push(...page);
    if (page.length < 1000) break;
  }
  const items = all.filter(i => i.Type !== 'Category').map(i => ({
    id: i.Id, name: i.Name, full: i.FullyQualifiedName || i.Name, type: i.Type,
    price: +i.UnitPrice || 0, sku: i.Sku || '', desc: (i.Description || '').slice(0, 300),
    ...(i.TrackQtyOnHand ? {qty: +i.QtyOnHand || 0, ...(i.ReorderPoint != null ? {reorder: +i.ReorderPoint} : {})} : {}),
  })).sort((a, b) => a.full.localeCompare(b.full));
  const out = {syncedAt: Date.now(), mode: c.mode, items};
  await env.MEDIA.put(ITEMS_KEY, JSON.stringify(out), {httpMetadata: {contentType: 'application/json', cacheControl: 'no-store'}});
  return {syncedAt: out.syncedAt, count: items.length};
}

// Nightly (cron). Quiet when QuickBooks isn't set up or connected yet; the 01:30 run only retries a failed 23:30 sync.
export async function nightlyItemSync(env) {
  const c = cfg(env);
  if (!c.keys || !(await loadConn(env, c))) return;
  const io = await env.MEDIA.get(ITEMS_KEY);
  if (io) { const d = await io.json(); if (Date.now() - d.syncedAt < 3 * 3600e3) return; }
  const r = await syncItems(env);
  console.log(`QuickBooks products synced: ${r.count}`);
}
