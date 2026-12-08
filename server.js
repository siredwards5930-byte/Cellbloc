'use strict';
/* Cellblock — serveur autonome. Aucune dépendance : Node.js 18+ suffit.
   Fournit : comptes (pseudo + mot de passe, Google en option), base de données
   (remplace claude.use('db')), temps réel multijoueur (remplace claude.use('room')). */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = +process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const INDEX = [path.join(__dirname, 'index.html'), path.join(__dirname, 'public', 'index.html')].find(f => fs.existsSync(f)) || path.join(__dirname, 'index.html');
const GCID = process.env.GOOGLE_CLIENT_ID || '';
const ADMINS = (process.env.ADMIN_NAMES || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

/* ---------- stockage (un fichier JSON, écrit de façon atomique) ---------- */
fs.mkdirSync(DATA, { recursive: true });
const FILE = path.join(DATA, 'db.json');
let S = { users: {}, names: {}, google: {}, sessions: {}, cols: {} };
try { S = Object.assign(S, JSON.parse(fs.readFileSync(FILE, 'utf8'))); }
catch (e) {
  if (e.code !== 'ENOENT') { try { fs.copyFileSync(FILE, FILE + '.corrompu-' + Date.now()); } catch (_) {} console.error('db.json illisible, copie conservée :', e.message); }
}
let dirty = false;
const touch = () => { dirty = true; };
function flush() {
  if (!dirty) return; dirty = false;
  try { const t = FILE + '.tmp'; fs.writeFileSync(t, JSON.stringify(S)); fs.renameSync(t, FILE); }
  catch (e) { dirty = true; console.error('Sauvegarde impossible :', e.message); }
}
setInterval(flush, 4000);
for (const sg of ['SIGINT', 'SIGTERM']) process.on(sg, () => { flush(); process.exit(0); });

/* ---------- outils ---------- */
const rid = n => crypto.randomBytes(n).toString('hex');
const sha = t => crypto.createHash('sha256').update(String(t)).digest('hex');
const pwHash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const NAME = /^[\p{L}\p{N}][\p{L}\p{N} _.\-]{1,15}$/u;
const ID = /^[\w\-.:@+~]{1,200}$/;
const BAD = new Set(['__proto__', 'constructor', 'prototype']);
const err = (status, error) => Object.assign(new Error(error), { status });
const pubUser = u => ({ id: u.id, name: u.name, email: u.email || null });
const isAdmin = u => ADMINS.includes(String(u.name).toLowerCase());
const hits = new Map();
function limited(key, max, win) { const t = Date.now(), a = (hits.get(key) || []).filter(x => t - x < win); a.push(t); hits.set(key, a); return a.length > max; }
setInterval(() => hits.clear(), 600000);

function newSession(uid) { const t = rid(24); S.sessions[sha(t)] = { uid, ts: Date.now() }; touch(); return t; }
function userByToken(t) { if (!t) return null; const s = S.sessions[sha(t)]; return (s && S.users[s.uid]) || null; }
(function clean() { const lim = Date.now() - 90 * 864e5; for (const k in S.sessions) if (S.sessions[k].ts < lim) { delete S.sessions[k]; touch(); } })();

/* ---------- comptes ---------- */
function checkName(raw) {
  const name = String(raw || '').trim();
  if (!NAME.test(name)) throw err(400, 'Pseudo invalide : 2 à 16 caractères (lettres, chiffres, espace, _ - .).');
  if (S.names[name.toLowerCase()]) throw err(409, 'Ce pseudo est déjà pris.');
  return name;
}
function createUser(name, extra) {
  const id = 'u' + rid(8); const u = Object.assign({ id, name, created: Date.now() }, extra);
  S.users[id] = u; S.names[name.toLowerCase()] = id; touch(); return u;
}
function register(b) {
  const name = checkName(b.name), pw = String(b.password || '');
  if (pw.length < 6 || pw.length > 100) throw err(400, 'Mot de passe : 6 caractères minimum.');
  const salt = rid(16); const u = createUser(name, { salt, hash: pwHash(pw, salt) });
  return { token: newSession(u.id), user: pubUser(u) };
}
function login(b) {
  const id = S.names[String(b.name || '').trim().toLowerCase()], u = id && S.users[id], pw = String(b.password || '');
  if (!u || !u.hash) throw err(401, 'Pseudo ou mot de passe incorrect.');
  const a = Buffer.from(pwHash(pw, u.salt), 'hex'), c = Buffer.from(u.hash, 'hex');
  if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) throw err(401, 'Pseudo ou mot de passe incorrect.');
  return { token: newSession(u.id), user: pubUser(u) };
}
async function googleLogin(b) {
  if (!GCID) throw err(400, 'Connexion Google non activée.');
  const cred = String(b.credential || ''); if (!cred) throw err(400, 'Jeton manquant.');
  let info; try { info = await (await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(cred))).json(); } catch (e) { throw err(502, 'Google injoignable.'); }
  if (!info || info.aud !== GCID || !/^(https:\/\/)?accounts\.google\.com$/.test(info.iss || '') || String(info.email_verified) !== 'true' || !info.sub) throw err(401, 'Connexion Google refusée.');
  const gid = S.google[info.sub];
  if (gid && S.users[gid]) return { token: newSession(gid), user: pubUser(S.users[gid]) };
  if (!b.name) return { needName: true };
  const u = createUser(checkName(b.name), { email: info.email, gsub: info.sub });
  S.google[info.sub] = u.id; touch();
  return { token: newSession(u.id), user: pubUser(u) };
}

/* ---------- base de données (collections / documents) ---------- */
function colOk(col) { if (typeof col !== 'string' || col.length > 400) return false; const g = col.split('/'); return g.length <= 8 && g.every(s => ID.test(s) && !BAD.has(s)); }
function idOk(id) { return typeof id === 'string' && ID.test(id) && !BAD.has(id); }
function rights(col, id, u, write) {
  const g = col.split('/');
  if (g[0] === 'data') return g[1] === 'users' && g[2] === u.id;           // données privées
  if (g[0] === 'support') return g[1] === u.id || (!write && isAdmin(u));  // messages à l'admin
  if (write && col === 'lb') return id === u.id;                           // classement : sa propre ligne
  return true;
}
const cmp = (a, b) => (a == null ? (b == null ? 0 : 1) : b == null ? -1 : a < b ? -1 : a > b ? 1 : 0);
function dbop(u, b) {
  const { op, col } = b; let { id } = b;
  if (!colOk(col)) throw err(400, 'Chemin invalide.');
  if (op === 'query') {
    if (!rights(col, '', u, false)) throw err(403, 'Accès refusé.');
    let rows = Object.entries(S.cols[col] || {});
    if (b.orderBy) { const f = String(b.orderBy), d = b.dir === 'desc' ? -1 : 1; rows.sort(([, x], [, y]) => { const a = x && x[f], c = y && y[f]; return (a == null || c == null) ? cmp(a, c) : cmp(a, c) * d; }); }
    const lim = Math.min(500, Math.max(1, (b.limit | 0) || 100));
    return { docs: rows.slice(0, lim).map(([i, data]) => ({ id: i, data })) };
  }
  if (op === 'add') id = rid(10);
  if (!idOk(id)) throw err(400, 'Identifiant invalide.');
  const write = op !== 'get';
  if (!rights(col, id, u, write)) throw err(403, 'Accès refusé.');
  const C = S.cols[col] || (S.cols[col] = {});
  if (op === 'get') { const d = C[id]; return { data: d === undefined ? null : d }; }
  if (op === 'delete') { delete C[id]; touch(); return { ok: true }; }
  const data = b.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw err(400, 'Données invalides.');
  if (JSON.stringify(data).length > 200000) throw err(413, 'Document trop gros.');
  if (!(id in C) && Object.keys(C).length >= 50000) throw err(507, 'Collection pleine.');
  C[id] = op === 'update' ? Object.assign({}, C[id] || {}, data) : data;
  touch(); return { ok: true, id };
}

/* ---------- temps réel (Server-Sent Events + POST) ---------- */
const conns = new Map(); // connId -> { res, uid, presence, tokens, ts }
const TOPICS = new Set(['hit', 'ko', 'act', 'say']);
function send(c, ev, obj) { try { c.res.write('event: ' + ev + '\ndata: ' + JSON.stringify(obj) + '\n\n'); } catch (_) {} }
function broadcast(ev, obj, except) { for (const [k, c] of conns) if (k !== except) send(c, ev, obj); }
const snapshot = () => [...conns].map(([k, c]) => ({ peer: k, by: c.uid, presence: c.presence }));
function openRoom(req, res, u) {
  const mine = [...conns].filter(([, c]) => c.uid === u.id);
  if (mine.length >= 4) { const [k, c] = mine[0]; try { c.res.end(); } catch (_) {} conns.delete(k); broadcast('leave', { peer: k }); }
  const conn = rid(5);
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.write('retry: 2000\n\n');
  const c = { res, uid: u.id, presence: null, tokens: 60, ts: Date.now() };
  conns.set(conn, c);
  send(c, 'hello', { conn, peers: snapshot() });
  req.on('close', () => { if (conns.get(conn) === c) { conns.delete(conn); broadcast('leave', { peer: conn }); } });
}
setInterval(() => { for (const c of conns.values()) { c.tokens = Math.min(60, c.tokens + 20); try { c.res.write(': ping\n\n'); } catch (_) {} } }, 5000);
function emit(u, b) {
  const c = conns.get(b.conn); if (!c || c.uid !== u.id) throw err(400, 'Connexion inconnue.');
  if (!TOPICS.has(b.topic) || !b.data || typeof b.data !== 'object') throw err(400, 'Message invalide.');
  if (JSON.stringify(b.data).length > 8000) throw err(413, 'Message trop gros.');
  if (c.tokens < 1) throw err(429, 'Trop de messages.'); c.tokens--;
  const msg = { peer: b.conn, by: u.id, topic: b.topic, data: b.data };
  const to = typeof b.data.to === 'string' ? conns.get(b.data.to) : null;
  if (to) send(to, 'msg', msg); else if (typeof b.data.to !== 'string') broadcast('msg', msg, b.conn);
  return { ok: true };
}
function presence(u, b) {
  const c = conns.get(b.conn); if (!c || c.uid !== u.id) throw err(400, 'Connexion inconnue.');
  if (!b.presence || typeof b.presence !== 'object' || JSON.stringify(b.presence).length > 3000) throw err(400, 'Présence invalide.');
  c.presence = b.presence; broadcast('peer', { peer: b.conn, by: u.id, presence: c.presence }, b.conn);
  return { ok: true };
}

/* ---------- HTTP ---------- */
function body(req) {
  return new Promise((ok, ko) => { let n = 0; const a = []; req.on('data', d => { n += d.length; if (n > 300000) { ko(err(413, 'Requête trop grosse.')); req.destroy(); } else a.push(d); });
    req.on('end', () => { try { ok(a.length ? JSON.parse(Buffer.concat(a).toString('utf8')) : {}); } catch (e) { ko(err(400, 'JSON invalide.')); } }); req.on('error', ko); });
}
const json = (res, code, obj) => { const s = JSON.stringify(obj); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(s); };
const ipOf = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const bearer = req => { const h = req.headers.authorization || ''; return h.startsWith('Bearer ') ? h.slice(7) : null; };

async function api(req, res, url) {
  const p = url.pathname, ip = ipOf(req);
  if (p === '/api/config') return json(res, 200, { google: GCID });
  if (req.method === 'POST' && (p === '/api/register' || p === '/api/login' || p === '/api/google')) {
    if (limited('auth:' + ip, 20, 300000)) throw err(429, 'Trop d’essais. Réessaie dans quelques minutes.');
    const b = await body(req);
    return json(res, 200, p === '/api/register' ? register(b) : p === '/api/login' ? login(b) : await googleLogin(b));
  }
  const token = bearer(req) || url.searchParams.get('token');
  const u = userByToken(token);
  if (!u) throw err(401, 'Non connecté.');
  if (p === '/api/room' && req.method === 'GET') return openRoom(req, res, u);
  if (p === '/api/me') return json(res, 200, { user: pubUser(u) });
  if (limited('u:' + u.id, 600, 60000)) throw err(429, 'Trop de requêtes.');
  if (req.method !== 'POST') throw err(405, 'Méthode non permise.');
  const b = await body(req);
  if (p === '/api/db') return json(res, 200, dbop(u, b));
  if (p === '/api/emit') return json(res, 200, emit(u, b));
  if (p === '/api/presence') return json(res, 200, presence(u, b));
  throw err(404, 'Inconnu.');
}
function adminSupport(u) {
  if (!isAdmin(u)) throw err(403, 'Réservé aux administrateurs.');
  const out = [];
  for (const col in S.cols) if (col.startsWith('support/')) for (const id in S.cols[col]) out.push(Object.assign({ from: col.split('/')[1], id }, S.cols[col][id]));
  out.sort((a, b) => (b.ts || 0) - (a.ts || 0));
  return out.map(m => Object.assign(m, { pseudo: m.n || (S.users[m.from] || {}).name }));
}
function serveStatic(req, res, url) {
  /* Le jeu est une seule page : on ne sert que celle-là (jamais server.js ni les données). */
  if (url.pathname !== '/' && url.pathname !== '/index.html') { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Page introuvable'); }
  fs.readFile(INDEX, (e, d) => {
    if (e) { res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('index.html manquant'); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff' });
    res.end(d);
  });
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (url.pathname === '/healthz') return json(res, 200, { ok: true });
    if (url.pathname === '/api/admin/support') { const u = userByToken(bearer(req) || url.searchParams.get('token')); if (!u) throw err(401, 'Non connecté.'); return json(res, 200, adminSupport(u)); }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    return serveStatic(req, res, url);
  } catch (e) {
    if (res.headersSent) return res.end();
    json(res, e.status || 500, { error: e.status ? e.message : 'Erreur serveur.' });
    if (!e.status) console.error(e);
  }
});
server.keepAliveTimeout = 65000;

/* La version du jeu change quand index.html change : les joueurs connectés se rechargent tout seuls. */
try { const v = Math.floor(fs.statSync(INDEX).mtimeMs); (S.cols.meta || (S.cols.meta = {})).v = { v }; touch(); } catch (_) {}
server.listen(PORT, () => console.log('Cellblock en ligne sur le port ' + PORT + (GCID ? ' (Google activé)' : '')));
