'use strict';
/*
 * Ubuntu SSH Manager — cliente SSH web + gerenciador acadêmico de OpenSSH, TCP Wrappers, UFW, Fail2Ban e Auditd.
 *   HOST (padrão 127.0.0.1)  PORT (padrão 8090)  DATA_DIR   ALLOWED_HOSTS   TLS_KEY / TLS_CERT   COOKIE_SECURE=1
 * Projeto acadêmico: segurança básica (login, perfis, sessão, CSRF, validação). Não é para uso comercial/produção.
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const store = require('./lib/store');
const auth = require('./lib/auth');
const { Conn, getConn } = require('./lib/ssh');
const files = require('./lib/files');
const { err, V } = require('./lib/util');
const svc = {
  openssh: require('./lib/svc/openssh'), tcpw: require('./lib/svc/tcpw'), ufw: require('./lib/svc/ufw'), fail2ban: require('./lib/svc/fail2ban'),
  auditd: require('./lib/svc/auditd'), users: require('./lib/svc/users'), keys: require('./lib/svc/keys'), totp: require('./lib/svc/totp'),
  logs: require('./lib/svc/logs'), dashboard: { route: async (c, sub) => (sub === 'data' ? require('./lib/svc/dashboard').build(c) : Promise.reject(err(404, 'Rota inexistente'))) }
};

const HOST = process.env.HOST || '127.0.0.1';
const PORT = parseInt(process.env.PORT || '8090', 10);
const PUB = path.join(__dirname, 'public');
const NM = path.join(__dirname, 'node_modules');
const LOOPBACK = ['localhost', '127.0.0.1', '[::1]', '::1'];
const EXTRA_HOSTS = (process.env.ALLOWED_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const isLoopbackBind = ['127.0.0.1', '::1', 'localhost'].includes(HOST);
const HDR = 'ussh';
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json', '.map': 'application/json' };
const VENDOR = { '/vendor/xterm.js': 'node_modules/@xterm/xterm/lib/xterm.js', '/vendor/xterm.css': 'node_modules/@xterm/xterm/css/xterm.css', '/vendor/addon-fit.js': 'node_modules/@xterm/addon-fit/lib/addon-fit.js' };

function secHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
}
const json = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
const fail = (res, code, msg) => json(res, code, { error: msg });
function cookies(req) {
  const o = {};
  for (const p of (req.headers.cookie || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }
  return o;
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(err(413, 'Corpo da requisição muito grande')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJson(req) {
  const b = await readBody(req, 1 << 20);
  try { return b.length ? JSON.parse(b.toString('utf8')) : {}; } catch (e) { throw err(400, 'JSON inválido'); }
}
function hostOk(req) {
  if (!isLoopbackBind && !EXTRA_HOSTS.length) return true;
  const h = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
  return LOOPBACK.includes(h) || EXTRA_HOSTS.includes(h);
}

function serveStatic(req, res, p, logged) {
  if (p === '/') { res.writeHead(302, { Location: logged ? '/index.html' : '/login.html' }); return res.end(); }
  if (p === '/index.html' && !logged) { res.writeHead(302, { Location: '/login.html' }); return res.end(); }
  let f;
  if (VENDOR[p]) f = path.join(__dirname, VENDOR[p]);
  else { f = path.normalize(path.join(PUB, p)); if (!f.startsWith(PUB + path.sep)) return fail(res, 403, 'Acesso negado'); }
  fs.readFile(f, (e, data) => {
    if (e) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Não encontrado'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(data);
  });
}

// ---------- servidores cadastrados ----------
function cleanHost(b, cur) {
  const name = String(b.name || '').trim();
  if (!/^[\w .-]{1,40}$/.test(name)) throw err(400, 'Nome: até 40 caracteres (letras, números, espaço, _ . -).');
  if (!/^[A-Za-z0-9.:_-]{1,253}$/.test(String(b.host || ''))) throw err(400, 'Host/IP inválido.');
  const port = Number(b.port || 22); if (!Number.isInteger(port) || port < 1 || port > 65535) throw err(400, 'Porta inválida.');
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/.test(String(b.username || ''))) throw err(400, 'Usuário SSH inválido.');
  const authm = b.auth === 'key' ? 'key' : 'password';
  if (authm === 'key' && !store.getKey(b.keyId)) throw err(400, 'Escolha uma chave do cofre (Chaves SSH).');
  const sudo = ['password', 'nopasswd', 'root'].includes(b.sudo) ? b.sudo : 'password';
  const h = { id: cur ? cur.id : crypto.randomBytes(5).toString('hex'), name, host: String(b.host), port, username: String(b.username), auth: authm, keyId: authm === 'key' ? b.keyId : '', sudo, notes: String(b.notes || '').slice(0, 200), fingerprint: cur ? cur.fingerprint : '' };
  if (b.resetFingerprint) h.fingerprint = '';
  return h;
}

async function connectHost(c, id, b) {
  const h = store.hosts().hosts.find((x) => x.id === id);
  if (!h) throw err(404, 'Servidor não encontrado.');
  const old = c.sess.conns.get(id); if (old) { old.close(); c.sess.conns.delete(id); }
  const secrets = { password: String(b.password || ''), passphrase: String(b.passphrase || ''), sudoPassword: String(b.sudoPassword || ''), totp: String(b.totp || '') };
  const conn = new Conn(h, secrets);
  const r = await conn.connect();
  if (h.sudo !== 'root') {
    const t = await conn.sudoRun(['id', '-u']).catch((e) => ({ ok: false, err: e.message }));
    if (!t.ok) { conn.close(); throw err(403, t.err || 'O sudo não funcionou para este usuário.'); }
  }
  const all = store.hosts(); const stored = all.hosts.find((x) => x.id === id);
  const firstUse = !stored.fingerprint;
  if (firstUse) { stored.fingerprint = r.fingerprint; store.saveHosts(all); conn.host = stored; }
  c.sess.conns.set(id, conn);
  store.addHistory({ user: c.me.username, host: h.name, action: 'ssh_connect', detail: `${h.username}@${h.host}:${h.port}${firstUse ? ' (chave do host registrada: ' + r.fingerprint + ')' : ''}` });
  return { connected: true, fingerprint: r.fingerprint, firstUse };
}

// ---------- API ----------
async function api(req, res, u, p) {
  const m = req.method, sp = u.searchParams;
  if (m !== 'GET' && req.headers['x-requested-with'] !== HDR) return fail(res, 403, 'Cabeçalho X-Requested-With ausente');

  if (p === '/api/login' && m === 'POST') {
    const b = await readJson(req);
    const r = auth.login(b.username, b.password, req.socket.remoteAddress);
    if (r.error) { store.addHistory({ user: String(b.username || '').slice(0, 32), action: 'login_fail', detail: req.socket.remoteAddress }); return fail(res, r.status, r.error); }
    const secure = process.env.COOKIE_SECURE === '1' || process.env.TLS_KEY ? '; Secure' : '';
    res.setHeader('Set-Cookie', `sid=${r.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure}`);
    store.addHistory({ user: r.user.username, action: 'login', detail: req.socket.remoteAddress });
    return json(res, 200, { ok: true, mustChange: r.user.mustChange });
  }
  const token = cookies(req).sid;
  const ses = auth.session(token);
  if (!ses) return fail(res, 401, 'Não autenticado');
  const { me, sess } = ses;
  if (p === '/api/logout' && m === 'POST') { auth.destroy(token); res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); return json(res, 200, { ok: true }); }
  if (p === '/api/me') return json(res, 200, me);
  if (p === '/api/password' && m === 'POST') { const b = await readJson(req); auth.changePassword(me.username, b.current, b.next); store.addHistory({ user: me.username, action: 'password_change' }); return json(res, 200, { ok: true }); }

  const writeOk = auth.can(me, 'operator');
  if (m !== 'GET' && !writeOk) return fail(res, 403, 'Seu perfil (Leitor) permite somente consultar.');
  const admin = () => { if (!auth.can(me, 'admin')) throw err(403, 'Somente administradores.'); };

  // --- usuários do painel ---
  if (p === '/api/panel/users') {
    admin();
    if (m === 'GET') return json(res, 200, auth.list());
    if (m === 'POST') { const b = await readJson(req); auth.create(b); store.addHistory({ user: me.username, action: 'panel_user_create', detail: `${b.username} (${b.role})` }); return json(res, 200, { ok: true }); }
  }
  if (p === '/api/panel/users/update' && m === 'POST') { admin(); const b = await readJson(req); auth.update(b.username, b, me.username); store.addHistory({ user: me.username, action: 'panel_user_update', detail: b.username + (b.role ? ' perfil=' + b.role : '') + (b.disabled !== undefined ? ' desativado=' + b.disabled : '') + (b.password ? ' senha redefinida' : '') }); return json(res, 200, { ok: true }); }
  if (p === '/api/panel/users/delete' && m === 'POST') { admin(); const b = await readJson(req); auth.remove(b.username, me.username); store.addHistory({ user: me.username, action: 'panel_user_delete', detail: b.username }); return json(res, 200, { ok: true }); }

  // --- servidores ---
  if (p === '/api/hosts' && m === 'GET') return json(res, 200, store.hosts().hosts.map((h) => Object.assign(store.publicHost(h), { connected: !!(sess.conns.get(h.id) && sess.conns.get(h.id).ready) })));
  if (p === '/api/hosts' && m === 'POST') { admin(); const b = await readJson(req); const all = store.hosts(); const h = cleanHost(b); all.hosts.push(h); store.saveHosts(all); store.addHistory({ user: me.username, action: 'host_create', detail: `${h.name} (${h.host}:${h.port})` }); return json(res, 200, store.publicHost(h)); }
  if (p === '/api/hosts/update' && m === 'POST') { admin(); const b = await readJson(req); const all = store.hosts(); const i = all.hosts.findIndex((x) => x.id === b.id); if (i < 0) return fail(res, 404, 'Servidor não encontrado'); const c0 = sess.conns.get(b.id); if (c0) { c0.close(); sess.conns.delete(b.id); } all.hosts[i] = cleanHost(b, all.hosts[i]); store.saveHosts(all); store.addHistory({ user: me.username, action: 'host_update', detail: all.hosts[i].name }); return json(res, 200, store.publicHost(all.hosts[i])); }
  if (p === '/api/hosts/delete' && m === 'POST') { admin(); const b = await readJson(req); const all = store.hosts(); const h = all.hosts.find((x) => x.id === b.id); if (!h) return fail(res, 404, 'Servidor não encontrado'); const c0 = sess.conns.get(b.id); if (c0) c0.close(); sess.conns.delete(b.id); all.hosts = all.hosts.filter((x) => x.id !== b.id); store.saveHosts(all); store.addHistory({ user: me.username, action: 'host_delete', detail: h.name }); return json(res, 200, { ok: true }); }
  if (p === '/api/hosts/connect' && m === 'POST') { const b = await readJson(req); return json(res, 200, await connectHost({ sess, me }, b.id, b)); }
  if (p === '/api/hosts/disconnect' && m === 'POST') { const b = await readJson(req); const c0 = sess.conns.get(b.id); if (c0) c0.close(); sess.conns.delete(b.id); return json(res, 200, { ok: true }); }

  // --- histórico ---
  if (p === '/api/history' && m === 'GET') return json(res, 200, store.readHistory(Math.min(1000, parseInt(sp.get('limit') || '300', 10))));

  // --- módulos por servidor: /api/x/<módulo>/<sub> (cabeçalho X-Host) ---
  const mm = /^\/api\/x\/([a-z0-9]+)\/([a-z0-9-]+)$/.exec(p);
  if (mm) {
    const [, mod, sub] = mm;
    const hostId = req.headers['x-host'] || '';
    const hostRec = () => { const h = store.hosts().hosts.find((x) => x.id === hostId); if (!h) throw err(400, 'Selecione um servidor.'); return h; };
    const body = m === 'GET' ? {} : await readJson(req);
    const c = { m, sp, body, me, sess, log: (action, detail, extra) => store.addHistory(Object.assign({ user: me.username, host: hostRec().name, action, detail }, extra || {})) };
    Object.defineProperty(c, 'conn', { get: () => getConn(sess, hostId), enumerable: true });
    if (mod === 'files') return json(res, 200, await filesRoute(c, sub));
    if (!svc[mod]) return fail(res, 404, 'Módulo inexistente');
    const noHost = mod === 'keys' && ['vault', 'generate', 'import', 'delete', 'private'].includes(sub);
    if (!noHost) hostRec();
    return json(res, 200, await svc[mod].route(c, sub));
  }
  return fail(res, 404, 'Rota inexistente');
}

async function filesRoute(c, sub) {
  const { m, sp, body, conn } = c;
  if (m === 'GET' && sub === 'list') return files.list(conn, sp.get('svc'));
  if (m === 'GET' && sub === 'read') return files.read(conn, sp.get('path'));
  if (m === 'GET' && sub === 'backups') return files.backups(conn, sp.get('path'));
  if (m === 'POST' && sub === 'plan') return files.plan(conn, body.path, body.content);
  if (m === 'POST' && sub === 'save') { const r = await files.commit(conn, body.path, body.content, { reload: body.reload !== false }); c.log('file_save', body.path, { path: body.path, backup: r.backup }); return r; }
  if (m === 'POST' && sub === 'delete') { const r = await files.remove(conn, body.path); c.log('file_delete', body.path, { path: body.path, backup: r.backup }); return r; }
  if (m === 'POST' && sub === 'restore') { const r = await files.restore(conn, body.path, body.backup); c.log('file_restore', `${body.path} ← ${body.backup}`, { path: body.path, backup: r.backup }); return r; }
  throw err(404, 'Rota inexistente');
}

async function handle(req, res) {
  secHeaders(res);
  try {
    if (!hostOk(req)) return fail(res, 403, 'Host não permitido (defina ALLOWED_HOSTS)');
    const u = new URL(req.url, 'http://x');
    const p = decodeURIComponent(u.pathname);
    if (p.startsWith('/api/')) return await api(req, res, u, p);
    return serveStatic(req, res, p, auth.session(cookies(req).sid));
  } catch (e) {
    if (!res.headersSent) fail(res, e.status || 500, e.status ? e.message : 'Erro interno');
    if (!e.status) console.error(e);
  }
}

// ---------- terminal web (WebSocket + ssh2 shell) ----------
const wss = new WebSocketServer({ noServer: true, maxPayload: 1 << 20 });
function upgrade(req, socket, head) {
  try {
    const u = new URL(req.url, 'http://x');
    const origin = req.headers.origin;
    if (u.pathname !== '/ws/terminal' || !hostOk(req) || (origin && new URL(origin).host !== req.headers.host)) throw new Error('negado');
    const ses = auth.session(cookies(req).sid);
    if (!ses || !auth.can(ses.me, 'operator')) throw new Error('negado');
    wss.handleUpgrade(req, socket, head, (ws) => terminal(ws, ses, u.searchParams.get('host') || ''));
  } catch (e) { socket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); socket.destroy(); }
}
async function terminal(ws, { me, sess }, hostId) {
  let stream;
  try {
    const conn = getConn(sess, hostId);
    stream = await conn.shell(80, 24);
  } catch (e) { ws.send(Buffer.from(`\r\n\x1b[31m${e.message}\x1b[0m\r\n`)); return ws.close(); }
  const h = store.hosts().hosts.find((x) => x.id === hostId);
  store.addHistory({ user: me.username, host: h ? h.name : hostId, action: 'terminal_open', detail: 'Terminal web aberto' });
  stream.on('data', (d) => { if (ws.readyState === 1) ws.send(d); });
  stream.stderr.on('data', (d) => { if (ws.readyState === 1) ws.send(d); });
  stream.on('close', () => { try { ws.close(); } catch (e) { /* ignore */ } });
  ws.on('message', (data, isBin) => {
    if (isBin) return stream.write(data);
    try {
      const m = JSON.parse(data.toString());
      if (m.t === 'in' && typeof m.d === 'string') stream.write(m.d);
      else if (m.t === 'resize') stream.setWindow(Math.max(10, Math.min(500, m.rows | 0)), Math.max(20, Math.min(500, m.cols | 0)), 0, 0);
    } catch (e) { /* ignora */ }
  });
  ws.on('close', () => { try { stream.close(); } catch (e) { /* ignore */ } });
}

function start() {
  auth.all();
  const server = process.env.TLS_KEY && process.env.TLS_CERT
    ? https.createServer({ key: fs.readFileSync(process.env.TLS_KEY), cert: fs.readFileSync(process.env.TLS_CERT) }, handle)
    : http.createServer(handle);
  server.on('upgrade', upgrade);
  server.listen(PORT, HOST, () => {
    const proto = process.env.TLS_KEY ? 'https' : 'http';
    console.log(`Ubuntu SSH Manager em ${proto}://${HOST}:${PORT}  (dados: ${store.DATA_DIR})`);
    console.log('Usuário padrão: admin / admin — troque a senha no primeiro acesso.');
    if (!isLoopbackBind) console.warn('ATENÇÃO: painel exposto fora do localhost. Use HTTPS/proxy reverso. Projeto acadêmico, sem segurança forte.');
  });
  return server;
}
process.on('unhandledRejection', (e) => console.error('promessa rejeitada:', e && e.message ? e.message : e));
if (require.main === module) start();
module.exports = { start };
