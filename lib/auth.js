'use strict';
// Login do painel, perfis (admin / operador / leitor) e sessões em memória.
const crypto = require('crypto');
const store = require('./store');
const { err } = require('./util');

const TTL = 8 * 3600 * 1000;
const ROLES = { viewer: 1, operator: 2, admin: 3 };
const ROLE_LABEL = { viewer: 'Leitor', operator: 'Operador', admin: 'Administrador' };
const sessions = new Map();
const fails = new Map();

const hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const mk = (username, password, role, mustChange) => {
  const salt = crypto.randomBytes(16).toString('hex');
  return { username, salt, hash: hash(password, salt), role, mustChange: !!mustChange, disabled: false, created: Date.now(), lastLogin: 0 };
};

function all() {
  let u = store.readJson('users.json');
  if (!u) { u = { users: [mk('admin', 'admin', 'admin', true)] }; store.writeJson('users.json', u); }
  return u;
}
const pub = (u) => ({ username: u.username, role: u.role, roleLabel: ROLE_LABEL[u.role], mustChange: !!u.mustChange, disabled: !!u.disabled, created: u.created, lastLogin: u.lastLogin });

function blocked(ip) {
  const f = fails.get(ip);
  if (!f) return false;
  if (Date.now() - f.t > 15 * 60 * 1000) { fails.delete(ip); return false; }
  return f.n >= 5;
}

function login(username, password, ip) {
  if (blocked(ip)) return { error: 'Muitas tentativas. Aguarde 15 minutos.', status: 429 };
  const d = all(), u = d.users.find((x) => x.username === String(username));
  let ok = false;
  if (u && !u.disabled && typeof password === 'string') {
    const a = Buffer.from(hash(password, u.salt), 'hex'), b = Buffer.from(u.hash, 'hex');
    ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  } else hash('x', 'dummy');
  if (!ok) { const f = fails.get(ip) || { n: 0, t: Date.now() }; f.n++; fails.set(ip, f); return { error: 'Usuário ou senha inválidos.', status: 401 }; }
  fails.delete(ip);
  u.lastLogin = Date.now(); store.writeJson('users.json', d);
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { username: u.username, exp: Date.now() + TTL, conns: new Map() });
  return { token, user: pub(u) };
}

/** Retorna { me, sess } ou null. */
function session(token) {
  const s = token && sessions.get(token);
  if (!s) return null;
  if (s.exp < Date.now()) { destroy(token); return null; }
  const u = all().users.find((x) => x.username === s.username);
  if (!u || u.disabled) { destroy(token); return null; }
  return { me: pub(u), sess: s };
}
function destroy(token) {
  const s = sessions.get(token);
  if (s) for (const c of s.conns.values()) try { c.close(); } catch (e) { /* ignore */ }
  sessions.delete(token);
}
const can = (me, role) => ROLES[me.role] >= ROLES[role];

function changePassword(username, current, next) {
  const d = all(), u = d.users.find((x) => x.username === username);
  if (!u) throw err(404, 'Usuário não encontrado');
  if (hash(String(current), u.salt) !== u.hash) throw err(400, 'Senha atual incorreta.');
  checkNew(next);
  u.salt = crypto.randomBytes(16).toString('hex'); u.hash = hash(next, u.salt); u.mustChange = false;
  store.writeJson('users.json', d);
}
function checkNew(pw) {
  if (typeof pw !== 'string' || pw.length < 8) throw err(400, 'A senha deve ter ao menos 8 caracteres.');
  if (pw === 'admin') throw err(400, 'Escolha uma senha diferente da padrão.');
}

// ---------- administração de usuários do painel ----------
function list() { return all().users.map(pub); }
function create({ username, password, role }) {
  if (!/^[a-z0-9_.-]{3,32}$/.test(String(username))) throw err(400, 'Usuário: 3 a 32 caracteres (a-z, 0-9, _ . -).');
  if (!ROLES[role]) throw err(400, 'Perfil inválido.');
  checkNew(password);
  const d = all();
  if (d.users.some((x) => x.username === username)) throw err(409, 'Usuário já existe.');
  d.users.push(mk(username, password, role, true)); store.writeJson('users.json', d);
}
function update(username, { role, disabled, password }, actor) {
  const d = all(), u = d.users.find((x) => x.username === username);
  if (!u) throw err(404, 'Usuário não encontrado');
  const admins = d.users.filter((x) => x.role === 'admin' && !x.disabled).length;
  if (role !== undefined) { if (!ROLES[role]) throw err(400, 'Perfil inválido.'); if (u.role === 'admin' && role !== 'admin' && admins <= 1) throw err(400, 'Deve existir ao menos um administrador ativo.'); u.role = role; }
  if (disabled !== undefined) {
    if (disabled && username === actor) throw err(400, 'Você não pode desativar a própria conta.');
    if (disabled && u.role === 'admin' && admins <= 1) throw err(400, 'Deve existir ao menos um administrador ativo.');
    u.disabled = !!disabled;
  }
  if (password) { checkNew(password); u.salt = crypto.randomBytes(16).toString('hex'); u.hash = hash(password, u.salt); u.mustChange = true; }
  store.writeJson('users.json', d);
  for (const [t, s] of sessions) if (s.username === username && (u.disabled || password)) destroy(t);
}
function remove(username, actor) {
  const d = all(), u = d.users.find((x) => x.username === username);
  if (!u) throw err(404, 'Usuário não encontrado');
  if (username === actor) throw err(400, 'Você não pode excluir a própria conta.');
  if (u.role === 'admin' && d.users.filter((x) => x.role === 'admin' && !x.disabled).length <= 1) throw err(400, 'Deve existir ao menos um administrador ativo.');
  d.users = d.users.filter((x) => x.username !== username); store.writeJson('users.json', d);
  for (const [t, s] of sessions) if (s.username === username) destroy(t);
}

setInterval(() => { const n = Date.now(); for (const [k, v] of sessions) if (v.exp < n) destroy(k); }, 600000).unref();

module.exports = { ROLES, ROLE_LABEL, login, session, destroy, can, changePassword, list, create, update, remove, all };
