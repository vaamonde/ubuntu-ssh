'use strict';
// Usuários do Ubuntu: criar/alterar/bloquear/excluir e controlar quem pode acessar via SSH (AllowUsers/AllowGroups).
const conf = require('../conf');
const sshd = require('./openssh');
const { passwd, groups, sshAccess } = require('./common');
const { q, err, V } = require('../util');

const SYSTEM_MAX_UID = 999;
const SHELLS_OK = (s) => !/(nologin|false)$/.test(s || '');

async function chunked(items, n, fn) {
  const out = [];
  for (let i = 0; i < items.length; i += n) out.push(...(await Promise.all(items.slice(i, i + n).map(fn))));
  return out;
}

async function detail(conn, u, gmap, sshMap) {
  const [idg, ps, ak, ga] = await Promise.all([
    conn.run(['id', '-nG', u.name]),
    conn.sudoRun(['passwd', '-S', u.name]),
    conn.readFile(`${u.home}/.ssh/authorized_keys`).catch(() => null),
    conn.sudoRun(['stat', '-c', '%a', `${u.home}/.google_authenticator`])
  ]);
  const grps = idg.ok ? idg.out.trim().split(/\s+/).filter(Boolean) : [];
  const st = ps.ok ? (ps.out.trim().split(/\s+/)[1] || '') : '';
  const primary = (gmap.find((g) => g.gid === u.gid) || {}).name || String(u.gid);
  return {
    name: u.name, uid: u.uid, gid: u.gid, group: primary, home: u.home, shell: u.shell, gecos: u.gecos, groups: grps,
    locked: st === 'L', passwordSet: st === 'P', keys: ak ? ak.split('\n').filter((l) => /^\s*[^#\s]/.test(l)).length : 0,
    totp: ga.ok, sudo: grps.includes('sudo') || grps.includes('admin'), canLogin: SHELLS_OK(u.shell),
    ssh: sshAccess(sshMap, u.name, grps), isMe: u.name === conn.host.username, system: u.uid <= SYSTEM_MAX_UID
  };
}

async function list(c) {
  const conn = c.conn;
  const [pw, gr, text] = await Promise.all([passwd(conn), groups(conn), conn.readFile(sshd.SSHD)]);
  const sshMap = conf.globalMap(text || '');
  const all = c.sp.get('all') === '1';
  const sel = pw.filter((u) => (all ? true : (u.uid >= 1000 && u.uid < 65534) || u.name === 'root'));
  const users = await chunked(sel, 5, (u) => detail(conn, u, gr, sshMap));
  const sh = await conn.run(['cat', '/etc/shells']);
  return { users, groups: gr.filter((g) => g.gid >= 1000 || ['sudo', 'adm', 'ssh', 'docker', 'www-data'].includes(g.name)).map((g) => g.name), shells: sh.out.split('\n').filter((l) => l.startsWith('/')), sshd: { allowUsers: (sshMap.allowusers || []).join(' '), allowGroups: (sshMap.allowgroups || []).join(' '), denyUsers: (sshMap.denyusers || []).join(' '), denyGroups: (sshMap.denygroups || []).join(' ') } };
}

async function setPassword(conn, user, pw) {
  if (typeof pw !== 'string' || pw.length < 8 || /[\n\r\0]/.test(pw)) throw err(400, 'A senha deve ter ao menos 8 caracteres e não pode ter quebra de linha.');
  const tmp = await conn.putTmp(`${user}:${pw}\n`);
  try { await conn.sudoMust(['sh', '-c', 'chpasswd < ' + q(tmp)]); } finally { await conn.rmTmp(tmp); }
}

function checkGroups(list, all) {
  const out = [];
  for (const g of Array.isArray(list) ? list : []) {
    if (!V.group.test(g)) throw err(400, 'Nome de grupo inválido: ' + g);
    if (!all.some((x) => x.name === g)) throw err(400, 'Grupo não existe no servidor: ' + g);
    out.push(g);
  }
  return out;
}

async function create(c) {
  const { conn, body: b } = c;
  if (!V.user.test(b.username || '')) throw err(400, 'Usuário: minúsculas, números, _ e -, até 32 caracteres, começando por letra.');
  const [pw, gr] = await Promise.all([passwd(conn), groups(conn)]);
  if (pw.some((u) => u.name === b.username)) throw err(409, 'Usuário já existe no servidor.');
  const shell = b.shell || '/bin/bash';
  if (!V.shell.test(shell)) throw err(400, 'Shell inválido.');
  const gecos = String(b.gecos || '').trim(); if (gecos && !V.comment.test(gecos)) throw err(400, 'Nome completo com caracteres inválidos.');
  const sup = checkGroups(b.groups, gr);
  const argv = ['useradd', '-m', '-s', shell];
  if (gecos) argv.push('-c', gecos);
  if (sup.length) argv.push('-G', sup.join(','));
  argv.push(b.username);
  await conn.sudoMust(argv);
  if (b.password) await setPassword(conn, b.username, b.password); else await conn.sudoRun(['usermod', '-L', b.username]);
  const made = (await passwd(conn)).find((u) => u.name === b.username);
  const pg = made ? (gr.concat(await groups(conn)).find((g) => g.gid === made.gid) || {}).name : '';
  let allow = null;
  if (b.sshAllow) allow = await sshd.allowUser(conn, b.username, pg, true);
  c.log('user_create', `${b.username} (shell ${shell}, grupos: ${sup.join(',') || '-'}${b.sshAllow ? ', SSH liberado' : ''})`);
  return { ok: true, sshdChanged: !!allow };
}

async function update(c) {
  const { conn, body: b } = c;
  const name = b.username;
  if (!V.user.test(name || '')) throw err(400, 'Usuário inválido.');
  const [pw, gr] = await Promise.all([passwd(conn), groups(conn)]);
  const u = pw.find((x) => x.name === name);
  if (!u) throw err(404, 'Usuário não encontrado.');
  if (u.uid === 0) throw err(403, 'O usuário root não é alterado pelo painel.');
  const me = name === conn.host.username;
  const did = [];
  if (b.shell !== undefined) { if (!V.shell.test(b.shell)) throw err(400, 'Shell inválido.'); await conn.sudoMust(['usermod', '-s', b.shell, name]); did.push('shell'); }
  if (b.gecos !== undefined) { if (!V.comment.test(b.gecos)) throw err(400, 'Nome com caracteres inválidos.'); await conn.sudoMust(['usermod', '-c', b.gecos, name]); did.push('nome'); }
  if (b.groups !== undefined) {
    const sup = checkGroups(b.groups, gr);
    if (me && !sup.includes('sudo') && (await conn.run(['id', '-nG', name])).out.split(/\s+/).includes('sudo')) throw err(400, 'Você não pode remover o próprio usuário do grupo sudo pelo painel.');
    await conn.sudoMust(['usermod', '-G', sup.join(','), name]); did.push('grupos');
  }
  if (b.locked !== undefined) {
    if (me && b.locked) throw err(400, 'Você não pode bloquear o usuário usado na conexão do painel.');
    await conn.sudoMust(['usermod', b.locked ? '-L' : '-U', name]); did.push(b.locked ? 'bloqueado' : 'desbloqueado');
  }
  if (b.password) { await setPassword(conn, name, b.password); did.push('senha'); }
  if (b.expire) { await conn.sudoMust(['chage', '-d', '0', name]); did.push('senha expirada'); }
  let sshdChanged = false;
  if (b.sshAllow !== undefined) {
    if (me && !b.sshAllow) throw err(400, 'Você não pode remover o acesso SSH do usuário usado na conexão do painel.');
    const pg = (gr.find((g) => g.gid === u.gid) || {}).name;
    sshdChanged = !!(await sshd.allowUser(conn, name, pg, !!b.sshAllow)); did.push(b.sshAllow ? 'SSH liberado' : 'SSH removido do AllowUsers');
  }
  if (!did.length) throw err(400, 'Nenhuma alteração informada.');
  c.log('user_update', `${name}: ${did.join(', ')}`);
  return { ok: true, changed: did, sshdChanged };
}

async function remove(c) {
  const { conn, body: b } = c;
  const name = b.username;
  if (!V.user.test(name || '')) throw err(400, 'Usuário inválido.');
  const pw = await passwd(conn), gr = await groups(conn);
  const u = pw.find((x) => x.name === name);
  if (!u) throw err(404, 'Usuário não encontrado.');
  if (u.uid <= SYSTEM_MAX_UID) throw err(403, 'Usuários de sistema (UID < 1000) não são removidos pelo painel.');
  if (name === conn.host.username) throw err(400, 'Você não pode excluir o usuário usado na conexão do painel.');
  await sshd.allowUser(conn, name, (gr.find((g) => g.gid === u.gid) || {}).name, false).catch(() => null);
  await conn.sudoMust(b.removeHome ? ['userdel', '-r', name] : ['userdel', name]);
  c.log('user_delete', `${name}${b.removeHome ? ' (com home)' : ''}`);
  return { ok: true };
}

async function route(c, sub) {
  const { m } = c;
  if (m === 'GET' && sub === 'list') return list(c);
  if (m === 'POST' && sub === 'create') return create(c);
  if (m === 'POST' && sub === 'update') return update(c);
  if (m === 'POST' && sub === 'delete') return remove(c);
  throw err(404, 'Rota inexistente');
}

module.exports = { route, list };
