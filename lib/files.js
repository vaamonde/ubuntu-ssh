'use strict';
// Registro dos arquivos .conf gerenciáveis + leitura, plano (diff), gravação com backup/validação/rollback.
const path = require('path');
const { err, stamp, diffText } = require('./util');

/** test: 'candidate' (testa o arquivo antes de instalar) | 'installed' (instala, testa e faz rollback) | null */
const REG = [
  { svc: 'openssh', path: '/etc/ssh/sshd_config', desc: 'Configuração principal do OpenSSH Server', test: 'candidate', testArgv: ['sshd', '-t', '-f', '{tmp}'], reload: ['systemctl', 'reload', 'ssh'], danger: 'Um erro aqui pode impedir novos logins SSH. Mantenha esta sessão/terminal aberta até testar um novo acesso.' },
  { svc: 'openssh', pattern: /^\/etc\/ssh\/sshd_config\.d\/[A-Za-z0-9_.-]+\.conf$/, dir: '/etc/ssh/sshd_config.d', dirRe: /\.conf$/, desc: 'Configuração personalizada (Include)', test: 'installed', testArgv: ['sshd', '-t'], reload: ['systemctl', 'reload', 'ssh'], deletable: true, danger: 'Atenção: o Include fica no topo do sshd_config e o primeiro valor lido vence.' },
  { svc: 'openssh', path: '/etc/pam.d/sshd', desc: 'PAM do sshd (2FA TOTP Google Authenticator)', test: null, reload: null, danger: 'Um erro no PAM pode bloquear TODOS os logins. Mantenha uma sessão root/console aberta durante o teste.' },
  { svc: 'openssh', path: '/etc/issue.net', desc: 'Banner exibido antes do login SSH', test: null, reload: null },
  { svc: 'tcpw', path: '/etc/hosts.allow', desc: 'TCP Wrappers — liberações (hosts.allow)', test: null, reload: null, danger: 'O TCP Wrappers vale imediatamente. Libere o seu IP em hosts.allow antes de usar ALL: ALL no hosts.deny.' },
  { svc: 'tcpw', path: '/etc/hosts.deny', desc: 'TCP Wrappers — negações (hosts.deny)', test: null, reload: null, danger: 'ALL: ALL sem uma liberação em hosts.allow bloqueia todos os acessos remotos.' },
  { svc: 'ufw', path: '/etc/default/ufw', desc: 'Padrões do UFW (IPv6, políticas)', test: 'installed', testArgv: ['ufw', 'reload'], reload: null },
  { svc: 'ufw', path: '/etc/ufw/before.rules', desc: 'Regras IPv4 executadas ANTES das regras do UFW', test: 'installed', testArgv: ['ufw', 'reload'], reload: null, danger: 'Regras inválidas fazem o ufw reload falhar (o painel faz o rollback automático).' },
  { svc: 'ufw', path: '/etc/ufw/before6.rules', desc: 'Regras IPv6 executadas ANTES das regras do UFW', test: 'installed', testArgv: ['ufw', 'reload'], reload: null },
  { svc: 'ufw', path: '/etc/ufw/after.rules', desc: 'Regras IPv4 executadas DEPOIS das regras do UFW', test: 'installed', testArgv: ['ufw', 'reload'], reload: null },
  { svc: 'ufw', path: '/etc/ufw/after6.rules', desc: 'Regras IPv6 executadas DEPOIS das regras do UFW', test: 'installed', testArgv: ['ufw', 'reload'], reload: null },
  { svc: 'ufw', path: '/etc/ufw/sysctl.conf', desc: 'Parâmetros de kernel do UFW', test: null, reload: ['ufw', 'reload'] },
  { svc: 'fail2ban', path: '/etc/fail2ban/jail.local', desc: 'Jail local — [DEFAULT] e jails', test: 'installed', testArgv: ['fail2ban-client', '-t'], reload: ['fail2ban-client', 'reload'] },
  { svc: 'fail2ban', path: '/etc/fail2ban/fail2ban.local', desc: 'Configuração do daemon (log, socket, banco)', test: 'installed', testArgv: ['fail2ban-client', '-t'], reload: ['systemctl', 'restart', 'fail2ban'] },
  { svc: 'fail2ban', pattern: /^\/etc\/fail2ban\/jail\.d\/[A-Za-z0-9_.-]+\.(conf|local)$/, dir: '/etc/fail2ban/jail.d', dirRe: /\.(conf|local)$/, desc: 'Jail (jail.d)', test: 'installed', testArgv: ['fail2ban-client', '-t'], reload: ['fail2ban-client', 'reload'], deletable: true },
  { svc: 'auditd', path: '/etc/audit/auditd.conf', desc: 'Configuração do daemon do Auditd', test: null, reload: ['systemctl', 'restart', 'auditd'], mode: '640' },
  { svc: 'auditd', pattern: /^\/etc\/audit\/rules\.d\/[A-Za-z0-9_.-]+\.rules$/, dir: '/etc/audit/rules.d', dirRe: /\.rules$/, desc: 'Regras de auditoria (rules.d)', test: 'installed', testArgv: ['augenrules', '--load'], reload: null, deletable: true, mode: '640' }
];

function find(p) {
  if (typeof p !== 'string' || p.includes('..') || p.includes('\0')) return null;
  for (const e of REG) { if (e.path === p) return e; if (e.pattern && e.pattern.test(p)) return Object.assign({}, e, { path: p }); }
  return null;
}
const need = (p) => { const e = find(p); if (!e) throw err(403, 'Arquivo não gerenciável pelo painel: ' + p); return e; };

async function list(conn, svc) {
  const out = [];
  for (const e of REG.filter((x) => x.svc === svc)) {
    if (e.path) {
      const st = await conn.sudoRun(['stat', '-c', '%s %Y %a %U:%G', e.path]);
      const [size, mtime, mode, own] = st.ok ? st.out.trim().split(' ') : [];
      out.push({ path: e.path, desc: e.desc, exists: st.ok, size: Number(size) || 0, mtime: Number(mtime) * 1000 || 0, mode, owner: own, deletable: false, danger: e.danger || '' });
    } else if (e.dir) {
      const ls = await conn.sudoRun(['ls', '-1', e.dir]);
      if (!ls.ok) continue;
      for (const f of ls.out.split('\n').map((s) => s.trim()).filter((f) => f && e.dirRe.test(f))) {
        out.push({ path: path.posix.join(e.dir, f), desc: e.desc, exists: true, deletable: !!e.deletable, danger: e.danger || '' });
      }
      out.push({ path: '', template: e.dir + '/', desc: 'Novo arquivo em ' + e.dir, exists: false, isNew: true });
    }
  }
  return out;
}

async function read(conn, p) {
  const e = need(p);
  const content = await conn.readFile(p);
  return { path: p, desc: e.desc, exists: content !== null, content: content || '', danger: e.danger || '', test: e.test, deletable: !!e.deletable };
}

function warnings(p, content) {
  const w = [];
  if (p === '/etc/ssh/sshd_config') {
    if (/^\s*(ListenAddress|AllowUsers|AllowGroups)\s+.*(ENDEREÇO|SEU_USU|GRUPO_DO)/mi.test(content)) w.push('Há placeholders (ENDEREÇO_… / SEU_USUÁRIO / GRUPO_…) ainda não substituídos.');
    if (/^\s*Protocol\s/mi.test(content)) w.push('A diretiva Protocol é obsoleta no OpenSSH atual e é ignorada.');
    if (/^\s*ChallengeResponseAuthentication\s/mi.test(content)) w.push('ChallengeResponseAuthentication é um nome antigo; use KbdInteractiveAuthentication.');
  }
  if (p === '/etc/hosts.deny' && /^\s*ALL\s*:\s*ALL/mi.test(content)) w.push('hosts.deny nega tudo: confirme que o hosts.allow libera o seu IP para o sshd.');
  return w;
}

async function plan(conn, p, content) {
  const e = need(p);
  if (typeof content !== 'string' || content.length > 400000 || content.includes('\0')) throw err(400, 'Conteúdo inválido ou grande demais.');
  const raw = await conn.readFile(p);
  const cur = raw || '';
  const d = diffText(cur, content);
  let test = null;
  if (e.test === 'candidate' && d.changed) {
    const tmp = await conn.putTmp(content);
    try { const r = await conn.sudoRun(e.testArgv.map((a) => (a === '{tmp}' ? tmp : a))); test = { ok: r.ok, output: (r.err + r.out).trim() }; } finally { await conn.rmTmp(tmp); }
  }
  return { path: p, isNew: raw === null, diff: d, test, warnings: warnings(p, content), testKind: e.test };
}

const stat = async (conn, p) => { const r = await conn.sudoRun(['stat', '-c', '%a %U %G', p]); return r.ok ? r.out.trim().split(' ') : null; };

/** Grava com backup .bkp-AAAAMMDD-HHMMSS no servidor, valida e aplica. Retorna resumo. */
async function commit(conn, p, content, { reload = true } = {}) {
  const e = need(p);
  if (typeof content !== 'string' || content.length > 400000 || content.includes('\0')) throw err(400, 'Conteúdo inválido ou grande demais.');
  if (content.length && !content.endsWith('\n')) content += '\n';
  const cur = await conn.readFile(p);
  if (cur === content) return { changed: false, message: 'Nenhuma alteração.' };
  if (e.test === 'candidate') {
    const tmp = await conn.putTmp(content);
    try { const r = await conn.sudoRun(e.testArgv.map((a) => (a === '{tmp}' ? tmp : a))); if (!r.ok) throw err(422, 'Validação falhou, nada foi alterado:\n' + (r.err + r.out).trim()); } finally { await conn.rmTmp(tmp); }
  }
  let backup = '';
  const st = cur !== null ? await stat(conn, p) : null;
  if (cur !== null) { backup = `${p}.bkp-${stamp()}`; await conn.sudoMust(['cp', '-a', p, backup]); }
  await conn.writeFile(p, content, { mode: st ? st[0] : (e.mode || '644'), owner: st ? st[1] : 'root', group: st ? st[2] : 'root' });
  const res = { changed: true, backup, tested: null, reload: null };
  if (e.test === 'installed') {
    const r = await conn.sudoRun(e.testArgv);
    res.tested = { ok: r.ok, output: (r.err + r.out).trim() };
    if (!r.ok) {
      if (backup) await conn.sudoRun(['cp', '-a', backup, p]); else await conn.sudoRun(['rm', '-f', p]);
      throw err(422, 'O serviço recusou a configuração. Rollback automático realizado.\n' + res.tested.output);
    }
  }
  if (reload && e.reload) { const r = await conn.sudoRun(e.reload); res.reload = { ok: r.ok, cmd: e.reload.join(' '), output: (r.err + r.out).trim() }; }
  return res;
}

async function remove(conn, p) {
  const e = need(p);
  if (!e.deletable) throw err(403, 'Este arquivo não pode ser removido pelo painel.');
  const backup = `${p}.bkp-${stamp()}`;
  await conn.sudoMust(['cp', '-a', p, backup]);
  await conn.sudoMust(['rm', '-f', p]);
  if (e.test === 'installed') await conn.sudoRun(e.testArgv);
  if (e.reload) await conn.sudoRun(e.reload);
  return { backup };
}

async function backups(conn, p) {
  need(p);
  const dir = path.posix.dirname(p), base = path.posix.basename(p);
  const r = await conn.sudoRun(['ls', '-1', dir]);
  if (!r.ok) return [];
  const re = new RegExp('^' + base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\.(bkp|old|bak)[\\w.-]*$');
  return r.out.split('\n').map((s) => s.trim()).filter((f) => re.test(f)).sort().reverse().map((f) => path.posix.join(dir, f));
}
async function restore(conn, p, backup) {
  const e = need(p);
  if (!(await backups(conn, p)).includes(backup)) throw err(400, 'Backup inválido para este arquivo.');
  const content = await conn.readFile(backup);
  if (content === null) throw err(404, 'Backup não encontrado.');
  return commit(conn, p, content, { reload: !!e.reload });
}

module.exports = { REG, find, list, read, plan, commit, remove, backups, restore };
