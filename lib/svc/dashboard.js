'use strict';
// Dashboard de segurança: coleta tudo que foi configurado (OpenSSH, TCP Wrappers, UFW, Fail2Ban, Auditd, 2FA, usuários) e pontua.
const conf = require('../conf');
const sshd = require('./openssh');
const tcpw = require('./tcpw');
const ufw = require('./ufw');
const f2b = require('./fail2ban');
const aud = require('./auditd');
const users = require('./users');
const pam = require('./pam');
const logs = require('./logs');

const safe = async (fn, d) => { try { return await fn(); } catch (e) { return d === undefined ? { error: e.message } : d; } };
const tsISO = (s) => { const t = Date.parse(String(s).replace(/([+-]\d\d)(\d\d)$/, '$1:$2')); return Number.isNaN(t) ? null : t; };
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
function tsLine(l, now) {
  let m = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:?\d\d|Z)?)\s/.exec(l);
  if (m) return tsISO(m[1]);
  m = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s/.exec(l);
  if (m && m[1] in MONTHS) { const d = new Date(now.getFullYear(), MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]); if (d.getTime() > now.getTime() + 864e5) d.setFullYear(d.getFullYear() - 1); return d.getTime(); }
  return null;
}
const top = (map, n = 8) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([key, count]) => ({ key, count }));
const inc = (m, k, v = 1) => m.set(k, (m.get(k) || 0) + v);

/** Eventos de autenticação do sshd nas últimas 24h (journal ou auth.log). */
async function authStats(conn) {
  const now = new Date(), since = now.getTime() - 24 * 3600e3;
  let t = await logs.tail(conn, 'ssh-journal', 4000);
  if (t.error || !t.lines.length) t = await logs.tail(conn, 'auth', 4000);
  const ok = new Array(24).fill(0), fail = new Array(24).fill(0);
  const ips = new Map(), usr = new Map(), meth = new Map();
  let invalid = 0, accepted = 0, failed = 0, maxauth = 0;
  for (const l of t.lines) {
    if (!/sshd/.test(l)) continue;
    const ts = tsLine(l, now); if (ts === null || ts < since) continue;
    const b = Math.min(23, Math.floor((ts - since) / 3600e3));
    let m;
    if ((m = /Failed (\S+) for (?:invalid user )?(\S+) from (\S+)/.exec(l))) { fail[b]++; failed++; inc(ips, m[3]); inc(usr, m[2]); }
    else if ((m = /Accepted (\S+) for (\S+) from (\S+)/.exec(l))) { ok[b]++; accepted++; inc(meth, m[1]); }
    else if (/Invalid user/.test(l)) invalid++;
    else if (/maximum authentication attempts/.test(l)) maxauth++;
  }
  return { source: t.source ? t.source.label : '', since, buckets: ok.map((o, i) => ({ t: since + i * 3600e3, ok: o, fail: fail[i] })), accepted, failed, invalid, maxauth, topIps: top(ips), topUsers: top(usr), methods: top(meth) };
}

async function ufwStats(conn) {
  const t = await logs.tail(conn, 'ufw', 5000);
  if (t.error) return { error: t.error };
  const now = new Date(), since = now.getTime() - 24 * 3600e3;
  const src = new Map(), dpt = new Map(), buckets = new Array(24).fill(0); let blocks = 0, total = 0;
  for (const l of t.lines) {
    if (!/\[UFW BLOCK\]/.test(l)) continue;
    total++;
    const ts = tsLine(l, now); if (ts === null || ts < since) continue;
    blocks++; buckets[Math.min(23, Math.floor((ts - since) / 3600e3))]++;
    const s = /SRC=(\S+)/.exec(l), d = /DPT=(\d+)/.exec(l), p = /PROTO=(\S+)/.exec(l);
    if (s) inc(src, s[1]); if (d) inc(dpt, d[1] + '/' + (p ? p[1].toLowerCase() : ''));
  }
  return { blocks, total, since, buckets: buckets.map((n, i) => ({ t: since + i * 3600e3, n })), topSrc: top(src), topPorts: top(dpt) };
}

async function ports(conn) {
  const r = await conn.sudoRun(['ss', '-tlnpH']);
  if (!r.ok) return [];
  return r.out.split('\n').filter(Boolean).map((l) => {
    const f = l.trim().split(/\s+/); const local = f[3] || '';
    const i = local.lastIndexOf(':'); const proc = /users:\(\("([^"]+)"/.exec(l);
    return { addr: local.slice(0, i), port: Number(local.slice(i + 1)), process: proc ? proc[1] : '' };
  }).filter((p) => p.port);
}

const C = (area, title, status, detail, href) => ({ area, title, status, detail: detail || '', href });
const yes = (v) => String(v || '').toLowerCase() === 'yes';

function sshChecks(eff, pamState) {
  const e = (k, d = '') => ((eff[k] || [d])[0] || d).toString();
  const out = [], H = '#/openssh';
  out.push(C('OpenSSH', 'Login do root negado', e('permitrootlogin') === 'no' ? 'ok' : 'bad', `PermitRootLogin ${e('permitrootlogin')}`, H));
  out.push(C('OpenSSH', 'Chave pública habilitada', yes(e('pubkeyauthentication')) ? 'ok' : 'bad', `PubkeyAuthentication ${e('pubkeyauthentication')}`, H));
  out.push(C('OpenSSH', 'Senhas vazias negadas', e('permitemptypasswords') === 'no' ? 'ok' : 'bad', `PermitEmptyPasswords ${e('permitemptypasswords')}`, H));
  out.push(C('OpenSSH', 'MaxAuthTries ≤ 4', Number(e('maxauthtries', '6')) <= 4 ? 'ok' : 'warn', `MaxAuthTries ${e('maxauthtries')}`, H));
  out.push(C('OpenSSH', 'LoginGraceTime ≤ 60 s', Number(e('logingracetime', '120')) <= 60 ? 'ok' : 'warn', `LoginGraceTime ${e('logingracetime')}`, H));
  out.push(C('OpenSSH', 'LogLevel VERBOSE', e('loglevel').toUpperCase() === 'VERBOSE' ? 'ok' : 'warn', `LogLevel ${e('loglevel')}`, H));
  out.push(C('OpenSSH', 'Encaminhamentos desativados', e('x11forwarding') === 'no' && e('allowtcpforwarding') === 'no' && e('allowagentforwarding') === 'no' ? 'ok' : 'warn', `X11 ${e('x11forwarding')} · TCP ${e('allowtcpforwarding')} · Agent ${e('allowagentforwarding')}`, H));
  const acl = (eff.allowusers || eff.allowgroups || []).length > 0;
  out.push(C('OpenSSH', 'Acesso restrito (AllowUsers/AllowGroups)', acl ? 'ok' : 'warn', acl ? `AllowUsers ${(eff.allowusers || []).join(' ') || '—'} · AllowGroups ${(eff.allowgroups || []).join(' ') || '—'}` : 'Sem restrição por usuário/grupo', H));
  out.push(C('OpenSSH', 'Banner de aviso', e('banner', 'none') !== 'none' ? 'ok' : 'warn', `Banner ${e('banner', 'none')}`, H));
  const tf = yes(e('kbdinteractiveauthentication')) && /keyboard-interactive/.test(e('authenticationmethods')) && pamState && pamState.totp;
  out.push(C('2FA TOTP', 'Google Authenticator exigido no login', tf ? 'ok' : 'bad', tf ? `AuthenticationMethods ${e('authenticationmethods')}` : 'Não habilitado (veja a página 2FA TOTP)', '#/totp'));
  if (pamState && pamState.totp) out.push(C('2FA TOTP', 'PAM sem "nullok" (2FA obrigatório)', pamState.nullok ? 'warn' : 'ok', pamState.nullok ? 'nullok permite login sem 2FA configurado' : 'Todos precisam de 2FA', '#/totp'));
  return out;
}

async function build(c) {
  const conn = c.conn;
  const [info, ssh, sshSt, eff, pamText, tw, uf, ufLog, fb, au, auKeys, audText, us, auth, prts] = await Promise.all([
    safe(async () => {
      const [h, os, k, up, ts, cn, now] = await Promise.all([conn.run(['hostname']), conn.run(['cat', '/etc/os-release']), conn.run(['uname', '-r']), conn.run(['cat', '/proc/uptime']), conn.run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value']), conn.run(['printenv', 'SSH_CONNECTION']), conn.run(['date', '+%s'])]);
      return { hostname: h.out.trim(), os: ((/^PRETTY_NAME="?([^"\n]+)/m.exec(os.out) || [])[1]) || '', kernel: k.out.trim(), uptime: Number(up.out.split(' ')[0]) || 0, timeSync: ts.ok ? ts.out.trim() === 'yes' : null, client: (cn.out.trim().split(' ')[0] || ''), serverTime: Number(now.out.trim()) * 1000 || 0, host: conn.host.name };
    }),
    safe(() => sshd.status(c)), Promise.resolve(null), safe(() => sshd.effective(conn), { map: {} }), safe(() => conn.readFile('/etc/pam.d/sshd'), null),
    safe(() => tcpw.route(Object.assign({}, c, { m: 'GET' }), 'overview')), safe(() => ufw.status(c)), safe(() => ufwStats(conn)),
    safe(() => f2b.status(c)), safe(() => aud.status(c)),
    safe(async () => { const r = await conn.sudoRun(['aureport', '-k', '--summary', '-i'], { maxBytes: 1 << 20 }); return r.out.split('\n').map((l) => /^\s*(\d+)\s+(\S+)\s*$/.exec(l)).filter(Boolean).map((m) => ({ key: m[2], count: Number(m[1]) })).sort((a, b) => b.count - a.count); }, []),
    safe(() => conn.readFile('/etc/audit/auditd.conf'), null), safe(() => users.route(Object.assign({}, c, { m: 'GET', sp: new URLSearchParams() }), 'list')),
    safe(() => authStats(conn)), safe(() => ports(conn), [])
  ]);
  const sshTest = ssh;
  const pst = pamText ? pam.state(pamText) : null;
  const checks = [];
  checks.push(...sshChecks(eff.map || {}, pst));
  if (sshTest && sshTest.service) checks.unshift(C('OpenSSH', 'Serviço ssh ativo', sshTest.service.active === 'active' ? 'ok' : 'bad', sshTest.service.active, '#/openssh'));
  if (sshTest && sshTest.configTest) checks.push(C('OpenSSH', 'Configuração válida (sshd -t)', sshTest.configTest.ok ? 'ok' : 'bad', sshTest.configTest.ok ? 'sem erros' : sshTest.configTest.output.slice(0, 120), '#/openssh'));
  if (sshTest && sshTest.socket === 'active') checks.push(C('OpenSSH', 'ssh.socket ativo', 'warn', 'Port/ListenAddress do sshd_config são ignorados com socket activation', '#/openssh'));
  // TCP Wrappers
  if (tw && !tw.error) {
    const denyAll = tw.deny.rules.some((r) => /^ALL$/i.test(r.daemon) && /^ALL$/i.test(r.client));
    const allowSsh = tw.allow.rules.some((r) => /sshd|ALL/i.test(r.daemon));
    checks.push(C('TCP Wrappers', 'hosts.deny nega tudo (ALL: ALL)', denyAll ? 'ok' : 'warn', denyAll ? 'política padrão: negar' : 'sem regra ALL: ALL', '#/tcpw'));
    checks.push(C('TCP Wrappers', 'hosts.allow libera o sshd', allowSsh ? 'ok' : (denyAll ? 'bad' : 'warn'), allowSsh ? `${tw.allow.rules.length} regra(s)` : 'nenhuma regra para o sshd', '#/tcpw'));
    checks.push(C('TCP Wrappers', 'sshd usa libwrap', tw.libwrap === null ? 'unknown' : tw.libwrap ? 'ok' : 'warn', tw.libwrap === null ? 'não foi possível verificar' : tw.libwrap ? 'libwrap presente' : 'este sshd não usa libwrap: hosts.allow/deny não têm efeito sobre ele', '#/tcpw'));
  }
  // UFW
  if (uf && !uf.error) {
    checks.push(C('UFW', 'Firewall ativo', uf.active ? 'ok' : 'bad', uf.active ? `${uf.rules.length} regra(s)` : 'inativo', '#/ufw'));
    checks.push(C('UFW', 'Política padrão: negar entrada', uf.defaults.incoming === 'deny' ? 'ok' : 'warn', `incoming ${uf.defaults.incoming || '?'} · outgoing ${uf.defaults.outgoing || '?'}`, '#/ufw'));
    checks.push(C('UFW', 'Log do firewall ligado', uf.logging && !/^off/.test(uf.logging) ? 'ok' : 'warn', uf.logging || 'desconhecido', '#/ufw'));
    const sshRule = uf.rules.some((r) => /^(ALLOW|LIMIT)$/.test(r.action) && r.dir === 'IN' && /(^|\D)22(\D|$)/.test(r.to));
    checks.push(C('UFW', 'Regra do SSH com limit', uf.rules.some((r) => r.action === 'LIMIT' && /(^|\D)22(\D|$)/.test(r.to)) ? 'ok' : sshRule ? 'warn' : 'unknown', sshRule ? 'regra de entrada para o SSH encontrada' : 'nenhuma regra de entrada para a porta 22 (ou outra porta)', '#/ufw'));
  }
  // Fail2Ban
  if (fb && !fb.error) {
    const names = fb.jails.map((j) => j.name);
    checks.push(C('Fail2Ban', 'Serviço ativo', fb.service.active === 'active' ? 'ok' : 'bad', fb.service.active, '#/fail2ban'));
    checks.push(C('Fail2Ban', 'Jail do sshd ativa', names.includes('sshd') ? 'ok' : 'bad', names.join(', ') || 'nenhuma jail', '#/fail2ban'));
    checks.push(C('Fail2Ban', 'Jail de reincidência (recidive)', names.includes('recidive') ? 'ok' : 'warn', names.includes('recidive') ? 'ativa' : 'não encontrada', '#/fail2ban'));
  } else if (fb) checks.push(C('Fail2Ban', 'Serviço ativo', 'bad', (fb.error || '').slice(0, 120), '#/fail2ban'));
  // Auditd
  if (au && !au.error) {
    checks.push(C('Auditd', 'Serviço ativo', au.service.active === 'active' ? 'ok' : 'bad', au.service.active, '#/auditd'));
    checks.push(C('Auditd', 'Regras carregadas', au.loaded.length ? 'ok' : 'bad', `${au.loaded.length} regra(s) no kernel`, '#/auditd'));
    checks.push(C('Auditd', 'Vigia o sshd_config', au.loaded.some((r) => /sshd_config/.test(r)) ? 'ok' : 'warn', 'watch em /etc/ssh/sshd_config', '#/auditd'));
    const fmt = audText ? ((conf.parseEq(audText).log_format || {}).value || '') : '';
    if (fmt) checks.push(C('Auditd', 'log_format ENRICHED', fmt === 'ENRICHED' ? 'ok' : 'warn', fmt, '#/auditd'));
  } else if (au) checks.push(C('Auditd', 'Serviço ativo', 'bad', (au.error || '').slice(0, 120), '#/auditd'));
  // Usuários
  let userStats = null;
  if (us && us.users) {
    const login = us.users.filter((u) => !u.system && u.canLogin);
    const allowed = login.filter((u) => u.ssh.allowed && !u.locked);
    userStats = { total: login.length, allowed: allowed.length, totp: allowed.filter((u) => u.totp).length, keys: allowed.filter((u) => u.keys > 0).length, locked: login.filter((u) => u.locked).length, sudo: login.filter((u) => u.sudo).length };
    if (allowed.length) {
      checks.push(C('Usuários', 'Usuários com acesso SSH têm 2FA', userStats.totp === allowed.length ? 'ok' : userStats.totp ? 'warn' : 'bad', `${userStats.totp}/${allowed.length}`, '#/totp'));
      checks.push(C('Usuários', 'Usuários com acesso SSH têm chave pública', userStats.keys === allowed.length ? 'ok' : userStats.keys ? 'warn' : 'warn', `${userStats.keys}/${allowed.length}`, '#/keys'));
    }
  }
  const scored = checks.filter((x) => x.status !== 'unknown');
  const pts = scored.reduce((a, x) => a + (x.status === 'ok' ? 1 : x.status === 'warn' ? 0.5 : 0), 0);
  const areas = {};
  for (const x of scored) { const a = (areas[x.area] = areas[x.area] || { ok: 0, warn: 0, bad: 0 }); a[x.status]++; }
  return {
    info, score: scored.length ? Math.round((pts / scored.length) * 100) : null, checks, areas,
    services: { ssh: sshTest && sshTest.service, ufw: uf && uf.service, fail2ban: fb && fb.service, auditd: au && au.service },
    ufw: uf && !uf.error ? { active: uf.active, defaults: uf.defaults, logging: uf.logging, rules: uf.rules.length, byAction: uf.rules.reduce((m, r) => { m[r.action] = (m[r.action] || 0) + 1; return m; }, {}) } : { error: uf && uf.error },
    ufwBlocks: ufLog, fail2ban: fb && !fb.error ? fb.jails : { error: fb && fb.error }, auditd: au && !au.error ? { enabled: au.enabled, lost: au.lost, backlog: au.backlog, rules: au.loaded.length, keys: auKeys } : { error: au && au.error },
    auth, users: userStats, ports: prts, tcpw: tw && !tw.error ? { allow: tw.allow.rules.length, deny: tw.deny.rules.length, libwrap: tw.libwrap } : null, generated: Date.now()
  };
}

module.exports = { build };
