'use strict';
// Fail2Ban: status das jails, banir/desbanir, parâmetros globais ([DEFAULT]) e por jail, com escrita em .local/jail.d.
const conf = require('../conf');
const files = require('../files');
const { normalize, serviceState } = require('./common');
const { err, V, isIp, isNet } = require('../util');

const JAIL_LOCAL = '/etc/fail2ban/jail.local';
const T = { type: 'time', optional: true };
const DEFAULT_DEFS = [
  { key: 'bantime', label: 'Tempo de banimento', type: 'time', rec: '1h', desc: 'Quanto tempo o IP fica banido (ex.: 600, 10m, 1h, 7d). Valor negativo = permanente.' },
  { key: 'findtime', label: 'Janela de detecção', type: 'time', rec: '10m', desc: 'Período em que as falhas são contadas.' },
  { key: 'maxretry', label: 'Tentativas máximas', type: 'int', min: 1, max: 1000, rec: '3', desc: 'Falhas dentro do findtime antes de banir.' },
  { key: 'ignoreip', label: 'IPs ignorados (whitelist)', type: 'list', itemRe: /^[0-9A-Fa-f:.\/]+$|^[A-Za-z0-9.-]+$/, desc: 'IPs/redes que nunca são banidos. Inclua 127.0.0.1/8 ::1 e a sua rede de administração.' },
  { key: 'banaction', label: 'Ação de banimento', type: 'text', re: /^[A-Za-z0-9_.-]+$/, rec: 'ufw', desc: 'Ação usada para bloquear (ufw integra com o firewall do curso).' },
  { key: 'banaction_allports', label: 'Ação (todas as portas)', type: 'text', re: /^[A-Za-z0-9_.-]+$/, rec: 'ufw' },
  { key: 'backend', label: 'Backend de logs', type: 'enum', options: ['auto', 'systemd', 'polling', 'pyinotify', 'gamin'], rec: 'systemd', desc: 'systemd lê o journal (recomendado no Ubuntu moderno).' },
  { key: 'bantime.increment', label: 'Aumentar bantime em reincidência', type: 'bool', bools: ['true', 'false'], desc: 'Dobra o tempo de ban a cada reincidência.' }
];
const JAIL_DEFS = [
  { key: 'enabled', label: 'Jail habilitada', type: 'bool', bools: ['true', 'false'], rec: 'true' },
  { key: 'port', label: 'Porta(s)', type: 'text', re: /^[A-Za-z0-9,:_-]+$/, desc: 'Ex.: ssh, 22 ou 2222.' },
  { key: 'filter', label: 'Filtro', type: 'text', re: /^[A-Za-z0-9_.-]+$/ },
  { key: 'logpath', label: 'Arquivo de log', type: 'text', re: /^[A-Za-z0-9_.\/%() -]+$/, desc: 'Ignorado quando o backend é systemd.' },
  { key: 'backend', label: 'Backend', type: 'enum', options: ['auto', 'systemd', 'polling', 'pyinotify', 'gamin'] },
  { key: 'maxretry', label: 'Tentativas máximas', type: 'int', min: 1, max: 1000 },
  { key: 'findtime', label: 'Janela de detecção', type: 'time' },
  { key: 'bantime', label: 'Tempo de banimento', type: 'time' },
  { key: 'banaction', label: 'Ação de banimento', type: 'text', re: /^[A-Za-z0-9_.-]+$/ }
];
DEFAULT_DEFS.concat(JAIL_DEFS).forEach((d) => { delete d.optional; });

function parseJailStatus(txt) {
  const g = (re) => { const m = re.exec(txt); return m ? m[1].trim() : ''; };
  return {
    currentlyFailed: Number(g(/Currently failed:\s*(\d+)/)) || 0, totalFailed: Number(g(/Total failed:\s*(\d+)/)) || 0,
    currentlyBanned: Number(g(/Currently banned:\s*(\d+)/)) || 0, totalBanned: Number(g(/Total banned:\s*(\d+)/)) || 0,
    banned: g(/Banned IP list:\s*(.*)$/m).split(/\s+/).filter(Boolean), files: g(/File list:\s*(.*)$/m)
  };
}

async function status(c) {
  const conn = c.conn;
  const [svc, st] = await Promise.all([serviceState(conn, 'fail2ban', 'fail2ban'), conn.sudoRun(['fail2ban-client', 'status'])]);
  const out = { service: svc, jails: [], error: '' };
  if (!st.ok) { out.error = (st.err || st.out).trim(); return out; }
  const list = (/Jail list:\s*(.*)$/m.exec(st.out) || [, ''])[1].split(/[,\s]+/).filter(Boolean);
  out.jails = await Promise.all(list.map(async (name) => {
    const r = await conn.sudoRun(['fail2ban-client', 'status', name]);
    return Object.assign({ name }, r.ok ? parseJailStatus(r.out) : { error: (r.err || r.out).trim() });
  }));
  return out;
}

/** Descobre em qual arquivo cada jail está definida (jail.local > jail.d). */
async function definedJails(conn) {
  const result = {};
  const scan = async (p) => {
    const t = await conn.readFile(p); if (!t) return;
    for (const [name, vals] of Object.entries(conf.parseIni(t))) {
      if (['DEFAULT', 'INCLUDES', 'Definition'].includes(name)) continue;
      (result[name] = result[name] || []).push({ file: p, enabled: (vals.enabled || {}).value });
    }
  };
  const ls = await conn.sudoRun(['ls', '-1', '/etc/fail2ban/jail.d']);
  if (ls.ok) for (const f of ls.out.split('\n').filter((x) => /\.(conf|local)$/.test(x))) await scan('/etc/fail2ban/jail.d/' + f);
  await scan(JAIL_LOCAL);
  return result;
}
const targetFile = (defs, jail) => {
  const list = defs[jail] || [];
  const local = list.find((d) => d.file === JAIL_LOCAL) || list.find((d) => /\.local$/.test(d.file)) || list[0];
  return local ? local.file : `/etc/fail2ban/jail.d/${jail}.conf`;
};

async function params(c) {
  const { conn, sp } = c;
  const scope = sp.get('scope') === 'jail' ? 'jail' : 'default';
  const defs = await definedJails(conn);
  if (scope === 'default') {
    const text = (await conn.readFile(JAIL_LOCAL)) || '';
    const sec = conf.parseIni(text).DEFAULT || {};
    return { scope, file: JAIL_LOCAL, items: DEFAULT_DEFS.map((d) => Object.assign({}, d, { re: undefined, itemRe: undefined, value: sec[d.key] ? sec[d.key].value : '', inFile: !!sec[d.key] })), jails: Object.keys(defs) };
  }
  const jail = sp.get('jail') || '';
  if (!V.jail.test(jail)) throw err(400, 'Jail inválida.');
  const file = targetFile(defs, jail);
  const text = (await conn.readFile(file)) || '';
  const sec = conf.parseIni(text)[jail] || {};
  const eff = {};
  for (const k of ['maxretry', 'findtime', 'bantime']) { const r = await conn.sudoRun(['fail2ban-client', 'get', jail, k]); if (r.ok) eff[k] = r.out.trim(); }
  return { scope, jail, file, exists: text !== '', items: JAIL_DEFS.map((d) => Object.assign({}, d, { re: undefined, itemRe: undefined, value: sec[d.key] ? sec[d.key].value : '', inFile: !!sec[d.key], effective: eff[d.key] || '' })), jails: Object.keys(defs), locations: defs[jail] || [] };
}

async function setParams(c) {
  const { conn, body } = c;
  const scope = body.scope === 'jail' ? 'jail' : 'default';
  let file, section, defsList;
  if (scope === 'default') { file = JAIL_LOCAL; section = 'DEFAULT'; defsList = DEFAULT_DEFS; }
  else {
    if (!V.jail.test(body.jail || '')) throw err(400, 'Jail inválida.');
    section = body.jail; defsList = JAIL_DEFS; file = targetFile(await definedJails(conn), section);
  }
  const old = (await conn.readFile(file)) || '';
  let text = old; const applied = [];
  for (const [k, v] of Object.entries(body.changes || {})) {
    const def = defsList.find((d) => d.key === k); if (!def) throw err(400, 'Parâmetro desconhecido: ' + k);
    const val = normalize(def, v);
    text = conf.setIni(text, section, k, val);
    applied.push(k);
  }
  if (!applied.length) throw err(400, 'Nenhuma alteração informada.');
  if (body.dryRun) return files.plan(conn, file, text);
  const r = await files.commit(conn, file, text, { reload: true });
  c.log('fail2ban_params', `[${section}] ${applied.join(', ')}`, { path: file, backup: r.backup });
  return r;
}

async function route(c, sub) {
  const { m, conn, body } = c;
  if (m === 'GET' && sub === 'status') return status(c);
  if (m === 'GET' && sub === 'params') return params(c);
  if (m === 'POST' && sub === 'params') return setParams(c);
  if (m === 'GET' && sub === 'jails') { const d = await definedJails(conn); return Object.entries(d).map(([name, l]) => ({ name, locations: l })); }
  if (m === 'POST' && sub === 'action') {
    const { action, jail, ip } = body;
    let argv;
    if (action === 'ban' || action === 'unban') {
      if (!V.jail.test(jail || '')) throw err(400, 'Jail inválida.');
      if (!isIp(ip)) throw err(400, 'IP inválido.');
      argv = ['fail2ban-client', 'set', jail, action === 'ban' ? 'banip' : 'unbanip', ip];
    } else if (action === 'unbanall') argv = ['fail2ban-client', 'unban', '--all'];
    else if (action === 'reload') argv = ['fail2ban-client', 'reload'];
    else if (action === 'restart') argv = ['systemctl', 'restart', 'fail2ban'];
    else if (action === 'test') argv = ['fail2ban-client', '-t'];
    else throw err(400, 'Ação inválida.');
    const r = await conn.sudoRun(argv);
    if (action !== 'test') c.log('fail2ban_' + action, [jail, ip].filter(Boolean).join(' '));
    return { ok: r.ok, output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'ignore') { // whitelist rápida
    if (!isNet(body.ip) || body.ip === 'any') throw err(400, 'IP/rede inválido.');
    const text = (await conn.readFile(JAIL_LOCAL)) || '';
    const cur = ((conf.parseIni(text).DEFAULT || {}).ignoreip || { value: '127.0.0.1/8 ::1' }).value.split(/\s+/);
    if (!cur.includes(body.ip)) cur.push(body.ip);
    const nt = conf.setIni(text, 'DEFAULT', 'ignoreip', cur.join(' '));
    if (body.dryRun) return files.plan(conn, JAIL_LOCAL, nt);
    const r = await files.commit(conn, JAIL_LOCAL, nt, { reload: true });
    c.log('fail2ban_ignoreip', body.ip, { path: JAIL_LOCAL, backup: r.backup });
    return r;
  }
  throw err(404, 'Rota inexistente');
}

module.exports = { route, status, parseJailStatus, DEFAULT_DEFS, JAIL_DEFS };
