'use strict';
// TCP Wrappers: /etc/hosts.allow e /etc/hosts.deny (ordem das regras importa: a primeira que casar vale).
const files = require('../files');
const { err, V, isIp } = require('../util');

const FILES = { allow: '/etc/hosts.allow', deny: '/etc/hosts.deny' };
// Modelo de log do curso (hosts.allow/hosts.deny do ubuntu-2604)
const SPAWN = (log) => `spawn /bin/echo "$(date -u) | Serviço Local %d | Porta Local %R | Host Local %A | Hostname %N | Host Remoto %c | Porta Remota %r | Processo Local %p" >> ${log}`;

/** Divide "daemon: cliente[: opções]" respeitando colchetes de IPv6. */
function parseLine(l) {
  const i = l.indexOf(':');
  if (i < 0) return null;
  const daemon = l.slice(0, i).trim();
  let depth = 0, cut = -1;
  const rest = l.slice(i + 1);
  for (let k = 0; k < rest.length; k++) { const ch = rest[k]; if (ch === '[') depth++; else if (ch === ']') depth--; else if (ch === ':' && depth === 0) { cut = k; break; } }
  const client = (cut < 0 ? rest : rest.slice(0, cut)).trim();
  const options = cut < 0 ? '' : rest.slice(cut + 1).trim();
  return { daemon, client, options };
}
function parse(text) {
  const rules = [];
  text.split('\n').forEach((raw, idx) => {
    if (/^\s*(#|$)/.test(raw)) return;
    const p = parseLine(raw);
    if (p) rules.push(Object.assign({ idx, raw }, p, { log: (/>>\s*(\S+)/.exec(p.options) || [])[1] || '' }));
  });
  return rules;
}

async function load(conn, kind) {
  const p = FILES[kind]; if (!p) throw err(400, 'Arquivo inválido (allow|deny).');
  const text = (await conn.readFile(p)) || '';
  return { path: p, text, rules: parse(text) };
}

async function overview(c) {
  const conn = c.conn;
  const [allow, deny, wrap] = await Promise.all([load(conn, 'allow'), load(conn, 'deny'), conn.sudoRun(['ldd', '/usr/sbin/sshd'])]);
  const logs = {};
  for (const f of ['/var/log/allow-ssh.log', '/var/log/deny.log']) { const s = await conn.sudoRun(['stat', '-c', '%s %a %U', f]); logs[f] = s.ok ? s.out.trim() : null; }
  return { allow: { path: allow.path, rules: allow.rules }, deny: { path: deny.path, rules: deny.rules }, libwrap: wrap.ok ? /libwrap/.test(wrap.out) : null, logs, spawnExample: SPAWN('/var/log/allow-ssh.log') };
}

function buildRule({ daemon, client, log }) {
  if (!/^(ALL|[A-Za-z][A-Za-z0-9._-]*(\s*,\s*[A-Za-z][A-Za-z0-9._-]*)*)$/.test(daemon || '')) throw err(400, 'Daemon inválido (ex.: sshd ou ALL).');
  if (!/^[A-Za-z0-9_.:\/\[\]*,!\- ]+$/.test(client || '') || client.length > 200) throw err(400, 'Cliente inválido (ex.: 172.16.1.0/24, 172.16.1., *.pti.intra, ALL, [2804:14c::]/64).');
  let line = `${daemon.trim()}: ${client.trim()}`;
  if (log) { if (!V.path.test(log)) throw err(400, 'Arquivo de log inválido.'); line += `: ${SPAWN(log)}`; }
  return line;
}

async function save(c, kind, text, dryRun) {
  const p = FILES[kind];
  if (dryRun) return files.plan(c.conn, p, text);
  const r = await files.commit(c.conn, p, text, { reload: false });
  c.log('tcpwrappers', `Alterou ${p}`, { path: p, backup: r.backup });
  return r;
}

async function route(c, sub) {
  const { m, conn, body, sp } = c;
  if (m === 'GET' && sub === 'overview') return overview(c);
  if (m === 'POST' && sub === 'rule') {
    const f = await load(conn, body.file);
    const act = body.action;
    const lines = f.text.split('\n');
    if (act === 'add') {
      const line = buildRule(body);
      if (body.position === 'start') { const first = f.rules[0]; lines.splice(first ? first.idx : lines.length, 0, line); }
      else { let end = lines.length; while (end > 0 && lines[end - 1].trim() === '') end--; lines.splice(end, 0, line); }
    } else if (act === 'delete' || act === 'up' || act === 'down') {
      const r = f.rules.find((x) => x.idx === body.idx);
      if (!r || r.raw !== body.raw) throw err(409, 'O arquivo mudou; recarregue a lista.');
      if (act === 'delete') lines.splice(r.idx, 1);
      else {
        const k = f.rules.indexOf(r), o = f.rules[k + (act === 'up' ? -1 : 1)];
        if (!o) throw err(400, 'Já está no limite da lista.');
        [lines[r.idx], lines[o.idx]] = [lines[o.idx], lines[r.idx]];
      }
    } else throw err(400, 'Ação inválida.');
    return save(c, body.file, lines.join('\n'), body.dryRun);
  }
  if (m === 'GET' && sub === 'test') {
    const daemon = sp.get('daemon') || 'sshd', ip = sp.get('ip') || '';
    if (!/^[A-Za-z][A-Za-z0-9._-]{0,30}$/.test(daemon) || !isIp(ip)) throw err(400, 'Informe daemon e IP válidos.');
    const r = await conn.run(['tcpdmatch', daemon, ip]);
    if (!r.ok && /not found|No such file/i.test(r.err)) return { ok: false, output: 'tcpdmatch não instalado (pacote tcpd): sudo apt install tcpd' };
    return { ok: r.ok, output: (r.out + r.err).trim() };
  }
  throw err(404, 'Rota inexistente');
}

module.exports = { route, parse, SPAWN, FILES, load };
