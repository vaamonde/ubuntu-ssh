'use strict';
// Firewall UFW: status, regras (adicionar/remover/inserir), políticas, log, rollback de segurança.
const { serviceState } = require('./common');
const { err, V, isNet } = require('../util');

function parseVerbose(txt) {
  const o = { active: false, logging: '', defaults: {}, raw: txt };
  const st = /^Status:\s*(\w+)/m.exec(txt); o.active = !!st && st[1] === 'active';
  const lg = /^Logging:\s*(.+)$/m.exec(txt); o.logging = lg ? lg[1].trim() : '';
  const df = /^Default:\s*(.+)$/m.exec(txt);
  if (df) for (const m of df[1].matchAll(/(allow|deny|reject)\s*\((incoming|outgoing|routed|disabled)\)/g)) o.defaults[m[2]] = m[1];
  return o;
}

/** Linhas de "ufw status numbered". */
function parseNumbered(txt) {
  const rules = [];
  for (const l of txt.split('\n')) {
    const m = /^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.+?)\s*$/.exec(l);
    if (!m) continue;
    let from = m[5], comment = '';
    const ci = from.indexOf('#');
    if (ci >= 0) { comment = from.slice(ci + 1).trim(); from = from.slice(0, ci).trim(); }
    let log = '';
    const lm = /\s*\((log|log-all)\)\s*$/.exec(from);
    if (lm) { log = lm[1]; from = from.slice(0, lm.index).trim(); }
    rules.push({ n: Number(m[1]), to: m[2].trim(), action: m[3], dir: m[4] || 'IN', from, log, comment, v6: /\(v6\)/.test(m[2]), text: l.replace(/^\[\s*\d+\]\s*/, '').trim() });
  }
  return rules;
}

async function status(c) {
  const conn = c.conn;
  const [svc, vb, nb, rb, ssh] = await Promise.all([
    serviceState(conn, 'ufw', 'ufw'),
    conn.sudoRun(['ufw', 'status', 'verbose']),
    conn.sudoRun(['ufw', 'status', 'numbered']),
    conn.run(['systemctl', 'is-active', 'ufw-rollback.timer']),
    conn.run(['printenv', 'SSH_CONNECTION'])
  ]);
  const v = parseVerbose(vb.out || vb.err);
  const rules = parseNumbered(nb.out);
  const [cip, , sip, sport] = (ssh.out.trim() || '').split(' ');
  return Object.assign(v, { service: svc, rules, rollbackActive: rb.out.trim() === 'active', client: { ip: cip || '', serverIp: sip || '', port: Number(sport) || conn.host.port }, error: !vb.ok ? (vb.err || vb.out).trim() : '' });
}

/** Constrói o argv do "ufw <regra>" a partir dos campos do formulário (tudo validado). */
function buildRule(b) {
  const act = String(b.action || ''); if (!['allow', 'deny', 'reject', 'limit'].includes(act)) throw err(400, 'Ação inválida.');
  const dir = b.dir === 'out' ? 'out' : 'in';
  const argv = ['ufw'];
  if (b.insert) { const n = Number(b.insert); if (!Number.isInteger(n) || n < 1 || n > 9999) throw err(400, 'Posição inválida.'); argv.push('insert', String(n)); }
  argv.push(act, dir);
  if (b.iface) { if (!V.iface.test(b.iface)) throw err(400, 'Interface inválida.'); argv.push('on', b.iface); }
  if (b.log) { if (!['log', 'log-all'].includes(b.log)) throw err(400, 'Log inválido.'); argv.push(b.log); }
  const proto = b.proto || 'any';
  if (!['any', 'tcp', 'udp'].includes(proto)) throw err(400, 'Protocolo inválido.');
  const from = b.from || 'any', to = b.to || 'any';
  if (!isNet(from) || !isNet(to)) throw err(400, 'Origem/destino devem ser IP, rede CIDR ou any.');
  for (const p of [b.fromPort, b.toPort]) if (p && !V.port.test(String(p))) throw err(400, 'Porta inválida (ex.: 22, 8000:8010 ou 80,443).');
  if ((b.fromPort || b.toPort) && proto === 'any' && /[,:]/.test(`${b.fromPort || ''}${b.toPort || ''}`)) throw err(400, 'Faixas/listas de portas exigem protocolo tcp ou udp.');
  argv.push('from', from); if (b.fromPort) argv.push('port', String(b.fromPort));
  argv.push('to', to); if (b.toPort) argv.push('port', String(b.toPort));
  if (proto !== 'any') argv.push('proto', proto);
  if (b.comment) { if (!V.comment.test(b.comment)) throw err(400, 'Comentário com caracteres inválidos.'); argv.push('comment', b.comment); }
  return argv;
}

async function route(c, sub) {
  const { m, conn, body } = c;
  if (m === 'GET' && sub === 'status') return status(c);
  if (m === 'POST' && sub === 'rule') {
    const argv = buildRule(body);
    if (body.dryRun) return { command: 'sudo ' + argv.map((a) => (/[\s*]/.test(a) ? `'${a}'` : a)).join(' ') };
    const r = await conn.sudoMust(argv);
    c.log('ufw_rule', argv.slice(1).join(' '));
    return { ok: true, output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'delete') {
    const n = Number(body.n);
    const cur = parseNumbered((await conn.sudoMust(['ufw', 'status', 'numbered'])).out).find((x) => x.n === n);
    if (!cur || cur.text !== body.text) throw err(409, 'A lista de regras mudou; recarregue.');
    const r = await conn.sudoMust(['ufw', '--force', 'delete', String(n)]);
    c.log('ufw_delete', `Regra ${n}: ${cur.text}`);
    return { ok: true, output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'default') {
    if (!['allow', 'deny', 'reject'].includes(body.policy) || !['incoming', 'outgoing', 'routed'].includes(body.direction)) throw err(400, 'Política inválida.');
    const st = await status(c);
    if (body.policy !== 'allow' && body.direction === 'incoming' && st.active && !st.rules.some((r) => /^(ALLOW|LIMIT)$/.test(r.action) && r.dir === 'IN' && new RegExp(`(^|\\D)(${conn.host.port}|22)(\\D|$)`).test(r.to)) && !body.force) {
      throw err(409, 'Sem regra de entrada para a porta SSH: ao negar o tráfego de entrada você perde o acesso. Crie a regra do SSH antes (ou confirme com "forçar").');
    }
    const r = await conn.sudoMust(['ufw', 'default', body.policy, body.direction]);
    c.log('ufw_default', `${body.policy} ${body.direction}`);
    return { ok: true, output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'logging') {
    if (!['on', 'off', 'low', 'medium', 'high', 'full'].includes(body.level)) throw err(400, 'Nível inválido.');
    const r = await conn.sudoMust(['ufw', 'logging', body.level]);
    c.log('ufw_logging', body.level);
    return { ok: true, output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'power') {
    const act = body.action;
    if (!['enable', 'disable', 'reload', 'reset', 'backup'].includes(act)) throw err(400, 'Ação inválida.');
    const st = await status(c);
    if (act === 'enable' && !st.rules.some((r) => /^(ALLOW|LIMIT)$/.test(r.action) && r.dir === 'IN' && new RegExp(`(^|\\D)(${conn.host.port}|22)(\\D|$)`).test(r.to)) && !body.force) {
      throw err(409, 'Não há regra liberando a entrada da porta SSH. Habilitar o UFW com "deny incoming" derruba o acesso remoto. Crie a regra do SSH antes ou use o rollback de segurança.');
    }
    if (act === 'backup') { const d = new Date().toISOString().slice(0, 10); await conn.sudoMust(['cp', '-a', '/etc/ufw', `/etc/ufw.bkp-${d}`]); c.log('ufw_backup', `/etc/ufw.bkp-${d}`); return { ok: true, output: `Backup em /etc/ufw.bkp-${d}` }; }
    const argv = act === 'enable' ? ['ufw', '--force', 'enable'] : act === 'disable' ? ['ufw', 'disable'] : act === 'reset' ? ['ufw', '--force', 'reset'] : ['ufw', 'reload'];
    const r = await conn.sudoMust(argv);
    c.log('ufw_power', act);
    return { ok: true, output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'rollback') {
    if (body.action === 'start') {
      const min = Math.min(60, Math.max(1, Number(body.minutes) || 5));
      const r = await conn.sudoMust(['systemd-run', '--unit=ufw-rollback', `--on-active=${min}m`, '/usr/sbin/ufw', 'disable']);
      c.log('ufw_rollback', `Agendou "ufw disable" em ${min} min`);
      return { ok: true, output: (r.out + r.err).trim() };
    }
    if (body.action === 'cancel') { const r = await conn.sudoRun(['systemctl', 'stop', 'ufw-rollback.timer']); c.log('ufw_rollback', 'Cancelou o rollback'); return { ok: r.ok, output: (r.out + r.err).trim() }; }
    throw err(400, 'Ação inválida.');
  }
  throw err(404, 'Rota inexistente');
}

module.exports = { route, status, parseNumbered, parseVerbose, buildRule };
