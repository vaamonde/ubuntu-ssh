'use strict';
// Visualização de logs do servidor (leitura com tail/journalctl via sudo).
const { err } = require('../util');

const SOURCES = [
  { id: 'ssh-journal', label: 'OpenSSH — journal (systemd)', argv: (n) => ['journalctl', '-u', 'ssh', '-n', String(n), '--no-pager', '-o', 'short-iso'] },
  { id: 'auth', label: 'OpenSSH — /var/log/auth.log', file: '/var/log/auth.log' },
  { id: 'syslog', label: 'Sistema — /var/log/syslog', file: '/var/log/syslog' },
  { id: 'ufw', label: 'UFW — /var/log/ufw.log', file: '/var/log/ufw.log' },
  { id: 'fail2ban', label: 'Fail2Ban — /var/log/fail2ban.log', file: '/var/log/fail2ban.log' },
  { id: 'audit', label: 'Auditd — /var/log/audit/audit.log', file: '/var/log/audit/audit.log' },
  { id: 'allow', label: 'TCP Wrappers (liberados) — /var/log/allow-ssh.log', file: '/var/log/allow-ssh.log' },
  { id: 'deny', label: 'TCP Wrappers (negados) — /var/log/deny.log', file: '/var/log/deny.log' }
];

const HIGH = /(failed password|failed publickey|invalid user|authentication failure|\[UFW BLOCK\]|\bBan\b|refused|denied|maximum authentication|\bERROR\b|\bFAILED\b|segfault|type=ANOM)/i;
const MED = /(warning|\bWARN|disconnect|timeout|timed out|\bUnban\b|\bFound\b|closed by)/i;
const OK = /(accepted (password|publickey|keyboard)|session opened|\bUnban\b)/i;
const sev = (l) => (HIGH.test(l) ? 'high' : OK.test(l) ? 'ok' : MED.test(l) ? 'medium' : 'info');

async function tail(conn, id, n) {
  const s = SOURCES.find((x) => x.id === id);
  if (!s) throw err(400, 'Fonte de log inválida.');
  const argv = s.argv ? s.argv(n) : ['tail', '-n', String(n), s.file];
  const r = await conn.sudoRun(argv, { maxBytes: 4 << 20, timeout: 20000 });
  if (!r.ok && !r.out) return { source: s, error: (r.err || 'sem saída').trim(), lines: [] };
  return { source: s, lines: r.out.split('\n').filter(Boolean) };
}

async function route(c, sub) {
  const { m, conn, sp } = c;
  if (m === 'GET' && sub === 'sources') return SOURCES.map(({ id, label }) => ({ id, label }));
  if (m === 'GET' && sub === 'read') {
    const n = Math.min(2000, Math.max(10, parseInt(sp.get('n') || '200', 10)));
    const q = (sp.get('q') || '').trim().toLowerCase().slice(0, 100);
    const terms = q.split(/\s+/).filter(Boolean);
    const t = await tail(conn, sp.get('src'), terms.length ? Math.min(20000, n * 10) : n);
    let lines = t.lines;
    if (terms.length) lines = lines.filter((l) => { const x = l.toLowerCase(); return terms.every((w) => (w.startsWith('-') && w.length > 1 ? !x.includes(w.slice(1)) : x.includes(w))); });
    lines = lines.slice(-n);
    return { source: t.source.label, error: t.error || '', total: lines.length, lines: lines.map((l) => ({ text: l.length > 700 ? l.slice(0, 700) + '…' : l, sev: sev(l) })) };
  }
  throw err(404, 'Rota inexistente');
}

module.exports = { route, tail, SOURCES };
