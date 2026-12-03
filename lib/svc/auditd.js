'use strict';
// Auditd: auditd.conf (parâmetros), regras (rules.d), regras carregadas, relatórios e buscas.
const conf = require('../conf');
const files = require('../files');
const { normalize, serviceState } = require('./common');
const { err, V } = require('../util');

const CONF = '/etc/audit/auditd.conf';
const ACT = ['IGNORE', 'SYSLOG', 'EMAIL', 'EXEC', 'SUSPEND', 'SINGLE', 'HALT', 'ROTATE', 'KEEP_LOGS'];
const DEFS = [
  { group: 'Logs', key: 'log_file', label: 'Arquivo de log', type: 'text', re: V.path, rec: '/var/log/audit/audit.log' },
  { group: 'Logs', key: 'log_format', label: 'Formato do log', type: 'enum', options: ['RAW', 'ENRICHED'], rec: 'ENRICHED', desc: 'ENRICHED resolve usuários/UIDs no próprio log.' },
  { group: 'Logs', key: 'log_group', label: 'Grupo com leitura', type: 'text', re: /^[a-z_][a-z0-9_-]*$/, rec: 'adm', desc: 'Grupo que pode ler os logs (adm no Ubuntu).' },
  { group: 'Logs', key: 'write_logs', label: 'Gravar logs em disco', type: 'bool', bools: ['yes', 'no'], rec: 'yes' },
  { group: 'Logs', key: 'local_events', label: 'Eventos locais', type: 'bool', bools: ['yes', 'no'], rec: 'yes' },
  { group: 'Logs', key: 'flush', label: 'Flush (gravação)', type: 'enum', options: ['NONE', 'INCREMENTAL', 'INCREMENTAL_ASYNC', 'DATA', 'SYNC'], rec: 'INCREMENTAL_ASYNC' },
  { group: 'Logs', key: 'freq', label: 'Frequência do flush (eventos)', type: 'int', min: 0, max: 100000, rec: '50' },
  { group: 'Rotação', key: 'max_log_file', label: 'Tamanho máximo do log (MB)', type: 'int', min: 1, max: 100000, rec: '8' },
  { group: 'Rotação', key: 'max_log_file_action', label: 'Ao atingir o limite', type: 'enum', options: ['IGNORE', 'SYSLOG', 'SUSPEND', 'ROTATE', 'KEEP_LOGS'], rec: 'ROTATE' },
  { group: 'Rotação', key: 'num_logs', label: 'Arquivos antigos mantidos', type: 'int', min: 0, max: 999, rec: '5' },
  { group: 'Espaço em disco', key: 'space_left', label: 'Espaço mínimo (MB)', type: 'int', min: 0, max: 1000000, rec: '75' },
  { group: 'Espaço em disco', key: 'space_left_action', label: 'Ação (espaço baixo)', type: 'enum', options: ACT, rec: 'SYSLOG' },
  { group: 'Espaço em disco', key: 'admin_space_left', label: 'Espaço crítico (MB)', type: 'int', min: 0, max: 1000000, rec: '50' },
  { group: 'Espaço em disco', key: 'admin_space_left_action', label: 'Ação (espaço crítico)', type: 'enum', options: ACT, rec: 'SUSPEND' },
  { group: 'Espaço em disco', key: 'disk_full_action', label: 'Ação (disco cheio)', type: 'enum', options: ACT, rec: 'SUSPEND' },
  { group: 'Espaço em disco', key: 'disk_error_action', label: 'Ação (erro de disco)', type: 'enum', options: ACT, rec: 'SUSPEND' },
  { group: 'Identificação', key: 'name_format', label: 'Formato do nome', type: 'enum', options: ['NONE', 'HOSTNAME', 'FQDN', 'NUMERIC', 'USER'], rec: 'HOSTNAME' },
  { group: 'Identificação', key: 'name', label: 'Nome (name_format=USER)', type: 'text', re: /^[A-Za-z0-9_.-]+$/ },
  { group: 'Desempenho', key: 'priority_boost', label: 'priority_boost', type: 'int', min: 0, max: 20, rec: '4' },
  { group: 'Desempenho', key: 'q_depth', label: 'Profundidade da fila', type: 'int', min: 1, max: 100000, rec: '1200' },
  { group: 'Desempenho', key: 'overflow_action', label: 'Ação (fila cheia)', type: 'enum', options: ['IGNORE', 'SYSLOG', 'SUSPEND', 'SINGLE', 'HALT'], rec: 'SYSLOG' },
  { group: 'Desempenho', key: 'max_restarts', label: 'Máx. restarts de plugins', type: 'int', min: 0, max: 1000, rec: '10' },
  { group: 'Desempenho', key: 'end_of_event_timeout', label: 'Timeout fim de evento (s)', type: 'int', min: 0, max: 600, rec: '2' },
  { group: 'Rede', key: 'use_libwrap', label: 'Usar TCP Wrappers', type: 'bool', bools: ['yes', 'no'], rec: 'yes' }
];

const PRESETS = [
  { id: 'accounts', label: 'Contas e grupos', rules: ['-w /etc/passwd -p wa -k passwd_changes', '-w /etc/group -p wa -k group_changes', '-w /etc/shadow -p wa -k shadow_changes', '-w /etc/gshadow -p wa -k gshadow_changes'] },
  { id: 'sudo', label: 'Sudo e autenticação', rules: ['-w /etc/sudoers -p wa -k sudoers_changes', '-w /etc/sudoers.d/ -p wa -k sudoersd_changes', '-w /etc/security/limits.conf -p wa -k limits_changes', '-w /etc/pam.d/ -p wa -k pamd_changes'] },
  { id: 'ssh', label: 'OpenSSH e TCP Wrappers', rules: ['-w /etc/ssh/sshd_config -p wa -k sshd_config_changes', '-w /etc/ssh/ssh_config -p wa -k ssh_config_changes', '-w /etc/hosts.deny -p wa -k hosts_deny_changes', '-w /etc/hosts.allow -p wa -k hosts_allow_changes'] },
  { id: 'net', label: 'Rede e nomes', rules: ['-w /etc/netplan/ -p wa -k netplan_changes', '-w /etc/hosts -p wa -k hosts_changes', '-w /etc/hostname -p wa -k hostname_changes', '-w /etc/resolv.conf -p wa -k resolv_changes'] },
  { id: 'boot', label: 'Boot e kernel', rules: ['-w /boot/grub/grub.cfg -p wa -k grub_changes', '-w /etc/default/grub -p wa -k grub_default_changes', '-w /etc/sysctl.conf -p wa -k sysctl_changes', '-w /etc/sysctl.d/ -p wa -k sysctl_d_change'] },
  { id: 'system', label: 'Sistema essencial', rules: ['-w /etc/fstab -p wa -k fstab_changes', '-w /etc/crontab -p wa -k crontab_changes', '-w /etc/cron.d/ -p wa -k cron_d_changes', '-w /etc/systemd/system/ -p wa -k systemd_changes'] },
  { id: 'security', label: 'Auditd, AppArmor e UFW', rules: ['-w /etc/audit/ -p wa -k auditd_changes', '-w /etc/apparmor.d/ -p wa -k apparmor_changes', '-w /etc/ufw/ -p wa -k ufw_changes', '-w /etc/fail2ban/ -p wa -k fail2ban_changes'] }
];

function parseRules(text) {
  const out = [];
  text.split('\n').forEach((raw, idx) => {
    if (/^\s*(#|$)/.test(raw)) return;
    const w = /^\s*-w\s+(\S+)(?:\s+-p\s+(\S+))?(?:\s+-k\s+(\S+))?\s*$/.exec(raw);
    if (w) out.push({ idx, raw: raw.trim(), kind: 'watch', path: w[1], perms: w[2] || 'rwxa', key: w[3] || '' });
    else out.push({ idx, raw: raw.trim(), kind: /^\s*-a\s/.test(raw) ? 'syscall' : /^\s*-[eDbfrR]\b/.test(raw) ? 'control' : 'other', path: '', perms: '', key: (/-k\s+(\S+)/.exec(raw) || [])[1] || '' });
  });
  return out;
}

async function ruleFiles(conn) {
  const ls = await conn.sudoRun(['ls', '-1', '/etc/audit/rules.d']);
  return ls.ok ? ls.out.split('\n').filter((f) => /\.rules$/.test(f)) : [];
}

async function status(c) {
  const conn = c.conn;
  const [svc, st, loaded] = await Promise.all([serviceState(conn, 'auditd', 'auditd'), conn.sudoRun(['auditctl', '-s']), conn.sudoRun(['auditctl', '-l'])]);
  const s = {}; for (const l of st.out.split('\n')) { const m = /^(\w+)\s+(.*)$/.exec(l.trim()); if (m) s[m[1]] = m[2]; }
  const rules = loaded.ok ? loaded.out.split('\n').map((x) => x.trim()).filter((x) => x && !/^No rules/i.test(x)) : [];
  return { service: svc, enabled: s.enabled || '', failure: s.failure || '', backlog: s.backlog || '', backlogLimit: s.backlog_limit || '', lost: s.lost || '', loaded: rules, immutable: s.enabled === '2', error: !st.ok ? (st.err || st.out).trim() : '' };
}

async function params(c) {
  const text = (await c.conn.readFile(CONF)) || '';
  const m = conf.parseEq(text);
  return { file: CONF, items: DEFS.map((d) => Object.assign({}, d, { re: undefined, value: m[d.key] ? m[d.key].value : '', inFile: !!m[d.key] })) };
}
async function setParams(c) {
  const { conn, body } = c;
  let text = (await conn.readFile(CONF)) || ''; const old = text, applied = [];
  for (const [k, v] of Object.entries(body.changes || {})) {
    const def = DEFS.find((d) => d.key === k); if (!def) throw err(400, 'Parâmetro desconhecido: ' + k);
    text = conf.setEq(text, k, normalize(def, v)); applied.push(k);
  }
  if (!applied.length) throw err(400, 'Nenhuma alteração informada.');
  if (body.dryRun) return files.plan(conn, CONF, text);
  const r = await files.commit(conn, CONF, text, { reload: true });
  c.log('auditd_params', applied.join(', '), { path: CONF, backup: r.backup, diff: old !== text });
  return r;
}

const buildWatch = ({ path, perms, key }) => {
  if (!V.path.test(path || '')) throw err(400, 'Caminho inválido (absoluto).');
  if (!/^[rwxa]{1,4}$/.test(perms || '')) throw err(400, 'Permissões: combinação de r, w, x, a.');
  if (!V.key.test(key || '')) throw err(400, 'Chave (-k) inválida.');
  return `-w ${path} -p ${perms} -k ${key}`;
};

async function route(c, sub) {
  const { m, conn, body, sp } = c;
  if (m === 'GET' && sub === 'status') return status(c);
  if (m === 'GET' && sub === 'params') return params(c);
  if (m === 'POST' && sub === 'params') return setParams(c);
  if (m === 'GET' && sub === 'presets') return PRESETS;
  if (m === 'GET' && sub === 'rules') {
    const out = [];
    for (const f of await ruleFiles(conn)) { const p = '/etc/audit/rules.d/' + f; out.push({ file: p, rules: parseRules((await conn.readFile(p)) || '') }); }
    return { files: out };
  }
  if (m === 'POST' && sub === 'rule') {
    const file = body.file;
    if (!files.find(file) || !/\/rules\.d\//.test(file)) throw err(400, 'Arquivo de regras inválido.');
    const old = (await conn.readFile(file)) || '';
    const lines = old.split('\n');
    const have = new Set(parseRules(old).map((r) => r.raw.replace(/\s+/g, ' ')));
    if (body.action === 'add') {
      const add = (body.preset ? (PRESETS.find((p) => p.id === body.preset) || { rules: [] }).rules : [buildWatch(body)]).filter((r) => !have.has(r));
      if (!add.length) throw err(409, 'Essas regras já existem no arquivo.');
      let end = lines.length; while (end > 0 && lines[end - 1].trim() === '') end--;
      lines.splice(end, 0, ...add);
    } else if (body.action === 'delete') {
      const r = parseRules(old).find((x) => x.idx === body.idx);
      if (!r || r.raw !== body.raw) throw err(409, 'O arquivo mudou; recarregue.');
      lines.splice(r.idx, 1);
    } else throw err(400, 'Ação inválida.');
    const text = lines.join('\n');
    if (body.dryRun) return files.plan(conn, file, text);
    const r = await files.commit(conn, file, text, { reload: false });
    c.log('auditd_rules', `${body.action} em ${file}`, { path: file, backup: r.backup });
    return r;
  }
  if (m === 'POST' && sub === 'load') {
    const chk = await conn.sudoRun(['augenrules', '--check']);
    const r = await conn.sudoRun(['augenrules', '--load']);
    c.log('auditd_load', 'augenrules --load');
    return { ok: r.ok, check: (chk.out + chk.err).trim(), output: (r.out + r.err).trim() };
  }
  if (m === 'POST' && sub === 'service') {
    if (!['restart', 'reload', 'enable', 'start'].includes(body.action)) throw err(400, 'Ação inválida.');
    const r = await conn.sudoRun(body.action === 'enable' ? ['systemctl', 'enable', 'auditd'] : ['systemctl', body.action, 'auditd']);
    c.log('auditd_service', body.action);
    return { ok: r.ok, output: (r.out + r.err).trim() };
  }
  if (m === 'GET' && sub === 'report') {
    const kind = sp.get('kind') || 'keys';
    const map = { keys: ['aureport', '-k', '--summary', '-i'], auth: ['aureport', '-au', '--summary', '-i'], accounts: ['aureport', '-m', '-i'], login: ['aureport', '-l', '-i'], summary: ['aureport', '--summary', '-i'] };
    if (!map[kind]) throw err(400, 'Relatório inválido.');
    const r = await conn.sudoRun(map[kind], { maxBytes: 1 << 20 });
    return { ok: r.ok, text: (r.out + r.err).trim().split('\n').slice(0, 400).join('\n') };
  }
  if (m === 'GET' && sub === 'search') {
    const argv = ['ausearch', '-i'];
    const key = sp.get('key'), file = sp.get('file'), user = sp.get('user');
    if (key) { if (!V.key.test(key)) throw err(400, 'Chave inválida.'); argv.push('-k', key); }
    else if (file) { if (!V.path.test(file)) throw err(400, 'Caminho inválido.'); argv.push('-f', file); }
    else if (user) { if (!V.user.test(user)) throw err(400, 'Usuário inválido.'); argv.push('-ua', user); }
    else throw err(400, 'Informe chave, arquivo ou usuário.');
    const r = await conn.sudoRun(argv, { maxBytes: 2 << 20 });
    const lines = (r.out + r.err).trim().split('\n');
    return { ok: r.ok || /no matches/i.test(r.out + r.err), total: lines.length, text: lines.slice(-250).join('\n') };
  }
  throw err(404, 'Rota inexistente');
}

module.exports = { route, status, parseRules, PRESETS, DEFS };
