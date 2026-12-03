'use strict';
// OpenSSH Server: parâmetros básicos (sshd_config), efetivo (sshd -T), status e PAM/2FA.
const conf = require('../conf');
const files = require('../files');
const pam = require('./pam');
const { normalize, serviceState, passwd, groups, sshAccess } = require('./common');
const { err, V } = require('../util');

const SSHD = '/etc/ssh/sshd_config';
const YN = { type: 'bool' };
const U = /^[A-Za-z0-9_.*?@:!-]+$/;

/** rec = valor recomendado no curso (ubuntu-2604); weight usado no score do dashboard. */
const DEFS = [
  { group: 'Rede e escuta', key: 'Port', label: 'Porta', type: 'multi', itemRe: /^\d{1,5}$/, desc: 'Porta TCP do servidor SSH. Mudar a porta exige liberar a nova porta no UFW e informar -p no cliente.', rec: '22' },
  { group: 'Rede e escuta', key: 'ListenAddress', label: 'Endereços de escuta', type: 'multi', itemRe: /^[0-9A-Fa-f:.\[\]]+$/, desc: 'IPv4/IPv6 em que o sshd aceita conexões (um por linha). Com ssh.socket ativo (socket activation) esta diretiva é ignorada.' },
  { group: 'Rede e escuta', key: 'AddressFamily', label: 'Família de endereços', type: 'enum', options: ['any', 'inet', 'inet6'], desc: 'any = IPv4 e IPv6 · inet = somente IPv4 · inet6 = somente IPv6.', rec: 'any' },
  { group: 'Autenticação', key: 'PubkeyAuthentication', label: 'Chave pública', type: 'bool', desc: 'Permite autenticação por chave pública (~/.ssh/authorized_keys).', rec: 'yes' },
  { group: 'Autenticação', key: 'PasswordAuthentication', label: 'Senha (password)', type: 'bool', desc: 'Autenticação por senha. Com 2FA via PAM (keyboard-interactive) a senha é pedida pelo PAM e este valor costuma ficar em no.', rec: 'yes' },
  { group: 'Autenticação', key: 'KbdInteractiveAuthentication', label: 'Keyboard-interactive (PAM/2FA)', type: 'bool', desc: 'Necessário para o código TOTP do Google Authenticator. Substitui ChallengeResponseAuthentication.', rec: 'no (yes com 2FA)' },
  { group: 'Autenticação', key: 'AuthenticationMethods', label: 'Métodos exigidos', type: 'text', re: /^[a-z:,\- ]+$/, reMsg: 'ex.: publickey,keyboard-interactive', desc: 'Vírgula = todos em sequência; espaço = alternativas. Ex.: "publickey,keyboard-interactive" = chave + senha/TOTP.' },
  { group: 'Autenticação', key: 'UsePAM', label: 'Usar PAM', type: 'bool', desc: 'Obrigatório para o Google Authenticator (/etc/pam.d/sshd).', rec: 'yes' },
  { group: 'Autenticação', key: 'PermitEmptyPasswords', label: 'Permitir senha vazia', type: 'bool', rec: 'no', desc: 'Nunca permita contas sem senha.' },
  { group: 'Autenticação', key: 'PermitRootLogin', label: 'Login do root', type: 'enum', options: ['no', 'yes', 'prohibit-password', 'forced-commands-only'], rec: 'no', desc: 'Negar o acesso remoto ao usuário root.' },
  { group: 'Autenticação', key: 'StrictModes', label: 'StrictModes', type: 'bool', rec: 'yes', desc: 'Exige permissões corretas no home e em ~/.ssh (700) / authorized_keys (600).' },
  { group: 'Autenticação', key: 'AuthorizedKeysFile', label: 'Arquivo de chaves', type: 'text', re: /^[A-Za-z0-9_.\/%~ -]+$/, rec: '.ssh/authorized_keys', desc: 'Onde ficam as chaves públicas autorizadas de cada usuário.' },
  { group: 'Autenticação', key: 'IgnoreRhosts', label: 'Ignorar .rhosts', type: 'bool', rec: 'yes' },
  { group: 'Autenticação', key: 'HostbasedAuthentication', label: 'Autenticação por host', type: 'bool', rec: 'no' },
  { group: 'Autenticação', key: 'MaxAuthTries', label: 'Máx. tentativas por conexão', type: 'int', min: 1, max: 20, rec: '4', desc: 'Com 2FA cada etapa conta como tentativa.' },
  { group: 'Autenticação', key: 'LoginGraceTime', label: 'Tempo para autenticar (s)', type: 'int', min: 5, max: 600, rec: '60', desc: 'Segundos até derrubar uma conexão que não concluiu o login.' },
  { group: 'Controle de acesso', key: 'AllowUsers', label: 'AllowUsers', type: 'list', itemRe: U, desc: 'Usuários com acesso remoto (separados por espaço). Vazio = sem restrição por usuário.' },
  { group: 'Controle de acesso', key: 'AllowGroups', label: 'AllowGroups', type: 'list', itemRe: U, desc: 'Grupos com acesso remoto. Se usar AllowUsers, o grupo primário do usuário também precisa constar aqui (se AllowGroups existir).' },
  { group: 'Controle de acesso', key: 'DenyUsers', label: 'DenyUsers', type: 'list', itemRe: U, desc: 'Usuários bloqueados.' },
  { group: 'Controle de acesso', key: 'DenyGroups', label: 'DenyGroups', type: 'list', itemRe: U, desc: 'Grupos bloqueados.' },
  { group: 'Sessão', key: 'MaxSessions', label: 'Máx. sessões por conexão', type: 'int', min: 1, max: 100, rec: '2', desc: 'VS Code Remote-SSH e multiplexação podem exigir mais.' },
  { group: 'Sessão', key: 'MaxStartups', label: 'MaxStartups', type: 'text', re: /^\d+(:\d+:\d+)?$/, reMsg: 'ex.: 5:60:10', rec: '5:60:10', desc: 'início:taxa:máximo — a partir de N conexões sem autenticar, recusa X% e, no máximo, recusa todas.' },
  { group: 'Sessão', key: 'ClientAliveInterval', label: 'ClientAliveInterval (s)', type: 'int', min: 0, max: 86400, rec: '300', desc: 'Intervalo de verificação do cliente. 0 desativa.' },
  { group: 'Sessão', key: 'ClientAliveCountMax', label: 'ClientAliveCountMax', type: 'int', min: 0, max: 100, rec: '2' },
  { group: 'Sessão', key: 'TCPKeepAlive', label: 'TCPKeepAlive', type: 'bool', rec: 'no' },
  { group: 'Sessão', key: 'Banner', label: 'Banner (arquivo)', type: 'text', re: V.path, reMsg: 'caminho absoluto, ex.: /etc/issue.net', rec: '/etc/issue.net', desc: 'Texto mostrado antes do login (sem acentuação).' },
  { group: 'Sessão', key: 'PrintMotd', label: 'PrintMotd', type: 'bool', rec: 'no' },
  { group: 'Sessão', key: 'PrintLastLog', label: 'PrintLastLog', type: 'bool', rec: 'yes' },
  { group: 'Encaminhamento', key: 'AllowTcpForwarding', label: 'AllowTcpForwarding', type: 'enum', options: ['no', 'yes', 'local', 'remote'], rec: 'no', desc: 'VS Code Remote-SSH exige yes/local.' },
  { group: 'Encaminhamento', key: 'AllowAgentForwarding', label: 'AllowAgentForwarding', type: 'bool', rec: 'no' },
  { group: 'Encaminhamento', key: 'X11Forwarding', label: 'X11Forwarding', type: 'bool', rec: 'no' },
  { group: 'Registro (logs)', key: 'LogLevel', label: 'LogLevel', type: 'enum', options: ['QUIET', 'FATAL', 'ERROR', 'INFO', 'VERBOSE', 'DEBUG', 'DEBUG1', 'DEBUG2', 'DEBUG3'], rec: 'VERBOSE', desc: 'VERBOSE registra a impressão digital da chave usada no login.' },
  { group: 'Registro (logs)', key: 'SyslogFacility', label: 'SyslogFacility', type: 'enum', options: ['AUTH', 'AUTHPRIV', 'DAEMON', 'USER', 'LOCAL0', 'LOCAL1', 'LOCAL2', 'LOCAL3', 'LOCAL4', 'LOCAL5', 'LOCAL6', 'LOCAL7'], rec: 'AUTH' },
  { group: 'Desempenho e DNS', key: 'UseDNS', label: 'UseDNS', type: 'bool', rec: 'no' },
  { group: 'Desempenho e DNS', key: 'Compression', label: 'Compression', type: 'enum', options: ['no', 'yes', 'delayed'], rec: 'no' },
  { group: 'Criptografia', key: 'Ciphers', label: 'Ciphers', type: 'text', re: /^[A-Za-z0-9@.,+^-]+$/, rec: 'aes128-ctr,aes192-ctr,aes256-ctr', desc: 'Lista separada por vírgula (curso: somente CTR). Consulte: ssh -Q cipher.' }
];
DEFS.forEach((d) => { if (d.type === 'bool' && !d.bools) d.bools = ['yes', 'no']; });
const defByKey = (k) => DEFS.find((d) => d.key.toLowerCase() === String(k).toLowerCase());

/** sshd -T: valores efetivos (após Include e padrões). */
async function effective(conn) {
  const r = await conn.sudoRun(['sshd', '-T']);
  if (!r.ok) return { map: {}, error: (r.err || r.out).trim() };
  const map = {};
  for (const l of r.out.split('\n')) { const i = l.indexOf(' '); if (i > 0) (map[l.slice(0, i)] = map[l.slice(0, i)] || []).push(l.slice(i + 1).trim()); }
  return { map };
}

/** Arquivos em sshd_config.d que também definem diretivas. */
async function dropins(conn) {
  const out = {};
  const ls = await conn.sudoRun(['ls', '-1', '/etc/ssh/sshd_config.d']);
  if (!ls.ok) return out;
  for (const f of ls.out.split('\n').filter((x) => /\.conf$/.test(x))) {
    const t = await conn.readFile('/etc/ssh/sshd_config.d/' + f);
    if (t) for (const e of conf.parseDirectives(t)) if (!e.inMatch) out[e.lower] = f;
  }
  return out;
}

const valueOf = (def, arr) => (!arr || !arr.length ? '' : def.type === 'multi' ? arr : arr.join(def.type === 'list' ? ' ' : ' '));

async function params(c) {
  const conn = c.conn;
  const text = (await conn.readFile(SSHD)) || '';
  const g = conf.globalMap(text);
  const [eff, drop] = await Promise.all([effective(conn), dropins(conn)]);
  const items = DEFS.map((d) => {
    const lk = d.key.toLowerCase();
    const fileVal = valueOf(d, g[lk]);
    const e = eff.map[lk === 'kbdinteractiveauthentication' ? 'kbdinteractiveauthentication' : lk];
    const effVal = e ? (d.type === 'multi' ? e : e.join(' ')) : '';
    const norm = (v) => (Array.isArray(v) ? v.join(' ') : String(v)).toLowerCase().replace(/\s+/g, ' ').trim();
    const overridden = !!(g[lk] && e && norm(fileVal) !== norm(effVal) && d.type !== 'list' && !/^(allow|deny)/.test(lk));
    return Object.assign({}, d, { re: undefined, itemRe: undefined, value: fileVal, effective: effVal, inFile: !!g[lk], dropin: drop[lk] || '', overridden });
  });
  const place = (text.match(/(ENDEREÇO|SEU_USU|GRUPO_DO)/g) || []).length;
  return { items, effectiveError: eff.error || '', placeholders: place, hasMatch: /^\s*Match\s/m.test(text) };
}

/** Avisos de segurança (risco de perder o acesso). */
async function safety(conn, newText, oldText) {
  const w = [];
  const n = conf.globalMap(newText), o = conf.globalMap(oldText);
  const me = conn.host.username;
  let grp = [];
  try { grp = (await conn.run(['id', '-nG', me])).out.trim().split(/\s+/); } catch (e) { /* ignore */ }
  const acc = sshAccess(n, me, grp);
  if (!acc.allowed) w.push(`ATENÇÃO: com estas regras o usuário de conexão do painel (${me}) NÃO conseguirá novos logins (${acc.reason}).`);
  const j = (m, k) => (m[k] || []).join(' ');
  if (j(n, 'port') !== j(o, 'port')) w.push('A porta foi alterada: libere a nova porta no UFW/Fail2Ban e atualize o cadastro do servidor no painel. Se o ssh.socket estiver ativo, a porta é controlada por ele.');
  const pa = (n.passwordauthentication || ['yes'])[0].toLowerCase(), am = (n.authenticationmethods || [''])[0];
  if (pa === 'no' && !/keyboard-interactive/.test(am)) {
    const pw = (await passwd(conn).catch(() => [])).find((u) => u.name === me);
    const ak = pw ? await conn.readFile(pw.home + '/.ssh/authorized_keys').catch(() => null) : null;
    if (!ak || !/(ssh-|ecdsa-|sk-)/.test(ak)) w.push(`PasswordAuthentication=no e o usuário ${me} não tem chave pública em authorized_keys: novos logins serão recusados.`);
  }
  if (/keyboard-interactive/.test(am) && (n.kbdinteractiveauthentication || ['yes'])[0].toLowerCase() !== 'yes') w.push('AuthenticationMethods usa keyboard-interactive, mas KbdInteractiveAuthentication não está em yes.');
  if (/keyboard-interactive/.test(am) && (n.usepam || ['yes'])[0].toLowerCase() !== 'yes') w.push('keyboard-interactive com 2FA exige UsePAM yes.');
  return w;
}

function build(text, changes) {
  const applied = [];
  for (const [k, v] of Object.entries(changes || {})) {
    const def = defByKey(k);
    if (!def) throw err(400, 'Parâmetro desconhecido: ' + k);
    const val = normalize(def, v);
    text = conf.setDirective(text, def.key, val === null ? null : val);
    applied.push(def.key);
  }
  return { text, applied };
}

async function setParams(c) {
  const { conn, body } = c;
  const old = (await conn.readFile(SSHD)) || '';
  const { text, applied } = build(old, body.changes);
  if (!applied.length) throw err(400, 'Nenhuma alteração informada.');
  const warnings = await safety(conn, text, old);
  if (body.dryRun) { const p = await files.plan(conn, SSHD, text); p.warnings = warnings.concat(p.warnings); return p; }
  const r = await files.commit(conn, SSHD, text, { reload: true });
  c.log('sshd_config', `Parâmetros: ${applied.join(', ')}`, { path: SSHD, backup: r.backup, diff: old === text ? null : true });
  return Object.assign(r, { warnings });
}

/** Usado pelo módulo de usuários: libera/bloqueia um usuário no AllowUsers (e grupo primário no AllowGroups, se existir). */
async function allowUser(conn, user, primaryGroup, on) {
  const old = (await conn.readFile(SSHD)) || '';
  const g = conf.globalMap(old);
  const list = (k) => (g[k] || []).join(' ').split(/\s+/).filter(Boolean);
  let text = old;
  const au = list('allowusers'), ag = list('allowgroups');
  if (on) {
    if (au.length && !au.includes(user)) text = conf.setDirective(text, 'AllowUsers', au.concat(user).join(' '));
    if (ag.length && primaryGroup && !ag.includes(primaryGroup)) text = conf.setDirective(text, 'AllowGroups', ag.concat(primaryGroup).join(' '));
  } else if (au.includes(user)) {
    const rest = au.filter((x) => x !== user);
    text = conf.setDirective(text, 'AllowUsers', rest.length ? rest.join(' ') : null);
  }
  if (text === old) return null;
  return files.commit(conn, SSHD, text, { reload: true });
}

async function status(c) {
  const conn = c.conn;
  const [svc, sock, wrap, ver] = await Promise.all([
    serviceState(conn, 'ssh', 'openssh-server'),
    conn.run(['systemctl', 'is-active', 'ssh.socket']),
    conn.sudoRun(['ldd', '/usr/sbin/sshd']),
    conn.run(['ssh', '-V']).catch(() => ({ err: '', out: '' }))
  ]);
  const t = await conn.sudoRun(['sshd', '-t']);
  return { service: svc, socket: sock.out.trim() || 'inactive', libwrap: wrap.ok ? /libwrap/.test(wrap.out) : null, configTest: { ok: t.ok, output: (t.err + t.out).trim() }, hostVersion: (ver.err + ver.out).trim().split('\n')[0] || '' };
}

async function pamGet(c) {
  const t = await c.conn.readFile('/etc/pam.d/sshd');
  return t === null ? { exists: false } : Object.assign({ exists: true }, pam.state(t));
}

async function route(c, sub) {
  const { m, conn, body } = c;
  if (m === 'GET' && sub === 'status') return status(c);
  if (m === 'GET' && sub === 'params') return params(c);
  if (m === 'POST' && sub === 'params') return setParams(c);
  if (m === 'GET' && sub === 'effective') { const r = await conn.sudoRun(['sshd', '-T']); return { ok: r.ok, text: (r.out + r.err).trim() }; }
  if (m === 'POST' && sub === 'service') {
    const act = body.action;
    if (!['reload', 'restart', 'enable', 'start'].includes(act)) throw err(400, 'Ação inválida.');
    if (act === 'restart' || act === 'reload') { const t = await conn.sudoRun(['sshd', '-t']); if (!t.ok) throw err(422, 'sshd -t falhou, serviço não foi reiniciado:\n' + (t.err + t.out).trim()); }
    const argv = act === 'enable' ? ['systemctl', 'enable', 'ssh'] : ['systemctl', act, 'ssh'];
    const r = await conn.sudoRun(argv);
    c.log('ssh_service', act);
    return { ok: r.ok, output: (r.err + r.out).trim() };
  }
  if (m === 'GET' && sub === 'pam') return pamGet(c);
  throw err(404, 'Rota inexistente');
}

module.exports = { route, DEFS, SSHD, effective, allowUser, build, pamGet, status };
