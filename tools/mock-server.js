'use strict';
/*
 * Servidor SSH SIMULADO (demonstração/testes): finge ser um Ubuntu Server 26.04 com OpenSSH, UFW, Fail2Ban, Auditd e usuários.
 * Usa os arquivos do curso (tools/seed). NADA é executado de verdade: tudo é estado em memória.
 *   node tools/mock-server.js [porta]     login: ubuntu / ubuntu123 (sudo com a mesma senha)
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Server, utils } = require('ssh2');

const SEED = path.join(__dirname, 'seed');
const seed = (n) => fs.readFileSync(path.join(SEED, n), 'utf8');

function tokenize(s) {
  const out = []; let cur = null, i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'") { const j = s.indexOf("'", i + 1); cur = (cur || '') + s.slice(i + 1, j < 0 ? s.length : j); i = (j < 0 ? s.length : j) + 1; }
    else if (c === '"') { const j = s.indexOf('"', i + 1); cur = (cur || '') + s.slice(i + 1, j < 0 ? s.length : j); i = (j < 0 ? s.length : j) + 1; }
    else if (c === '\\') { cur = (cur || '') + (s[i + 1] || ''); i += 2; }
    else if (/\s/.test(c)) { if (cur !== null) { out.push(cur); cur = null; } i++; }
    else { cur = (cur || '') + c; i++; }
  }
  if (cur !== null) out.push(cur);
  return out;
}

const KNOWN = new Set(('port addressfamily listenaddress hostkey pubkeyauthentication passwordauthentication kbdinteractiveauthentication challengeresponseauthentication authenticationmethods ' +
  'permitemptypasswords permitrootlogin permituserenvironment strictmodes authorizedkeysfile ciphers macs kexalgorithms syslogfacility loglevel allowusers allowgroups denyusers denygroups banner logingracetime ' +
  'clientaliveinterval clientalivecountmax maxauthtries maxsessions maxstartups ignorerhosts hostbasedauthentication allowtcpforwarding allowagentforwarding x11forwarding x11displayoffset usepam printmotd ' +
  'printlastlog acceptenv subsystem tcpkeepalive kerberosauthentication gssapiauthentication compression usedns include protocol match permittty permittunnel gatewayports').split(' '));
const BOOLS = new Set('pubkeyauthentication passwordauthentication kbdinteractiveauthentication permitemptypasswords permituserenvironment strictmodes ignorerhosts hostbasedauthentication allowagentforwarding x11forwarding usepam printmotd printlastlog tcpkeepalive kerberosauthentication gssapiauthentication usedns'.split(' '));
const MULTI = new Set(['port', 'listenaddress', 'hostkey', 'allowusers', 'allowgroups', 'denyusers', 'denygroups', 'acceptenv']);
const DEFAULTS = { port: '22', addressfamily: 'any', permitrootlogin: 'without-password', pubkeyauthentication: 'yes', passwordauthentication: 'yes', kbdinteractiveauthentication: 'no', usepam: 'yes', maxauthtries: '6', logingracetime: '120', loglevel: 'INFO', x11forwarding: 'no', allowtcpforwarding: 'yes', allowagentforwarding: 'yes', permitemptypasswords: 'no', strictmodes: 'yes', maxsessions: '10', clientaliveinterval: '0', clientalivecountmax: '3', banner: 'none', printmotd: 'no', printlastlog: 'yes', tcpkeepalive: 'yes', usedns: 'no', compression: 'yes', syslogfacility: 'AUTH', ignorerhosts: 'yes', hostbasedauthentication: 'no', maxstartups: '10:30:100', authorizedkeysfile: '.ssh/authorized_keys .ssh/authorized_keys2', ciphers: 'chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com', x11displayoffset: '10', permituserenvironment: 'no' };

function makeState() {
  const now = Date.now();
  const kp = utils.generateKeyPairSync('ed25519', { comment: 'ubuntu@mint' });
  const st = {
    fs: new Map(), pwd: { ubuntu: 'ubuntu123', alice: 'alice-pass', bob: 'bob-pass' },
    users: [
      { name: 'root', uid: 0, gid: 0, gecos: 'root', home: '/root', shell: '/bin/bash', groups: [], locked: true },
      { name: 'ubuntu', uid: 1000, gid: 1000, gecos: 'Administrador', home: '/home/ubuntu', shell: '/bin/bash', groups: ['sudo', 'adm'], locked: false },
      { name: 'alice', uid: 1001, gid: 1001, gecos: 'Alice Silva', home: '/home/alice', shell: '/bin/bash', groups: [], locked: false },
      { name: 'bob', uid: 1002, gid: 1002, gecos: 'Bob Souza', home: '/home/bob', shell: '/bin/bash', groups: ['adm'], locked: false },
      { name: 'www-data', uid: 33, gid: 33, gecos: 'www-data', home: '/var/www', shell: '/usr/sbin/nologin', groups: [], locked: true }
    ],
    groups: [{ name: 'root', gid: 0 }, { name: 'adm', gid: 4 }, { name: 'sudo', gid: 27 }, { name: 'www-data', gid: 33 }, { name: 'ubuntu', gid: 1000 }, { name: 'alice', gid: 1001 }, { name: 'bob', gid: 1002 }],
    pkgs: { 'openssh-server': '1:10.0p1-5ubuntu5', ufw: '0.36.2-9', fail2ban: '1.1.0-9', auditd: '1:4.0.2-2ubuntu1', 'libpam-google-authenticator': null },
    services: { ssh: 'active', 'ssh.socket': 'inactive', ufw: 'active', fail2ban: 'active', auditd: 'active', 'ufw-rollback.timer': 'inactive' },
    ufw: { active: true, logging: 'medium', defaults: { incoming: 'deny', outgoing: 'allow', routed: 'deny' }, rules: [] },
    f2b: { jails: {}, started: now },
    audit: { loaded: [], enabled: 1 },
    nextPid: 3000, ts: now
  };
  const put = (p, content, owner = 'root', mode = '644') => st.fs.set(p, { content, owner, group: owner, mode });
  const fix = (t) => t.replace(/ENDEREÇO_IPV4_SERVIDOR/g, '172.16.1.20').replace(/^ListenAddress ENDEREÇO_IPV6_SERVIDOR\n/m, '').replace(/GRUPO_DO_SEU_USUÁRIO/g, 'ubuntu').replace(/SEU_USUÁRIO/g, 'ubuntu').replace(/^Include .*$/m, 'Include /etc/ssh/sshd_config.d/*.conf');
  put('/etc/ssh/sshd_config', fix(seed('sshd_config')));
  put('/etc/ssh/sshd_config.d/50-cloud-init.conf', 'PasswordAuthentication yes\n');
  put('/etc/pam.d/sshd', seed('sshd'));
  put('/etc/issue.net', seed('issue.net'));
  put('/etc/hosts.allow', seed('hosts.allow').replace(/ENDEREÇO_DA_SUA_SUB-REDE\/SEU_CIDR/g, '172.16.1.0/24').replace(/^sshd: \[SEU_PREFIXO_IPV6\].*\n/m, ''));
  put('/etc/hosts.deny', seed('hosts.deny'));
  put('/etc/fail2ban/jail.local', seed('jail.local'));
  put('/etc/fail2ban/jail.d/recidive.conf', seed('recidive.conf'));
  put('/etc/fail2ban/jail.d/sshd.conf', '[sshd]\nenabled = true\nport = ssh\nmaxretry = 3\nfindtime = 10m\nbantime = 1h\nbanaction = ufw\n');
  put('/etc/fail2ban/fail2ban.local', '[DEFAULT]\nloglevel = INFO\nlogtarget = /var/log/fail2ban.log\n');
  put('/etc/audit/auditd.conf', seed('auditd.conf'), 'root', '640');
  put('/etc/audit/rules.d/srvvaamonde.rules', seed('srvvaamonde.rules'), 'root', '640');
  put('/etc/audit/rules.d/audit.rules', '## First rule - delete all\n-D\n\n## Increase the buffers\n-b 8192\n', 'root', '640');
  put('/etc/default/ufw', 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="DROP"\n');
  put('/etc/ufw/before.rules', '*filter\n:ufw-before-input - [0:0]\n-A ufw-before-input -i lo -j ACCEPT\nCOMMIT\n', 'root', '640');
  put('/etc/ufw/before6.rules', '*filter\n:ufw6-before-input - [0:0]\nCOMMIT\n', 'root', '640');
  put('/etc/ufw/after.rules', '*filter\n:ufw-after-input - [0:0]\nCOMMIT\n', 'root', '640');
  put('/etc/ufw/after6.rules', '*filter\n:ufw6-after-input - [0:0]\nCOMMIT\n', 'root', '640');
  put('/etc/ufw/sysctl.conf', 'net/ipv4/ip_forward=0\n');
  put('/etc/shells', '/bin/sh\n/bin/bash\n/usr/bin/zsh\n/usr/sbin/nologin\n');
  put('/etc/os-release', 'PRETTY_NAME="Ubuntu 26.04 LTS (simulado)"\nNAME="Ubuntu"\nVERSION_ID="26.04"\n');
  put('/home/ubuntu/.ssh/authorized_keys', kp.public.trim() + '\n', 'ubuntu', '600');
  put('/var/log/allow-ssh.log', '', 'root', '640');
  st.dirMeta = new Map();
  st.dirs = new Set(['/home/ubuntu/.ssh', '/home/ubuntu', '/home/alice', '/home/bob', '/tmp', '/etc/ssh/sshd_config.d', '/etc/fail2ban/jail.d', '/etc/audit/rules.d', '/etc/ufw', '/etc/pam.d', '/etc']);
  // UFW inicial
  ufwAdd(st, ['allow', 'in', 'on', 'lo', 'to', 'any'], 'loopback');
  ufwAdd(st, ['limit', 'in', 'log-all', 'from', '172.16.1.0/24', 'to', 'any', 'port', '22', 'proto', 'tcp'], 'Liberando a entrada do acesso remoto via SSH v4');
  ufwAdd(st, ['allow', 'in', 'log', 'from', '172.16.1.113', 'to', 'any', 'port', '3000', 'proto', 'tcp'], 'Grafana');
  f2bReload(st); st.f2b.jails.sshd.totalFailed = 41; st.f2b.jails.sshd.totalBanned = 6; st.f2b.jails.sshd.banned = ['203.0.113.5', '198.51.100.23'];
  if (st.f2b.jails.recidive) { st.f2b.jails.recidive.totalBanned = 1; st.f2b.jails.recidive.banned = ['203.0.113.5']; }
  auditLoad(st);
  seedLogs(st);
  return st;
}

function ufwAdd(st, a, comment) {
  const argv = a.slice(); let insert = 0;
  if (argv[0] === 'insert') { argv.shift(); insert = Number(argv.shift()); }
  const action = argv.shift().toUpperCase(); const dir = argv.shift().toUpperCase();
  const r = { action, dir, iface: '', log: '', from: 'Anywhere', to: 'Anywhere', port: '', proto: '', comment: comment || '' };
  while (argv.length) {
    const k = argv.shift();
    if (k === 'on') r.iface = argv.shift();
    else if (k === 'log' || k === 'log-all') r.log = k;
    else if (k === 'from') { const v = argv.shift(); r.from = v === 'any' ? 'Anywhere' : v; if (argv[0] === 'port') { argv.shift(); r.fport = argv.shift(); } }
    else if (k === 'to') { const v = argv.shift(); r.to = v === 'any' ? 'Anywhere' : v; if (argv[0] === 'port') { argv.shift(); r.port = argv.shift(); } }
    else if (k === 'proto') r.proto = argv.shift();
    else if (k === 'comment') r.comment = argv.shift();
  }
  if (insert) st.ufw.rules.splice(insert - 1, 0, r); else st.ufw.rules.push(r);
}
const ufwRow = (r, n) => {
  let to = r.port ? r.port + (r.proto ? '/' + r.proto : '') : r.to;
  if (r.iface) to += (r.port || r.to !== 'Anywhere' ? ' on ' : ' on ') + r.iface;
  const act = `${r.action} ${r.dir}`;
  return `${n != null ? `[${String(n).padStart(2)}] ` : ''}${to.padEnd(26)} ${act.padEnd(11)} ${r.from}${r.log ? ' (' + r.log + ')' : ''}${r.comment ? '  # ' + r.comment : ''}`;
};

function f2bReload(st) {
  const jails = {};
  const scan = (p) => {
    const f = st.fs.get(p); if (!f) return;
    let cur = null;
    for (const l of f.content.split('\n')) {
      const h = /^\s*\[([^\]]+)\]/.exec(l); if (h) { cur = h[1]; if (!['DEFAULT', 'INCLUDES', 'Definition'].includes(cur)) jails[cur] = jails[cur] || {}; continue; }
      const kv = /^\s*(\w[\w.-]*)\s*=\s*(.*?)\s*$/.exec(l); if (kv && cur && jails[cur]) jails[cur][kv[1]] = kv[2];
    }
  };
  for (const p of [...st.fs.keys()].filter((k) => k.startsWith('/etc/fail2ban/jail.d/')).sort()) scan(p);
  scan('/etc/fail2ban/jail.local');
  const next = {};
  for (const [n, v] of Object.entries(jails)) if (v.enabled === 'true') next[n] = Object.assign(st.f2b.jails[n] || { totalFailed: 0, totalBanned: 0, banned: [] }, { cfg: v });
  st.f2b.jails = next;
}
function f2bValid(st) {
  for (const p of [...st.fs.keys()].filter((k) => k.startsWith('/etc/fail2ban/'))) {
    const f = st.fs.get(p);
    let n = 0;
    for (const l of f.content.split('\n')) { n++; if (/^\s*(#|;|$)/.test(l)) continue; if (/^\s*\[[^\]]+\]\s*$/.test(l)) continue; if (!/^\s*[\w.-]+\s*[=:]\s*.*$/.test(l) && !/^\s+\S/.test(l)) return `ERROR  Failed during configuration: File contains parsing errors: ${p} [line ${n}]: '${l.trim()}'`; }
  }
  return '';
}
function auditLoad(st) {
  const rules = [];
  const files = [...st.fs.keys()].filter((k) => k.startsWith('/etc/audit/rules.d/') && k.endsWith('.rules')).sort();
  for (const p of files) for (const l of st.fs.get(p).content.split('\n')) {
    if (/^\s*(#|$)/.test(l)) continue;
    if (!/^\s*(-w\s+\/\S+(\s+-p\s+[rwxa]+)?(\s+-k\s+\S+)?|-a\s+.+|-[DbeEfrR].*)\s*$/.test(l)) return `Error sending add rule data request (Invalid argument)\nThere was an error in line ${l}`;
    if (/^\s*-w\b/.test(l)) rules.push(l.trim());
  }
  st.audit.loaded = rules; return '';
}

function seedLogs(st) {
  const now = Date.now(), H = 3600e3;
  const ips = ['203.0.113.5', '198.51.100.23', '192.0.2.77', '203.0.113.99', '198.51.100.200'];
  const users = ['root', 'admin', 'test', 'oracle', 'ubuntu', 'pi', 'postgres'];
  const iso = (t) => { const d = new Date(t); const p = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}-0300`; };
  const trad = (t) => { const d = new Date(t); const M = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()]; const p = (n) => String(n).padStart(2, '0'); return `${M} ${String(d.getDate()).padStart(2)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };
  const ev = [];
  let r = 7;
  const rnd = () => { r = (r * 1103515245 + 12345) & 0x7fffffff; return r / 0x7fffffff; };
  for (let i = 0; i < 260; i++) {
    const t = now - rnd() * 24 * H, ip = ips[Math.floor(rnd() * Math.min(ips.length, 2 + Math.floor((24 * H - (now - t)) / (5 * H) + rnd() * 2)))] || ips[0], u = users[Math.floor(rnd() * users.length)];
    const bad = ['root', 'admin', 'test', 'oracle', 'pi', 'postgres'].includes(u);
    ev.push([t, `Failed password for ${bad && u !== 'root' ? 'invalid user ' : ''}${u} from ${ip} port ${20000 + Math.floor(rnd() * 40000)} ssh2`]);
    if (bad && u !== 'root' && rnd() < 0.4) ev.push([t - 500, `Invalid user ${u} from ${ip} port ${20000 + Math.floor(rnd() * 40000)}`]);
  }
  for (let i = 0; i < 14; i++) { const t = now - rnd() * 24 * H; ev.push([t, `Accepted publickey for ${rnd() < 0.7 ? 'ubuntu' : 'alice'} from 172.16.1.${100 + Math.floor(rnd() * 20)} port ${30000 + Math.floor(rnd() * 9000)} ssh2: ED25519 SHA256:abc${i}`]); }
  ev.sort((a, b) => a[0] - b[0]);
  st.fs.set('/var/log/auth.log', { content: ev.map(([t, m]) => `${trad(t)} srv sshd[${1000 + Math.floor(rnd() * 900)}]: ${m}`).join('\n') + '\n', owner: 'root', group: 'adm', mode: '640' });
  st.journal = ev.map(([t, m]) => `${iso(t)} srv sshd[${1000 + Math.floor(rnd() * 900)}]: ${m}`);
  const ports = [22, 22, 22, 23, 3389, 445, 8080, 5900, 80, 3306];
  const ufw = [];
  for (let i = 0; i < 180; i++) { const t = now - rnd() * 24 * H; ufw.push([t, `${trad(t)} srv kernel: [${Math.floor(rnd() * 90000)}.${Math.floor(rnd() * 999)}] [UFW BLOCK] IN=bond0 OUT= MAC=00:11:22 SRC=${ips[Math.floor(rnd() * ips.length)]} DST=172.16.1.20 LEN=60 TTL=52 ID=1 PROTO=TCP SPT=${40000 + Math.floor(rnd() * 9999)} DPT=${ports[Math.floor(rnd() * ports.length)]} WINDOW=64240 SYN`]); }
  ufw.sort((a, b) => a[0] - b[0]);
  st.fs.set('/var/log/ufw.log', { content: ufw.map((x) => x[1]).join('\n') + '\n', owner: 'root', group: 'adm', mode: '640' });
  const f2 = [];
  for (const [i, ip] of ips.slice(0, 3).entries()) { const t = now - (i + 1) * 3 * H; f2.push(`${iso(t).replace('T', ' ').replace(/-0300$/, '')},123 fail2ban.filter [812]: INFO    [sshd] Found ${ip} - ${iso(t)}`, `${iso(t + 1000).replace('T', ' ').replace(/-0300$/, '')},456 fail2ban.actions [812]: NOTICE  [sshd] Ban ${ip}`); }
  st.fs.set('/var/log/fail2ban.log', { content: f2.join('\n') + '\n', owner: 'root', group: 'adm', mode: '640' });
  st.fs.set('/var/log/audit/audit.log', { content: [1, 2, 3].map((i) => `type=SYSCALL msg=audit(${Math.floor((now - i * H) / 1000)}.123:${400 + i}): arch=c000003e syscall=257 success=yes exit=3 auid=1000 uid=0 comm="vim" exe="/usr/bin/vim" key="sshd_config_changes"`).join('\n') + '\n', owner: 'root', group: 'adm', mode: '600' });
  st.fs.set('/var/log/deny.log', { content: `${new Date(now - H).toUTCString()} | Serviço Local sshd | Porta Local | Host Local 172.16.1.20 | Hostname srv | Host Remoto 203.0.113.5 | Porta Remota | Processo Local 1234\n`, owner: 'root', group: 'adm', mode: '640' });
  st.fs.set('/var/log/syslog', { content: `${trad(now - 60000)} srv systemd[1]: Started ssh.service - OpenBSD Secure Shell server.\n`, owner: 'root', group: 'adm', mode: '640' });
}

// ---------- validação simplificada do sshd_config ----------
function sshdCheck(text, file) {
  const lines = text.split('\n'); let bad = 0; const errs = [];
  lines.forEach((raw, i) => {
    if (/^\s*(#|$)/.test(raw)) return;
    const m = /^\s*(\S+)\s+(.*?)\s*$/.exec(raw); if (!m) return;
    const k = m[1].toLowerCase(), v = m[2];
    if (!KNOWN.has(k)) { errs.push(`${file} line ${i + 1}: Bad configuration option: ${m[1]}`); bad++; return; }
    if (BOOLS.has(k) && !/^(yes|no)$/i.test(v)) { errs.push(`${file} line ${i + 1}: Bad yes/no argument: ${v}`); bad++; }
    if (k === 'listenaddress' && !/^[0-9A-Fa-f:.\[\]]+(:\d+)?$/.test(v)) { errs.push(`${file} line ${i + 1}: Bad address ${v}`); bad++; }
    if (k === 'authenticationmethods') for (const alt of v.split(/\s+/)) for (const mm of alt.split(',')) if (!/^(publickey|password|keyboard-interactive(:\w+)?|hostbased|gssapi-with-mic|none)$/.test(mm)) { errs.push(`${file} line ${i + 1}: Bad authentication methods: ${mm}`); bad++; }
    if (k === 'maxauthtries' && !/^\d+$/.test(v)) { errs.push(`${file} line ${i + 1}: Invalid number`); bad++; }
  });
  if (bad) errs.push(`${file}: terminating, ${bad} bad configuration options`);
  return errs.join('\n');
}
function sshdEffective(st) {
  const map = {};
  const feed = (text) => {
    let inMatch = false;
    for (const raw of text.split('\n')) {
      if (/^\s*(#|$)/.test(raw)) continue;
      const m = /^\s*(\S+)\s+(.*?)\s*$/.exec(raw); if (!m) continue;
      const k = m[1].toLowerCase();
      if (k === 'match') { inMatch = true; continue; } if (inMatch) continue;
      if (k === 'include') { for (const p of [...st.fs.keys()].filter((x) => x.startsWith('/etc/ssh/sshd_config.d/') && x.endsWith('.conf')).sort()) feed(st.fs.get(p).content); continue; }
      if (k === 'challengeresponseauthentication') { if (!('kbdinteractiveauthentication' in map)) map.kbdinteractiveauthentication = [m[2]]; continue; }
      if (MULTI.has(k)) (map[k] = map[k] || []).push(...(k.startsWith('allow') || k.startsWith('deny') ? m[2].split(/\s+/) : [m[2]]));
      else if (!(k in map)) map[k] = [m[2]];
    }
  };
  feed(st.fs.get('/etc/ssh/sshd_config').content);
  for (const [k, v] of Object.entries(DEFAULTS)) if (!(k in map)) map[k] = [v];
  return map;
}

function main() {
  const out = (s) => ({ code: 0, out: s, err: '' });
  const bad = (e, code = 1) => ({ code, out: '', err: e.endsWith('\n') ? e : e + '\n' });

  function exec(st, session, cmd, stdinText) {
    let m;
    if ((m = /^umask 077; cat > (.+)$/.exec(cmd))) { const p = tokenize(m[1])[0]; st.fs.set(p, { content: stdinText, owner: session.user, group: session.user, mode: '600' }); return out(''); }
    if ((m = /^rm -f (.+)$/.exec(cmd)) && !/^env|^sudo/.test(cmd)) { st.fs.delete(tokenize(m[1])[0]); return out(''); }
    let t = tokenize(cmd), sudo = false, stdin = stdinText;
    if (t[0] === 'sudo') {
      sudo = true; t.shift();
      let mode = '';
      while (t[0] && t[0] !== '--') { const f = t.shift(); if (f === '-S') mode = 'S'; else if (f === '-n') mode = 'n'; else if (f === '-p') t.shift(); }
      if (t[0] === '--') t.shift();
      if (mode === 'n') return bad('sudo: a password is required');
      const nl = stdin.indexOf('\n'); const pw = nl < 0 ? stdin : stdin.slice(0, nl); stdin = nl < 0 ? '' : stdin.slice(nl + 1);
      if (!session.sudoOk) { if (pw !== st.pwd[session.user]) return bad('sudo: Sorry, try again.\nsudo: 1 incorrect password attempt'); }
      if (!st.users.find((u) => u.name === session.user && (u.groups.includes('sudo')))) return bad(`${session.user} is not in the sudoers file.`);
    }
    while (t[0] === 'env') { t.shift(); while (t[0] && /^[A-Z_]+=/.test(t[0])) t.shift(); }
    return run(st, session, t, stdin, sudo);
  }

  function run(st, session, a, stdin, sudo) {
    const f = st.fs; const c = a[0];
    const need = () => (sudo ? null : bad(`${c}: permission denied`));
    switch (c) {
      case 'id': {
        if (a[1] === '-u' && !a[2]) return out(sudo ? '0\n' : '1000\n');
        const u = st.users.find((x) => x.name === a[2]); if (!u) return bad(`id: ‘${a[2]}’: no such user`);
        if (a[1] === '-nG') return out([st.groups.find((g) => g.gid === u.gid).name, ...u.groups].join(' ') + '\n');
        if (a[1] === '-gn') return out(st.groups.find((g) => g.gid === u.gid).name + '\n');
        return out('uid=' + u.uid + '\n');
      }
      case 'hostname': return out('srv-ubuntu\n');
      case 'uname': return out('7.0.0-12-generic\n');
      case 'date': return out(Math.floor(Date.now() / 1000) + '\n');
      case 'printenv': return out('172.16.1.50 51234 172.16.1.20 22\n');
      case 'timedatectl': return out('yes\n');
      case 'ssh': return { code: 0, out: '', err: 'OpenSSH_10.0p2 Ubuntu-5ubuntu5, OpenSSL 3.5.0\n' };
      case 'cat': {
        if (a[1] === '/proc/uptime') return out('86400.55 80000.10\n');
        const x = f.get(a[1]); if (!x) return bad(`cat: ${a[1]}: No such file or directory`);
        if (!sudo && !/^\/etc\/(shells|os-release|passwd)$/.test(a[1])) return bad(`cat: ${a[1]}: Permission denied`);
        return out(x.content);
      }
      case 'stat': {
        const p = a[a.length - 1], x = f.get(p); const isDir = st.dirs.has(p) || [...f.keys()].some((k) => k.startsWith(p + '/'));
        if (!x && !isDir) return bad(`stat: cannot statx '${p}': No such file or directory`);
        const o = x || Object.assign({ content: '', owner: 'root', group: 'root', mode: '755' }, st.dirMeta.get(p) || {});
        const fmt = a[2]; return out(fmt.replace('%s', o.content.length).replace('%Y', Math.floor(st.ts / 1000)).replace('%a', o.mode).replace('%U', o.owner).replace('%G', o.group) + '\n');
      }
      case 'ls': { const d = a[a.length - 1].replace(/\/$/, ''); if (!st.dirs.has(d) && ![...f.keys()].some((k) => k.startsWith(d + '/'))) return bad(`ls: cannot access '${d}': No such file or directory`); return out([...f.keys()].filter((k) => k.startsWith(d + '/') && !k.slice(d.length + 1).includes('/')).map((k) => k.slice(d.length + 1)).sort().join('\n') + '\n'); }
      case 'cp': { const x = f.get(a[2]); if (!x) return bad(`cp: cannot stat '${a[2]}'`); f.set(a[3], Object.assign({}, x)); return out(''); }
      case 'rm': { for (const p of a.slice(1).filter((x) => !x.startsWith('-'))) f.delete(p); return out(''); }
      case 'test': return { code: f.has(a[2]) || st.dirs.has(a[2]) ? 0 : 1, out: '', err: '' };
      case 'install': {
        const o = { m: '644', o: 'root', g: 'root', d: false }; const rest = [];
        for (let i = 1; i < a.length; i++) { if (a[i] === '-m') o.m = a[++i]; else if (a[i] === '-o') o.o = a[++i]; else if (a[i] === '-g') o.g = a[++i]; else if (a[i] === '-d') o.d = true; else rest.push(a[i]); }
        if (o.d) { st.dirs.add(rest[0]); st.dirMeta.set(rest[0], { mode: o.m, owner: o.o, group: o.g }); return out(''); }
        const src = f.get(rest[0]); if (!src) return bad(`install: cannot stat '${rest[0]}'`);
        f.set(rest[1], { content: src.content, owner: o.o, group: o.g, mode: o.m }); return out('');
      }
      case 'chmod': { const x = f.get(a[2]); if (x) x.mode = a[1]; return out(''); }
      case 'chown': { const x = f.get(a[2]); if (x) { const [o, g] = a[1].split(':'); x.owner = o; x.group = g || o; } return out(''); }
      case 'sh': { // somente: chpasswd < arquivo
        const mm = /^chpasswd < (.+)$/.exec(a[2] || ''); if (!mm) return bad('sh: comando não suportado pelo simulador');
        const p = tokenize(mm[1])[0], x = f.get(p); if (!x) return bad('chpasswd: arquivo não encontrado');
        for (const l of x.content.split('\n').filter(Boolean)) { const i = l.indexOf(':'); const u = l.slice(0, i); if (!st.users.some((y) => y.name === u)) return bad(`chpasswd: (user '${u}' does not exist)`); st.pwd[u] = l.slice(i + 1); st.users.find((y) => y.name === u).locked = false; }
        return out('');
      }
      case 'sshd': {
        if (a[1] === '-T') { const e = sshdEffective(st); const lines = []; for (const [k, v] of Object.entries(e).sort()) for (const x of v) lines.push(`${k} ${x}`); return out(lines.join('\n') + '\n'); }
        if (a[1] === '-t') { const file = a[2] === '-f' ? a[3] : '/etc/ssh/sshd_config'; const x = f.get(file); if (!x) return bad(`sshd: ${file}: No such file or directory`, 255); const e = sshdCheck(x.content, file); return e ? bad(e, 255) : out(''); }
        return bad('sshd: opção não suportada');
      }
      case 'ldd': return out('\tlinux-vdso.so.1\n\tlibwrap.so.0 => /lib/x86_64-linux-gnu/libwrap.so.0 (0x00007f)\n\tlibpam.so.0 => /lib/x86_64-linux-gnu/libpam.so.0\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6\n');
      case 'tcpdmatch': {
        const rules = (p) => (f.get(p) ? f.get(p).content.split('\n').filter((l) => !/^\s*(#|$)/.test(l)).map((l) => { const i = l.indexOf(':'); const rest = l.slice(i + 1).trim(); return [l.slice(0, i).trim(), rest.split(/:\s*spawn/)[0].trim()]; }) : []);
        const match = (cl, ip) => cl === 'ALL' || (/\/\d+$/.test(cl) ? (() => { const [net, bits] = cl.split('/'); const n = net.split('.').map(Number), q = ip.split('.').map(Number); let b = Number(bits); for (let i = 0; i < 4 && b > 0; i++, b -= 8) { const mask = b >= 8 ? 255 : (0xff << (8 - b)) & 0xff; if ((n[i] & mask) !== (q[i] & mask)) return false; } return true; })() : ip.startsWith(cl));
        const hit = (rs) => rs.find(([d, cl]) => (d === 'ALL' || d === a[1]) && match(cl, a[2]));
        const verdict = hit(rules('/etc/hosts.allow')) ? 'granted' : hit(rules('/etc/hosts.deny')) ? 'denied' : 'granted';
        return out(`warning: ${a[1]}: no such process name in /etc/inetd.conf\nclient:   address  ${a[2]}\nserver:   process  ${a[1]}\naccess:   ${verdict}\n`);
      }
      case 'ss': return out('LISTEN 0 128 172.16.1.20:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))\nLISTEN 0 4096 127.0.0.1:3000 0.0.0.0:* users:(("grafana",pid=900,fd=8))\nLISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("apache2",pid=700,fd=4))\nLISTEN 0 80 127.0.0.1:3306 0.0.0.0:* users:(("mysqld",pid=650,fd=21))\n');
      case 'systemctl': {
        const [, verb, unit] = a; const s = st.services;
        if (verb === 'is-active') { const v = s[unit] || 'inactive'; return { code: v === 'active' ? 0 : 3, out: v + '\n', err: '' }; }
        if (verb === 'is-enabled') return out(s[unit] ? 'enabled\n' : 'disabled\n');
        if (!sudo) return bad('Failed to ' + verb + ': Interactive authentication required.');
        if (['reload', 'restart', 'start', 'enable'].includes(verb)) { if (unit === 'ssh' && sshdCheck(f.get('/etc/ssh/sshd_config').content, '/etc/ssh/sshd_config')) return bad('Job for ssh.service failed because the control process exited with error code.'); if (unit === 'fail2ban') f2bReload(st); if (verb !== 'enable') s[unit] = 'active'; return out(''); }
        if (verb === 'stop') { s[unit] = 'inactive'; return out(''); }
        return bad('Unknown operation ' + verb);
      }
      case 'systemd-run': st.services['ufw-rollback.timer'] = 'active'; return out('Running timer as unit: ufw-rollback.timer\n');
      case 'dpkg-query': {
        const pkg = a[a.length - 1]; const v = st.pkgs[pkg];
        if (v === undefined || v === null) return bad(`dpkg-query: no packages found matching ${pkg}`);
        return out(a[2] && a[2].includes('Status') ? `install ok installed ${v}` : v);
      }
      case 'apt-get': if (a.includes('libpam-google-authenticator')) { st.pkgs['libpam-google-authenticator'] = '20191231-2build1'; return out('Reading package lists...\nSetting up libpam-google-authenticator (20191231-2build1) ...\n'); } return bad('apt-get: pacote não encontrado');
      case 'getent': {
        if (a[1] === 'passwd') return out(st.users.map((u) => `${u.name}:x:${u.uid}:${u.gid}:${u.gecos}:${u.home}:${u.shell}`).join('\n') + '\n');
        if (a[1] === 'group') return out(st.groups.map((g) => `${g.name}:x:${g.gid}:${st.users.filter((u) => u.groups.includes(g.name)).map((u) => u.name).join(',')}`).join('\n') + '\n');
        return bad('getent: base desconhecida', 2);
      }
      case 'passwd': { const u = st.users.find((x) => x.name === a[2]); if (!u) return bad(`passwd: user '${a[2]}' does not exist`); return out(`${u.name} ${u.locked ? 'L' : st.pwd[u.name] ? 'P' : 'NP'} 2026-12-01 0 99999 7 -1\n`); }
      case 'useradd': {
        const u = { name: a[a.length - 1], uid: 1000 + st.users.filter((x) => x.uid >= 1000).length, shell: '/bin/bash', gecos: '', groups: [], locked: false };
        for (let i = 1; i < a.length - 1; i++) { if (a[i] === '-s') u.shell = a[++i]; else if (a[i] === '-c') u.gecos = a[++i]; else if (a[i] === '-G') u.groups = a[++i].split(','); }
        if (st.users.some((x) => x.name === u.name)) return bad(`useradd: user '${u.name}' already exists`, 9);
        u.gid = u.uid; u.home = '/home/' + u.name; u.locked = false; st.users.push(u); st.groups.push({ name: u.name, gid: u.gid }); st.dirs.add(u.home); return out('');
      }
      case 'usermod': {
        const u = st.users.find((x) => x.name === a[a.length - 1]); if (!u) return bad(`usermod: user '${a[a.length - 1]}' does not exist`, 6);
        for (let i = 1; i < a.length - 1; i++) { if (a[i] === '-s') u.shell = a[++i]; else if (a[i] === '-c') u.gecos = a[++i]; else if (a[i] === '-G') { const g = a[++i]; u.groups = g ? g.split(',') : []; } else if (a[i] === '-L') u.locked = true; else if (a[i] === '-U') u.locked = false; }
        return out('');
      }
      case 'userdel': { const n = a[a.length - 1]; const i = st.users.findIndex((x) => x.name === n); if (i < 0) return bad(`userdel: user '${n}' does not exist`, 6); st.users.splice(i, 1); st.groups = st.groups.filter((g) => g.name !== n); return out(''); }
      case 'chage': return out('');
      case 'runuser': {
        const user = a[2], i = a.indexOf('google-authenticator'); if (i < 0) return bad('runuser: comando não suportado');
        if (!st.pkgs['libpam-google-authenticator']) return bad('runuser: failed to execute google-authenticator: No such file or directory', 127);
        const file = a[a.indexOf('-s') + 1], secret = [...crypto.randomBytes(16)].map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');
        const scratch = Array.from({ length: 5 }, () => String(10000000 + Math.floor(Math.random() * 89999999)));
        f.set(file, { content: [secret, '" RATE_LIMIT 3 30', '" WINDOW_SIZE 3', '" DISALLOW_REUSE', '" TOTP_AUTH', ...scratch].join('\n') + '\n', owner: user, group: user, mode: '400' });
        return out('');
      }
      case 'ufw': return ufwCmd(st, a.slice(1));
      case 'fail2ban-client': return f2bCmd(st, a.slice(1));
      case 'auditctl': {
        if (a[1] === '-s') return out(`enabled ${st.audit.enabled}\nfailure 1\npid 812\nrate_limit 0\nbacklog_limit 8192\nlost 0\nbacklog 0\n`);
        if (a[1] === '-l') return out(st.audit.loaded.length ? st.audit.loaded.join('\n') + '\n' : 'No rules\n');
        return bad('auditctl: opção não suportada');
      }
      case 'augenrules': {
        if (a[1] === '--check') return out('No change\n');
        const e = auditLoad(st); return e ? bad(e) : out('augenrules: rules loaded\n');
      }
      case 'aureport': {
        const keys = [...new Set(st.audit.loaded.map((r) => (/-k\s+(\S+)/.exec(r) || [])[1]).filter(Boolean))];
        if (a.includes('-k')) return out('\nKey Summary Report\n===========================\ntotal  key\n===========================\n' + keys.map((k, i) => `${Math.max(1, 31 - i * 3)}  ${k}`).join('\n') + '\n');
        return out('\nSummary Report\n======================\nNumber of logins: 17\nNumber of failed logins: 6\n');
      }
      case 'ausearch': {
        const i = a.indexOf('-k'); const key = i > 0 ? a[i + 1] : a[a.length - 1];
        if (!st.audit.loaded.some((r) => r.includes('-k ' + key)) && i > 0) return { code: 1, out: '<no matches>\n', err: '' };
        return out(`----\ntype=PATH msg=audit(02/12/2026 14:10:11.123:455) : item=0 name=/etc/ssh/sshd_config nametype=NORMAL\ntype=SYSCALL msg=audit(02/12/2026 14:10:11.123:455) : arch=x86_64 syscall=openat success=yes auid=ubuntu uid=root comm=vim exe=/usr/bin/vim key=${key}\n`);
      }
      case 'journalctl': { const n = Number(a[a.indexOf('-n') + 1]) || 100; return out(st.journal.slice(-n).join('\n') + '\n'); }
      case 'tail': { const n = Number(a[2]); const x = f.get(a[3]); if (!x) return bad(`tail: cannot open '${a[3]}' for reading: No such file or directory`); return out(x.content.split('\n').filter((l, i, arr) => !(i === arr.length - 1 && l === '')).slice(-n).join('\n') + '\n'); }
      default: return bad(`${c}: command not found`, 127);
    }
  }

  function ufwCmd(st, a) {
    const u = st.ufw;
    if (a[0] === 'status') {
      if (!u.active) return out('Status: inactive\n');
      const defs = `${u.defaults.incoming} (incoming), ${u.defaults.outgoing} (outgoing), ${u.defaults.routed} (routed)`;
      if (a[1] === 'numbered') return out('Status: active\n\n     To                         Action      From\n     --                         ------      ----\n' + u.rules.map((r, i) => ufwRow(r, i + 1)).join('\n') + '\n');
      return out(`Status: active\nLogging: ${u.logging === 'off' ? 'off' : 'on (' + u.logging + ')'}\nDefault: ${defs}\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n` + u.rules.map((r) => ufwRow(r)).join('\n') + '\n');
    }
    if (a[0] === '--force' && a[1] === 'delete') { const n = Number(a[2]); if (!u.rules[n - 1]) return bad('ERROR: Could not find rule \'' + n + '\''); u.rules.splice(n - 1, 1); return out('Rule deleted\n'); }
    if (a[0] === 'default') { u.defaults[a[2]] = a[1]; return out(`Default ${a[2]} policy changed to '${a[1]}'\n`); }
    if (a[0] === 'logging') { u.logging = a[1] === 'on' ? 'low' : a[1]; return out(`Logging ${a[1] === 'off' ? 'disabled' : 'enabled'}\n`); }
    if (a[0] === '--force' && a[1] === 'enable') { u.active = true; return out('Firewall is active and enabled on system startup\n'); }
    if (a[0] === 'disable') { u.active = false; return out('Firewall stopped and disabled on system startup\n'); }
    if (a[0] === 'reload') { if (!st.fs.get('/etc/ufw/before.rules').content.includes('COMMIT')) return bad('ERROR: problem running ufw-init\niptables-restore: line 5 failed'); return out('Firewall reloaded\n'); }
    if (a[0] === '--force' && a[1] === 'reset') { u.rules = []; u.active = false; return out('Resetting all rules to installed defaults.\n'); }
    if (['allow', 'deny', 'reject', 'limit', 'insert'].includes(a[0])) {
      const ci = a.indexOf('comment'); ufwAdd(st, ci > 0 ? a.slice(0, ci) : a, ci > 0 ? a[ci + 1] : ''); return out('Rule added\n');
    }
    return bad('ERROR: Invalid syntax');
  }

  function f2bCmd(st, a) {
    const J = st.f2b.jails;
    if (a[0] === '-t') { const e = f2bValid(st); return e ? bad(e, 255) : out('OK: configuration test is successful\n'); }
    if (a[0] === 'reload') { const e = f2bValid(st); if (e) return bad(e); f2bReload(st); return out('OK\n'); }
    if (a[0] === 'unban' && a[1] === '--all') { for (const j of Object.values(J)) j.banned = []; return out('3\n'); }
    if (a[0] === 'status' && !a[1]) return out(`Status\n|- Number of jail:\t${Object.keys(J).length}\n\`- Jail list:\t${Object.keys(J).sort().join(', ')}\n`);
    if (a[0] === 'status') { const j = J[a[1]]; if (!j) return bad(`Sorry but the jail '${a[1]}' does not exist`, 255); return out(`Status for the jail: ${a[1]}\n|- Filter\n|  |- Currently failed:\t${Math.floor(Math.random() * 3)}\n|  |- Total failed:\t${j.totalFailed}\n|  \`- File list:\t/var/log/auth.log\n\`- Actions\n   |- Currently banned:\t${j.banned.length}\n   |- Total banned:\t${j.totalBanned}\n   \`- Banned IP list:\t${j.banned.join(' ')}\n`); }
    if (a[0] === 'get') { const j = J[a[1]]; if (!j) return bad(`Sorry but the jail '${a[1]}' does not exist`, 255); const v = j.cfg[a[2]] || { maxretry: '3', findtime: '600', bantime: '3600' }[a[2]] || ''; const sec = (s) => { const mm = /^(\d+)([smhdw]?)$/.exec(s); return mm ? String(Number(mm[1]) * ({ s: 1, m: 60, h: 3600, d: 86400, w: 604800 }[mm[2] || 's'])) : s; }; return out((a[2] === 'maxretry' ? v : sec(v)) + '\n'); }
    if (a[0] === 'set') { const j = J[a[1]]; if (!j) return bad(`Sorry but the jail '${a[1]}' does not exist`, 255); if (a[2] === 'banip') { if (!j.banned.includes(a[3])) { j.banned.push(a[3]); j.totalBanned++; } return out(a[3] + '\n'); } if (a[2] === 'unbanip') { j.banned = j.banned.filter((x) => x !== a[3]); return out(a[3] + '\n'); } }
    return bad('ERROR: comando não suportado');
  }

  return { exec };
}

function createMock({ port = 2222, hostKeyFile } = {}) {
  let hostKey;
  if (hostKeyFile && fs.existsSync(hostKeyFile)) hostKey = fs.readFileSync(hostKeyFile, 'utf8');
  else { hostKey = utils.generateKeyPairSync('ed25519').private; if (hostKeyFile) fs.writeFileSync(hostKeyFile, hostKey, { mode: 0o600 }); }
  const st = makeState();
  const sim = main();
  const server = new Server({ hostKeys: [hostKey] }, (client) => {
    const session = { user: '', sessions: 0, sudoOk: false };
    try { client.setNoDelay(true); } catch (e) { /* ignore */ }
    client.on('authentication', (ctx) => {
      const u = st.users.find((x) => x.name === ctx.username && x.uid >= 1000);
      if (!u) return ctx.reject(['password', 'publickey']);
      if (ctx.method === 'password' && ctx.password === st.pwd[u.name]) { session.user = u.name; return ctx.accept(); }
      if (ctx.method === 'publickey') { session.user = u.name; return ctx.accept(); }
      return ctx.reject(['password', 'publickey']);
    });
    client.on('ready', () => {
      client.on('session', (accept, reject) => {
        const max = Number((sshdEffective(st).maxsessions || ['10'])[0]);
        if (session.sessions >= max) return reject();
        session.sessions++;
        const sess = accept();
        sess.on('close', () => { session.sessions--; });
        sess.on('pty', (acc) => acc && acc());
        sess.on('window-change', (acc) => acc && acc());
        sess.on('env', (acc) => acc && acc());
        sess.on('exec', (acc, rej, info) => {
          const stream = acc(); let buf = '';
          stream.on('data', (d) => { buf += d.toString('utf8'); });
          stream.on('end', () => {
            let r; try { r = sim.exec(st, session, info.command, buf); } catch (e) { r = { code: 1, out: '', err: 'mock: ' + e.message + '\n' }; }
            if (r.out) stream.write(r.out); if (r.err) stream.stderr.write(r.err); stream.exit(r.code); stream.end();
          });
        });
        sess.on('shell', (acc) => {
          const stream = acc(); let line = '';
          const prompt = () => stream.write(`\x1b[32m${session.user}@srv-ubuntu\x1b[0m:\x1b[34m~\x1b[0m$ `);
          stream.write('Welcome to Ubuntu 26.04 LTS (simulado)\r\n'); prompt();
          stream.on('data', (d) => {
            for (const ch of d.toString('utf8')) {
              if (ch === '\r' || ch === '\n') {
                stream.write('\r\n'); const cmd = line.trim(); line = '';
                if (cmd === 'exit' || cmd === 'logout') { stream.write('logout\r\n'); stream.exit(0); return stream.end(); }
                if (cmd) { const r = sim.exec(st, session, cmd, ''); const o = (r.out + r.err).replace(/\n/g, '\r\n'); stream.write(o || ''); }
                prompt();
              } else if (ch === '\x7f') { if (line) { line = line.slice(0, -1); stream.write('\b \b'); } }
              else if (ch >= ' ') { line += ch; stream.write(ch); }
            }
          });
        });
      });
    });
    client.on('error', () => {});
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve({ server, state: st, port: server.address().port })));
}

if (require.main === module) {
  const port = Number(process.argv[2] || 2222);
  createMock({ port, hostKeyFile: path.join(__dirname, '..', 'data', 'mock_host_key') }).then((m) => console.log(`Servidor SSH simulado em 127.0.0.1:${m.port}  (usuário: ubuntu / senha: ubuntu123, sudo com a mesma senha)`));
}
module.exports = { createMock };
