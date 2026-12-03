'use strict';
// Teste ponta a ponta: sobe o servidor SSH simulado + o painel e exercita a API e o terminal web.  npm test
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const WebSocket = require('ws');
const { createMock } = require('./mock-server');

let pass = 0, failed = 0;
const ok = (c, msg) => { if (c) { pass++; console.log('  ✔', msg); } else { failed++; console.log('  ✘', msg); } };
const section = (t) => console.log('\n' + t);

(async () => {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'ussh-'));
  const mock = await createMock({ port: 0 });
  const PORT = 18000 + Math.floor(Math.random() * 1000);
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: Object.assign({}, process.env, { PORT: String(PORT), DATA_DIR: data }), stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => srv.stdout.on('data', (d) => { if (/Ubuntu SSH Manager/.test(d)) r(); }));
  const base = `http://127.0.0.1:${PORT}`;
  let cookie = '', host = '';
  const call = async (method, p, body, opt = {}) => {
    const h = { 'Content-Type': 'application/json', 'X-Requested-With': 'ussh' };
    if (cookie) h.Cookie = cookie; if (host && !opt.noHost) h['X-Host'] = host;
    const r = await fetch(base + p, { method, headers: h, body: method === 'GET' ? undefined : JSON.stringify(body || {}) });
    const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
    let j = null; try { j = await r.json(); } catch (e) { /* ignore */ }
    return { s: r.status, j };
  };
  const X = (m, mod, sub, body, q = '') => call(m, `/api/x/${mod}/${sub}${q}`, body);

  try {
    section('Login e perfis');
    let r = await call('POST', '/api/login', { username: 'admin', password: 'errada' }); ok(r.s === 401, 'senha errada é recusada');
    r = await call('POST', '/api/login', { username: 'admin', password: 'admin' }); ok(r.s === 200 && r.j.mustChange, 'login admin/admin exige troca de senha');
    r = await call('POST', '/api/password', { current: 'admin', next: 'admin' }); ok(r.s === 400, 'não aceita a senha padrão');
    r = await call('POST', '/api/password', { current: 'admin', next: 'Senha@12345' }); ok(r.s === 200, 'troca de senha');
    r = await fetch(base + '/api/hosts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }); ok(r.status === 403, 'POST sem X-Requested-With é bloqueado (CSRF)');
    r = await call('POST', '/api/panel/users', { username: 'leitor', password: 'leitor1234', role: 'viewer' }); ok(r.s === 200, 'cria usuário leitor');
    r = await call('POST', '/api/panel/users', { username: 'oper', password: 'oper12345', role: 'operator' }); ok(r.s === 200, 'cria usuário operador');

    section('Servidores e conexão SSH');
    r = await call('POST', '/api/hosts', { name: 'srv-teste', host: '127.0.0.1', port: mock.port, username: 'ubuntu', auth: 'password', sudo: 'password' }, { noHost: true }); ok(r.s === 200, 'cadastra servidor'); host = r.j.id;
    r = await call('POST', '/api/hosts/connect', { id: host, password: 'errada' }); ok(r.s >= 400, 'senha SSH errada falha: ' + (r.j && r.j.error));
    r = await call('POST', '/api/hosts/connect', { id: host, password: 'ubuntu123' }); ok(r.s === 200 && r.j.connected && r.j.firstUse, 'conecta e registra a chave do host (TOFU)');
    r = await call('GET', '/api/hosts'); ok(r.j[0].connected && r.j[0].fingerprint.startsWith('SHA256:'), 'host aparece conectado com fingerprint');

    section('OpenSSH');
    r = await X('GET', 'openssh', 'status'); ok(r.j.service.active === 'active' && r.j.libwrap === true && r.j.configTest.ok, 'status do serviço, libwrap e sshd -t');
    r = await X('GET', 'openssh', 'params'); const pa = r.j.items.find((i) => i.key === 'PasswordAuthentication'); ok(r.j.items.length > 30 && pa && pa.dropin === '50-cloud-init.conf', 'parâmetros + alerta de drop-in sobrescrevendo');
    r = await X('POST', 'openssh', 'params', { changes: { MaxAuthTries: 'abc' } }); ok(r.s === 400, 'valida inteiro');
    r = await X('POST', 'openssh', 'params', { changes: { AllowUsers: 'alice' }, dryRun: true }); ok(r.s === 200 && r.j.warnings.some((w) => /NÃO conseguirá/.test(w)), 'avisa quando o usuário do painel perde acesso');
    r = await X('POST', 'openssh', 'params', { changes: { MaxAuthTries: '3', LogLevel: 'DEBUG' }, dryRun: true }); ok(r.j.diff.changed && r.j.diff.added >= 1 && r.j.test.ok, 'dry-run mostra diff e valida com sshd -t');
    r = await X('POST', 'openssh', 'params', { changes: { MaxAuthTries: '3' } }); ok(r.s === 200 && r.j.backup.includes('.bkp-'), 'aplica e cria backup .bkp');
    r = await X('GET', 'openssh', 'params'); ok(r.j.items.find((i) => i.key === 'MaxAuthTries').effective === '3', 'valor efetivo (sshd -T) atualizado');
    r = await X('POST', 'files', 'save', { path: '/etc/ssh/sshd_config', content: 'Foo bar\n' }); ok(r.s === 422 && /Bad configuration option/.test(r.j.error), 'arquivo inválido é recusado pelo sshd -t (nada alterado)');
    r = await X('GET', 'files', 'backups', null, '?path=/etc/ssh/sshd_config'); ok(r.j.length >= 1, 'lista backups');
    r = await X('POST', 'files', 'restore', { path: '/etc/ssh/sshd_config', backup: r.j[0] }); ok(r.s === 200, 'restaura backup');
    r = await X('GET', 'files', 'read', null, '?path=/etc/passwd'); ok(r.s === 403, 'arquivo fora da lista é negado');
    r = await X('GET', 'files', 'read', null, '?path=/etc/ssh/../shadow'); ok(r.s === 403, 'path traversal negado');

    section('TCP Wrappers');
    r = await X('GET', 'tcpw', 'overview'); ok(r.j.allow.rules.length >= 1 && r.j.deny.rules.some((x) => x.daemon === 'ALL'), 'lê hosts.allow/deny');
    r = await X('POST', 'tcpw', 'rule', { file: 'allow', action: 'add', daemon: 'sshd', client: '10.9.8.0/24', log: '/var/log/allow-ssh.log', position: 'start', dryRun: true }); ok(r.j.diff.added === 1, 'dry-run de nova regra');
    r = await X('POST', 'tcpw', 'rule', { file: 'allow', action: 'add', daemon: 'sshd', client: '10.9.8.0/24', log: '/var/log/allow-ssh.log', position: 'start' }); ok(r.s === 200, 'adiciona regra');
    r = await X('POST', 'tcpw', 'rule', { file: 'allow', action: 'add', daemon: 'sshd; rm', client: '1.1.1.1' }); ok(r.s === 400, 'valida daemon');
    r = await X('GET', 'tcpw', 'test', null, '?daemon=sshd&ip=10.9.8.5'); ok(/granted/.test(r.j.output), 'tcpdmatch: acesso liberado');
    r = await X('GET', 'tcpw', 'test', null, '?daemon=sshd&ip=8.8.8.8'); ok(/denied/.test(r.j.output), 'tcpdmatch: acesso negado');

    section('UFW');
    r = await X('GET', 'ufw', 'status'); ok(r.j.active && r.j.rules.length === 3 && r.j.defaults.incoming === 'deny' && r.j.rules[1].action === 'LIMIT', 'status + regras numeradas');
    r = await X('POST', 'ufw', 'rule', { action: 'limit', dir: 'in', from: '172.16.2.0/24', toPort: '22', proto: 'tcp', log: 'log-all', comment: 'Rede de teste', dryRun: true }); ok(/ufw limit in log-all from 172.16.2.0\/24 to any port 22 proto tcp comment/.test(r.j.command), 'monta o comando ufw');
    r = await X('POST', 'ufw', 'rule', { action: 'limit', dir: 'in', from: '172.16.2.0/24', toPort: '22', proto: 'tcp', comment: 'Rede de teste' }); ok(r.s === 200, 'adiciona regra');
    r = await X('POST', 'ufw', 'rule', { action: 'allow', from: '1.1.1.1; ls', toPort: '22' }); ok(r.s === 400, 'valida origem');
    r = await X('GET', 'ufw', 'status'); const last = r.j.rules[r.j.rules.length - 1]; ok(r.j.rules.length === 4 && last.comment === 'Rede de teste', 'regra aparece na lista');
    r = await X('POST', 'ufw', 'delete', { n: 4, text: 'x' }); ok(r.s === 409, 'não remove se a lista mudou');
    r = await X('POST', 'ufw', 'delete', { n: 4, text: last.text }); ok(r.s === 200, 'remove regra');
    r = await X('POST', 'ufw', 'logging', { level: 'high' }); ok(r.s === 200, 'altera log level');
    r = await X('POST', 'ufw', 'rollback', { action: 'start', minutes: 5 }); ok(r.s === 200, 'agenda rollback de segurança');
    r = await X('GET', 'ufw', 'status'); ok(r.j.rollbackActive && r.j.logging.includes('high') && r.j.client.ip === '172.16.1.50', 'rollback ativo, log high, IP do painel detectado');

    section('Fail2Ban');
    r = await X('GET', 'fail2ban', 'status'); ok(r.j.jails.length === 2 && r.j.jails.find((j) => j.name === 'sshd').banned.length === 2, 'jails e IPs banidos');
    r = await X('GET', 'fail2ban', 'params', null, '?scope=default'); ok(r.j.items.find((i) => i.key === 'bantime'), 'parâmetros [DEFAULT]');
    r = await X('POST', 'fail2ban', 'params', { scope: 'default', changes: { bantime: '2h', maxretry: '4' } }); ok(r.s === 200, 'altera bantime/maxretry');
    r = await X('POST', 'fail2ban', 'params', { scope: 'default', changes: { bantime: 'xx' } }); ok(r.s === 400, 'valida tempo');
    r = await X('GET', 'fail2ban', 'params', null, '?scope=jail&jail=sshd'); ok(r.j.file === '/etc/fail2ban/jail.d/sshd.conf' && r.j.items.find((i) => i.key === 'maxretry').value === '3', 'parâmetros da jail sshd (arquivo correto)');
    r = await X('POST', 'fail2ban', 'params', { scope: 'jail', jail: 'sshd', changes: { maxretry: '5' } }); ok(r.s === 200, 'altera maxretry da jail');
    r = await X('POST', 'fail2ban', 'action', { action: 'ban', jail: 'sshd', ip: '192.0.2.200' }); ok(r.j.ok, 'bane IP');
    r = await X('POST', 'fail2ban', 'action', { action: 'unban', jail: 'sshd', ip: '203.0.113.5' }); ok(r.j.ok, 'desbane IP');
    r = await X('POST', 'fail2ban', 'action', { action: 'ban', jail: 'sshd', ip: 'x;y' }); ok(r.s === 400, 'valida IP');
    r = await X('GET', 'fail2ban', 'status'); ok(r.j.jails.find((j) => j.name === 'sshd').banned.includes('192.0.2.200') && !r.j.jails.find((j) => j.name === 'sshd').banned.includes('203.0.113.5'), 'estado de bans atualizado');
    r = await X('POST', 'files', 'save', { path: '/etc/fail2ban/jail.local', content: 'isto nao e ini valido\n' }); ok(r.s === 422 && /Rollback/.test(r.j.error), 'jail.local inválido sofre rollback automático');

    section('Auditd');
    r = await X('GET', 'auditd', 'status'); ok(r.j.service.active === 'active' && r.j.loaded.length > 5, 'status e regras carregadas');
    r = await X('GET', 'auditd', 'params'); ok(r.j.items.find((i) => i.key === 'log_format'), 'parâmetros do auditd.conf');
    r = await X('POST', 'auditd', 'params', { changes: { num_logs: '7' } }); ok(r.s === 200, 'altera num_logs');
    r = await X('GET', 'auditd', 'rules'); ok(r.j.files.some((f) => f.rules.some((x) => x.kind === 'watch')), 'lista regras de rules.d');
    r = await X('POST', 'auditd', 'rule', { file: '/etc/audit/rules.d/srvvaamonde.rules', action: 'add', path: '/etc/pam.d/sshd', perms: 'wa', key: 'pam_sshd_changes' }); ok(r.s === 200, 'adiciona watch e carrega (augenrules --load)');
    r = await X('POST', 'auditd', 'rule', { file: '/etc/audit/rules.d/srvvaamonde.rules', action: 'add', path: 'relativo', perms: 'wa', key: 'k' }); ok(r.s === 400, 'valida caminho');
    r = await X('GET', 'auditd', 'status'); ok(r.j.loaded.some((l) => l.includes('pam_sshd_changes')), 'regra nova carregada no kernel');
    r = await X('GET', 'auditd', 'search', null, '?key=pam_sshd_changes'); ok(/audit\(/.test(r.j.text), 'ausearch por chave');

    section('Usuários do sistema');
    r = await X('GET', 'users', 'list'); ok(r.j.users.length >= 3 && r.j.users.find((u) => u.name === 'ubuntu').ssh.allowed && !r.j.users.find((u) => u.name === 'alice').ssh.allowed, 'lista com status de acesso SSH (AllowUsers)');
    r = await X('POST', 'users', 'create', { username: 'carol', gecos: 'Carol Dias', password: 'Carol@1234', groups: ['adm'], sshAllow: true }); ok(r.s === 200 && r.j.sshdChanged, 'cria usuário e libera no AllowUsers');
    r = await X('GET', 'users', 'list'); const carol = r.j.users.find((u) => u.name === 'carol'); ok(carol && carol.ssh.allowed && carol.groups.includes('adm') && carol.passwordSet, 'usuário criado, no grupo e com senha');
    r = await X('POST', 'users', 'create', { username: 'Carol!' }); ok(r.s === 400, 'valida nome de usuário');
    r = await X('POST', 'users', 'update', { username: 'carol', locked: true }); ok(r.s === 200, 'bloqueia usuário');
    r = await X('POST', 'users', 'update', { username: 'ubuntu', locked: true }); ok(r.s === 400, 'não bloqueia o usuário da conexão');
    r = await X('POST', 'users', 'update', { username: 'carol', sshAllow: false }); ok(r.s === 200, 'remove do AllowUsers');
    r = await X('POST', 'users', 'delete', { username: 'ubuntu' }); ok(r.s === 400, 'não exclui o usuário da conexão');
    r = await X('POST', 'users', 'delete', { username: 'carol', removeHome: true }); ok(r.s === 200, 'exclui usuário');

    section('Chaves SSH');
    r = await X('POST', 'keys', 'generate', { name: 'chave-teste', type: 'ed25519', comment: 'teste@painel' }); ok(r.s === 200 && r.j.fingerprint.startsWith('SHA256:') && r.j.publicKey.startsWith('ssh-ed25519'), 'gera ed25519'); const kid = r.j.id;
    r = await X('POST', 'keys', 'generate', { name: 'chave-rsa', type: 'rsa', bits: 2048, passphrase: 'segredo123' }); ok(r.s === 200 && r.j.encrypted && r.j.type === 'ssh-rsa', 'gera RSA com passphrase');
    r = await X('POST', 'keys', 'generate', { name: 'chave-teste' }); ok(r.s === 409, 'nome duplicado');
    r = await X('POST', 'keys', 'private', { id: kid }); const priv = r.j.privateKey; ok(r.s === 200 && /BEGIN OPENSSH PRIVATE KEY/.test(priv), 'admin exporta chave privada');
    r = await X('POST', 'keys', 'import', { name: 'importada', privateKey: priv }); ok(r.s === 200 && r.j.fingerprint, 'importa chave privada'); const kid2 = r.j.id;
    r = await X('POST', 'keys', 'import', { name: 'lixo', privateKey: 'nao e chave' }); ok(r.s === 400, 'recusa chave inválida');
    r = await X('POST', 'keys', 'authorized', { user: 'alice', action: 'add', keyId: kid, options: { from: '172.16.1.0/24', 'no-port-forwarding': true } }); ok(r.s === 200, 'instala a chave no authorized_keys de alice (ssh-copy-id)');
    r = await X('POST', 'keys', 'authorized', { user: 'alice', action: 'add', keyId: kid }); ok(r.s === 409, 'não duplica a chave');
    r = await X('GET', 'keys', 'authorized', null, '?user=alice'); ok(r.j.keys.length === 1 && /^from="172.16.1.0\/24",no-port-forwarding/.test(r.j.keys[0].options + '') || r.j.keys[0].options.includes('from='), 'lista a chave com opções'); const ak = r.j.keys[0];
    ok(r.j.perms.ssh && r.j.perms.ssh.mode === '700' && r.j.perms.ak.mode === '600', 'permissões 700/600 corretas');
    r = await X('POST', 'keys', 'authorized', { user: 'alice', action: 'remove', idx: ak.idx, line: ak.line }); ok(r.s === 200, 'remove a chave');
    r = await X('POST', 'hosts', 'x', {}); ok(r.s === 404, 'rota inexistente = 404');

    section('2FA TOTP (Google Authenticator)');
    r = await X('GET', 'totp', 'status'); ok(!r.j.package.installed && !r.j.enabled && r.j.pam && !r.j.pam.totp, 'status inicial: não instalado / desabilitado');
    r = await X('POST', 'totp', 'setup', { user: 'ubuntu' }); ok(r.s === 422, 'setup falha sem o pacote instalado');
    r = await X('POST', 'totp', 'install', {}); ok(r.j.ok, 'instala libpam-google-authenticator');
    r = await X('POST', 'totp', 'setup', { user: 'ubuntu' }); ok(r.s === 200 && /^[A-Z2-7]{16,}$/.test(r.j.secret) && r.j.scratch.length === 5 && r.j.qr.includes('<svg') && r.j.uri.startsWith('otpauth://totp/'), 'gera segredo, QR Code e códigos de emergência');
    r = await X('POST', 'totp', 'setup', { user: 'ubuntu' }); ok(r.s === 409, 'não sobrescreve sem confirmação');
    r = await X('POST', 'totp', 'enable', { mode: 'key+pwd+totp', nullok: false, dryRun: true }); ok(r.s === 200 && r.j.diffs.pam.changed && r.j.diffs.sshd.changed, 'wizard (dry-run): diff do PAM e do sshd_config');
    r = await X('POST', 'totp', 'enable', { mode: 'key+pwd+totp', nullok: false }); ok(r.s === 200 && r.j.ok, 'habilita 2FA (modo do curso)');
    r = await X('GET', 'totp', 'status'); ok(r.j.enabled && r.j.pam.totp && r.j.sshd.methods === 'publickey,keyboard-interactive' && r.j.sshd.kbd === 'yes', 'status: 2FA habilitado');
    r = await X('GET', 'openssh', 'params'); ok(r.j.items.find((i) => i.key === 'AuthenticationMethods').value === 'publickey,keyboard-interactive', 'AuthenticationMethods gravado no sshd_config');
    r = await X('POST', 'totp', 'disable', {}); ok(r.s === 200, 'desabilita 2FA');
    r = await X('GET', 'totp', 'status'); ok(!r.j.enabled && !r.j.pam.totp, 'status: desabilitado');

    section('Logs e Dashboard');
    r = await X('GET', 'logs', 'read', null, '?src=ssh-journal&n=100&q=accepted'); ok(r.j.lines.length > 0 && r.j.lines.every((l) => /accepted/i.test(l.text)), 'journal do ssh com filtro');
    r = await X('GET', 'logs', 'read', null, '?src=ufw&n=50'); ok(r.j.lines.length === 50 && r.j.lines[0].sev === 'high', 'log do UFW (UFW BLOCK = alta)');
    r = await X('GET', 'logs', 'read', null, '?src=audit&n=50'); ok(r.j.lines.length > 0, 'log do auditd');
    r = await X('GET', 'logs', 'read', null, '?src=fail2ban&n=50'); ok(r.j.lines.length > 0, 'log do fail2ban');
    const t0 = Date.now(); r = await X('GET', 'dashboard', 'data'); const d = r.j;
    ok(r.s === 200 && d.score >= 0 && d.checks.length > 20, `dashboard: score ${d.score}% com ${d.checks.length} verificações (${Date.now() - t0} ms)`);
    ok(d.auth.buckets.length === 24 && d.auth.failed > 50 && d.auth.topIps.length > 0, 'dashboard: eventos de autenticação 24h e top IPs');
    ok(d.ufwBlocks.blocks > 50 && d.ufwBlocks.topPorts.length > 0, 'dashboard: bloqueios do UFW por porta');
    ok(Array.isArray(d.fail2ban) && d.fail2ban.length === 2 && d.auditd.keys.length > 0 && d.ports.length >= 3, 'dashboard: fail2ban, auditd e portas');
    ok(d.users && d.users.total >= 3 && d.info.hostname === 'srv-ubuntu', 'dashboard: usuários e informações do host');

    section('Terminal web (WebSocket) com MaxSessions 2');
    const out = await new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws/terminal?host=${host}`, { headers: { Cookie: cookie, Origin: `http://127.0.0.1:${PORT}` } });
      let buf = '', fired = false; const t = setTimeout(() => { ws.close(); resolve(buf); }, 30000);
      ws.on('open', () => { ws.send(JSON.stringify({ t: 'resize', cols: 100, rows: 30 })); setTimeout(() => ws.send(JSON.stringify({ t: 'in', d: 'hostname\r' })), 500); });
      ws.on('message', async (d) => {
        buf += d.toString();
        if (!fired && /srv-ubuntu\r\n/.test(buf.replace(/\x1b\[[0-9;]*m/g, '').split('hostname')[1] || '')) {
          fired = true;
          const rr = await X('GET', 'dashboard', 'data'); // com o terminal aberto, os comandos continuam funcionando (fila)
          buf += '\n[DASH:' + rr.s + ']'; clearTimeout(t); ws.close(); resolve(buf);
        }
      });
      ws.on('error', () => { clearTimeout(t); resolve(buf); });
    });
    ok(/hostname/.test(out) && /srv-ubuntu/.test(out), 'terminal interativo executa comandos');
    ok(/\[DASH:200\]/.test(out), 'API continua funcionando com o terminal aberto (fila de exec)');
    const bad = await new Promise((resolve) => { const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws/terminal?host=${host}`, { headers: { Origin: 'http://evil.example' } }); ws.on('error', () => resolve(true)); ws.on('open', () => resolve(false)); ws.on('unexpected-response', () => resolve(true)); });
    ok(bad, 'WebSocket sem sessão/origem inválida é recusado');

    section('Perfil Leitor / Operador');
    const adminCookie = cookie;
    cookie = ''; r = await call('POST', '/api/login', { username: 'leitor', password: 'leitor1234' }); ok(r.s === 200, 'login do leitor');
    r = await call('POST', '/api/hosts/connect', { id: host, password: 'ubuntu123' }); ok(r.s === 403, 'leitor não conecta/altera (somente consulta)');
    r = await call('GET', '/api/panel/users'); ok(r.s === 403, 'leitor não acessa usuários do painel');
    cookie = ''; r = await call('POST', '/api/login', { username: 'oper', password: 'oper12345' });
    r = await call('POST', '/api/panel/users', { username: 'x', password: 'xxxxxxxx', role: 'viewer' }); ok(r.s === 403, 'operador não administra usuários do painel');
    r = await call('POST', '/api/hosts', { name: 'a', host: 'b' }, { noHost: true }); ok(r.s === 403, 'operador não cadastra servidores');
    cookie = adminCookie;

    section('Histórico');
    r = await call('GET', '/api/history?limit=500'); const acts = new Set(r.j.map((x) => x.action));
    ok(['login', 'ssh_connect', 'sshd_config', 'ufw_rule', 'user_create', 'totp_enable', 'key_generate', 'terminal_open'].every((a) => acts.has(a)), `histórico registra as alterações (${r.j.length} eventos)`);
    ok(!JSON.stringify(r.j).includes('ubuntu123') && !JSON.stringify(r.j).includes('Senha@12345'), 'senhas não aparecem no histórico');
    ok(!fs.readFileSync(path.join(data, 'hosts.json'), 'utf8').includes('ubuntu123'), 'senha SSH não é gravada em disco');
  } catch (e) { failed++; console.log('  ✘ exceção no teste:', e.stack); }
  console.log(`\n${pass} ok, ${failed} falhas`);
  srv.kill(); mock.server.close(); fs.rmSync(data, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
})();
