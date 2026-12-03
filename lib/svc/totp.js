'use strict';
// 2FA TOTP (Google Authenticator / libpam-google-authenticator): instalação, segredo por usuário e assistente PAM + sshd.
const QR = require('qrcode');
const conf = require('../conf');
const files = require('../files');
const pam = require('./pam');
const sshd = require('./openssh');
const { passwd } = require('./common');
const { err, V } = require('../util');

const PAM = '/etc/pam.d/sshd';
const MODES = {
  'key+pwd+totp': { label: 'Chave pública + senha + código TOTP (curso)', methods: 'publickey,keyboard-interactive', password: true },
  'key+totp': { label: 'Chave pública + código TOTP (sem senha)', methods: 'publickey,keyboard-interactive', password: false },
  'pwd+totp': { label: 'Senha + código TOTP (sem chave)', methods: 'keyboard-interactive', password: true }
};

async function status(c) {
  const conn = c.conn;
  const [pkg, pamText, sshText, ts, host, pw] = await Promise.all([
    conn.run(['dpkg-query', '-W', '-f=${Status} ${Version}', 'libpam-google-authenticator']),
    conn.readFile(PAM), conn.readFile(sshd.SSHD), conn.run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value']),
    conn.run(['hostname']), passwd(conn)
  ]);
  const g = conf.globalMap(sshText || '');
  const first = (k, d) => ((g[k] || [d])[0] || d);
  const ps = pamText === null ? null : pam.state(pamText);
  const users = [];
  for (const u of pw.filter((x) => x.uid >= 1000 && x.uid < 65534)) {
    const s = await conn.sudoRun(['stat', '-c', '%a', `${u.home}/.google_authenticator`]);
    users.push({ name: u.name, totp: s.ok, isMe: u.name === conn.host.username });
  }
  const methods = first('authenticationmethods', '');
  const sshOk = first('kbdinteractiveauthentication', 'yes').toLowerCase() === 'yes' && /keyboard-interactive/.test(methods) && first('usepam', 'yes').toLowerCase() === 'yes';
  return {
    package: { installed: pkg.ok && /installed/.test(pkg.out), version: pkg.ok ? pkg.out.replace(/^.*installed\s*/, '').trim() : '' },
    pam: ps, sshd: { kbd: first('kbdinteractiveauthentication', '(padrão yes)'), usePam: first('usepam', 'yes'), methods, passwordAuth: first('passwordauthentication', 'yes') },
    enabled: !!(ps && ps.totp && sshOk), partial: !!((ps && ps.totp) !== sshOk && ((ps && ps.totp) || sshOk)),
    timeSync: ts.ok ? ts.out.trim() === 'yes' : null, hostname: host.out.trim(), users, modes: Object.fromEntries(Object.entries(MODES).map(([k, v]) => [k, v.label]))
  };
}

async function homeOf(conn, user) {
  if (!V.user.test(user || '')) throw err(400, 'Usuário inválido.');
  const u = (await passwd(conn)).find((x) => x.name === user);
  if (!u) throw err(404, 'Usuário não existe.');
  return u;
}

async function secretInfo(conn, u) {
  const t = await conn.readFile(`${u.home}/.google_authenticator`);
  if (t === null) throw err(404, 'Esse usuário ainda não tem 2FA configurado.');
  const lines = t.split('\n').map((l) => l.trim());
  const secret = lines[0];
  if (!/^[A-Z2-7]{16,64}$/.test(secret)) throw err(422, 'Formato inesperado do ~/.google_authenticator.');
  const scratch = lines.filter((l) => /^\d{8}$/.test(l));
  const host = (await conn.run(['hostname'])).out.trim() || 'servidor';
  const uri = `otpauth://totp/${encodeURIComponent(u.name + '@' + host)}?secret=${secret}&issuer=${encodeURIComponent('Ubuntu Server ' + host)}`;
  return { user: u.name, secret, scratch, uri, qr: await QR.toString(uri, { type: 'svg', margin: 1, width: 230 }) };
}

async function plan(c, enable) {
  const { conn, body: b } = c;
  const mode = MODES[b.mode || 'key+pwd+totp']; if (enable && !mode) throw err(400, 'Modo inválido.');
  const nullok = !!b.nullok;
  const sshOld = (await conn.readFile(sshd.SSHD)) || '', pamOld = (await conn.readFile(PAM)) || '';
  if (!pamOld) throw err(404, '/etc/pam.d/sshd não encontrado no servidor.');
  let sshNew = sshOld, pamNew;
  const warnings = [];
  if (enable) {
    sshNew = conf.setDirective(sshNew, 'KbdInteractiveAuthentication', 'yes');
    sshNew = conf.setDirective(sshNew, 'UsePAM', 'yes');
    sshNew = conf.setDirective(sshNew, 'AuthenticationMethods', mode.methods);
    sshNew = conf.setDirective(sshNew, 'PasswordAuthentication', 'no');
    pamNew = pam.apply(pamOld, { totp: true, nullok, password: mode.password });
    const st = await status(c);
    if (!st.package.installed) warnings.push('O pacote libpam-google-authenticator NÃO está instalado: instale-o antes de habilitar.');
    if (st.timeSync === false) warnings.push('O relógio do servidor não está sincronizado: os códigos TOTP podem ser rejeitados.');
    const me = st.users.find((u) => u.isMe);
    if (!nullok && me && !me.totp) warnings.push(`O usuário de conexão do painel (${conn.host.username}) ainda NÃO tem 2FA: sem "nullok" você ficará sem acesso. Configure o 2FA dele antes.`);
    const miss = st.users.filter((u) => !u.totp).map((u) => u.name);
    if (!nullok && miss.length) warnings.push('Usuários sem 2FA não conseguirão logar: ' + miss.join(', '));
    if (mode.methods.startsWith('publickey')) warnings.push('Este modo exige chave pública em authorized_keys para cada usuário (veja a página Chaves SSH).');
  } else {
    sshNew = conf.setDirective(sshNew, 'AuthenticationMethods', null);
    sshNew = conf.setDirective(sshNew, 'KbdInteractiveAuthentication', 'no');
    sshNew = conf.setDirective(sshNew, 'PasswordAuthentication', 'yes');
    pamNew = pam.apply(pamOld, { totp: false, password: true });
    warnings.push('Ao desabilitar, o login volta a ser por senha (PasswordAuthentication yes).');
  }
  return { sshOld, sshNew, pamOld, pamNew, warnings };
}

async function route(c, sub) {
  const { m, conn, body: b } = c;
  if (m === 'GET' && sub === 'status') return status(c);
  if (m === 'POST' && sub === 'install') {
    const r = await conn.sudoRun(['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', 'install', '-y', 'libpam-google-authenticator'], { timeout: 240000 });
    c.log('totp_install', r.ok ? 'libpam-google-authenticator instalado' : 'falha');
    return { ok: r.ok, output: (r.out + r.err).trim().split('\n').slice(-25).join('\n') };
  }
  if (m === 'POST' && sub === 'setup') {
    const u = await homeOf(conn, b.user);
    const file = `${u.home}/.google_authenticator`;
    const exists = await conn.sudoRun(['stat', '-c', '%a', file]);
    if (exists.ok && !b.force) throw err(409, 'O usuário já tem 2FA. Marque "gerar novo segredo" para substituir (o aplicativo antigo deixará de funcionar).');
    const r = await conn.sudoRun(['runuser', '-u', u.name, '--', 'google-authenticator', '-t', '-d', '-f', '-r', '3', '-R', '30', '-w', '3', '-e', '5', '-q', '-s', file]);
    if (!r.ok) throw err(422, 'google-authenticator falhou (o pacote libpam-google-authenticator está instalado?):\n' + (r.err + r.out).trim());
    c.log('totp_setup', u.name);
    return secretInfo(conn, u);
  }
  if (m === 'POST' && sub === 'show') { const u = await homeOf(conn, b.user); c.log('totp_show', u.name); return secretInfo(conn, u); }
  if (m === 'POST' && sub === 'remove') {
    const u = await homeOf(conn, b.user);
    await conn.sudoMust(['rm', '-f', `${u.home}/.google_authenticator`]);
    c.log('totp_remove', u.name);
    return { ok: true };
  }
  if (m === 'POST' && (sub === 'enable' || sub === 'disable')) {
    const p = await plan(c, sub === 'enable');
    const diffs = { sshd: require('../util').diffText(p.sshOld, p.sshNew), pam: require('../util').diffText(p.pamOld, p.pamNew) };
    if (b.dryRun) {
      const t = p.sshOld !== p.sshNew ? await files.plan(conn, sshd.SSHD, p.sshNew) : null;
      return { diffs, warnings: p.warnings.concat(t ? t.warnings : []), sshdTest: t && t.test };
    }
    if (sub === 'enable' && p.warnings.some((w) => /NÃO está instalado/.test(w))) throw err(422, 'Instale o libpam-google-authenticator antes de habilitar.');
    if (sub === 'enable' && !b.confirmLockout && p.warnings.some((w) => /ficará sem acesso/.test(w))) throw err(409, 'Risco de perder o acesso: configure o 2FA do usuário de conexão (ou use nullok) e confirme.');
    const r1 = await files.commit(conn, sshd.SSHD, p.sshNew, { reload: false });
    const r2 = await files.commit(conn, PAM, p.pamNew, { reload: false });
    const rl = await conn.sudoRun(['systemctl', 'reload', 'ssh']);
    c.log('totp_' + sub, `modo ${b.mode || '-'}${b.nullok ? ' (nullok)' : ''}`, { path: `${sshd.SSHD} + ${PAM}`, backup: [r1.backup, r2.backup].filter(Boolean).join(', ') });
    return { ok: true, reload: { ok: rl.ok, output: (rl.err + rl.out).trim() } };
  }
  throw err(404, 'Rota inexistente');
}

module.exports = { route, status, MODES };
