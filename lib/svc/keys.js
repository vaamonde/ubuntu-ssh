'use strict';
// Chaves SSH: cofre do cliente (gerar/importar/exportar) e authorized_keys no servidor (ssh-copy-id do painel).
const crypto = require('crypto');
const { utils } = require('ssh2');
const store = require('../store');
const { passwd } = require('./common');
const { err, V, isNet } = require('../util');

const PUB_RE = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+\/]+={0,3})(?:\s+([^\n\r]{0,120}))?$/;
const AK_RE = /^(?:(.*?)\s+)?(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+\/]+={0,3})(?:\s+(.*))?$/;
const fingerprint = (b64) => 'SHA256:' + crypto.createHash('sha256').update(Buffer.from(b64, 'base64')).digest('base64').replace(/=+$/, '');
const newId = () => crypto.randomBytes(6).toString('hex');
const pubMeta = (k) => ({ id: k.id, name: k.name, type: k.type, bits: k.bits, comment: k.comment, fingerprint: k.fingerprint, publicKey: k.publicKey, encrypted: k.encrypted, created: k.created });

function fromParsed(p, comment) {
  const blob = p.getPublicSSH().toString('base64');
  return { type: p.type, blob, line: `${p.type} ${blob}${comment ? ' ' + comment : ''}`, fp: fingerprint(blob) };
}

function generate(b) {
  const name = String(b.name || '').trim();
  if (!/^[\w .-]{1,40}$/.test(name)) throw err(400, 'Nome: até 40 caracteres (letras, números, espaço, _ . -).');
  if (store.listKeys().some((k) => k.name === name)) throw err(409, 'Já existe uma chave com esse nome.');
  const type = ['ed25519', 'rsa', 'ecdsa'].includes(b.type) ? b.type : 'ed25519';
  const comment = String(b.comment || '').trim().slice(0, 80);
  if (/[\n\r]/.test(comment)) throw err(400, 'Comentário inválido.');
  const opts = { comment };
  if (type === 'rsa') { opts.bits = [2048, 3072, 4096].includes(Number(b.bits)) ? Number(b.bits) : 3072; }
  if (type === 'ecdsa') { opts.bits = [256, 384, 521].includes(Number(b.bits)) ? Number(b.bits) : 256; }
  if (b.passphrase) { if (String(b.passphrase).length < 5) throw err(400, 'Passphrase com ao menos 5 caracteres.'); opts.passphrase = String(b.passphrase); opts.cipher = 'aes256-ctr'; opts.rounds = 16; }
  const kp = utils.generateKeyPairSync(type, opts);
  const parsed = utils.parseKey(kp.private, opts.passphrase);
  if (parsed instanceof Error) throw err(500, 'Falha ao gerar a chave: ' + parsed.message);
  const f = fromParsed(Array.isArray(parsed) ? parsed[0] : parsed, comment);
  const meta = { id: newId(), name, type: f.type, bits: opts.bits || 256, comment, fingerprint: f.fp, publicKey: f.line, encrypted: !!opts.passphrase, created: Date.now() };
  store.saveKey(meta, kp.private.trim() + '\n');
  return meta;
}

function importKey(b) {
  const name = String(b.name || '').trim();
  if (!/^[\w .-]{1,40}$/.test(name)) throw err(400, 'Nome inválido.');
  if (store.listKeys().some((k) => k.name === name)) throw err(409, 'Já existe uma chave com esse nome.');
  const text = String(b.privateKey || '').trim();
  if (text.length > 20000 || !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) throw err(400, 'Cole uma chave privada em formato OpenSSH ou PEM (-----BEGIN … PRIVATE KEY-----).');
  let parsed = utils.parseKey(text), encrypted = false;
  if (parsed instanceof Error) {
    if (/passphrase/i.test(parsed.message)) {
      encrypted = true;
      if (!b.passphrase) throw err(400, 'A chave está protegida: informe a passphrase.');
      parsed = utils.parseKey(text, String(b.passphrase));
    }
    if (parsed instanceof Error) throw err(400, 'Chave inválida ou passphrase incorreta: ' + parsed.message);
  }
  const p = Array.isArray(parsed) ? parsed[0] : parsed;
  const comment = String(b.comment || p.comment || '').trim().slice(0, 80);
  const f = fromParsed(p, comment);
  const meta = { id: newId(), name, type: f.type, bits: 0, comment, fingerprint: f.fp, publicKey: f.line, encrypted, created: Date.now() };
  store.saveKey(meta, text + '\n');
  return meta;
}

// ---------- authorized_keys no servidor ----------
async function userInfo(conn, user) {
  if (!V.user.test(user || '')) throw err(400, 'Usuário inválido.');
  const u = (await passwd(conn)).find((x) => x.name === user);
  if (!u) throw err(404, 'Usuário não existe no servidor.');
  const g = await conn.run(['id', '-gn', user]);
  return { home: u.home, group: g.out.trim() || user, uid: u.uid };
}
const parseAuthorized = (text) => (text || '').split('\n').map((line, idx) => ({ line, idx })).filter((x) => /^\s*[^#\s]/.test(x.line)).map((x) => {
  const m = AK_RE.exec(x.line.trim());
  return m ? { idx: x.idx, line: x.line, options: m[1] || '', type: m[2], fingerprint: fingerprint(m[3]), comment: m[4] || '', valid: true } : { idx: x.idx, line: x.line, valid: false, options: '', type: '', fingerprint: '', comment: '' };
});

async function perms(conn, info) {
  const st = async (p) => { const r = await conn.sudoRun(['stat', '-c', '%a %U', p]); return r.ok ? { path: p, mode: r.out.trim().split(' ')[0], owner: r.out.trim().split(' ')[1] } : null; };
  const [home, ssh, ak] = await Promise.all([st(info.home), st(info.home + '/.ssh'), st(info.home + '/.ssh/authorized_keys')]);
  return { home, ssh, ak };
}
function permProblems(p, user) {
  const w = [];
  if (p.home && (parseInt(p.home.mode, 8) & 0o022)) w.push(`Home (${p.home.path}) com escrita para grupo/outros (${p.home.mode}): o StrictModes recusa a chave.`);
  if (p.ssh && p.ssh.mode !== '700') w.push(`~/.ssh deveria ser 700 (atual ${p.ssh.mode}).`);
  if (p.ak && p.ak.mode !== '600' && p.ak.mode !== '644') w.push(`authorized_keys deveria ser 600 (atual ${p.ak.mode}).`);
  if (p.ssh && p.ssh.owner !== user) w.push(`~/.ssh pertence a ${p.ssh.owner}, deveria ser ${user}.`);
  if (p.ak && p.ak.owner !== user) w.push(`authorized_keys pertence a ${p.ak.owner}, deveria ser ${user}.`);
  return w;
}

async function writeAuthorized(conn, user, info, lines) {
  await conn.sudoMust(['install', '-d', '-m', '700', '-o', user, '-g', info.group, info.home + '/.ssh']);
  await conn.writeFile(info.home + '/.ssh/authorized_keys', lines.join('\n').replace(/\n*$/, '\n'), { mode: '600', owner: user, group: info.group });
}

function buildOptions(o) {
  const parts = [];
  if (o && o.from) {
    const list = String(o.from).split(/[\s,]+/).filter(Boolean);
    for (const f of list) if (!isNet(f) || f === 'any') throw err(400, 'Origem (from) inválida: ' + f);
    if (list.length) parts.push(`from="${list.join(',')}"`);
  }
  for (const f of ['no-port-forwarding', 'no-agent-forwarding', 'no-X11-forwarding', 'no-pty']) if (o && o[f]) parts.push(f);
  return parts.join(',');
}

async function authorized(c) {
  const { conn, sp } = c;
  const user = sp.get('user'), info = await userInfo(conn, user);
  const text = await conn.readFile(info.home + '/.ssh/authorized_keys');
  const p = await perms(conn, info);
  return { user, home: info.home, exists: text !== null, keys: parseAuthorized(text), perms: p, problems: permProblems(p, user) };
}

async function authorizedChange(c) {
  const { conn, body: b } = c;
  const info = await userInfo(conn, b.user);
  const text = (await conn.readFile(info.home + '/.ssh/authorized_keys')) || '';
  let lines = text.split('\n');
  if (b.action === 'add') {
    let pub = String(b.publicKey || '').trim();
    if (b.keyId) { const k = store.getKey(b.keyId); if (!k) throw err(404, 'Chave do cofre não encontrada.'); pub = k.publicKey; }
    const m = PUB_RE.exec(pub);
    if (!m) throw err(400, 'Chave pública inválida (esperado: ssh-ed25519 AAAA… comentário).');
    try { if (Buffer.from(m[2], 'base64').length < 20) throw new Error(); } catch (e) { throw err(400, 'Chave pública corrompida.'); }
    const fp = fingerprint(m[2]);
    if (parseAuthorized(text).some((k) => k.fingerprint === fp)) throw err(409, 'Essa chave já está no authorized_keys do usuário.');
    const opt = buildOptions(b.options);
    let end = lines.length; while (end > 0 && lines[end - 1].trim() === '') end--;
    lines.splice(end, 0, (opt ? opt + ' ' : '') + pub);
    await writeAuthorized(conn, b.user, info, lines);
    c.log('authorized_key_add', `${b.user}: ${fp}`);
    return { ok: true, fingerprint: fp };
  }
  if (b.action === 'remove') {
    const k = parseAuthorized(text).find((x) => x.idx === b.idx);
    if (!k || k.line !== b.line) throw err(409, 'O arquivo mudou; recarregue a lista.');
    lines.splice(k.idx, 1);
    await writeAuthorized(conn, b.user, info, lines);
    c.log('authorized_key_remove', `${b.user}: ${k.fingerprint}`);
    return { ok: true };
  }
  if (b.action === 'fixperms') {
    await conn.sudoMust(['chmod', 'go-w', info.home]);
    await conn.sudoMust(['install', '-d', '-m', '700', '-o', b.user, '-g', info.group, info.home + '/.ssh']);
    await conn.sudoRun(['chown', `${b.user}:${info.group}`, info.home + '/.ssh/authorized_keys']);
    await conn.sudoRun(['chmod', '600', info.home + '/.ssh/authorized_keys']);
    c.log('authorized_keys_perms', b.user);
    return { ok: true };
  }
  throw err(400, 'Ação inválida.');
}

async function route(c, sub) {
  const { m, body, me } = c;
  if (m === 'GET' && sub === 'vault') return store.listKeys().map(pubMeta);
  if (m === 'POST' && sub === 'generate') { const k = generate(body); c.log('key_generate', `${k.name} (${k.type})`); return pubMeta(k); }
  if (m === 'POST' && sub === 'import') { const k = importKey(body); c.log('key_import', `${k.name} (${k.type})`); return pubMeta(k); }
  if (m === 'POST' && sub === 'delete') {
    const k = store.getKey(body.id); if (!k) throw err(404, 'Chave não encontrada.');
    if (store.hosts().hosts.some((h) => h.keyId === k.id)) throw err(409, 'Chave em uso por um servidor cadastrado.');
    store.deleteKey(k.id); c.log('key_delete', k.name); return { ok: true };
  }
  if (m === 'POST' && sub === 'private') {
    if (me.role !== 'admin') throw err(403, 'Somente administradores podem exportar chaves privadas.');
    const k = store.getKey(body.id); if (!k) throw err(404, 'Chave não encontrada.');
    c.log('key_export_private', k.name);
    return { name: k.name, privateKey: store.readPrivate(k.id) };
  }
  if (m === 'GET' && sub === 'authorized') return authorized(c);
  if (m === 'POST' && sub === 'authorized') return authorizedChange(c);
  throw err(404, 'Rota inexistente');
}

module.exports = { route, parseAuthorized, fingerprint };
