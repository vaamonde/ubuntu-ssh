'use strict';
// Conexão SSH (ssh2) com o servidor Ubuntu: exec, sudo, envio de arquivos temporários e terminal.
const crypto = require('crypto');
const { Client } = require('ssh2');
const store = require('./store');
const { q, err } = require('./util');

const fp = (hex) => 'SHA256:' + Buffer.from(hex, 'hex').toString('base64').replace(/=+$/, '');
const IDLE_MS = 30 * 60 * 1000;

class Conn {
  /** secrets (somente memória): { password, passphrase, sudoPassword, totp } */
  constructor(host, secrets) {
    this.host = host; this.secrets = secrets || {}; this.client = null; this.last = Date.now(); this.fingerprint = ''; this.ready = false;
    // O curso usa MaxSessions 2: executa 1 comando por vez e deixa 1 canal livre para o terminal web.
    this.limit = 1; this.running = 0; this.queue = [];
  }

  connect() {
    const h = this.host, s = this.secrets;
    return new Promise((resolve, reject) => {
      let key = null;
      if (h.auth === 'key') {
        try { key = store.readPrivate(h.keyId); } catch (e) { return reject(err(400, 'Chave privada do cofre não encontrada.')); }
      } else if (!s.password) return reject(err(400, 'Informe a senha do usuário SSH.'));
      const c = new Client(); this.client = c;
      const tried = new Set();
      const done = (e, v) => { if (e) { try { c.end(); } catch (x) { /* ignore */ } this.client = null; reject(e); } else resolve(v); };
      c.on('ready', () => { this.ready = true; try { c.setNoDelay(true); } catch (e) { /* ignore */ } resolve({ fingerprint: this.fingerprint }); });
      c.on('error', (e) => {
        let m = e.message || String(e);
        if (/All configured authentication methods failed|Authentication failed/i.test(m)) m = 'Autenticação SSH recusada (usuário, senha, chave ou código 2FA incorretos).';
        else if (/Timed out while waiting for handshake|ETIMEDOUT/i.test(m)) m = 'Tempo esgotado ao conectar (verifique IP, porta e firewall).';
        else if (/ECONNREFUSED/.test(m)) m = 'Conexão recusada (o sshd está ativo nessa porta? UFW/TCP Wrappers liberam o seu IP?).';
        else if (/ENOTFOUND|EAI_AGAIN/.test(m)) m = 'Host não encontrado (DNS).';
        else if (/Host denied|host key/i.test(m)) m = 'Chave do servidor diferente da registrada (possível ataque man-in-the-middle ou servidor reinstalado).';
        done(Object.assign(new Error(m), { status: 502 }));
      });
      c.on('close', () => { this.ready = false; });
      c.connect({
        host: h.host, port: h.port, username: h.username, readyTimeout: 15000, keepaliveInterval: 20000,
        hostHash: 'sha256',
        hostVerifier: (hex) => {
          this.fingerprint = fp(hex);
          return !h.fingerprint || h.fingerprint === this.fingerprint;
        },
        authHandler: (left, partial, next) => {
          if (left === null) return next('none');
          const L = left || [];
          if (key && L.includes('publickey') && !tried.has('pk')) { tried.add('pk'); return next({ type: 'publickey', username: h.username, key, passphrase: s.passphrase || undefined }); }
          if (L.includes('keyboard-interactive') && !tried.has('ki')) {
            tried.add('ki');
            return next({
              type: 'keyboard-interactive', username: h.username,
              prompt: (name, instr, lang, prompts, finish) => {
                finish(prompts.map((p) => {
                  if (/verification|code|otp|token|2fa|authenticator/i.test(p.prompt)) return String(s.totp || '');
                  return String(s.password || '');
                }));
              }
            });
          }
          if (s.password && L.includes('password') && !tried.has('pw')) { tried.add('pw'); return next({ type: 'password', username: h.username, password: s.password }); }
          return next(false);
        }
      });
    });
  }

  touch() { this.last = Date.now(); }
  close() { try { if (this.client) this.client.end(); } catch (e) { /* ignore */ } this.ready = false; }

  /** Executa um comando bruto (string) e coleta saída (fila: respeita MaxSessions do sshd). */
  exec(cmd, opts = {}) {
    return new Promise((resolve, reject) => {
      this.queue.push({ cmd, opts, resolve, reject });
      this.pump();
    });
  }
  pump() {
    while (this.running < this.limit && this.queue.length) {
      const j = this.queue.shift(); this.running++;
      this.execNow(j.cmd, j.opts).then(j.resolve, j.reject).finally(() => { this.running--; this.pump(); });
    }
  }
  execNow(cmd, { stdin, timeout = 30000, maxBytes = 8 << 20 } = {}) {
    return new Promise((resolve, reject) => {
      if (!this.client || !this.ready) return reject(err(409, 'Conexão SSH encerrada. Reconecte ao servidor.'));
      this.touch();
      this.client.exec(cmd, (e, stream) => {
        if (e) return reject(err(502, e.message));
        let out = '', er = '', size = 0, finished = false;
        const t = setTimeout(() => { if (!finished) { finished = true; try { stream.close(); } catch (x) { /* ignore */ } reject(err(504, 'Tempo esgotado executando o comando no servidor.')); } }, timeout);
        stream.on('data', (d) => { size += d.length; if (size <= maxBytes) out += d.toString('utf8'); });
        stream.stderr.on('data', (d) => { if (er.length < 65536) er += d.toString('utf8'); });
        stream.on('close', (code) => { if (finished) return; finished = true; clearTimeout(t); resolve({ code: code == null ? 255 : code, out, err: er }); });
        if (stdin !== undefined) stream.end(stdin); else stream.end();
      });
    });
  }

  /** Monta o argv com env LC_ALL=C e, se pedido, sudo. */
  cmdline(argv, sudo) {
    const base = 'env LC_ALL=C ' + argv.map(q).join(' ');
    if (!sudo || this.host.sudo === 'root') return { cmd: base, stdin: undefined };
    if (this.host.sudo === 'nopasswd') return { cmd: `sudo -n -- ${base}`, stdin: undefined };
    return { cmd: `sudo -S -k -p '' -- ${base}`, stdin: (this.secrets.sudoPassword || this.secrets.password || '') + '\n' };
  }

  /** Executa argv (sem shell lógico). Retorna {code,out,err,ok}. */
  async run(argv, { sudo = false, timeout, maxBytes } = {}) {
    const { cmd, stdin } = this.cmdline(argv, sudo);
    const r = await this.exec(cmd, { stdin, timeout, maxBytes });
    if (sudo && r.code !== 0 && /incorrect password|a password is required|no tty present|try again|is not in the sudoers/i.test(r.err)) {
      throw err(403, /not in the sudoers/i.test(r.err) ? `O usuário ${this.host.username} não está no sudoers do servidor.` : 'Senha do sudo incorreta (ou o sudo exige senha neste perfil).');
    }
    r.ok = r.code === 0;
    return r;
  }
  /** Igual a run, mas lança erro se o código de saída != 0. */
  async must(argv, opts) {
    const r = await this.run(argv, opts);
    if (!r.ok) throw err(422, (r.err || r.out || `${argv[0]} falhou (código ${r.code})`).trim().slice(0, 1500));
    return r;
  }
  sudoRun(argv, o) { return this.run(argv, Object.assign({}, o, { sudo: true })); }
  sudoMust(argv, o) { return this.must(argv, Object.assign({}, o, { sudo: true })); }

  /** Lê um arquivo (como root). Retorna null se não existir. */
  async readFile(p) {
    const r = await this.sudoRun(['cat', p]);
    if (r.ok) return r.out;
    if (/No such file|não existe/i.test(r.err)) return null;
    throw err(422, r.err.trim() || 'Falha ao ler ' + p);
  }

  /** Envia conteúdo para um arquivo temporário do usuário (sem sudo). */
  async putTmp(content) {
    const p = '/tmp/.ubssh-' + crypto.randomBytes(8).toString('hex');
    const r = await this.exec(`umask 077; cat > ${q(p)}`, { stdin: content });
    if (r.code !== 0) throw err(502, 'Falha ao enviar arquivo temporário: ' + r.err.trim());
    return p;
  }
  rmTmp(p) { return this.exec(`rm -f ${q(p)}`).catch(() => {}); }

  /** Grava `content` em `dest` (como root) com modo/dono. */
  async writeFile(dest, content, { mode = '644', owner = 'root', group = 'root' } = {}) {
    const tmp = await this.putTmp(content);
    try { await this.sudoMust(['install', '-m', mode, '-o', owner, '-g', group, tmp, dest]); } finally { await this.rmTmp(tmp); }
  }

  /** Abre um shell interativo (PTY). */
  shell(cols, rows) {
    return new Promise((resolve, reject) => {
      if (!this.client || !this.ready) return reject(err(409, 'Conexão SSH encerrada.'));
      this.touch();
      this.client.shell({ term: 'xterm-256color', cols, rows }, (e, stream) => (e ? reject(e) : resolve(stream)));
    });
  }
}

/** Conexão da sessão do painel para o servidor `hostId` (ou erro amigável). */
function getConn(sess, hostId) {
  const c = sess.conns.get(hostId);
  if (!c || !c.ready) { sess.conns.delete(hostId); throw err(409, 'Servidor não conectado. Abra Servidores e clique em Conectar.'); }
  c.touch();
  return c;
}

module.exports = { Conn, getConn, IDLE_MS };
