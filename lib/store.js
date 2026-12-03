'use strict';
// Persistência 100% em arquivos (JSON / JSONL / chaves PEM). Sem banco de dados.
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const KEY_DIR = path.join(DATA_DIR, 'keys');
fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });

const file = (n) => path.join(DATA_DIR, n);
function readJson(name, fallback = null) {
  try { return JSON.parse(fs.readFileSync(file(name), 'utf8')); } catch (e) { if (e.code === 'ENOENT') return fallback; throw e; }
}
function writeJson(name, obj, mode = 0o600) {
  const f = file(name), tmp = f + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode });
  fs.renameSync(tmp, f);
}

// ---------- histórico de alterações do painel (JSON Lines) ----------
const HIST = file('history.jsonl');
function addHistory(rec) {
  const line = JSON.stringify(Object.assign({ t: Date.now() }, rec)) + '\n';
  try { fs.appendFileSync(HIST, line, { mode: 0o600 }); } catch (e) { console.error('histórico:', e.message); }
}
function readHistory(limit = 300) {
  let txt = '';
  try { txt = fs.readFileSync(HIST, 'utf8'); } catch (e) { return []; }
  const lines = txt.trim().split('\n').filter(Boolean).slice(-limit);
  const out = [];
  for (const l of lines) { try { out.push(JSON.parse(l)); } catch (e) { /* ignora linha corrompida */ } }
  return out.reverse();
}

// ---------- servidores (hosts) ----------
const hosts = () => (readJson('hosts.json', { hosts: [] }));
function saveHosts(h) { writeJson('hosts.json', h); }
const publicHost = (h) => ({ id: h.id, name: h.name, host: h.host, port: h.port, username: h.username, auth: h.auth, keyId: h.keyId || '', sudo: h.sudo, fingerprint: h.fingerprint || '', notes: h.notes || '' });

// ---------- cofre de chaves do cliente ----------
const keyMeta = (id) => path.join(KEY_DIR, id + '.json');
const keyPriv = (id) => path.join(KEY_DIR, id + '.key');
function listKeys() {
  return fs.readdirSync(KEY_DIR).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(fs.readFileSync(path.join(KEY_DIR, f), 'utf8'))).sort((a, b) => a.name.localeCompare(b.name));
}
function getKey(id) { try { return JSON.parse(fs.readFileSync(keyMeta(id), 'utf8')); } catch (e) { return null; } }
function saveKey(meta, privateText) {
  fs.writeFileSync(keyPriv(meta.id), privateText, { mode: 0o600 });
  fs.writeFileSync(keyMeta(meta.id), JSON.stringify(meta, null, 2), { mode: 0o600 });
}
const readPrivate = (id) => fs.readFileSync(keyPriv(id), 'utf8');
function deleteKey(id) { for (const f of [keyMeta(id), keyPriv(id)]) try { fs.unlinkSync(f); } catch (e) { /* ignore */ } }

module.exports = { ROOT, DATA_DIR, readJson, writeJson, addHistory, readHistory, hosts, saveHosts, publicHost, listKeys, getKey, saveKey, readPrivate, deleteKey };
