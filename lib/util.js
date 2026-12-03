'use strict';
// Utilitários: quoting de shell, validações, diff de texto, datas.

/** Escapa um argumento para o shell remoto (aspas simples). */
const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

const stamp = (d = new Date()) => {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
};

/** Validadores usados antes de montar qualquer comando remoto. */
const V = {
  user: /^[a-z_][a-z0-9_-]{0,31}$/,
  group: /^[a-z_][a-z0-9_-]{0,31}$/,
  jail: /^[A-Za-z0-9_.-]{1,40}$/,
  iface: /^[A-Za-z0-9_.:-]{1,15}$/,
  port: /^\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?)*$/,
  time: /^-?\d+[smhdwy]?$/,
  shell: /^\/[A-Za-z0-9_\/.-]{1,60}$/,
  key: /^[A-Za-z0-9_.-]{1,31}$/,
  comment: /^[^'"\\`$\n\r\0]{0,120}$/,
  path: /^\/[A-Za-z0-9_.\/@+=-]{1,200}$/
};
const isIp = (s) => require('net').isIP(String(s)) > 0;
/** IP, IPv4/CIDR, IPv6/CIDR ou "any". */
function isNet(s) {
  s = String(s);
  if (s === 'any') return true;
  const [a, m] = s.split('/');
  if (!isIp(a)) return false;
  if (m === undefined) return true;
  const n = Number(m);
  return /^\d{1,3}$/.test(m) && n >= 0 && n <= (a.includes(':') ? 128 : 32);
}

const err = (status, message) => Object.assign(new Error(message), { status });

/** Diff de linhas (LCS) com prefixo/sufixo comuns removidos. Retorna [{t:' '|'+'|'-', s}]. */
function lineDiff(a, b) {
  const A = a.split('\n'), B = b.split('\n');
  let s = 0;
  while (s < A.length && s < B.length && A[s] === B[s]) s++;
  let ea = A.length, eb = B.length;
  while (ea > s && eb > s && A[ea - 1] === B[eb - 1]) { ea--; eb--; }
  const X = A.slice(s, ea), Y = B.slice(s, eb);
  const out = A.slice(0, s).map((t) => ({ t: ' ', s: t }));
  if (X.length * Y.length > 4e6) {
    X.forEach((t) => out.push({ t: '-', s: t })); Y.forEach((t) => out.push({ t: '+', s: t }));
  } else {
    const n = X.length, m = Y.length, L = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = X[i] === Y[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (X[i] === Y[j]) { out.push({ t: ' ', s: X[i] }); i++; j++; }
      else if (L[i + 1][j] >= L[i][j + 1]) out.push({ t: '-', s: X[i++] });
      else out.push({ t: '+', s: Y[j++] });
    }
    while (i < n) out.push({ t: '-', s: X[i++] });
    while (j < m) out.push({ t: '+', s: Y[j++] });
  }
  for (let k = ea; k < A.length; k++) out.push({ t: ' ', s: A[k] });
  return out;
}

/** Diff compacto: só as linhas alteradas com 2 linhas de contexto. */
function diffText(a, b, ctx = 2) {
  const d = lineDiff(a, b), keep = new Array(d.length).fill(false);
  d.forEach((x, i) => { if (x.t !== ' ') for (let k = Math.max(0, i - ctx); k <= Math.min(d.length - 1, i + ctx); k++) keep[k] = true; });
  const out = []; let gap = false;
  d.forEach((x, i) => { if (keep[i]) { out.push(x); gap = false; } else if (!gap) { out.push({ t: '~', s: '…' }); gap = true; } });
  return { changed: d.some((x) => x.t !== ' '), lines: out, added: d.filter((x) => x.t === '+').length, removed: d.filter((x) => x.t === '-').length };
}

module.exports = { q, stamp, V, isIp, isNet, err, lineDiff, diffText };
