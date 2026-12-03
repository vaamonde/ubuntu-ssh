'use strict';
// Editores de texto que preservam comentários: "Chave valor" (sshd), "chave = valor" (auditd) e INI (Fail2Ban).

const RE_DIR = /^\s*([A-Za-z][A-Za-z0-9_]*)(?:\s*=\s*|\s+)(.*?)\s*$/;
const RE_EQ = /^\s*([A-Za-z][A-Za-z0-9_.-]*)\s*=\s*(.*?)\s*$/;
const isSkip = (l) => /^\s*(#|;|$)/.test(l);

/** sshd_config: diretivas ativas. inMatch = dentro de um bloco Match (ignorar para o escopo global). */
function parseDirectives(text) {
  const out = []; let inMatch = false;
  text.split('\n').forEach((l, idx) => {
    if (isSkip(l)) return;
    const m = RE_DIR.exec(l); if (!m) return;
    if (/^match$/i.test(m[1])) inMatch = true;
    out.push({ key: m[1], lower: m[1].toLowerCase(), value: m[2], idx, inMatch });
  });
  return out;
}
/** Mapa chave(minúscula) -> [valores] das diretivas globais (fora do Match). */
function globalMap(text) {
  const map = {};
  for (const e of parseDirectives(text)) if (!e.inMatch && e.lower !== 'match') (map[e.lower] = map[e.lower] || []).push(e.value);
  return map;
}

function insertPos(lines, beforeMatch) {
  if (beforeMatch) { const i = lines.findIndex((l) => /^\s*Match\s/i.test(l)); if (i >= 0) { let k = i; while (k > 0 && /^\s*#/.test(lines[k - 1])) k--; return k; } }
  let end = lines.length; while (end > 0 && lines[end - 1].trim() === '') end--;
  return end;
}

/**
 * Define/remove uma diretiva. value: string | string[] | null (null = comenta a linha).
 * sep: ' ' (sshd) ou ' = '. beforeMatch: inserir antes do primeiro bloco Match.
 */
function setDirective(text, key, value, { sep = ' ', beforeMatch = true } = {}) {
  const lines = text.split('\n'); const lk = key.toLowerCase();
  let inMatch = false; const idxs = [];
  lines.forEach((l, i) => {
    if (isSkip(l)) return;
    const m = RE_DIR.exec(l); if (!m) return;
    if (/^match$/i.test(m[1])) inMatch = true;
    if (m[1].toLowerCase() === lk && (!beforeMatch || !inMatch)) idxs.push(i);
  });
  const vals = value === null ? [] : (Array.isArray(value) ? value : [value]).filter((v) => String(v).length);
  const fresh = vals.map((v) => `${key}${sep}${v}`);
  if (idxs.length) {
    if (!fresh.length) { for (const i of idxs) lines[i] = '#' + lines[i]; }
    else {
      lines.splice(idxs[0], 1, ...fresh);
      for (const i of idxs.slice(1).reverse()) lines.splice(i + fresh.length - 1, 1);
    }
  } else if (fresh.length) lines.splice(insertPos(lines, beforeMatch), 0, ...fresh);
  return lines.join('\n');
}

/** auditd.conf e similares: chave = valor (primeira ocorrência ativa). */
function parseEq(text) {
  const map = {};
  text.split('\n').forEach((l, idx) => { if (isSkip(l)) return; const m = RE_EQ.exec(l); if (m && !(m[1] in map)) map[m[1]] = { value: m[2], idx }; });
  return map;
}
function setEq(text, key, value) {
  const lines = text.split('\n');
  const i = lines.findIndex((l) => { if (isSkip(l)) return false; const m = RE_EQ.exec(l); return m && m[1] === key; });
  if (value === null) { if (i >= 0) lines[i] = '#' + lines[i]; return lines.join('\n'); }
  if (i >= 0) lines[i] = `${key} = ${value}`;
  else lines.splice(insertPos(lines, false), 0, `${key} = ${value}`);
  return lines.join('\n');
}

/** INI do Fail2Ban: { SECAO: { chave: {value, idx} } }. */
function parseIni(text) {
  const secs = {}; let cur = null;
  text.split('\n').forEach((l, idx) => {
    if (/^\s*[#;]/.test(l) || !l.trim()) return;
    const h = /^\s*\[([^\]]+)\]\s*$/.exec(l);
    if (h) { cur = h[1]; secs[cur] = secs[cur] || {}; return; }
    const m = /^\s*([A-Za-z0-9_.-]+)\s*[=:]\s*(.*?)\s*$/.exec(l);
    if (m && cur && !(m[1] in secs[cur])) secs[cur][m[1]] = { value: m[2], idx };
  });
  return secs;
}
function setIni(text, section, key, value) {
  const lines = text.split('\n');
  let s = lines.findIndex((l) => new RegExp('^\\s*\\[' + section.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\]\\s*$').test(l));
  if (s < 0) {
    if (value === null) return text;
    let end = lines.length; while (end > 0 && lines[end - 1].trim() === '') end--;
    lines.splice(end, 0, ...(end ? [''] : []), `[${section}]`, `${key} = ${value}`);
    return lines.join('\n') + (lines[lines.length - 1] === '' ? '' : '\n');
  }
  let e = lines.length;
  for (let i = s + 1; i < lines.length; i++) if (/^\s*\[[^\]]+\]\s*$/.test(lines[i])) { e = i; break; }
  let k = -1, last = s;
  for (let i = s + 1; i < e; i++) {
    if (/^\s*[#;]/.test(lines[i]) || !lines[i].trim()) continue;
    last = i;
    const m = /^\s*([A-Za-z0-9_.-]+)\s*[=:]/.exec(lines[i]);
    if (m && m[1] === key && k < 0) k = i;
  }
  if (k >= 0) { if (value === null) lines[k] = '#' + lines[k]; else lines[k] = `${key} = ${value}`; }
  else if (value !== null) lines.splice(last + 1, 0, `${key} = ${value}`);
  return lines.join('\n');
}

module.exports = { parseDirectives, globalMap, setDirective, parseEq, setEq, parseIni, setIni };
