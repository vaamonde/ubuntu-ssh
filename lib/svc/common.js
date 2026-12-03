'use strict';
// Funções comuns dos módulos de serviço: validação de parâmetros, status de serviços, leitura de usuários.
const { V, err } = require('../util');

/** Normaliza/valida o valor vindo da interface conforme a definição do parâmetro. Retorna string | string[] | null. */
function normalize(def, raw) {
  const empty = raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '') || (Array.isArray(raw) && raw.length === 0);
  if (empty) { if (def.optional === false) throw err(400, `${def.key}: valor obrigatório.`); return null; }
  const bad = (m) => { throw err(400, `${def.key}: ${m}`); };
  const one = (v) => String(v).trim();
  switch (def.type) {
    case 'bool': { const t = def.bools || ['yes', 'no']; const v = one(raw).toLowerCase(); if (!t.includes(v)) bad(`use ${t.join(' ou ')}.`); return v; }
    case 'enum': { const v = one(raw); const ok = def.options.find((o) => o.toLowerCase() === v.toLowerCase()); if (!ok) bad(`valores aceitos: ${def.options.join(', ')}.`); return ok; }
    case 'int': { const v = one(raw); if (!/^\d{1,9}$/.test(v)) bad('informe um número inteiro.'); const n = Number(v); if ((def.min != null && n < def.min) || (def.max != null && n > def.max)) bad(`valor entre ${def.min} e ${def.max}.`); return String(n); }
    case 'time': { const v = one(raw); if (!V.time.test(v)) bad('use número com sufixo opcional s, m, h, d, w (ex.: 10m, 1h, 7d).'); return v; }
    case 'text': { const v = one(raw); if (v.length > 200 || /[\n\r\0]/.test(v)) bad('texto inválido.'); if (def.re && !def.re.test(v)) bad(def.reMsg || 'formato inválido.'); return v; }
    case 'list': {
      const items = (Array.isArray(raw) ? raw : String(raw).split(/[\s,]+/)).map((s) => String(s).trim()).filter(Boolean);
      for (const it of items) if (!(def.itemRe || /^[A-Za-z0-9_.*?@:\/-]+$/).test(it)) bad(`item inválido: ${it}`);
      return items.join(def.joiner || ' ');
    }
    case 'multi': {
      const items = (Array.isArray(raw) ? raw : String(raw).split(/[\n,]+/)).map((s) => String(s).trim()).filter(Boolean);
      for (const it of items) if (!(def.itemRe || /^[A-Za-z0-9_.:\/\[\]-]+$/).test(it)) bad(`item inválido: ${it}`);
      return items;
    }
    default: bad('tipo desconhecido.');
  }
}

/** Estado de um serviço systemd + versão do pacote. */
async function serviceState(conn, unit, pkg) {
  const [a, e, v] = await Promise.all([
    conn.run(['systemctl', 'is-active', unit]),
    conn.run(['systemctl', 'is-enabled', unit]),
    pkg ? conn.run(['dpkg-query', '-W', '-f=${Version}', pkg]) : Promise.resolve({ ok: false, out: '' })
  ]);
  return { unit, active: a.out.trim() || 'unknown', enabled: e.out.trim() || 'unknown', version: v.ok ? v.out.trim() : '', installed: pkg ? v.ok : null };
}

/** Lê /etc/passwd e /etc/group. */
async function passwd(conn) {
  const r = await conn.must(['getent', 'passwd']);
  return r.out.split('\n').filter(Boolean).map((l) => {
    const [name, , uid, gid, gecos, home, shell] = l.split(':');
    return { name, uid: Number(uid), gid: Number(gid), gecos: (gecos || '').split(',')[0], home, shell };
  });
}
async function groups(conn) {
  const r = await conn.must(['getent', 'group']);
  return r.out.split('\n').filter(Boolean).map((l) => { const [name, , gid, members] = l.split(':'); return { name, gid: Number(gid), members: (members || '').split(',').filter(Boolean) }; });
}

/** Glob simples do sshd (* e ?). */
const glob = (pat, s) => new RegExp('^' + pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$').test(s);

/** Regras Allow/Deny do sshd aplicadas a um usuário. */
function sshAccess(map, user, grps) {
  const g = (k) => (map[k] || []).join(' ').split(/\s+/).filter(Boolean);
  const du = g('denyusers'), au = g('allowusers'), dg = g('denygroups'), ag = g('allowgroups');
  if (du.some((p) => glob(p.replace(/@.*/, ''), user))) return { allowed: false, reason: 'DenyUsers' };
  if (au.length && !au.some((p) => glob(p.replace(/@.*/, ''), user))) return { allowed: false, reason: 'fora de AllowUsers' };
  if (dg.some((p) => grps.some((x) => glob(p, x)))) return { allowed: false, reason: 'DenyGroups' };
  if (ag.length && !ag.some((p) => grps.some((x) => glob(p, x)))) return { allowed: false, reason: 'grupo fora de AllowGroups' };
  return { allowed: true, reason: au.length || ag.length ? 'liberado por Allow*' : 'sem restrição Allow*' };
}

module.exports = { normalize, serviceState, passwd, groups, glob, sshAccess };
