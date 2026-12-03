'use strict';
// Ubuntu SSH Manager — núcleo da interface (SPA com rotas por hash). As telas ficam em v-*.js e se registram em VIEWS.
// Todo conteúdo dinâmico passa por esc() antes de ir para o HTML.
window.VIEWS = window.VIEWS || {};
window.state = { me: null, hosts: [], hostId: '' };

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtN = (n) => Number(n || 0).toLocaleString('pt-BR');
const fmtT = (t) => (t ? new Date(t).toLocaleString('pt-BR') : '—');
const fmtDur = (s) => { s = Math.floor(s || 0); const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d ? `${d}d ${h}h` : h ? `${h}h ${m}min` : `${m}min`; };
const fmtB = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n > 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B');
const lsGet = (k) => { try { return localStorage.getItem(k) || ''; } catch (e) { return ''; } };
const lsSet = (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* ignore */ } };

/** Chamada à API. opts: { method, body, host:true|false, query } */
async function api(path, opts = {}) {
  const h = { 'X-Requested-With': 'ussh' };
  const o = { method: opts.method || 'GET', headers: h };
  if (opts.body !== undefined) { h['Content-Type'] = 'application/json'; o.body = JSON.stringify(opts.body); }
  if (opts.host !== false && path.startsWith('/api/x/')) h['X-Host'] = state.hostId;
  if (opts.query) path += '?' + new URLSearchParams(Object.entries(opts.query).filter(([, v]) => v !== undefined && v !== null && v !== '')).toString();
  const r = await fetch(path, o);
  if (r.status === 401) { location.href = '/login.html'; throw new Error('Sessão expirada'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(d.error || 'Erro ' + r.status); e.status = r.status; throw e; }
  return d;
}
/** Atalhos para /api/x/<módulo>/<sub> */
const X = {
  get: (mod, sub, query) => api(`/api/x/${mod}/${sub}`, { query }),
  post: (mod, sub, body) => api(`/api/x/${mod}/${sub}`, { method: 'POST', body: body || {} })
};

function toast(msg, err) {
  const t = document.createElement('div'); t.className = 'toast' + (err ? ' err' : ''); t.setAttribute('role', 'status'); t.textContent = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), err ? 6500 : 3500);
}
const fail = (e) => toast(e.message || String(e), true);

/** Modal simples. Retorna { close, el }. */
function showModal(html, onMount, wide) {
  const root = $('#modal-root');
  const bg = document.createElement('div'); bg.className = 'modal-bg';
  bg.innerHTML = `<div class="modal" role="dialog" aria-modal="true"${wide ? ' style="max-width:1100px"' : ''}>${html}</div>`;
  const close = () => { bg.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  bg.addEventListener('mousedown', (e) => { if (e.target === bg) close(); });
  document.addEventListener('keydown', onKey);
  root.appendChild(bg);
  const el = $('.modal', bg);
  $$('[data-close]', el).forEach((b) => b.addEventListener('click', close));
  if (onMount) onMount(el, close);
  const f = $('input,select,textarea,button.primary', el); if (f && !f.closest('[data-nofocus]')) f.focus();
  return { close, el };
}
/** Confirmação: retorna Promise<boolean>. */
function confirmBox(title, html, label = 'Confirmar', danger = false) {
  return new Promise((res) => {
    let done = false;
    const m = showModal(`<h2>${esc(title)}</h2><div style="margin:10px 0">${html}</div><div class="btn-row"><button class="${danger ? 'danger' : 'primary'}" id="cb-ok">${esc(label)}</button><button data-close>Cancelar</button></div>`, (el, close) => {
      $('#cb-ok', el).addEventListener('click', () => { done = true; close(); res(true); });
    });
    const orig = m.close; const obs = new MutationObserver(() => { if (!document.body.contains(m.el) && !done) { done = true; res(false); obs.disconnect(); } });
    obs.observe($('#modal-root'), { childList: true });
    void orig;
  });
}
/** Pede campos (senha etc.). fields: [{id,label,type,value,placeholder}] → Promise<obj|null> */
function promptBox(title, fields, label = 'OK', intro = '') {
  return new Promise((res) => {
    let done = false;
    const m = showModal(`<h2>${esc(title)}</h2>${intro ? `<p class="muted">${intro}</p>` : ''}<form id="pb" class="form-grid" style="margin-top:10px">${fields.map((f) => `<label class="${f.type === 'checkbox' ? 'chk' : 'full'}">${f.type === 'checkbox' ? `<input type="checkbox" id="pf-${f.id}"${f.value ? ' checked' : ''}> ${esc(f.label)}` : `${esc(f.label)}<input id="pf-${f.id}" type="${f.type || 'text'}" value="${esc(f.value || '')}" placeholder="${esc(f.placeholder || '')}" autocomplete="off">`}</label>`).join('')}<div class="full btn-row"><button class="primary" type="submit">${esc(label)}</button><button type="button" data-close>Cancelar</button></div></form>`, (el, close) => {
      $('#pb', el).addEventListener('submit', (e) => {
        e.preventDefault(); const o = {};
        fields.forEach((f) => { const i = $('#pf-' + f.id, el); o[f.id] = f.type === 'checkbox' ? i.checked : i.value; });
        done = true; close(); res(o);
      });
    });
    const obs = new MutationObserver(() => { if (!document.body.contains(m.el) && !done) { done = true; res(null); obs.disconnect(); } });
    obs.observe($('#modal-root'), { childList: true });
  });
}

// ---------- componentes reutilizáveis ----------
const badge = (txt, cls) => `<span class="badge ${cls || ''}">${esc(txt)}</span>`;
const stBadge = (s) => { const ok = /^(active|enabled|yes|true|ok)$/i.test(s); const bad = /^(inactive|failed|dead|disabled|no|false)$/i.test(s); return `<span class="badge ${ok ? 'st-ok' : bad ? 'st-bad' : 'st-unknown'}">${esc(s || '—')}</span>`; };
const copyBtn = (txt) => `<button class="sm" data-copy="${esc(txt)}" title="Copiar">Copiar</button>`;
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-copy]'); if (!b) return;
  const t = b.getAttribute('data-copy');
  (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(() => toast('Copiado.'), () => { const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); toast('Copiado.'); } catch (x) { toast('Não foi possível copiar.', true); } ta.remove(); });
});

function tabs(el, defs, initial, onChange) {
  // defs: [{id,label,render(box)}]
  el.innerHTML = `<div class="tabs" role="tablist">${defs.map((d) => `<button role="tab" data-t="${d.id}">${esc(d.label)}</button>`).join('')}</div><div class="tabbox"></div>`;
  const box = $('.tabbox', el);
  const go = async (id) => {
    $$('.tabs button', el).forEach((b) => b.classList.toggle('active', b.dataset.t === id));
    box.innerHTML = '<p class="muted">Carregando…</p>';
    const d = defs.find((x) => x.id === id); if (onChange) onChange(id);
    try { await d.render(box); } catch (e) { box.innerHTML = `<div class="banner err">${esc(e.message)}</div>`; }
  };
  $$('.tabs button', el).forEach((b) => b.addEventListener('click', () => go(b.dataset.t)));
  go(initial || defs[0].id);
}

function diffHtml(d) {
  if (!d || !d.lines || !d.lines.length) return '<p class="muted">Sem diferenças.</p>';
  return `<pre class="diff">${d.lines.map((l) => `<span class="${l.t === '+' ? 'add' : l.t === '-' ? 'del' : l.t === '~' ? 'gap' : ''}">${esc((l.t === '~' ? ' ' : l.t) + ' ' + l.s)}</span>`).join('')}</pre>`;
}
const warnHtml = (w) => (w && w.length ? `<div class="banner warn"><ul class="warnlist">${w.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>` : '');
const testHtml = (t, kind) => (t ? `<div class="banner ${t.ok ? 'ok' : 'err'}"><b>${t.ok ? 'Validação OK' : 'Validação FALHOU'}</b>${t.output ? `<pre class="out">${esc(t.output)}</pre>` : ''}</div>` : kind === 'installed' ? '<p class="muted small">A validação será executada após gravar (com rollback automático se falhar).</p>' : '');

/** Mostra o plano (diff + avisos + teste) e chama onConfirm ao aceitar. */
function showPlan(plan, { title = 'Revisar alterações', label = 'Aplicar', onConfirm, extra = '' }) {
  const blocked = plan.test && !plan.test.ok;
  showModal(`<h2>${esc(title)}</h2>${plan.path ? `<p class="muted small mono">${esc(plan.path)}${plan.isNew ? ' (arquivo novo)' : ''}</p>` : ''}${warnHtml(plan.warnings)}${plan.diff ? `<p class="small muted">+${plan.diff.added} / −${plan.diff.removed} linhas</p>${diffHtml(plan.diff)}` : ''}${plan.command ? `<pre class="out">${esc(plan.command)}</pre>` : ''}${testHtml(plan.test, plan.testKind)}${extra}<div class="btn-row"><button class="primary" id="pl-ok"${blocked || (plan.diff && !plan.diff.changed && !plan.command) ? ' disabled' : ''}>${esc(label)}</button><button data-close>Cancelar</button></div>`, (el, close) => {
    $('#pl-ok', el).addEventListener('click', async (e) => { e.target.disabled = true; try { await onConfirm(el); close(); } catch (x) { e.target.disabled = false; fail(x); } });
  }, true);
}
/** Fluxo "simular → revisar → aplicar" para rotas POST com dryRun. */
async function planFlow(mod, sub, body, { title, label, done } = {}) {
  const plan = await X.post(mod, sub, Object.assign({}, body, { dryRun: true }));
  showPlan(plan, { title, label, onConfirm: async () => { const r = await X.post(mod, sub, Object.assign({}, body, { dryRun: false })); resultToast(r); if (done) done(r); } });
}
function resultToast(r) {
  if (r && r.changed === false) return toast(r.message || 'Nenhuma alteração.');
  let m = 'Alteração aplicada.';
  if (r && r.backup) m += ' Backup: ' + r.backup;
  if (r && r.reload && !r.reload.ok) { toast(m + ' Mas o reload falhou: ' + r.reload.output, true); return; }
  toast(m);
}
function showOutput(title, text, ok = true) {
  showModal(`<h2>${esc(title)}</h2><div class="banner ${ok ? 'ok' : 'err'}">${ok ? 'Concluído.' : 'Retornou erro.'}</div><pre class="out">${esc(text || '(sem saída)')}</pre><div class="btn-row"><button data-close class="primary">Fechar</button></div>`, null, true);
}
/** Executa uma ação de serviço e mostra a saída. */
async function runAction(mod, sub, body, title, after) {
  try { const r = await X.post(mod, sub, body); showOutput(title, r.output || r.text, r.ok !== false); if (after) after(r); } catch (e) { fail(e); }
}

/** Formulário de parâmetros genérico (OpenSSH, Fail2Ban, Auditd). */
function paramForm(el, data, { apply, reload, scopeNote = '' }) {
  const items = data.items;
  const groups = [];
  items.forEach((it) => { const g = it.group || ''; if (!groups.includes(g)) groups.push(g); });
  const cur = (it) => (Array.isArray(it.value) ? it.value.join('\n') : it.value || '');
  const field = (it) => {
    const v = cur(it), id = 'pf-' + it.key.replace(/\W/g, '_');
    if (it.type === 'bool') { const o = it.bools || ['yes', 'no']; return `<select id="${id}" data-k="${esc(it.key)}"><option value="">(não definido)</option>${o.map((x) => `<option${x === v.toLowerCase() ? ' selected' : ''}>${esc(x)}</option>`).join('')}</select>`; }
    if (it.type === 'enum') return `<select id="${id}" data-k="${esc(it.key)}"><option value="">(não definido)</option>${it.options.map((x) => `<option${x.toLowerCase() === v.toLowerCase() ? ' selected' : ''}>${esc(x)}</option>`).join('')}</select>`;
    if (it.type === 'multi') return `<textarea id="${id}" data-k="${esc(it.key)}" rows="${Math.max(2, v.split('\n').length)}" placeholder="um por linha">${esc(v)}</textarea>`;
    return `<input id="${id}" data-k="${esc(it.key)}" value="${esc(v)}"${it.type === 'int' ? ` inputmode="numeric" placeholder="${it.min != null ? it.min + '–' + it.max : ''}"` : ''}>`;
  };
  const rows = groups.map((g) => (g ? `<tr class="grp"><td colspan="3">${esc(g)}</td></tr>` : '') + items.filter((it) => (it.group || '') === g).map((it) => {
    const recVal = it.rec ? String(it.rec).split(' ')[0] : '';
    const same = recVal && cur(it).toLowerCase() === recVal.toLowerCase();
    const notes = [];
    if (it.dropin) notes.push(`<div class="banner warn small" style="margin:4px 0;padding:4px 8px">Também definido em <b>${esc(it.dropin)}</b> (sshd_config.d). Em Include no topo, o primeiro valor vale.</div>`);
    if (it.overridden) notes.push(`<div class="banner warn small" style="margin:4px 0;padding:4px 8px">Valor efetivo difere do arquivo: <b>${esc(Array.isArray(it.effective) ? it.effective.join(' ') : it.effective)}</b></div>`);
    return `<tr data-row="${esc(it.key)}"><td class="k"><b>${esc(it.label)}</b><code>${esc(it.key)}</code></td><td class="v">${field(it)}${notes.join('')}</td><td class="d small muted">${esc(it.desc || '')}${it.effective !== undefined && it.effective !== '' && !it.overridden ? `<div>Efetivo: <code>${esc(Array.isArray(it.effective) ? it.effective.join(', ') : it.effective)}</code></div>` : ''}${it.rec ? `<div>Recomendado: <span class="tag rec ${same ? 'same' : ''}" data-rec="${esc(recVal)}" title="Clique para usar">${esc(it.rec)}</span></div>` : ''}</td></tr>`;
  }).join('')).join('');
  el.innerHTML = `${scopeNote}<div class="btn-row w"><button class="primary" id="pf-review" disabled>Revisar e aplicar</button><button id="pf-reset" disabled>Descartar alterações</button><span class="muted small" id="pf-count"></span></div><div class="tablewrap"><table class="ptable"><tbody>${rows}</tbody></table></div>`;
  const changes = () => {
    const o = {};
    items.forEach((it) => { const i = $(`[data-k="${CSS.escape(it.key)}"]`, el); if (i && i.value.trim() !== cur(it).trim()) o[it.key] = i.value; });
    return o;
  };
  const refresh = () => {
    const c = changes(), n = Object.keys(c).length;
    $$('tr[data-row]', el).forEach((r) => r.classList.toggle('changed', r.dataset.row in c));
    $('#pf-review', el).disabled = !n; $('#pf-reset', el).disabled = !n; $('#pf-count', el).textContent = n ? `${n} alteração(ões) pendente(s)` : '';
  };
  el.addEventListener('input', refresh); el.addEventListener('change', refresh);
  $$('[data-rec]', el).forEach((t) => t.addEventListener('click', () => { const i = $('[data-k]', t.closest('tr')); if (!i || document.body.classList.contains('ro')) return; if (i.tagName === 'SELECT' && ![...i.options].some((o) => o.value.toLowerCase() === t.dataset.rec.toLowerCase())) return; i.value = t.dataset.rec; refresh(); }));
  $('#pf-reset', el).addEventListener('click', reload);
  $('#pf-review', el).addEventListener('click', async () => {
    try {
      const c = changes();
      const plan = await apply(c, true);
      showPlan(plan, { onConfirm: async () => { const r = await apply(c, false); resultToast(r); if (r.warnings && r.warnings.length) showModal(`<h2>Atenção</h2>${warnHtml(r.warnings)}<div class="btn-row"><button class="primary" data-close>Entendi</button></div>`); reload(); } });
    } catch (e) { fail(e); }
  });
  if (document.body.classList.contains('ro')) $$('input,select,textarea', el).forEach((i) => { i.disabled = true; });
}

/** Editor de arquivos de configuração (lista → editar → revisar → salvar, com backups e restauração). */
async function fileEditor(el, svc, opts = {}) {
  const list = await X.get('files', 'list', { svc });
  el.innerHTML = `<div class="grid g2" style="grid-template-columns:minmax(240px,1fr) 3fr"><div class="card"><h3>Arquivos</h3><div class="blist" id="fl"></div></div><div class="card" id="fe"><p class="muted">Selecione um arquivo.</p></div></div>`;
  $('#fl', el).innerHTML = list.map((f, i) => `<button class="row" data-i="${i}" style="grid-template-columns:1fr"><span class="lab" title="${esc(f.desc)}">${esc(f.isNew ? '＋ ' + f.template + '…' : f.path)}${f.exists === false && !f.isNew ? ' <span class="tag">ausente</span>' : ''}</span></button>`).join('');
  const open = async (f) => {
    const fe = $('#fe', el);
    let path = f.path;
    if (f.isNew) {
      const r = await promptBox('Novo arquivo', [{ id: 'n', label: 'Nome do arquivo (' + f.template + ')', placeholder: 'meu-arquivo' }], 'Criar');
      if (!r || !r.n) return;
      path = f.template + r.n.trim().replace(/^.*\//, '');
    }
    fe.innerHTML = '<p class="muted">Carregando…</p>';
    const d = await X.get('files', 'read', { path });
    const bk = await X.get('files', 'backups', { path }).catch(() => []);
    fe.innerHTML = `<div class="sec-title"><div><h3 class="mono">${esc(d.path)}</h3><span class="muted small">${esc(d.desc)}${d.exists ? '' : ' — arquivo novo'}</span></div><div class="btn-row w"><select id="fe-bk" title="Backups no servidor"><option value="">Backups (${bk.length})</option>${bk.map((b) => `<option>${esc(b)}</option>`).join('')}</select><button id="fe-rest" class="sm w">Restaurar</button>${d.deletable && d.exists ? '<button id="fe-del" class="sm danger w">Excluir</button>' : ''}</div></div>${d.danger ? `<div class="banner warn">${esc(d.danger)}</div>` : ''}<textarea id="fe-t" class="editor" spellcheck="false">${esc(d.content)}</textarea><div class="btn-row w"><button class="primary" id="fe-save">Revisar e salvar</button><button id="fe-rl">Recarregar do servidor</button><span class="muted small">${d.test === 'candidate' ? 'Validado antes de gravar.' : d.test === 'installed' ? 'Validado após gravar (rollback automático).' : 'Sem validação automática: revise com cuidado.'}</span></div>`;
    const ta = $('#fe-t', fe); if (document.body.classList.contains('ro')) ta.readOnly = true;
    $('#fe-rl', fe).addEventListener('click', () => open({ path }));
    $('#fe-save', fe).addEventListener('click', async () => {
      try {
        const plan = await X.post('files', 'plan', { path, content: ta.value });
        showPlan(plan, { title: 'Salvar ' + path, label: 'Gravar no servidor', onConfirm: async () => { const r = await X.post('files', 'save', { path, content: ta.value }); resultToast(r); open({ path }); if (opts.onSaved) opts.onSaved(); } });
      } catch (e) { fail(e); }
    });
    $('#fe-rest', fe).addEventListener('click', async () => {
      const b = $('#fe-bk', fe).value; if (!b) return toast('Escolha um backup.', true);
      if (!(await confirmBox('Restaurar backup', `<p>Restaurar <code>${esc(b)}</code> sobre <code>${esc(path)}</code>? O arquivo atual também ganhará backup.</p>`, 'Restaurar'))) return;
      try { const r = await X.post('files', 'restore', { path, backup: b }); resultToast(r); open({ path }); } catch (e) { fail(e); }
    });
    const del = $('#fe-del', fe);
    if (del) del.addEventListener('click', async () => { if (!(await confirmBox('Excluir arquivo', `<p>Excluir <code>${esc(path)}</code>? Um backup será criado antes.</p>`, 'Excluir', true))) return; try { const r = await X.post('files', 'delete', { path }); resultToast(r); fileEditor(el, svc, opts); } catch (e) { fail(e); } });
  };
  $$('#fl button', el).forEach((b) => b.addEventListener('click', () => open(list[Number(b.dataset.i)]).catch(fail)));
}

// ---------- gráficos SVG sem bibliotecas ----------
function timelineSvg(buckets, { w = 720, h = 170, a = 'ok', b = 'fail', la = 'Sucesso', lb = 'Falha' } = {}) {
  if (!buckets || !buckets.length) return '<p class="muted">Sem dados.</p>';
  const pad = { l: 34, r: 8, t: 10, b: 22 }, iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
  const max = Math.max(1, ...buckets.map((x) => (x[a] || 0) + (x[b] || 0)));
  const bw = iw / buckets.length;
  const bars = buckets.map((x, i) => {
    const ha = ((x[a] || 0) / max) * ih, hb = ((x[b] || 0) / max) * ih, xx = pad.l + i * bw;
    const d = new Date(x.t).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    return `<g><title>${esc(d)} — ${la}: ${x[a] || 0}${b ? ` · ${lb}: ${x[b] || 0}` : ''}</title><rect x="${xx + 1}" y="${pad.t + ih - ha - hb}" width="${Math.max(1, bw - 2)}" height="${hb}" fill="var(--high)"/><rect x="${xx + 1}" y="${pad.t + ih - ha}" width="${Math.max(1, bw - 2)}" height="${ha}" fill="var(--ok)"/></g>`;
  }).join('');
  const lab = [0, Math.floor(buckets.length / 2), buckets.length - 1].map((i) => `<text x="${pad.l + i * bw}" y="${h - 6}" font-size="10" fill="var(--muted)">${new Date(buckets[i].t).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })}</text>`).join('');
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" role="img" aria-label="Linha do tempo"><line x1="${pad.l}" y1="${pad.t + ih}" x2="${w - pad.r}" y2="${pad.t + ih}" stroke="var(--grid)"/><text x="4" y="${pad.t + 8}" font-size="10" fill="var(--muted)">${max}</text><text x="4" y="${pad.t + ih}" font-size="10" fill="var(--muted)">0</text>${bars}${lab}</svg><div class="small muted"><span style="color:var(--ok)">■</span> ${esc(la)} ${b ? `&nbsp; <span style="color:var(--high)">■</span> ${esc(lb)}` : ''}</div>`;
}
function barList(rows, { cls = '', onClick } = {}) {
  if (!rows || !rows.length) return '<p class="muted">Sem dados.</p>';
  const max = Math.max(1, ...rows.map((r) => r.count));
  return `<div class="blist">${rows.map((r, i) => `<${onClick ? 'button' : 'div'} class="row" ${onClick ? `data-i="${i}"` : ''}><span class="lab" title="${esc(r.key)}">${esc(r.key)}</span><span class="track"><span class="seg ${cls}" style="width:${Math.max(2, (r.count / max) * 100)}%"></span></span><span class="n">${fmtN(r.count)}</span></${onClick ? 'button' : 'div'}>`).join('')}</div>`;
}
function ringSvg(score) {
  const s = score == null ? 0 : score, r = 54, c = 2 * Math.PI * r, col = score == null ? 'var(--info)' : s >= 80 ? 'var(--ok)' : s >= 50 ? 'var(--medium)' : 'var(--high)';
  return `<svg class="ring" viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="Pontuação de segurança"><circle cx="70" cy="70" r="${r}" fill="none" stroke="var(--surface-2)" stroke-width="14"/><circle cx="70" cy="70" r="${r}" fill="none" stroke="${col}" stroke-width="14" stroke-linecap="round" stroke-dasharray="${(s / 100) * c} ${c}" transform="rotate(-90 70 70)"/><text x="70" y="75" text-anchor="middle" font-size="30" font-weight="700">${score == null ? '—' : s}</text><text class="sub" x="70" y="94" text-anchor="middle">de 100</text></svg>`;
}

// ---------- conexão com servidores ----------
const curHost = () => state.hosts.find((h) => h.id === state.hostId) || null;
async function loadHosts() { state.hosts = await api('/api/hosts'); if (!curHost()) state.hostId = state.hosts[0] ? state.hosts[0].id : ''; lsSet('ussh.host', state.hostId); }

function connectModal(h, done) {
  const needPw = h.auth === 'password', needSudo = h.sudo === 'password';
  const f = [];
  if (needPw) f.push({ id: 'password', label: `Senha SSH de ${h.username}`, type: 'password' });
  else f.push({ id: 'passphrase', label: 'Passphrase da chave (se houver)', type: 'password' });
  if (needSudo) f.push({ id: 'sudoPassword', label: 'Senha do sudo (vazio = mesma senha do SSH)', type: 'password' });
  f.push({ id: 'totp', label: 'Código TOTP (somente se o servidor já exigir 2FA)', placeholder: '123456' });
  promptBox(`Conectar a ${h.name}`, f, 'Conectar', `${esc(h.username)}@${esc(h.host)}:${h.port}. Senhas ficam só na memória do painel, nunca em disco.`).then(async (v) => {
    if (!v) return;
    try {
      const r = await api('/api/hosts/connect', { method: 'POST', body: Object.assign({ id: h.id }, v) });
      toast('Conectado a ' + h.name); await loadHosts(); renderSide(); if (done) done(); else route();
      if (r.firstUse) await confirmBox('Chave do servidor registrada', `<p>Primeiro acesso: impressão digital registrada (TOFU). Confira com <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> no servidor:</p><pre class="out">${esc(r.fingerprint)}</pre>`, 'OK');
    } catch (e) { fail(e); }
  });
}
async function disconnect(id) { try { await api('/api/hosts/disconnect', { method: 'POST', body: { id } }); await loadHosts(); renderSide(); route(); } catch (e) { fail(e); } }

function needConnection(el) {
  const h = curHost();
  if (!h) { el.innerHTML = '<div class="banner warn lock-banner"><span>Nenhum servidor cadastrado.</span><a class="btn" href="#/hosts">Cadastrar servidor</a></div>'; return false; }
  if (!h.connected) { el.innerHTML = `<div class="banner warn lock-banner"><span>Não conectado a <b>${esc(h.name)}</b>.</span><button class="primary" id="nc-go">Conectar</button></div>`; $('#nc-go', el).addEventListener('click', () => connectModal(h)); return false; }
  return true;
}

// ---------- menu, rotas ----------
const NAV = [
  ['Visão geral', [['dashboard', 'Dashboard']]],
  ['Servidor', [['hosts', 'Servidores'], ['terminal', 'Terminal SSH']]],
  ['Configuração', [['openssh', 'OpenSSH Server'], ['tcpw', 'TCP Wrappers'], ['ufw', 'Firewall UFW'], ['fail2ban', 'Fail2Ban'], ['auditd', 'AuditD']]],
  ['Acesso', [['users', 'Usuários do sistema'], ['keys', 'Chaves SSH'], ['totp', '2FA — Google TOTP']]],
  ['Auditoria', [['logs', 'Logs'], ['history', 'Histórico do painel']]],
  ['Painel', [['panelusers', 'Usuários do painel'], ['profile', 'Minha conta']]]
];
function renderSide() {
  const cur = (location.hash.replace(/^#\//, '').split('/')[0]) || 'dashboard';
  const h = curHost();
  $('#side').innerHTML = `<div class="brand">Ubuntu SSH Manager<small>Cliente SSH web · acadêmico</small></div>
  <div class="host-sel"><select id="hs" aria-label="Servidor ativo">${state.hosts.length ? state.hosts.map((x) => `<option value="${esc(x.id)}"${x.id === state.hostId ? ' selected' : ''}>${esc(x.name)}</option>`).join('') : '<option value="">(sem servidores)</option>'}</select>${h ? `<div class="st"><span><i class="dot ${h.connected ? 'ok' : 'off'}"></i> ${h.connected ? 'conectado' : 'desconectado'}</span>${h.connected ? '<button class="sm" id="hs-dc">Sair</button>' : '<button class="sm primary" id="hs-c">Conectar</button>'}</div>` : ''}</div>
  <nav class="nav">${NAV.map(([g, items]) => { const it = items.filter(([id]) => !(VIEWS[id] && VIEWS[id].role === 'admin' && state.me.role !== 'admin')); return it.length ? `<div class="nav-h">${esc(g)}</div>` + it.map(([id, l]) => `<a href="#/${id}" class="${id === cur ? 'active' : ''}">${esc(l)}</a>`).join('') : ''; }).join('')}</nav>
  <div class="side-foot"><span title="${esc(state.me.roleLabel)}">${esc(state.me.username)} <span class="tag">${esc(state.me.roleLabel)}</span></span><button class="sm" id="lo">Sair</button></div>`;
  $('#hs').addEventListener('change', (e) => { state.hostId = e.target.value; lsSet('ussh.host', state.hostId); renderSide(); route(); });
  const c = $('#hs-c'); if (c) c.addEventListener('click', () => connectModal(h));
  const d = $('#hs-dc'); if (d) d.addEventListener('click', () => disconnect(h.id));
  $('#lo').addEventListener('click', async () => { try { await api('/api/logout', { method: 'POST' }); } catch (e) { /* ignore */ } location.href = '/login.html'; });
}

let cleanup = null, routeSeq = 0;
async function route() {
  if (cleanup) { try { cleanup(); } catch (e) { /* ignore */ } cleanup = null; }
  const id = (location.hash.replace(/^#\//, '').split('/')[0]) || 'dashboard';
  const v = VIEWS[id] || VIEWS.dashboard;
  renderSide();
  const main = $('#main'); const seq = ++routeSeq;
  main.innerHTML = `<div class="view-head"><div><h1>${esc(v.title)}</h1>${v.sub ? `<div class="muted">${esc(v.sub)}</div>` : ''}</div><div class="actions" id="va"></div></div><div id="vb"></div>`;
  const body = $('#vb', main);
  if (v.role === 'admin' && state.me.role !== 'admin') { body.innerHTML = '<div class="banner err">Somente administradores.</div>'; return; }
  if (v.host && !needConnection(body)) return;
  try { const c = await v.render(body, $('#va', main)); if (seq === routeSeq) cleanup = typeof c === 'function' ? c : null; else if (typeof c === 'function') c(); } catch (e) { body.innerHTML = `<div class="banner err">${esc(e.message)}</div>`; }
}

async function start() {
  try { state.me = await api('/api/me'); } catch (e) { return; }
  document.body.classList.toggle('ro', state.me.role === 'viewer');
  state.hostId = lsGet('ussh.host');
  try { await loadHosts(); } catch (e) { fail(e); }
  if (state.me.mustChange) { location.hash = '#/profile'; }
  window.addEventListener('hashchange', route);
  route();
}
document.addEventListener('DOMContentLoaded', start);
