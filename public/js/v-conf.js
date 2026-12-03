'use strict';
// Telas de configuração: OpenSSH, TCP Wrappers, UFW, Fail2Ban, AuditD.
window.VIEWS = window.VIEWS || {};

const svcBar = (s) => `<div class="kvline"><span><b>Serviço</b>${stBadge(s.active)}</span><span><b>No boot</b>${stBadge(s.enabled)}</span>${s.version ? `<span><b>Versão</b>${esc(s.version)}</span>` : ''}${s.installed === false ? '<span class="st-bad">pacote não instalado</span>' : ''}</div>`;
const svcButtons = (mod, sub, acts) => `<div class="btn-row w">${acts.map(([a, l, d]) => `<button class="${d ? 'danger' : ''}" data-svc="${a}">${esc(l)}</button>`).join('')}</div>`;
function bindSvc(el, mod, sub, title, extra) {
  $$('[data-svc]', el).forEach((b) => b.addEventListener('click', async () => {
    const a = b.dataset.svc;
    if (/restart|reset|unbanall/.test(a) && !(await confirmBox('Confirmar', `<p>Executar <b>${esc(a)}</b> em ${esc(title)}?</p>`, 'Executar', true))) return;
    runAction(mod, sub, Object.assign({ action: a }, extra || {}), title + ' — ' + a);
  }));
}

// ---------- OpenSSH ----------
VIEWS.openssh = {
  title: 'OpenSSH Server', sub: '/etc/ssh/sshd_config, PAM e serviço', host: true,
  async render(el) {
    const st = await X.get('openssh', 'status');
    el.innerHTML = `<div class="card">${svcBar(st.service)}<div class="kvline" style="margin-top:6px"><span><b>sshd -t</b>${st.configTest.ok ? '<span class="st-ok">válido</span>' : '<span class="st-bad">erro</span>'}</span><span><b>ssh.socket</b>${stBadge(st.socket)}</span><span><b>libwrap (TCP Wrappers)</b>${st.libwrap == null ? 'n/d' : st.libwrap ? '<span class="st-ok">presente</span>' : '<span class="st-bad">ausente no sshd</span>'}</span><span><b>Cliente</b>${esc(st.hostVersion)}</span></div>${!st.configTest.ok ? `<pre class="out">${esc(st.configTest.output)}</pre>` : ''}${st.socket === 'active' ? '<div class="banner warn" style="margin-top:8px">ssh.socket está ativo (socket activation): as diretivas Port e ListenAddress são controladas pelo socket, não pelo sshd_config.</div>' : ''}</div><div id="ot"></div>`;
    tabs($('#ot', el), [
      {
        id: 'params', label: 'Parâmetros', async render(box) {
          const d = await X.get('openssh', 'params');
          const notes = (d.placeholders ? `<div class="banner warn">Há ${d.placeholders} placeholder(s) do curso (ENDEREÇO / SEU_USUÁRIO / GRUPO_…) em uso no arquivo.</div>` : '') + (d.hasMatch ? '<div class="banner info">O arquivo tem blocos <code>Match</code>: apenas as diretivas globais são editadas aqui; os blocos Match são preservados.</div>' : '') + (d.effectiveError ? `<div class="banner warn">Valores efetivos indisponíveis: ${esc(d.effectiveError)}</div>` : '');
          paramForm(box, d, { scopeNote: notes, apply: (changes, dryRun) => X.post('openssh', 'params', { changes, dryRun }), reload: () => this.render(box) });
        }
      },
      { id: 'eff', label: 'Valores efetivos (sshd -T)', async render(box) { const r = await X.get('openssh', 'effective'); box.innerHTML = `<div class="btn-row">${copyBtn(r.text)}</div><pre class="out" style="max-height:65vh">${esc(r.text)}</pre>`; } },
      {
        id: 'pam', label: 'PAM / 2FA', async render(box) {
          const p = await X.get('openssh', 'pam');
          box.innerHTML = p.exists ? `<div class="card"><div class="kvline"><span><b>pam_google_authenticator</b>${p.totp ? '<span class="st-ok">ativo</span>' : 'inativo'}</span><span><b>nullok</b>${p.nullok ? 'sim' : 'não'}</span><span><b>@include common-auth</b>${p.commonAuth ? 'ativo' : p.commonAuthCommented ? 'comentado' : 'ausente'}</span></div><p class="muted">Para habilitar/desabilitar o segundo fator com diff e validação, use <a href="#/totp">2FA — Google TOTP</a>. O arquivo <code>/etc/pam.d/sshd</code> também pode ser editado na aba Arquivos.</p></div>` : '<div class="banner err">/etc/pam.d/sshd não encontrado.</div>';
        }
      },
      { id: 'files', label: 'Arquivos', render: (box) => fileEditor(box, 'openssh') },
      {
        id: 'svc', label: 'Serviço', async render(box) {
          box.innerHTML = `<div class="card"><p class="muted">Reload e restart validam o <code>sshd -t</code> antes. Sessões já abertas continuam ativas.</p>${svcButtons('openssh', 'service', [['reload', 'Reload'], ['restart', 'Restart', true], ['start', 'Start'], ['enable', 'Enable (boot)']])}</div>`;
          bindSvc(box, 'openssh', 'service', 'OpenSSH');
        }
      }
    ]);
  }
};

// ---------- TCP Wrappers ----------
VIEWS.tcpw = {
  title: 'TCP Wrappers', sub: '/etc/hosts.allow e /etc/hosts.deny — a primeira regra que casar vale', host: true,
  async render(el) {
    el.innerHTML = '<div id="tt"></div>';
    tabs($('#tt', el), [
      {
        id: 'rules', label: 'Regras', async render(box) {
          const o = await X.get('tcpw', 'overview');
          const table = (k, f) => `<div class="card"><h2>${esc(f.path)}</h2>${f.rules.length ? `<div class="tablewrap"><table><thead><tr><th>#</th><th>Daemon</th><th>Cliente</th><th>Log</th><th></th></tr></thead><tbody>${f.rules.map((r, i) => `<tr><td>${i + 1}</td><td class="mono">${esc(r.daemon)}</td><td class="mono">${esc(r.client)}</td><td class="mono small">${esc(r.log)}</td><td class="nowrap w"><button class="sm" data-k="${k}" data-a="up" data-i="${i}"${i === 0 ? ' disabled' : ''}>↑</button> <button class="sm" data-k="${k}" data-a="down" data-i="${i}"${i === f.rules.length - 1 ? ' disabled' : ''}>↓</button> <button class="sm danger" data-k="${k}" data-a="delete" data-i="${i}">Excluir</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Sem regras.</p>'}</div>`;
          box.innerHTML = `${o.libwrap === false ? '<div class="banner err">O binário /usr/sbin/sshd <b>não</b> está ligado à libwrap: as regras do TCP Wrappers não terão efeito neste servidor.</div>' : ''}<div class="grid" style="grid-template-columns:1fr 1fr">${table('allow', o.allow)}${table('deny', o.deny)}</div>
          <div class="card w"><h2>Adicionar regra</h2><form id="tw-add" class="form-grid"><label>Arquivo<select id="tw-f"><option value="allow">hosts.allow</option><option value="deny">hosts.deny</option></select></label><label>Daemon<input id="tw-d" value="sshd" required></label><label class="span2">Cliente<input id="tw-c" required placeholder="172.16.1.0/24 · 172.16.1. · *.pti.intra · ALL · [2804:14c::]/64"></label><label>Registrar log em<select id="tw-l"><option value="">(sem log)</option><option>/var/log/allow-ssh.log</option><option>/var/log/deny.log</option></select></label><label>Posição<select id="tw-p"><option value="end">No fim</option><option value="start">No início</option></select></label><div class="btn-row"><button class="primary" type="submit">Revisar e aplicar</button></div></form><p class="muted small">Dica: em hosts.deny, use <code>ALL: ALL</code> somente depois de liberar o seu IP em hosts.allow.</p></div>
          <div class="card"><h2>Testar (tcpdmatch)</h2><form id="tw-t" class="row"><label>Daemon<input id="tt-d" value="sshd"></label><label>IP do cliente<input id="tt-i" placeholder="172.16.1.20"></label><button type="submit">Testar</button></form><div id="tt-r"></div></div>`;
          const reload = () => this.render(box);
          $$('[data-a]', box).forEach((b) => b.addEventListener('click', () => { const r = o[b.dataset.k].rules[Number(b.dataset.i)]; planFlow('tcpw', 'rule', { file: b.dataset.k, action: b.dataset.a, idx: r.idx, raw: r.raw }, { title: 'Revisar regra', done: reload }).catch(fail); }));
          $('#tw-add', box).addEventListener('submit', (e) => { e.preventDefault(); planFlow('tcpw', 'rule', { file: $('#tw-f', box).value, action: 'add', daemon: $('#tw-d', box).value, client: $('#tw-c', box).value, log: $('#tw-l', box).value, position: $('#tw-p', box).value }, { done: reload }).catch(fail); });
          $('#tw-t', box).addEventListener('submit', async (e) => { e.preventDefault(); try { const r = await X.get('tcpw', 'test', { daemon: $('#tt-d', box).value, ip: $('#tt-i', box).value }); $('#tt-r', box).innerHTML = `<pre class="out">${esc(r.output)}</pre>`; } catch (x) { fail(x); } });
        }
      },
      { id: 'files', label: 'Arquivos', render: (box) => fileEditor(box, 'tcpw') },
      { id: 'logs', label: 'Logs', async render(box) { box.innerHTML = '<p class="muted">Veja os logs <code>allow-ssh.log</code> e <code>deny.log</code> em <a href="#/logs">Logs</a>.</p>'; } }
    ]);
  }
};

// ---------- UFW ----------
async function forceable(fn, msg) {
  try { return await fn(false); } catch (e) {
    if (e.status !== 409) throw e;
    if (!(await confirmBox('Atenção: risco de perder o acesso', `<p>${esc(e.message)}</p><p>${msg || 'Deseja forçar mesmo assim?'}</p>`, 'Forçar', true))) return null;
    return fn(true);
  }
}
VIEWS.ufw = {
  title: 'Firewall UFW', sub: 'Regras, políticas, log e rollback de segurança', host: true,
  async render(el) {
    el.innerHTML = '<div id="ut"></div>';
    tabs($('#ut', el), [
      {
        id: 'rules', label: 'Regras', async render(box) {
          const s = await X.get('ufw', 'status');
          const reload = () => this.render(box);
          if (s.error && !s.rules.length) { box.innerHTML = `<div class="banner err">${esc(s.error)}</div>`; return; }
          const c = s.client || {};
          box.innerHTML = `<div class="card">${svcBar(s.service)}<div class="kvline" style="margin-top:6px"><span><b>Estado</b>${s.active ? '<span class="st-ok">ativo</span>' : '<span class="st-bad">inativo</span>'}</span><span><b>Log</b>${esc(s.logging)}</span><span><b>Padrão</b>${Object.entries(s.defaults).map(([k, v]) => `${esc(v)} (${esc(k)})`).join(', ')}</span></div></div>
          ${s.rollbackActive ? '<div class="banner warn lock-banner"><span><b>Rollback agendado:</b> o UFW será desativado automaticamente. Se você ainda tem acesso, cancele.</span><button class="w" id="rb-cancel">Cancelar rollback</button></div>' : ''}
          <div class="card"><h2>Regras (${s.rules.length})</h2>${s.rules.length ? `<div class="tablewrap"><table><thead><tr><th>#</th><th>Para</th><th>Ação</th><th>Dir.</th><th>Origem</th><th>Log</th><th>Comentário</th><th></th></tr></thead><tbody>${s.rules.map((r) => `<tr><td>${r.n}</td><td class="mono">${esc(r.to)}</td><td><span class="badge ${r.action === 'ALLOW' ? 'st-ok' : r.action === 'LIMIT' ? 'st-warn' : 'st-bad'}">${esc(r.action)}</span></td><td>${esc(r.dir)}</td><td class="mono">${esc(r.from)}</td><td>${esc(r.log)}</td><td class="muted">${esc(r.comment)}</td><td class="w"><button class="sm danger" data-del="${r.n}">Excluir</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Nenhuma regra.</p>'}</div>
          <div class="card w"><h2>Nova regra</h2>${c.ip ? `<p class="muted small">Seu IP de conexão: <b>${esc(c.ip)}</b> · porta SSH do servidor: <b>${esc(c.port)}</b> <button class="sm" id="ur-me">Preencher regra para meu IP</button></p>` : ''}<form id="ur" class="form-grid"><label>Ação<select id="ur-a"><option>allow</option><option>limit</option><option>deny</option><option>reject</option></select></label><label>Direção<select id="ur-dir"><option value="in">entrada (in)</option><option value="out">saída (out)</option></select></label><label>Protocolo<select id="ur-pr"><option>tcp</option><option>udp</option><option>any</option></select></label><label>Origem (IP/CIDR)<input id="ur-f" placeholder="any"></label><label>Porta de origem<input id="ur-fp"></label><label>Destino (IP/CIDR)<input id="ur-t" placeholder="any"></label><label>Porta de destino<input id="ur-tp" placeholder="22 · 80,443 · 8000:8010"></label><label>Interface<input id="ur-if" placeholder="ens33"></label><label>Log<select id="ur-lg"><option value="">—</option><option>log</option><option>log-all</option></select></label><label>Inserir na posição<input id="ur-in" type="number" min="1" placeholder="fim"></label><label class="span2">Comentário<input id="ur-cm" placeholder="SSH da rede de administração"></label><div class="full btn-row"><button class="primary" type="submit">Revisar e aplicar</button></div></form></div>`;
          const rb = $('#rb-cancel', box); if (rb) rb.addEventListener('click', async () => { try { await X.post('ufw', 'rollback', { action: 'cancel' }); toast('Rollback cancelado.'); reload(); } catch (e) { fail(e); } });
          $$('[data-del]', box).forEach((b) => b.addEventListener('click', async () => { const r = s.rules.find((x) => x.n === Number(b.dataset.del)); if (!(await confirmBox('Excluir regra', `<p>Excluir a regra ${r.n}: <code>${esc(r.text)}</code>?</p>`, 'Excluir', true))) return; try { await X.post('ufw', 'delete', { n: r.n, text: r.text }); toast('Regra removida.'); reload(); } catch (e) { fail(e); } }));
          const me = $('#ur-me', box); if (me) me.addEventListener('click', () => { $('#ur-a', box).value = 'allow'; $('#ur-pr', box).value = 'tcp'; $('#ur-f', box).value = c.ip; $('#ur-tp', box).value = String(c.port || 22); $('#ur-cm', box).value = 'SSH do administrador'; });
          $('#ur', box).addEventListener('submit', (e) => {
            e.preventDefault(); const v = (i) => $('#' + i, box).value.trim();
            const body = { action: v('ur-a'), dir: v('ur-dir'), proto: v('ur-pr'), from: v('ur-f'), fromPort: v('ur-fp'), to: v('ur-t'), toPort: v('ur-tp'), iface: v('ur-if'), log: v('ur-lg'), insert: v('ur-in'), comment: v('ur-cm') };
            planFlow('ufw', 'rule', body, { title: 'Comando que será executado', done: reload }).catch(fail);
          });
        }
      },
      {
        id: 'pol', label: 'Políticas e serviço', async render(box) {
          const s = await X.get('ufw', 'status'); const reload = () => this.render(box);
          const sel = (id, cur, o) => `<select id="${id}">${o.map((x) => `<option${x === cur ? ' selected' : ''}>${x}</option>`).join('')}</select>`;
          box.innerHTML = `<div class="grid g2"><div class="card w"><h2>Políticas padrão</h2><form id="pd" class="form-grid"><label>Entrada (incoming)${sel('pd-in', s.defaults.incoming, ['deny', 'allow', 'reject'])}</label><label>Saída (outgoing)${sel('pd-out', s.defaults.outgoing, ['allow', 'deny', 'reject'])}</label><label>Roteamento (routed)${sel('pd-rt', s.defaults.routed, ['deny', 'allow', 'reject'])}</label><div class="full btn-row"><button class="primary" type="submit">Aplicar</button></div></form></div>
          <div class="card w"><h2>Log do firewall</h2><div class="row"><label>Nível${sel('lg', s.logging.split(' ')[0] || 'low', ['off', 'on', 'low', 'medium', 'high', 'full'])}</label><button id="lg-ok" class="primary">Aplicar</button></div><p class="muted small">Atual: ${esc(s.logging)}. Os bloqueios aparecem em /var/log/ufw.log.</p></div></div>
          <div class="card w"><h2>Serviço</h2><div class="btn-row"><button class="primary" id="pw-en">Habilitar (com rollback de segurança)</button><button id="pw-dis">Desabilitar</button><button id="pw-rl">Reload</button><button id="pw-bk">Backup de /etc/ufw</button><button class="danger" id="pw-rs">Reset (apaga regras)</button></div><p class="muted small">Ao habilitar, o painel pode agendar um <code>ufw disable</code> automático (systemd-run) para você não perder o acesso por uma regra errada.</p></div>`;
          const pw = (action) => forceable((force) => X.post('ufw', 'power', { action, force }));
          const done = (title) => (r) => { if (r) { showOutput(title, r.output); reload(); } };
          $('#pd', box).addEventListener('submit', async (e) => { e.preventDefault(); try { for (const [d, i] of [['incoming', 'pd-in'], ['outgoing', 'pd-out'], ['routed', 'pd-rt']]) { const v = $('#' + i, box).value; if (v !== s.defaults[d]) await forceable((force) => X.post('ufw', 'default', { direction: d, policy: v, force })); } toast('Políticas aplicadas.'); reload(); } catch (x) { fail(x); } });
          $('#lg-ok', box).addEventListener('click', async () => { try { await X.post('ufw', 'logging', { level: $('#lg', box).value }); toast('Log ajustado.'); reload(); } catch (x) { fail(x); } });
          $('#pw-en', box).addEventListener('click', async () => {
            const v = await promptBox('Habilitar o UFW', [{ id: 'rb', label: 'Agendar rollback automático (recomendado)', type: 'checkbox', value: true }, { id: 'min', label: 'Minutos até o rollback', type: 'number', value: '5' }], 'Habilitar', 'Se a conexão cair, o firewall será desativado sozinho no prazo definido.');
            if (!v) return;
            try { if (v.rb) await X.post('ufw', 'rollback', { action: 'start', minutes: Number(v.min) || 5 }); const r = await pw('enable'); if (r) { toast(v.rb ? 'UFW habilitado. Confirme que ainda tem acesso e CANCELE o rollback na aba Regras.' : 'UFW habilitado.'); } reload(); } catch (x) { fail(x); }
          });
          $('#pw-dis', box).addEventListener('click', async () => { if (await confirmBox('Desabilitar UFW', '<p>O servidor ficará sem firewall.</p>', 'Desabilitar', true)) pw('disable').then(done('UFW'), fail); });
          $('#pw-rl', box).addEventListener('click', () => pw('reload').then(done('UFW'), fail));
          $('#pw-bk', box).addEventListener('click', () => pw('backup').then(done('Backup'), fail));
          $('#pw-rs', box).addEventListener('click', async () => { if (await confirmBox('Resetar UFW', '<p>Apaga <b>todas</b> as regras e desativa o firewall.</p>', 'Resetar', true)) pw('reset').then(done('UFW'), fail); });
        }
      },
      { id: 'files', label: 'Arquivos', render: (box) => fileEditor(box, 'ufw') }
    ]);
  }
};

// ---------- Fail2Ban ----------
VIEWS.fail2ban = {
  title: 'Fail2Ban', sub: 'Jails, banimentos e parâmetros (jail.local)', host: true,
  async render(el) {
    el.innerHTML = '<div id="ft"></div>';
    tabs($('#ft', el), [
      {
        id: 'jails', label: 'Jails e banimentos', async render(box) {
          const s = await X.get('fail2ban', 'status'); const reload = () => this.render(box);
          if (s.error) { box.innerHTML = `<div class="card">${svcBar(s.service)}</div><div class="banner err">${esc(s.error)}</div>`; return; }
          box.innerHTML = `<div class="card">${svcBar(s.service)}</div>${s.jails.map((j) => `<div class="card"><div class="sec-title"><h2>${esc(j.name)}</h2><span class="kvline"><span><b>Falhas atuais</b>${j.currentlyFailed}</span><span><b>Falhas total</b>${j.totalFailed}</span><span><b>Banidos agora</b>${j.currentlyBanned}</span><span><b>Banidos total</b>${j.totalBanned}</span></span></div>${j.error ? `<div class="banner err">${esc(j.error)}</div>` : ''}${j.banned && j.banned.length ? `<div class="chips">${j.banned.map((ip) => `<span class="chip badge">${esc(ip)} <button class="sm w" data-un="${esc(ip)}" data-j="${esc(j.name)}">desbanir</button></span>`).join('')}</div>` : '<p class="muted">Nenhum IP banido.</p>'}</div>`).join('') || '<p class="muted">Nenhuma jail ativa.</p>'}
          <div class="grid g2"><div class="card w"><h2>Banir / desbanir IP</h2><form id="bn" class="row"><label>Jail<select id="bn-j">${s.jails.map((j) => `<option>${esc(j.name)}</option>`).join('')}</select></label><label>IP<input id="bn-i" placeholder="203.0.113.10" required></label><button type="submit" class="primary" data-a="ban">Banir</button><button type="button" id="bn-u">Desbanir</button></form></div>
          <div class="card w"><h2>Whitelist (ignoreip)</h2><form id="ig" class="row"><label>IP ou rede<input id="ig-i" placeholder="172.16.1.0/24" required></label><button class="primary" type="submit">Revisar e adicionar</button><button type="button" id="ig-me">Meu IP</button></form></div></div>
          <div class="card w"><h2>Serviço</h2>${svcButtons('fail2ban', 'action', [['test', 'Testar configuração (-t)'], ['reload', 'Reload'], ['restart', 'Restart', true], ['unbanall', 'Desbanir todos', true]])}</div>`;
          $$('[data-un]', box).forEach((b) => b.addEventListener('click', async () => { try { await X.post('fail2ban', 'action', { action: 'unban', jail: b.dataset.j, ip: b.dataset.un }); toast('IP desbanido.'); reload(); } catch (e) { fail(e); } }));
          $('#bn', box).addEventListener('submit', async (e) => { e.preventDefault(); try { await X.post('fail2ban', 'action', { action: 'ban', jail: $('#bn-j', box).value, ip: $('#bn-i', box).value.trim() }); toast('IP banido.'); reload(); } catch (x) { fail(x); } });
          $('#bn-u', box).addEventListener('click', async () => { try { await X.post('fail2ban', 'action', { action: 'unban', jail: $('#bn-j', box).value, ip: $('#bn-i', box).value.trim() }); toast('IP desbanido.'); reload(); } catch (x) { fail(x); } });
          $('#ig', box).addEventListener('submit', (e) => { e.preventDefault(); planFlow('fail2ban', 'ignore', { ip: $('#ig-i', box).value.trim() }, { done: reload }).catch(fail); });
          $('#ig-me', box).addEventListener('click', async () => { try { const u = await X.get('ufw', 'status'); if (u.client && u.client.ip) $('#ig-i', box).value = u.client.ip; else toast('IP não detectado.', true); } catch (x) { fail(x); } });
          bindSvc(box, 'fail2ban', 'action', 'Fail2Ban');
        }
      },
      {
        id: 'params', label: 'Parâmetros', async render(box) {
          const jails = await X.get('fail2ban', 'jails');
          box.innerHTML = `<div class="row"><label>Escopo<select id="sc"><option value="">Globais ([DEFAULT])</option>${jails.map((j) => `<option value="${esc(j.name)}">Jail: ${esc(j.name)}</option>`).join('')}</select></label></div><div id="pbox"></div>`;
          const draw = async () => {
            const jail = $('#sc', box).value;
            const d = await X.get('fail2ban', 'params', jail ? { scope: 'jail', jail } : { scope: 'default' });
            paramForm($('#pbox', box), d, { scopeNote: `<p class="muted small">Arquivo: <code>${esc(d.file)}</code></p>`, apply: (changes, dryRun) => X.post('fail2ban', 'params', { scope: jail ? 'jail' : 'default', jail, changes, dryRun }), reload: draw });
          };
          $('#sc', box).addEventListener('change', () => draw().catch(fail)); await draw();
        }
      },
      { id: 'files', label: 'Arquivos', render: (box) => fileEditor(box, 'fail2ban') }
    ]);
  }
};

// ---------- AuditD ----------
VIEWS.auditd = {
  title: 'AuditD', sub: 'Regras de auditoria, auditd.conf e relatórios', host: true,
  async render(el) {
    el.innerHTML = '<div id="at"></div>';
    tabs($('#at', el), [
      {
        id: 'rules', label: 'Regras', async render(box) {
          const [s, r, presets] = await Promise.all([X.get('auditd', 'status'), X.get('auditd', 'rules'), X.get('auditd', 'presets')]);
          const reload = () => this.render(box);
          box.innerHTML = `<div class="card">${svcBar(s.service)}<div class="kvline" style="margin-top:6px"><span><b>enabled</b>${esc(s.enabled)}${s.immutable ? ' (imutável: exige reboot)' : ''}</span><span><b>failure</b>${esc(s.failure)}</span><span><b>backlog</b>${esc(s.backlog)}/${esc(s.backlogLimit)}</span><span><b>lost</b>${esc(s.lost)}</span><span><b>Regras carregadas</b>${s.loaded.length}</span></div>${s.error ? `<div class="banner err" style="margin-top:8px">${esc(s.error)}</div>` : ''}<div class="btn-row w"><button class="primary" id="au-load">Carregar regras (augenrules --load)</button><button data-svc="restart" class="danger">Restart auditd</button><button data-svc="start">Start</button><button data-svc="enable">Enable</button></div></div>
          ${r.files.length ? r.files.map((f, fi) => `<div class="card"><h2 class="mono">${esc(f.file)}</h2>${f.rules.length ? `<div class="tablewrap"><table><tbody>${f.rules.map((x, i) => `<tr><td class="mono">${esc(x.raw)}</td><td class="w nowrap"><button class="sm danger" data-f="${fi}" data-i="${i}">Excluir</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Sem regras.</p>'}</div>`).join('') : '<div class="banner info">Nenhum arquivo em /etc/audit/rules.d. Crie um na aba Arquivos (ex.: srvvaamonde.rules).</div>'}
          ${r.files.length ? `<div class="grid g2 w"><div class="card"><h2>Nova regra de arquivo (watch)</h2><form id="wr" class="form-grid"><label class="full">Arquivo de regras<select id="wr-f">${r.files.map((f) => `<option>${esc(f.file)}</option>`).join('')}</select></label><label class="span2">Caminho<input id="wr-p" placeholder="/etc/ssh/sshd_config" required></label><label>Permissões<input id="wr-m" value="wa"></label><label>Chave (-k)<input id="wr-k" placeholder="sshd_config_changes" required></label><div class="full btn-row"><button class="primary" type="submit">Revisar e adicionar</button></div></form></div><div class="card"><h2>Conjuntos prontos</h2><form id="ps" class="form-grid"><label class="full">Arquivo de regras<select id="ps-f">${r.files.map((f) => `<option>${esc(f.file)}</option>`).join('')}</select></label><label class="full">Conjunto<select id="ps-p">${presets.map((p) => `<option value="${esc(p.id)}">${esc(p.label)} (${p.rules.length})</option>`).join('')}</select></label><div class="full btn-row"><button class="primary" type="submit">Revisar e adicionar</button></div></form></div></div>` : ''}
          <div class="card"><h2>Regras carregadas no kernel</h2>${s.loaded.length ? `<pre class="out">${esc(s.loaded.join('\n'))}</pre>` : '<p class="muted">Nenhuma.</p>'}</div>`;
          bindSvc(box, 'auditd', 'service', 'AuditD');
          $('#au-load', box).addEventListener('click', async () => { try { const x = await X.post('auditd', 'load'); showOutput('augenrules --load', (x.check ? x.check + '\n' : '') + x.output, x.ok); reload(); } catch (e) { fail(e); } });
          $$('[data-i]', box).forEach((b) => b.addEventListener('click', () => { const f = r.files[Number(b.dataset.f)], x = f.rules[Number(b.dataset.i)]; planFlow('auditd', 'rule', { file: f.file, action: 'delete', idx: x.idx, raw: x.raw }, { title: 'Excluir regra', done: reload }).catch(fail); }));
          const wr = $('#wr', box); if (wr) wr.addEventListener('submit', (e) => { e.preventDefault(); planFlow('auditd', 'rule', { file: $('#wr-f', box).value, action: 'add', path: $('#wr-p', box).value.trim(), perms: $('#wr-m', box).value.trim(), key: $('#wr-k', box).value.trim() }, { done: reload }).catch(fail); });
          const ps = $('#ps', box); if (ps) ps.addEventListener('submit', (e) => { e.preventDefault(); planFlow('auditd', 'rule', { file: $('#ps-f', box).value, action: 'add', preset: $('#ps-p', box).value }, { done: reload }).catch(fail); });
        }
      },
      { id: 'params', label: 'auditd.conf', async render(box) { const d = await X.get('auditd', 'params'); paramForm(box, d, { scopeNote: `<p class="muted small">Arquivo: <code>${esc(d.file)}</code> — gravar reinicia o auditd.</p>`, apply: (changes, dryRun) => X.post('auditd', 'params', { changes, dryRun }), reload: () => this.render(box) }); } },
      {
        id: 'rep', label: 'Relatórios e busca', async render(box) {
          box.innerHTML = `<div class="card"><h2>Relatórios (aureport)</h2><div class="btn-row">${[['keys', 'Por chave'], ['auth', 'Autenticações'], ['login', 'Logins'], ['accounts', 'Contas'], ['summary', 'Resumo geral']].map(([k, l]) => `<button data-r="${k}">${l}</button>`).join('')}</div></div><div class="card"><h2>Buscar eventos (ausearch)</h2><form id="se" class="row"><label>Por<select id="se-t"><option value="key">Chave (-k)</option><option value="file">Arquivo (-f)</option><option value="user">Usuário (-ua)</option></select></label><label class="grow">Valor<input id="se-v" required placeholder="sshd_config_changes"></label><button class="primary" type="submit">Buscar</button></form></div><div id="rep-out"></div>`;
          const out = (t, ok = true, extra = '') => { $('#rep-out', box).innerHTML = `<div class="card">${extra}<pre class="out" style="max-height:60vh">${esc(t || '(sem resultados)')}</pre></div>`; };
          $$('[data-r]', box).forEach((b) => b.addEventListener('click', async () => { try { const r = await X.get('auditd', 'report', { kind: b.dataset.r }); out(r.text); } catch (e) { fail(e); } }));
          $('#se', box).addEventListener('submit', async (e) => { e.preventDefault(); try { const r = await X.get('auditd', 'search', { [$('#se-t', box).value]: $('#se-v', box).value.trim() }); out(r.text, true, `<p class="muted small">${r.total} linhas (mostrando as últimas 250)</p>`); } catch (x) { fail(x); } });
        }
      },
      { id: 'files', label: 'Arquivos', render: (box) => fileEditor(box, 'auditd') }
    ]);
  }
};
