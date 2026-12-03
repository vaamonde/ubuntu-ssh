'use strict';
// Telas: Dashboard, Servidores, Terminal SSH.
window.VIEWS = window.VIEWS || {};

VIEWS.dashboard = {
  title: 'Dashboard de segurança', sub: 'Resumo do que foi configurado no servidor ativo', host: true,
  async render(el, act) {
    act.innerHTML = '<button id="d-rf">Atualizar</button>';
    const load = async () => {
      el.innerHTML = '<p class="muted">Coletando dados do servidor (cerca de 60 comandos)…</p>';
      const d = await X.get('dashboard', 'data');
      const stIcon = { ok: '✔', warn: '▲', bad: '✖', unknown: '?' };
      const svc = (name, s, href) => `<a class="card" href="${href}" style="display:block;color:inherit"><div class="muted small">${esc(name)}</div><div style="margin:4px 0">${s ? stBadge(s.active) : '<span class="badge st-unknown">n/d</span>'}</div><div class="small muted">${s ? (s.enabled === 'enabled' ? 'inicia no boot' : esc(s.enabled)) + (s.version ? ' · ' + esc(s.version) : '') : ''}</div></a>`;
      const areas = Object.entries(d.areas).map(([a, c]) => { const t = c.ok + c.warn + c.bad; return `<div class="a"><span>${esc(a)}</span><span class="bar"><i class="i-ok" style="width:${c.ok / t * 100}%"></i><i class="i-warn" style="width:${c.warn / t * 100}%"></i><i class="i-bad" style="width:${c.bad / t * 100}%"></i></span><span class="small muted">${c.ok}/${t}</span></div>`; }).join('');
      const i = d.info || {}, au = d.auth || {}, ub = d.ufwBlocks || {}, fb = Array.isArray(d.fail2ban) ? d.fail2ban : [], u = d.users;
      const totalBanned = fb.reduce((a, j) => a + (j.currentlyBanned || 0), 0);
      el.innerHTML = `
      <div class="card"><div class="score-wrap">${ringSvg(d.score)}<div class="areas">${areas || '<span class="muted">Sem verificações.</span>'}</div><div class="kvline" style="flex-direction:column;min-width:210px"><span><b>Host</b>${esc(i.hostname)}</span><span><b>SO</b>${esc(i.os)}</span><span><b>Kernel</b>${esc(i.kernel)}</span><span><b>Uptime</b>${fmtDur(i.uptime)}</span><span><b>Relógio sincronizado</b>${i.timeSync == null ? 'n/d' : i.timeSync ? 'sim' : '<span class="st-bad">não</span>'}</span><span><b>Seu IP</b>${esc(i.client || '—')}</span></div></div></div>
      <div class="grid g4">${svc('OpenSSH (ssh)', d.services.ssh, '#/openssh')}${svc('Firewall UFW', d.services.ufw, '#/ufw')}${svc('Fail2Ban', d.services.fail2ban, '#/fail2ban')}${svc('AuditD', d.services.auditd, '#/auditd')}</div>
      <div class="kpis">
        <div class="card kpi"><div class="v">${fmtN(au.accepted)}</div><div class="l">Logins aceitos (24 h)</div></div>
        <div class="card kpi"><div class="v st-bad">${fmtN(au.failed)}</div><div class="l">Falhas de autenticação</div></div>
        <div class="card kpi"><div class="v">${fmtN(au.invalid)}</div><div class="l">Usuários inválidos</div></div>
        <div class="card kpi"><div class="v">${fmtN(ub.total)}</div><div class="l">Bloqueios UFW (24 h)</div></div>
        <div class="card kpi"><div class="v">${fmtN(totalBanned)}</div><div class="l">IPs banidos agora (Fail2Ban)</div></div>
        <div class="card kpi"><div class="v">${d.auditd && d.auditd.rules != null ? fmtN(d.auditd.rules) : '—'}</div><div class="l">Regras de auditoria carregadas</div></div>
      </div>
      <div class="grid g2"><div class="card"><h2>Autenticação SSH — últimas 24 h</h2>${au.error ? `<div class="banner warn">${esc(au.error)}</div>` : timelineSvg(au.buckets)}</div><div class="card"><h2>Métodos de login aceitos</h2>${barList(au.methods)}<h2 style="margin-top:14px">Usuários mais atacados</h2>${barList(au.topUsers, { cls: 'bad' })}</div></div>
      <div class="grid g3"><div class="card"><h2>Top IPs com falhas</h2>${barList(au.topIps, { cls: 'bad' })}</div><div class="card"><h2>UFW — bloqueios por porta</h2>${ub.error ? `<p class="muted">${esc(ub.error)}</p>` : barList(ub.topPorts)}<h2 style="margin-top:14px">UFW — origens</h2>${ub.error ? '' : barList(ub.topSrc, { cls: 'bad' })}</div><div class="card"><h2>Fail2Ban por jail</h2>${fb.length ? barList(fb.map((j) => ({ key: j.name + ' (banidos agora)', count: j.currentlyBanned || 0 })).concat(fb.map((j) => ({ key: j.name + ' (total)', count: j.totalBanned || 0 })))) : '<p class="muted">Sem jails ativas.</p>'}</div></div>
      <div class="grid g3"><div class="card"><h2>2FA e chaves por usuário</h2>${u ? `<div class="kvline" style="flex-direction:column"><span><b>Com acesso SSH</b>${u.allowed} de ${u.total}</span><span><b>Com 2FA (TOTP)</b>${u.totp}/${u.allowed}</span><span><b>Com chave pública</b>${u.keys}/${u.allowed}</span><span><b>Com sudo</b>${u.sudo}</span><span><b>Bloqueados</b>${u.locked}</span></div>` : '<p class="muted">n/d</p>'}</div><div class="card"><h2>AuditD — eventos por chave</h2>${d.auditd && d.auditd.keys && d.auditd.keys.length ? barList(d.auditd.keys.slice(0, 8)) : '<p class="muted">Sem eventos.</p>'}</div><div class="card"><h2>Portas em escuta</h2>${d.ports.length ? `<table><tbody>${d.ports.slice(0, 12).map((p) => `<tr><td class="mono">${esc(p.addr)}</td><td><b>${p.port}</b></td><td class="muted">${esc(p.process)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">n/d</p>'}</div></div>
      <div class="card"><h2>Verificações</h2><div class="tablewrap"><table class="chk"><tbody>${d.checks.map((c) => `<tr><td class="st-${c.status}">${stIcon[c.status]} ${esc(c.status === 'ok' ? 'OK' : c.status === 'warn' ? 'Atenção' : c.status === 'bad' ? 'Risco' : 'n/d')}</td><td>${c.href ? `<a href="${esc(c.href)}">${esc(c.title)}</a>` : esc(c.title)}<div class="small muted">${esc(c.area)}</div></td><td class="d">${esc(c.detail)}</td></tr>`).join('')}</tbody></table></div></div>
      <p class="muted small">Gerado em ${fmtT(d.generated)}.</p>`;
    };
    $('#d-rf', act).addEventListener('click', () => load().catch(fail));
    await load();
  }
};

// ---------- Servidores ----------
VIEWS.hosts = {
  title: 'Servidores', sub: 'Cadastro das máquinas Ubuntu que o painel gerencia por SSH',
  async render(el, act) {
    const admin = state.me.role === 'admin';
    if (admin) act.innerHTML = '<button class="primary" id="h-new">Novo servidor</button>';
    const draw = async () => {
      await loadHosts(); renderSide();
      el.innerHTML = state.hosts.length ? `<div class="card"><div class="tablewrap"><table><thead><tr><th>Nome</th><th>Endereço</th><th>Usuário</th><th>Autenticação</th><th>Sudo</th><th>Estado</th><th></th></tr></thead><tbody>${state.hosts.map((h) => `<tr><td><b>${esc(h.name)}</b>${h.notes ? `<div class="small muted">${esc(h.notes)}</div>` : ''}</td><td class="mono">${esc(h.host)}:${h.port}</td><td>${esc(h.username)}</td><td>${h.auth === 'key' ? 'chave pública' : 'senha'}</td><td>${esc(h.sudo)}</td><td>${h.connected ? '<span class="badge st-ok">conectado</span>' : '<span class="badge st-unknown">desconectado</span>'}${h.fingerprint ? `<div class="small muted mono" title="Impressão digital registrada">${esc(h.fingerprint.slice(0, 22))}…</div>` : ''}</td><td class="nowrap"><button class="sm primary" data-a="sel" data-id="${esc(h.id)}">${h.connected ? 'Usar' : 'Conectar'}</button>${admin ? ` <button class="sm" data-a="edit" data-id="${esc(h.id)}">Editar</button> <button class="sm danger" data-a="del" data-id="${esc(h.id)}">Excluir</button>` : ''}</td></tr>`).join('')}</tbody></table></div></div>` : '<div class="card"><p class="muted">Nenhum servidor cadastrado.' + (admin ? ' Clique em "Novo servidor".' : ' Peça a um administrador para cadastrar.') + '</p></div>';
      $$('[data-a]', el).forEach((b) => b.addEventListener('click', async () => {
        const h = state.hosts.find((x) => x.id === b.dataset.id);
        if (b.dataset.a === 'sel') { state.hostId = h.id; lsSet('ussh.host', h.id); renderSide(); if (!h.connected) connectModal(h, draw); else toast('Servidor ativo: ' + h.name); }
        else if (b.dataset.a === 'edit') form(h);
        else if (b.dataset.a === 'del' && await confirmBox('Excluir servidor', `<p>Remover <b>${esc(h.name)}</b> do painel? (Nada é alterado no servidor.)</p>`, 'Excluir', true)) { try { await api('/api/hosts/delete', { method: 'POST', body: { id: h.id } }); draw(); } catch (e) { fail(e); } }
      }));
    };
    const form = async (h) => {
      const keys = await X.get('keys', 'vault').catch(() => []); h = h || { port: 22, auth: 'password', sudo: 'password', username: '' };
      showModal(`<h2>${h.id ? 'Editar' : 'Novo'} servidor</h2><form id="hf" class="form-grid" style="margin-top:10px">
        <label>Nome<input id="hf-name" value="${esc(h.name || '')}" required placeholder="srv-ubuntu"></label><label>Host / IP<input id="hf-host" value="${esc(h.host || '')}" required></label><label>Porta SSH<input id="hf-port" type="number" value="${h.port}"></label>
        <label>Usuário SSH<input id="hf-user" value="${esc(h.username)}" required></label>
        <label>Autenticação<select id="hf-auth"><option value="password"${h.auth === 'password' ? ' selected' : ''}>Senha</option><option value="key"${h.auth === 'key' ? ' selected' : ''}>Chave pública (cofre)</option></select></label>
        <label>Chave do cofre<select id="hf-key"><option value="">—</option>${keys.map((k) => `<option value="${esc(k.id)}"${k.id === h.keyId ? ' selected' : ''}>${esc(k.name)} (${esc(k.type)})</option>`).join('')}</select></label>
        <label>Como obter root<select id="hf-sudo"><option value="password"${h.sudo === 'password' ? ' selected' : ''}>sudo com senha</option><option value="nopasswd"${h.sudo === 'nopasswd' ? ' selected' : ''}>sudo NOPASSWD</option><option value="root"${h.sudo === 'root' ? ' selected' : ''}>conectar como root</option></select></label>
        <label class="span2">Observações<input id="hf-notes" value="${esc(h.notes || '')}"></label>
        ${h.id ? '<label class="chk full"><input type="checkbox" id="hf-rf"> Esquecer a impressão digital do servidor (use se a chave do host mudou)</label>' : ''}
        <div class="full btn-row"><button class="primary" type="submit">Salvar</button><button type="button" data-close>Cancelar</button></div></form>`, (m, close) => {
        $('#hf', m).addEventListener('submit', async (e) => {
          e.preventDefault();
          const body = { id: h.id, name: $('#hf-name', m).value, host: $('#hf-host', m).value, port: $('#hf-port', m).value, username: $('#hf-user', m).value, auth: $('#hf-auth', m).value, keyId: $('#hf-key', m).value, sudo: $('#hf-sudo', m).value, notes: $('#hf-notes', m).value, resetFingerprint: !!($('#hf-rf', m) && $('#hf-rf', m).checked) };
          try { await api(h.id ? '/api/hosts/update' : '/api/hosts', { method: 'POST', body }); close(); draw(); } catch (x) { fail(x); }
        });
      });
    };
    if (admin) $('#h-new', act).addEventListener('click', () => form());
    await draw();
  }
};

// ---------- Terminal SSH ----------
VIEWS.terminal = {
  title: 'Terminal SSH', sub: 'Shell interativo no servidor ativo (usa 1 dos canais; o curso limita MaxSessions a 2)', host: true,
  async render(el) {
    if (state.me.role === 'viewer') { el.innerHTML = '<div class="banner err">O perfil Leitor não pode abrir o terminal.</div>'; return; }
    el.innerHTML = '<div class="term-wrap" id="tw"></div>';
    const t = openTerminal($('#tw', el), state.hostId);
    return () => t.dispose();
  }
};
