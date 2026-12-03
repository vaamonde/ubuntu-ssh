'use strict';
// Telas: Usuários do sistema, Chaves SSH, 2FA TOTP, Logs, Histórico, Usuários do painel, Minha conta.
window.VIEWS = window.VIEWS || {};

// ---------- Usuários do sistema ----------
VIEWS.users = {
  title: 'Usuários do sistema', sub: 'Criar/alterar usuários e controlar quem pode entrar por SSH (AllowUsers/AllowGroups)', host: true,
  async render(el, act) {
    act.innerHTML = '<label class="chk"><input type="checkbox" id="u-all"> mostrar usuários de sistema</label> <button class="primary w" id="u-new">Novo usuário</button>';
    let data;
    const draw = async () => {
      data = await X.get('users', 'list', $('#u-all', act).checked ? { all: 1 } : {});
      const s = data.sshd || {};
      el.innerHTML = `<div class="card"><div class="tablewrap"><table><thead><tr><th>Usuário</th><th>UID</th><th>Grupos</th><th>Shell</th><th>Situação</th><th></th></tr></thead><tbody>${data.users.map((u) => `<tr><td><b>${esc(u.name)}</b>${u.isMe ? ' <span class="tag">conexão do painel</span>' : ''}<div class="small muted">${esc(u.gecos)}</div></td><td>${u.uid}</td><td class="small">${esc(u.groups.join(', '))}</td><td class="mono small">${esc(u.shell)}</td><td>${u.locked ? '<span class="badge st-bad">bloqueado</span> ' : ''}${u.ssh && u.ssh.allowed ? '<span class="badge st-ok">SSH liberado</span> ' : `<span class="badge st-warn" title="${esc(u.ssh ? u.ssh.reason : '')}">SSH negado</span> `}${u.sudo ? '<span class="badge">sudo</span> ' : ''}${u.keys ? `<span class="badge st-ok">${u.keys} chave(s)</span> ` : '<span class="badge st-unknown">sem chave</span> '}${u.totp ? '<span class="badge st-ok">2FA</span>' : '<span class="badge st-unknown">sem 2FA</span>'}${!u.passwordSet && !u.locked ? ' <span class="badge st-warn">sem senha</span>' : ''}</td><td class="nowrap w">${u.name === 'root' ? '' : `<button class="sm" data-e="${esc(u.name)}">Editar</button>${u.system ? '' : ` <button class="sm danger" data-d="${esc(u.name)}">Excluir</button>`}`}</td></tr>`).join('')}</tbody></table></div></div>${s.allowUsers || s.allowGroups ? `<p class="muted small">AllowUsers: <code>${esc(s.allowUsers || '—')}</code> · AllowGroups: <code>${esc(s.allowGroups || '—')}</code></p>` : ''}`;
      $$('[data-e]', el).forEach((b) => b.addEventListener('click', () => form(data.users.find((u) => u.name === b.dataset.e))));
      $$('[data-d]', el).forEach((b) => b.addEventListener('click', async () => {
        const v = await promptBox('Excluir usuário ' + b.dataset.d, [{ id: 'home', label: 'Remover também o diretório home', type: 'checkbox' }], 'Excluir', 'Esta ação não pode ser desfeita.');
        if (!v) return; try { await X.post('users', 'delete', { username: b.dataset.d, removeHome: v.home }); toast('Usuário excluído.'); draw(); } catch (e) { fail(e); }
      }));
    };
    const form = (u) => {
      const sel = u ? u.groups : [];
      showModal(`<h2>${u ? 'Editar ' + esc(u.name) : 'Novo usuário'}</h2><form id="uf" class="form-grid" style="margin-top:10px">
        ${u ? '' : '<label>Usuário<input id="uf-n" required placeholder="vaamonde"></label>'}<label>Nome completo<input id="uf-g" value="${esc(u ? u.gecos : '')}"></label>
        <label>Shell<select id="uf-s">${data.shells.map((s) => `<option${(u ? u.shell : '/bin/bash') === s ? ' selected' : ''}>${esc(s)}</option>`).join('')}</select></label>
        <label>${u ? 'Nova senha (vazio = manter)' : 'Senha (vazio = conta bloqueada)'}<input id="uf-p" type="password" autocomplete="new-password"></label>
        <label class="full">Grupos suplementares<div class="chips">${data.groups.map((g) => `<label class="chk"><input type="checkbox" data-g="${esc(g)}"${sel.includes(g) ? ' checked' : ''}> ${esc(g)}</label>`).join('')}</div></label>
        <label class="chk full"><input type="checkbox" id="uf-ssh"${u ? (u.ssh && u.ssh.allowed ? ' checked' : '') : ' checked'}> Liberar acesso SSH (adiciona ao AllowUsers/AllowGroups, se existirem)</label>
        ${u ? `<label class="chk"><input type="checkbox" id="uf-l"${u.locked ? ' checked' : ''}> Conta bloqueada</label><label class="chk"><input type="checkbox" id="uf-x"> Forçar troca de senha no próximo login</label>` : ''}
        <div class="full btn-row"><button class="primary" type="submit">Salvar</button><button type="button" data-close>Cancelar</button></div></form>`, (m, close) => {
        $('#uf', m).addEventListener('submit', async (e) => {
          e.preventDefault();
          const groups = $$('[data-g]', m).filter((c) => c.checked).map((c) => c.dataset.g), pw = $('#uf-p', m).value;
          try {
            if (!u) { const r = await X.post('users', 'create', { username: $('#uf-n', m).value.trim(), gecos: $('#uf-g', m).value, shell: $('#uf-s', m).value, password: pw, groups, sshAllow: $('#uf-ssh', m).checked }); toast('Usuário criado.' + (r.sshdChanged ? ' sshd_config atualizado.' : '')); }
            else {
              const b = { username: u.name, gecos: $('#uf-g', m).value, shell: $('#uf-s', m).value, groups, locked: $('#uf-l', m).checked, sshAllow: $('#uf-ssh', m).checked };
              if (pw) b.password = pw; if ($('#uf-x', m).checked) b.expire = true;
              const r = await X.post('users', 'update', b); toast('Alterado: ' + r.changed.join(', '));
            }
            close(); draw();
          } catch (x) { fail(x); }
        });
      });
    };
    $('#u-all', act).addEventListener('change', () => draw().catch(fail));
    $('#u-new', act).addEventListener('click', () => form());
    await draw();
  }
};

// ---------- Chaves SSH ----------
VIEWS.keys = {
  title: 'Chaves SSH', sub: 'Cofre de chaves do painel e authorized_keys dos usuários do servidor',
  async render(el) {
    el.innerHTML = '<div id="kt"></div>';
    const admin = state.me.role === 'admin';
    tabs($('#kt', el), [
      {
        id: 'vault', label: 'Cofre de chaves', async render(box) {
          const keys = await X.get('keys', 'vault'); const reload = () => this.render(box);
          box.innerHTML = `<div class="btn-row w"><button class="primary" id="k-gen">Gerar par de chaves</button><button id="k-imp">Importar chave privada</button></div>${keys.length ? keys.map((k) => `<div class="card"><div class="sec-title"><div><h2>${esc(k.name)}</h2><span class="muted small">${esc(k.type)}${k.bits ? ' ' + k.bits : ''} · ${k.encrypted ? 'com passphrase' : 'sem passphrase'} · criada em ${fmtT(k.created)}</span></div><div class="btn-row w">${admin ? `<button class="sm" data-pv="${esc(k.id)}">Exportar privada</button>` : ''}<button class="sm danger" data-kd="${esc(k.id)}">Excluir</button></div></div><div class="small mono muted">${esc(k.fingerprint)}</div><div class="codebox"><code>${esc(k.publicKey)}</code>${copyBtn(k.publicKey)}</div></div>`).join('') : '<div class="card"><p class="muted">Cofre vazio. As chaves privadas ficam em DATA_DIR/keys com permissão 600 (projeto acadêmico: sem criptografia do cofre).</p></div>'}`;
          $('#k-gen', box).addEventListener('click', async () => {
            const m = showModal(`<h2>Gerar par de chaves</h2><form id="kg" class="form-grid" style="margin-top:10px"><label>Nome<input id="kg-n" required placeholder="chave-admin"></label><label>Tipo<select id="kg-t"><option value="ed25519">ed25519 (recomendado)</option><option value="rsa">rsa</option><option value="ecdsa">ecdsa</option></select></label><label>Bits (rsa/ecdsa)<select id="kg-b"><option>3072</option><option>4096</option><option>2048</option><option>256</option><option>384</option><option>521</option></select></label><label>Comentário<input id="kg-c" placeholder="usuario@maquina"></label><label class="full">Passphrase (opcional, mín. 5)<input id="kg-p" type="password" autocomplete="new-password"></label><div class="full btn-row"><button class="primary" type="submit">Gerar</button><button type="button" data-close>Cancelar</button></div></form>`, (mm, close) => {
              $('#kg', mm).addEventListener('submit', async (e) => { e.preventDefault(); try { await X.post('keys', 'generate', { name: $('#kg-n', mm).value, type: $('#kg-t', mm).value, bits: $('#kg-b', mm).value, comment: $('#kg-c', mm).value, passphrase: $('#kg-p', mm).value }); close(); toast('Chave gerada.'); reload(); } catch (x) { fail(x); } });
            });
            void m;
          });
          $('#k-imp', box).addEventListener('click', () => showModal(`<h2>Importar chave privada</h2><form id="ki" class="form-grid" style="margin-top:10px"><label>Nome<input id="ki-n" required></label><label>Passphrase (se protegida)<input id="ki-p" type="password"></label><label class="full">Chave privada (OpenSSH/PEM)<textarea id="ki-k" rows="8" class="mono" required placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label><div class="full btn-row"><button class="primary" type="submit">Importar</button><button type="button" data-close>Cancelar</button></div></form>`, (mm, close) => {
            $('#ki', mm).addEventListener('submit', async (e) => { e.preventDefault(); try { await X.post('keys', 'import', { name: $('#ki-n', mm).value, passphrase: $('#ki-p', mm).value, privateKey: $('#ki-k', mm).value }); close(); toast('Chave importada.'); reload(); } catch (x) { fail(x); } });
          }));
          $$('[data-kd]', box).forEach((b) => b.addEventListener('click', async () => { if (await confirmBox('Excluir chave', '<p>Excluir a chave privada do cofre? Não há como recuperar.</p>', 'Excluir', true)) { try { await X.post('keys', 'delete', { id: b.dataset.kd }); reload(); } catch (e) { fail(e); } } }));
          $$('[data-pv]', box).forEach((b) => b.addEventListener('click', async () => { if (!(await confirmBox('Exportar chave privada', '<p>A chave privada será exibida na tela. Guarde com cuidado.</p>', 'Exibir', true))) return; try { const r = await X.post('keys', 'private', { id: b.dataset.pv }); showModal(`<h2>${esc(r.name)} — chave privada</h2><div class="btn-row">${copyBtn(r.privateKey)}</div><pre class="out">${esc(r.privateKey)}</pre><div class="btn-row"><button class="primary" data-close>Fechar</button></div>`); } catch (e) { fail(e); } }));
        }
      },
      {
        id: 'auth', label: 'authorized_keys no servidor', async render(box) {
          if (!needConnection(box)) return;
          const ul = await X.get('users', 'list'); const vault = await X.get('keys', 'vault');
          box.innerHTML = `<div class="row"><label>Usuário do servidor<select id="ak-u">${ul.users.filter((u) => u.name !== 'root' || true).map((u) => `<option${u.name === lsGet('ussh.aku') ? ' selected' : ''}>${esc(u.name)}</option>`).join('')}</select></label></div><div id="ak-b"></div>`;
          const draw = async () => {
            const user = $('#ak-u', box).value; lsSet('ussh.aku', user);
            const d = await X.get('keys', 'authorized', { user });
            $('#ak-b', box).innerHTML = `${d.problems.length ? `<div class="banner warn"><b>Permissões que o StrictModes pode recusar:</b><ul class="warnlist">${d.problems.map((p) => `<li>${esc(p)}</li>`).join('')}</ul><button class="w" id="ak-fix">Corrigir permissões</button></div>` : ''}<div class="card"><h2>${esc(d.home)}/.ssh/authorized_keys</h2>${d.keys.length ? `<div class="tablewrap"><table><thead><tr><th>Tipo</th><th>Impressão digital</th><th>Comentário</th><th>Opções</th><th></th></tr></thead><tbody>${d.keys.map((k) => `<tr><td>${esc(k.valid ? k.type : 'inválida')}</td><td class="mono small">${esc(k.fingerprint)}</td><td>${esc(k.comment)}</td><td class="mono small">${esc(k.options)}</td><td class="w"><button class="sm danger" data-rm="${k.idx}">Remover</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Sem chaves.</p>'}</div>
            <div class="card w"><h2>Autorizar uma chave</h2><form id="ak-f" class="form-grid"><label class="span2">Chave do cofre<select id="ak-v"><option value="">— colar abaixo —</option>${vault.map((k) => `<option value="${esc(k.id)}">${esc(k.name)} (${esc(k.type)})</option>`).join('')}</select></label><label class="full">Ou chave pública<textarea id="ak-p" rows="2" class="mono" placeholder="ssh-ed25519 AAAA… comentário"></textarea></label><label class="span2">Restringir origem (from=)<input id="ak-from" placeholder="172.16.1.0/24"></label><div class="full chips"><label class="chk"><input type="checkbox" data-o="no-port-forwarding"> no-port-forwarding</label><label class="chk"><input type="checkbox" data-o="no-agent-forwarding"> no-agent-forwarding</label><label class="chk"><input type="checkbox" data-o="no-X11-forwarding"> no-X11-forwarding</label><label class="chk"><input type="checkbox" data-o="no-pty"> no-pty</label></div><div class="full btn-row"><button class="primary" type="submit">Adicionar</button></div></form></div>`;
            const fx = $('#ak-fix', box); if (fx) fx.addEventListener('click', async () => { try { await X.post('keys', 'authorized', { action: 'fixperms', user }); toast('Permissões corrigidas.'); draw(); } catch (e) { fail(e); } });
            $$('[data-rm]', box).forEach((b) => b.addEventListener('click', async () => { const k = d.keys.find((x) => x.idx === Number(b.dataset.rm)); if (!(await confirmBox('Remover chave', `<p>Remover <code>${esc(k.fingerprint)}</code> de ${esc(user)}?</p>`, 'Remover', true))) return; try { await X.post('keys', 'authorized', { action: 'remove', user, idx: k.idx, line: k.line }); draw(); } catch (e) { fail(e); } }));
            $('#ak-f', box).addEventListener('submit', async (e) => {
              e.preventDefault(); const options = { from: $('#ak-from', box).value.trim() }; $$('[data-o]', box).forEach((c) => { options[c.dataset.o] = c.checked; });
              try { await X.post('keys', 'authorized', { action: 'add', user, keyId: $('#ak-v', box).value, publicKey: $('#ak-p', box).value, options }); toast('Chave autorizada.'); draw(); } catch (x) { fail(x); }
            });
          };
          $('#ak-u', box).addEventListener('change', () => draw().catch(fail)); await draw();
        }
      }
    ]);
  }
};

// ---------- 2FA TOTP ----------
VIEWS.totp = {
  title: '2FA — Google Authenticator (TOTP)', sub: 'libpam-google-authenticator + PAM + sshd_config', host: true,
  async render(el) {
    const draw = async () => {
      const s = await X.get('totp', 'status');
      el.innerHTML = `<div class="grid g3"><div class="card"><div class="muted small">Pacote</div>${s.package.installed ? `<span class="badge st-ok">instalado</span> <span class="small muted">${esc(s.package.version)}</span>` : '<span class="badge st-bad">não instalado</span>'}${s.package.installed ? '' : '<div class="btn-row w"><button class="primary sm" id="t-inst">Instalar</button></div>'}</div><div class="card"><div class="muted small">2FA no SSH</div>${s.enabled ? '<span class="badge st-ok">habilitado</span>' : s.partial ? '<span class="badge st-warn">parcial</span>' : '<span class="badge st-unknown">desabilitado</span>'}<div class="small muted" style="margin-top:4px">PAM: ${s.pam ? (s.pam.totp ? 'ativo' + (s.pam.nullok ? ' (nullok)' : '') : 'inativo') : 'n/d'} · Métodos: ${esc(s.sshd.methods || '—')}</div></div><div class="card"><div class="muted small">Relógio do servidor</div>${s.timeSync == null ? 'n/d' : s.timeSync ? '<span class="badge st-ok">sincronizado</span>' : '<span class="badge st-bad">sem sincronia</span>'}<div class="small muted" style="margin-top:4px">TOTP depende da hora correta.</div></div></div>
      <div class="card"><h2>Usuários</h2><div class="tablewrap"><table><tbody>${s.users.map((u) => `<tr><td><b>${esc(u.name)}</b>${u.isMe ? ' <span class="tag">conexão do painel</span>' : ''}</td><td>${u.totp ? '<span class="badge st-ok">2FA configurado</span>' : '<span class="badge st-unknown">sem 2FA</span>'}</td><td class="nowrap w">${u.totp ? `<button class="sm" data-show="${esc(u.name)}">Ver QR / códigos</button> <button class="sm" data-new="${esc(u.name)}">Gerar novo</button> <button class="sm danger" data-rm="${esc(u.name)}">Remover</button>` : `<button class="sm primary" data-setup="${esc(u.name)}">Configurar</button>`}</td></tr>`).join('')}</tbody></table></div></div>
      <div class="card w"><h2>Assistente: habilitar / desabilitar no SSH</h2><form id="tw" class="form-grid"><label class="span2">Modo<select id="tw-m">${Object.entries(s.modes).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join('')}</select></label><label class="chk"><input type="checkbox" id="tw-n"> nullok (usuários sem 2FA ainda entram)</label><div class="full btn-row"><button type="submit" class="primary" data-act="enable">Revisar e habilitar</button><button type="button" data-act="disable" id="tw-dis">Revisar e desabilitar</button></div></form><p class="muted small">Edita <code>/etc/ssh/sshd_config</code> e <code>/etc/pam.d/sshd</code> com diff e backups. Configure o 2FA do usuário de conexão antes de habilitar, e mantenha uma sessão aberta para testar em outra.</p></div>`;
      const inst = $('#t-inst', el); if (inst) inst.addEventListener('click', async () => { inst.disabled = true; try { const r = await X.post('totp', 'install'); showOutput('Instalação', r.output, r.ok); draw(); } catch (e) { fail(e); inst.disabled = false; } });
      const qr = (r) => showModal(`<h2>2FA de ${esc(r.user)}</h2><div class="grid" style="grid-template-columns:auto 1fr"><div class="qr" data-nofocus>${r.qr}</div><div><p>Escaneie no Google Authenticator (ou digite o segredo):</p><div class="codebox"><code>${esc(r.secret)}</code>${copyBtn(r.secret)}</div><p class="small muted">Códigos de emergência (uso único):</p><pre class="out">${esc(r.scratch.join('\n'))}</pre></div></div><div class="btn-row"><button class="primary" data-close>Fechar</button></div>`);
      const setup = async (u, force) => { try { const r = await X.post('totp', 'setup', { user: u, force }); qr(r); draw(); } catch (e) { fail(e); } };
      $$('[data-setup]', el).forEach((b) => b.addEventListener('click', () => setup(b.dataset.setup, false)));
      $$('[data-new]', el).forEach((b) => b.addEventListener('click', async () => { if (await confirmBox('Novo segredo', '<p>O aplicativo atual deixará de funcionar para este usuário.</p>', 'Gerar', true)) setup(b.dataset.new, true); }));
      $$('[data-show]', el).forEach((b) => b.addEventListener('click', async () => { try { qr(await X.post('totp', 'show', { user: b.dataset.show })); } catch (e) { fail(e); } }));
      $$('[data-rm]', el).forEach((b) => b.addEventListener('click', async () => { if (await confirmBox('Remover 2FA', `<p>Remover o 2FA de <b>${esc(b.dataset.rm)}</b>?</p>`, 'Remover', true)) { try { await X.post('totp', 'remove', { user: b.dataset.rm }); draw(); } catch (e) { fail(e); } } }));
      const wiz = async (mode) => {
        const body = { mode: $('#tw-m', el).value, nullok: $('#tw-n', el).checked };
        try {
          const r = await X.post('totp', mode, Object.assign({ dryRun: true }, body));
          const go = async (confirmLockout) => { const x = await X.post('totp', mode, Object.assign({ confirmLockout }, body)); toast('2FA ' + (mode === 'enable' ? 'habilitado' : 'desabilitado') + '. ' + (x.reload && !x.reload.ok ? 'Reload falhou: ' + x.reload.output : 'ssh recarregado.')); draw(); };
          showModal(`<h2>${mode === 'enable' ? 'Habilitar' : 'Desabilitar'} 2FA — revisão</h2>${warnHtml(r.warnings)}<h3>sshd_config</h3>${diffHtml(r.diffs.sshd)}${r.sshdTest ? testHtml(r.sshdTest) : ''}<h3>/etc/pam.d/sshd</h3>${diffHtml(r.diffs.pam)}<div class="btn-row"><button class="primary" id="tw-ok"${r.sshdTest && !r.sshdTest.ok ? ' disabled' : ''}>Aplicar</button><button data-close>Cancelar</button></div>`, (m, close) => {
            $('#tw-ok', m).addEventListener('click', async (e) => { e.target.disabled = true; try { await go(false); close(); } catch (x) { if (x.status === 409 && await confirmBox('Risco de perder o acesso', `<p>${esc(x.message)}</p>`, 'Aplicar mesmo assim', true)) { try { await go(true); close(); } catch (y) { fail(y); e.target.disabled = false; } } else { if (x.status !== 409) fail(x); e.target.disabled = false; } } });
          }, true);
        } catch (e) { fail(e); }
      };
      $('#tw', el).addEventListener('submit', (e) => { e.preventDefault(); wiz('enable'); });
      $('#tw-dis', el).addEventListener('click', () => wiz('disable'));
    };
    await draw();
  }
};

// ---------- Logs ----------
VIEWS.logs = {
  title: 'Logs do servidor', sub: 'Leitura via sudo/tail/journalctl — filtros: termos separados por espaço; -termo exclui', host: true,
  async render(el) {
    const src = await X.get('logs', 'sources');
    el.innerHTML = `<div class="filters"><label>Fonte<select id="l-s">${src.map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join('')}</select></label><label>Linhas<select id="l-n"><option>200</option><option>500</option><option>1000</option><option>2000</option></select></label><label class="grow">Filtro<input id="l-q" placeholder="Failed password -invalid"></label><label class="chk"><input type="checkbox" id="l-auto"> atualizar a cada 5 s</label><button class="primary" id="l-go">Carregar</button></div><div id="l-info" class="muted small"></div><div class="logbox" id="l-box"></div>`;
    let timer = null;
    const load = async () => {
      try {
        const r = await X.get('logs', 'read', { src: $('#l-s', el).value, n: $('#l-n', el).value, q: $('#l-q', el).value });
        $('#l-info', el).textContent = r.error ? '' : `${r.source} — ${r.total} linha(s)`;
        const box = $('#l-box', el); const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
        box.innerHTML = r.error ? `<div class="banner warn">${esc(r.error)}</div>` : r.lines.map((l) => `<span class="logline ${l.sev}">${esc(l.text)}</span>`).join('') || '<p class="muted" style="padding:10px">Sem linhas.</p>';
        if (atEnd || !timer) box.scrollTop = box.scrollHeight;
      } catch (e) { fail(e); }
    };
    $('#l-go', el).addEventListener('click', load); $('#l-s', el).addEventListener('change', load); $('#l-q', el).addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
    $('#l-auto', el).addEventListener('change', (e) => { if (timer) { clearInterval(timer); timer = null; } if (e.target.checked) timer = setInterval(load, 5000); });
    await load();
    return () => { if (timer) clearInterval(timer); };
  }
};

// ---------- Histórico ----------
VIEWS.history = {
  title: 'Histórico do painel', sub: 'Todas as ações realizadas (sem senhas nem segredos)',
  async render(el) {
    const h = await api('/api/history', { query: { limit: 500 } });
    el.innerHTML = `<div class="filters"><label class="grow">Filtro<input id="h-q" placeholder="usuário, servidor, ação…"></label></div><div class="card"><div class="tablewrap"><table><thead><tr><th>Quando</th><th>Usuário</th><th>Servidor</th><th>Ação</th><th>Detalhe</th></tr></thead><tbody id="h-b"></tbody></table></div></div>`;
    const draw = () => { const q = $('#h-q', el).value.toLowerCase(); $('#h-b', el).innerHTML = h.filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q)).map((x) => `<tr><td class="nowrap small">${fmtT(x.t)}</td><td>${esc(x.user)}</td><td>${esc(x.host || '')}</td><td><span class="tag">${esc(x.action)}</span></td><td class="small">${esc(x.detail || '')}${x.backup ? `<div class="muted mono">backup: ${esc(x.backup)}</div>` : ''}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">Sem registros.</td></tr>'; };
    $('#h-q', el).addEventListener('input', draw); draw();
  }
};

// ---------- Usuários do painel ----------
VIEWS.panelusers = {
  title: 'Usuários do painel', sub: 'Perfis: Leitor (somente consulta) · Operador (altera servidores) · Administrador (tudo)', role: 'admin',
  async render(el, act) {
    act.innerHTML = '<button class="primary" id="pu-new">Novo usuário</button>';
    const roles = [['viewer', 'Leitor'], ['operator', 'Operador'], ['admin', 'Administrador']];
    const draw = async () => {
      const l = await api('/api/panel/users');
      el.innerHTML = `<div class="card"><div class="tablewrap"><table><thead><tr><th>Usuário</th><th>Perfil</th><th>Situação</th><th>Último login</th><th></th></tr></thead><tbody>${l.map((u) => `<tr><td><b>${esc(u.username)}</b></td><td>${esc(u.roleLabel)}</td><td>${u.disabled ? '<span class="badge st-bad">desativado</span>' : '<span class="badge st-ok">ativo</span>'}${u.mustChange ? ' <span class="badge st-warn">troca de senha pendente</span>' : ''}</td><td class="small">${fmtT(u.lastLogin)}</td><td class="nowrap"><button class="sm" data-e="${esc(u.username)}">Editar</button> ${u.username === state.me.username ? '' : `<button class="sm danger" data-d="${esc(u.username)}">Excluir</button>`}</td></tr>`).join('')}</tbody></table></div></div>`;
      $$('[data-e]', el).forEach((b) => b.addEventListener('click', () => form(l.find((u) => u.username === b.dataset.e))));
      $$('[data-d]', el).forEach((b) => b.addEventListener('click', async () => { if (await confirmBox('Excluir usuário', `<p>Excluir <b>${esc(b.dataset.d)}</b> do painel?</p>`, 'Excluir', true)) { try { await api('/api/panel/users/delete', { method: 'POST', body: { username: b.dataset.d } }); draw(); } catch (e) { fail(e); } } }));
    };
    const form = (u) => showModal(`<h2>${u ? 'Editar ' + esc(u.username) : 'Novo usuário do painel'}</h2><form id="pf" class="form-grid" style="margin-top:10px">${u ? '' : '<label>Usuário<input id="pf-u" required></label>'}<label>Perfil<select id="pf-r">${roles.map(([k, v]) => `<option value="${k}"${u && u.role === k ? ' selected' : ''}>${v}</option>`).join('')}</select></label><label>${u ? 'Nova senha (vazio = manter)' : 'Senha'}<input id="pf-p" type="password" autocomplete="new-password"${u ? '' : ' required'}></label>${u ? `<label class="chk"><input type="checkbox" id="pf-d"${u.disabled ? ' checked' : ''}> Desativado</label>` : ''}<div class="full btn-row"><button class="primary" type="submit">Salvar</button><button type="button" data-close>Cancelar</button></div></form><p class="muted small">Senha: mínimo exigido pelo painel (8+ caracteres). O usuário troca a senha no primeiro login.</p>`, (m, close) => {
      $('#pf', m).addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          if (u) { const b = { username: u.username, role: $('#pf-r', m).value, disabled: $('#pf-d', m).checked }; if ($('#pf-p', m).value) b.password = $('#pf-p', m).value; await api('/api/panel/users/update', { method: 'POST', body: b }); }
          else await api('/api/panel/users', { method: 'POST', body: { username: $('#pf-u', m).value.trim(), password: $('#pf-p', m).value, role: $('#pf-r', m).value } });
          close(); draw();
        } catch (x) { fail(x); }
      });
    });
    $('#pu-new', act).addEventListener('click', () => form());
    await draw();
  }
};

// ---------- Minha conta ----------
VIEWS.profile = {
  title: 'Minha conta', sub: 'Senha de acesso ao painel',
  async render(el) {
    const me = state.me;
    el.innerHTML = `${me.mustChange ? '<div class="banner warn"><b>Troca de senha obrigatória.</b> Defina uma nova senha para continuar usando o painel com segurança.</div>' : ''}<div class="grid g2"><div class="card"><h2>Perfil</h2><div class="kvline" style="flex-direction:column"><span><b>Usuário</b>${esc(me.username)}</span><span><b>Perfil</b>${esc(me.roleLabel)}</span><span><b>Último login</b>${fmtT(me.lastLogin)}</span></div></div><div class="card"><h2>Trocar senha</h2><form id="pw" class="form-grid"><label class="full">Senha atual<input id="pw-c" type="password" autocomplete="current-password" required></label><label class="full">Nova senha (8+ caracteres)<input id="pw-n" type="password" autocomplete="new-password" required></label><label class="full">Repita a nova senha<input id="pw-r" type="password" autocomplete="new-password" required></label><div class="full btn-row"><button class="primary" type="submit">Alterar senha</button></div></form></div></div>`;
    $('#pw', el).addEventListener('submit', async (e) => {
      e.preventDefault();
      if ($('#pw-n', el).value !== $('#pw-r', el).value) return toast('As senhas novas não conferem.', true);
      try { await api('/api/password', { method: 'POST', body: { current: $('#pw-c', el).value, next: $('#pw-n', el).value } }); toast('Senha alterada.'); state.me = await api('/api/me'); location.hash = '#/dashboard'; route(); } catch (x) { fail(x); }
    });
  }
};
