'use strict';
// Tela de login: POST /api/login e redireciona para o painel.
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('err'); err.textContent = '';
  try {
    const r = await fetch('/api/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'ussh' },
      body: JSON.stringify({ username: document.getElementById('u').value.trim(), password: document.getElementById('p').value })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { err.textContent = d.error || 'Falha no login.'; return; }
    location.href = '/index.html';
  } catch (x) { err.textContent = 'Não foi possível conectar ao painel.'; }
});
