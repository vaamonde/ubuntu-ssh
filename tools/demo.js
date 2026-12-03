'use strict';
// Modo demonstração: sobe um servidor Ubuntu SIMULADO (porta 2222) e o painel (porta 8090), já com o servidor cadastrado.  npm run demo
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createMock } = require('./mock-server');

(async () => {
  const data = process.env.DATA_DIR || fs.mkdtempSync(path.join(os.tmpdir(), 'ussh-demo-'));
  process.env.DATA_DIR = data;
  fs.mkdirSync(data, { recursive: true });
  const mock = await createMock({ port: Number(process.env.MOCK_PORT || 2222), hostKeyFile: path.join(data, 'mock_host_key') });
  const hostsFile = path.join(data, 'hosts.json');
  if (!fs.existsSync(hostsFile)) {
    fs.mkdirSync(data, { recursive: true });
    fs.writeFileSync(hostsFile, JSON.stringify({ hosts: [{ id: 'demo', name: 'ubuntu-demo (simulado)', host: '127.0.0.1', port: mock.port || 2222, username: 'ubuntu', auth: 'password', keyId: '', sudo: 'password', notes: 'Servidor simulado: senha ubuntu123', fingerprint: '' }] }, null, 2), { mode: 0o600 });
  }
  console.log('Servidor SSH simulado em 127.0.0.1:' + (mock.port || 2222) + '  (usuário ubuntu / senha ubuntu123, sudo com a mesma senha)');
  require('../server').start();
})();
