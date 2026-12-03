# Ubuntu SSH Manager

Software satélite do **Ubuntu Log** (mesma skin): cliente **SSH via navegador** e painel de configuração dos serviços do curso
[ubuntu-2604](https://github.com/vaamonde/ubuntu-2604): **OpenSSH Server, TCP Wrappers, UFW, Fail2Ban e AuditD**, com chaves SSH, usuários, 2FA (Google TOTP), logs e dashboard.

> **Projeto acadêmico (versão 1, para homologação).** Segurança básica (login, perfis, CSRF, hash scrypt, TOFU do host), sem pretensão comercial ou empresarial. Veja "Limitações".

## Requisitos e instalação
- Node.js 18+ (testado no 22)
- `npm install`
- `npm start` → http://127.0.0.1:8090 (usuário `admin` / senha `admin`; a troca é obrigatória no primeiro acesso)

## Teste sem servidor real (modo demonstração)
`npm run demo` sobe um Ubuntu **simulado** (SSH em 127.0.0.1:2222, usuário `ubuntu`, senha `ubuntu123`, sudo com a mesma senha) e o painel já com ele cadastrado.
`npm test` executa 110 verificações ponta a ponta contra o simulador.

## Como funciona
O painel roda na sua máquina e **conecta por SSH** nos servidores cadastrados. Os comandos usam `sudo -S` (senha só na memória) ou `sudo -n`/root. Arquivos são enviados para `/tmp` e instalados com `install`; antes de gravar o painel mostra o **diff**, valida (`sshd -t`, `fail2ban-client -t`, `ufw reload`…) e cria backup `.bkp-AAAAMMDD-HHMMSS` no servidor, com restauração pela interface.

## Telas
| Tela | Recursos |
|---|---|
| Dashboard | Pontuação de segurança, serviços, autenticação 24 h, IPs/usuários atacados, bloqueios UFW, jails, eventos do auditd, 2FA/chaves por usuário, portas, checklist |
| Servidores / Terminal | Cadastro, conexão (senha, chave, passphrase, TOTP, sudo), terminal xterm.js |
| OpenSSH | ~35 parâmetros (recomendado × efetivo × drop-in), `sshd -T`, PAM, editor de arquivos, serviço |
| TCP Wrappers | Regras allow/deny (ordem, log spawn), `tcpdmatch`, verificação de libwrap |
| UFW | Regras, políticas, log, habilitar com **rollback automático**, backup |
| Fail2Ban | Jails, banir/desbanir, whitelist, parâmetros globais e por jail |
| AuditD | Regras (watch e conjuntos prontos), `auditd.conf`, `augenrules --load`, relatórios e busca |
| Usuários do sistema | Criar/alterar/bloquear/excluir, grupos, shell, liberar SSH (AllowUsers/AllowGroups) |
| Chaves SSH | Gerar (ed25519/rsa/ecdsa), importar, exportar (admin), `authorized_keys` com `from=` e restrições, correção de permissões |
| 2FA TOTP | Instalar pacote, QR/segredo por usuário, assistente com diff (chave+senha+TOTP, etc.) |
| Logs / Histórico | journal, auth.log, ufw, fail2ban, audit, TCP Wrappers; trilha de ações do painel |

Perfis: **Leitor** (só consulta), **Operador** (altera servidores e usa o terminal), **Administrador** (também gerencia servidores, usuários do painel e exporta chaves).

## Variáveis de ambiente
`HOST` (127.0.0.1), `PORT` (8090), `DATA_DIR` (./data), `ALLOWED_HOSTS`, `TLS_KEY`/`TLS_CERT` (HTTPS), `COOKIE_SECURE=1`.

## Proteções contra perda de acesso
Avisos para AllowUsers/AllowGroups, `PasswordAuthentication no` sem chave, mudança de porta/ssh.socket, UFW sem regra do SSH, 2FA sem configurar o usuário de conexão; o canal do terminal respeita `MaxSessions 2` (fila de 1 comando por vez).

## Limitações (conhecidas e aceitas nesta versão)
- Chaves privadas do cofre ficam em `DATA_DIR/keys` (permissão 600), sem criptografia adicional.
- Sessões em memória; sem 2FA no próprio painel; HTTP por padrão (use só em localhost ou ative TLS).
- Comportamentos do Ubuntu 26.04 real (ssh.socket, libwrap, journal) foram validados apenas contra o simulador: homologue em uma VM.

## Estrutura
`server.js` · `lib/` (ssh, auth, store, editores de .conf) · `lib/svc/` (um módulo por serviço) · `public/` (SPA) · `tools/` (simulador, demo, testes)

Licença: ver `LICENSE`.
