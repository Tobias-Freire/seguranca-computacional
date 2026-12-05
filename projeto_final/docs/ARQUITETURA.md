# Arquitetura

## Visão geral

O laboratório sobe com um único `docker compose up` e tem quatro blocos:

1. **Honeypot** (`cowrie/cowrie`): escuta SSH na porta 2222 dentro da `lab_net`
   (rede interna, sem rota para a internet) e grava tudo em `data/cowrie/log/cowrie.json`.
2. **Atacantes** (`attacker1`, `attacker2`): imagem Debian com Hydra e Paramiko. Executam
   força bruta (`bruteforce.sh`), sessões pós-login (`post_login_bot.py`) e cenários
   (`run_scenario.py`). Cada container serve o `sample.sh` inofensivo em `:8000`.
3. **Analyzer** (`analyzer`): acompanha o `cowrie.json` (tail) e ingere em
   `data/analysis/honeypot.db` (SQLite, modo WAL). Troca dados apenas por volume.
4. **Dashboard** (`dashboard`): Streamlit, publica somente em `127.0.0.1:8501` e lê o
   SQLite por volume somente leitura.

O servidor `hardened-ssh` (OpenSSH real com fail2ban) demonstra a contramedida.

## Redes

- `lab_net` (`internal: true`, `172.30.0.0/24`): honeypot, atacantes, hardened e analyzer.
  Sem publicação de portas no host.
- `payload_net` (`internal: true`, `203.0.114.0/29`): rede auxiliar só para o `wget` do
  Cowrie, que recusa baixar de IPs privados e não usa o DNS do Docker. Nenhum pacote sai dela.
- `host_net` (não interna): exclusiva do dashboard, para publicar em `127.0.0.1:8501`.

## Pipeline de ingestão

- Modelos `pydantic` por `eventid` em `analyzer/models.py`; cada linha JSON é normalizada
  para a tabela `events`. Eventos desconhecidos entram só com os campos comuns e `raw_json`.
- Idempotência: coluna `line_hash` (SHA-256 da linha) com `UNIQUE` e `INSERT OR IGNORE`.
- Tail tolerante a rotação (inode) e truncamento (tamanho), com deslocamento persistido em
  `ingest_state`. Linhas parciais no fim do arquivo aguardam a próxima passagem.
- Lotes de ~1.000 linhas (`executemany`); meta de ≥ 5.000 eventos/s.

## Esquema SQLite

- `events(id, ts, session, eventid, src_ip, username, password, command, url, sha256,
  sensor, raw_json, line_hash)` com índices em `ts`, `src_ip` e `eventid`.
- `sessions(session, src_ip, start_ts, end_ts, duration_s, login_success, client_version,
  behavior)`, recalculada a partir de `events`.
- A coluna `sensor` separa `cowrie` de `hardened` (ingestão do `auth.log`/`fail2ban.log`).

## Classificação de sessões

Regras puras em `analyzer/classify.py`, com precedência decrescente:

| Classe | Regra | Limiar |
|---|---|---|
| `dropper` | baixou ao menos um arquivo (`session.file_download`) | — |
| `intruder` | autenticou com sucesso (`login.success`) | — |
| `bruteforcer` | acumulou falhas de login na sessão | `F2B_MAXRETRY`-equivalente: **5** falhas (configurável via `Thresholds.bruteforce_failed`) |
| `scanner` | apenas sondou (poucas tentativas, sem sucesso nem download) | caso padrão |

A precedência garante que uma sessão que baixa um arquivo após autenticar seja `dropper`,
não `intruder`. A fronteira do `bruteforcer` é exatamente 5 falhas (4 falhas → `scanner`).

## Contramedida e política de senhas

O serviço `hardened-ssh` é um OpenSSH real (Debian) com fail2ban:

- **sshd** (`hardened/sshd_config`): `PasswordAuthentication yes` (é o que o ataque explora),
  `PermitRootLogin no`, `MaxAuthTries 3`, `LoginGraceTime 20`, `LogLevel VERBOSE`. O log vai
  para `/var/log/auth.log` via rsyslog.
- **fail2ban** (`hardened/fail2ban/jail.local.template`, renderizado pelo entrypoint com
  `envsubst`): jail `sshd` com `maxretry=F2B_MAXRETRY`, `findtime=F2B_FINDTIME`,
  `bantime=F2B_BANTIME` (padrão 5/60/300, do `.env`). A ação é `iptables-multiport` com
  `blocktype=REJECT` (icmp-port-unreachable), então o atacante banido recebe *connection
  refused* imediatamente. (Não se usa `--reject-with tcp-reset`: a `actionban` do
  `iptables-multiport` não adiciona `-p tcp` e, com `iptables-nft`, o tcp-reset exige TCP,
  o que faria a regra de ban falhar silenciosamente.) O `backend=polling` evita depender de
  inotify/journald no container.
- O ban roda **dentro do container** (`cap_add: NET_ADMIN`, sem `privileged`), manipulando o
  `iptables-nft` local. Não toca no host, preservando o isolamento e a reprodutibilidade.
- **Senhas (R35):** os usuários de teste `alice` e `bob` recebem a senha forte
  `HARDENED_PASSWORD`. O usuário de senha fraca (`weakuser:123456`) só existe quando
  `HARDENED_WEAK_USER=1`, usado no cenário `against_hardened` em fase separada.

### pam_faillock e pam_pwquality (R37)

Complementos possíveis à contramedida, documentados mas não obrigatórios:

- **`pam_faillock`**: bloqueia a *conta* (não o IP) após N falhas de autenticação, somando
  tentativas de origens diferentes. Ativável em `/etc/pam.d/common-auth` com
  `auth required pam_faillock.so preauth deny=5 unlock_time=300`. Fica opcional (*should*)
  porque, no laboratório, o bloqueio por IP do fail2ban já demonstra a contramedida e evita
  travar as contas de teste entre execuções.
- **`pam_pwquality`**: impõe senhas fortes no momento da troca (comprimento, classes de
  caracteres). Como as senhas de teste são definidas pelo `.env` (já fortes), ele é apenas
  documentado como a política que garante o pressuposto de senhas fortes em produção.

O fail2ban (bloqueio por IP, efeito imediato na rede) e o `pam_faillock` (bloqueio por conta)
são complementares: o primeiro corta o tráfego do atacante; o segundo protege a conta mesmo
sob ataque distribuído.
