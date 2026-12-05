# Diário do projeto

## 2026-11-24: Parte 1 (fundação do repositório)

- Criados `.gitignore`, `.env.example`, `Makefile`, `lab/allowed_targets.txt`, `pyproject.toml` (ruff/black), README e docs iniciais.
- Decisão: `data/samples/` é versionado (plano B da demo); o restante de `data/` é ignorado.

## 2026-11-24: Parte 2 (rede lab_net e honeypot Cowrie)

- Tag fixada: `cowrie/cowrie:3.1.8` (mais recente estável em 24/11). A imagem é distroless (sem shell); `etc` e `var` são volumes.
- `docker-compose.yml`: `lab_net` interna (172.30.0.0/24), sem `ports:`. IPs fixos: honeypot .10, attacker1 .21.
- Problema: o Cowrie lê `userdb.txt` como ASCII; um comentário com acentos fez o arquivo ser ignorado (todos os logins falhavam). Solução: arquivo só em ASCII.
- Permissões: o Cowrie roda como uid 999; `make up` aplica `chmod 777` nos volumes de log e downloads.
- Verificação: `tests/smoke/test_phase1.sh` (7 checks) passa.

## 2026-11-24: Parte 3 (atacante base, listas e força bruta)

- `attack/bruteforce.sh` valida o alvo na lista branca (correspondência exata) antes de qualquer tráfego; recusa retorna código 2. Equivalente Python em `attack/allowlist.py`.
- Wordlists: 30 usuários e 270 senhas, com as 4 credenciais válidas do honeypot em posições diferentes.
- Desempenho do Hydra contra o Cowrie: 4 tarefas ≈ 3 tentativas/s; 16 tarefas ≈ 21 tentativas/s. A lista completa (30 x 270) leva ≈ 6 min com 16 tarefas; por isso o padrão é 16 e os cenários da demo devem usar listas menores.
- O Hydra para de testar um usuário depois de achar a senha; com os 4 usuários válidos e 270 senhas leva ≈ 20 s e encontra as 4 credenciais.
- `attacker2` adicionado (172.30.0.22). Testes: `attack/tests/test_bruteforce.sh` (11 checks) e `attack/tests/test_allowlist.py`.

## 2026-11-24: Parte 4 (bot pós-login e servidor de sample.sh)

- `attack/post_login_bot.py`: `build_plan(profile, rng, fileserver)` é pura e determinística (mesma semente, mesma sequência); sessões usam shell interativo do Paramiko para preservar o diretório entre `wget`, `chmod` e `./sample.sh`.
- **Descoberta importante:** o `wget` do Cowrie 3.1.8 só baixa de IPs *globais* (lista `BLOCKED_IPS` fixa no código, proteção contra SSRF) e não usa o DNS do Docker. Solução: rede `payload_net` interna (203.0.114.0/29, sem rota para fora) onde `attacker1` serve o `sample.sh` (alias `lab-fileserver`), e `extra_hosts` no honeypot para resolver o nome.
- O Cowrie limita `wget` a 5 por minuto por host; desligado em `[shell]` do `cowrie.cfg` para que os cenários repitam downloads.
- Verificado: `file_download` com SHA-256 igual ao do `sample.sh` (`b3a7705a...`), arquivo em `data/cowrie/downloads` com modo 644 (sem execução), 7 sessões seguidas geram 7 downloads, duas execuções com `--seed 5` geram a mesma sequência de comandos.
- Observação: o `./sample.sh` no shell emulado imprime o conteúdo do arquivo e o Cowrie o registra como mais um `command.input`; nada é executado de fato.
- Ambiente de testes no host: `python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt`.

## 2026-12-05: Partes 5 a 12 (orquestrador, pipeline, painel, contramedida, demo)

### Parte 5 — Orquestrador de cenários
- `attack/run_scenario.py`: lê YAML (`name`, `steps[]` com `type` bruteforce/post_login/sleep/reset_fail2ban), valida **todos** os alvos na lista branca antes de executar, agrupa passos `parallel` consecutivos e grava início/fim em `data/analysis/scenarios.jsonl`. Executor injetável → testável sem Docker.
- Cenários `baseline`, `distributed` (dois IPs em paralelo), `stealth`. `make attack SCENARIO=<nome>`.

### Parte 6 — Analyzer: modelos, SQLite, ingestão
- Pacote `analyzer/` achatado (é o próprio pacote) para `python -m analyzer` rodar da raiz.
- `models.py` (pydantic por eventid), `db.py` (esquema R20 + `line_hash UNIQUE` + `sensor`, WAL), `ingest.py` (offset persistido, tail com rotação por inode/truncamento por tamanho, linha parcial, lotes de 1.000, `INSERT OR IGNORE`).
- Idempotência verificada; benchmark de 50 mil eventos acima de 5.000 eventos/s.

### Parte 7 — Métricas, classificação, relatório, CLI
- `queries.py` (todas as métricas de R23, com filtro opcional por `src_ip`), `classify.py` (precedência dropper > intruder > bruteforcer > scanner; fronteira 4 vs 5 falhas; limiar configurável), `report.py` (Markdown sem depender de `tabulate`; `export --csv`). CLI `ingest`/`report`/`export`. Limiares documentados em ARQUITETURA.

### Parte 8 — Dashboard
- Streamlit em `host_net`, publicado só em `127.0.0.1:8501`, lê o SQLite por volume somente leitura. `data.py` (cache com TTL = `DASHBOARD_REFRESH`), `charts.py` (plotly). Modo apresentação e modo replay (`REPLAY_DB`). Filtro por origem reduz as tabelas; série temporal com marcas de cenário; origens com nome do container; replay de sessão; arquivos capturados. Testes com `streamlit.testing.v1.AppTest`. 100 mil eventos: consultas em ~0,25 s.

### Parte 9 — hardened-ssh com fail2ban
- Debian + OpenSSH + fail2ban + iptables-nft + rsyslog. `jail.local` renderizado por `envsubst` com as `F2B_*`; ação `iptables-multiport` com `REJECT --reject-with tcp-reset` (connection refused imediato). `backend=polling` (sem inotify/journald no container). Ban roda no container (`cap_add: NET_ADMIN`, sem `privileged`). Usuários `alice`/`bob` com senha forte do `.env`; `weakuser` só com `HARDENED_WEAK_USER=1`. Smoke test `tests/smoke/test_hardened.sh`. `pam_faillock`/`pam_pwquality` documentados.

### Parte 10 — against_hardened, ingestão do hardened, experimento
- Cenário `against_hardened` começa com `reset_fail2ban` (unban --all). `ingest_hardened.py` converte `auth.log` (Failed/Accepted password) e `fail2ban.log` (Ban/Unban) para o esquema comum com `sensor='hardened'`; idempotente por `line_hash`. `models.py` ganhou os eventids `ssh.login.*` e `fail2ban.*`. `experiment.py` (tentativas até o ban, tempo até o ban, tentativas após o ban, senhas testadas hardened vs honeypot). CLI `ingest-hardened`/`experiment`. Verificado com amostras: 5 tentativas até o ban, cowrie+hardened no mesmo banco.

### Parte 11 — Comparativo no painel
- Seção de comparativo em `app.py` + `charts.ban_comparison` (tentativas acumuladas honeypot vs hardened, linha vertical no instante do ban) + tabela do experimento. Aviso quando não há dados do hardened. Testes com AppTest e banco de amostra com ban.

### Parte 12 — Demo, plano B, documentação
- `scripts/demo.sh` (`make demo`, opções `--pause`/`--fast`): ambiente → baseline → painel → against_hardened → resumo. Rodada completa gravada em `data/samples/` (cowrie_sample.json, hardened_auth.log, hardened_fail2ban.log, scenarios.jsonl, honeypot.db para replay). `docs/ROTEIRO_DEMO.md` (minuto a minuto + plano B), `docs/RESULTADOS.md` (tabelas + limitações), README completo. `tests/e2e/test_demo.sh` (modo `--fast`). `ruff`/`black` aplicados.
- Observação: os checks que exigem o laboratório de pé (docker compose, hydra, fail2ban, curl ao painel) estão marcados no `todo.md`; o restante é coberto por testes automatizados (pytest/AppTest) e amostras.
