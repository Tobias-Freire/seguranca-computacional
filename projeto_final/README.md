# Honeypot SSH com painel de ataques e contramedida

Projeto final de Segurança Computacional (UFPB). Laboratório isolado em Docker em que
atacantes controlados fazem força bruta (Hydra) e sessões pós-login (Paramiko) contra um
honeypot Cowrie. Os logs JSON são ingeridos em SQLite por um `analyzer` e exibidos em um
painel Streamlit quase em tempo real. Um servidor OpenSSH real com fail2ban (`hardened-ssh`)
demonstra a contramedida, e `make demo` executa o ciclo completo em ≤ 7 min.

Equipe: Tobias Freire e Luis Antonio.

## Arquitetura

Veja [docs/ARQUITETURA.md](docs/ARQUITETURA.md). Em resumo:

- **honeypot** (Cowrie): SSH na 2222, rede interna, grava `data/cowrie/log/cowrie.json`.
- **attacker1/2**: Hydra + Paramiko; servem o `sample.sh` inofensivo em `:8000`.
- **hardened-ssh**: OpenSSH + fail2ban (ban por IP via iptables, `cap_add: NET_ADMIN`).
- **analyzer**: tail do `cowrie.json` → SQLite (`data/analysis/honeypot.db`).
- **dashboard**: Streamlit, publicado **somente** em `127.0.0.1:8501`, lê o SQLite por volume.

## Pré-requisitos

- Docker Engine e Docker Compose v2
- Make
- Python 3.12 (apenas para rodar os testes e os scripts no host)

Antes da apresentação, baixe/baixe as imagens com antecedência: `docker compose pull` e
`docker compose build` (evita esperar download na hora).

## Uso rápido

```bash
cp .env.example .env
make help          # lista os alvos
make up            # sobe todos os serviços (honeypot, atacantes, hardened, analyzer, painel)
```

Abra o painel em http://127.0.0.1:8501 e dispare um cenário:

```bash
make attack SCENARIO=baseline          # força bruta + sessão pós-login no honeypot
make attack SCENARIO=distributed       # attacker1 e attacker2 em paralelo (dois IPs)
make attack SCENARIO=against_hardened  # ataque ao hardened-ssh (dispara o ban)
make report                            # gera reports/relatorio.md
make demo ARGS="--pause"               # roteiro completo da apresentação
make down                              # derruba os containers
make clean                             # remove containers e dados (preserva data/samples)
```

## Linha de comando do analyzer

```bash
python3 -m analyzer ingest --log data/cowrie/log/cowrie.json   # ingere (idempotente)
python3 -m analyzer report --out reports/relatorio.md          # relatório Markdown
python3 -m analyzer export --csv reports/csv                   # um CSV por métrica
python3 -m analyzer ingest-hardened                            # auth.log + fail2ban.log
python3 -m analyzer experiment                                 # métricas da contramedida
```

## Testes

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
make test                       # suíte pytest (rápida)
make test PYTEST_ARGS="-m slow" # inclui o benchmark de ingestão (≥ 5.000 eventos/s)
```

Testes de fumaça e ponta a ponta (exigem o laboratório de pé):
`tests/smoke/test_phase1.sh`, `tests/smoke/test_hardened.sh`, `tests/e2e/test_demo.sh`.

## Plano B (offline)

Se a rede ou o Docker falharem na apresentação, o painel roda em modo replay a partir de
`data/samples/` (uma rodada completa gravada):

```bash
REPLAY_DB=data/samples/honeypot.db SCENARIOS_LOG=data/samples/scenarios.jsonl \
  streamlit run dashboard/app.py
```

## Segurança

Todo o laboratório roda em redes Docker internas (`lab_net`, `payload_net`). Só o painel
publica porta, e apenas no loopback (`127.0.0.1:8501`). Os scripts de ataque recusam qualquer
alvo fora de `lab/allowed_targets.txt`. Arquivos baixados ficam em `data/cowrie/downloads`
sem permissão de execução e nunca são executados. Nenhum segredo é versionado.

## Solução de problemas

- **Logs não aparecem em `data/cowrie/log`:** o Cowrie roda como uid 999; rode `make up`
  (aplica as permissões) ou `chmod 777 data/cowrie/log data/cowrie/downloads`.
- **Porta 8501 ocupada:** outro processo usa o painel; pare-o ou edite a publicação do
  serviço `dashboard` no `docker-compose.yml`.
- **`wget` do honeypot falha ao resolver `lab-fileserver`:** o Cowrie só baixa de IPs
  globais; o servidor do payload fica na `payload_net` (203.0.114.0/29, interna). Não mude
  essa sub-rede para uma faixa privada.
- **Todos os logins falham no honeypot:** `honeypot/etc/userdb.txt` deve ser só ASCII.
- **fail2ban não bane:** confira `docker compose exec hardened-ssh fail2ban-client status sshd`;
  o container precisa de `cap_add: NET_ADMIN` e do backend `polling` (já configurados).
- **Painel lento ou vazio:** confira se o `analyzer` está de pé (`docker compose ps`) e se o
  banco existe em `data/analysis/honeypot.db`.
- **Preparar imagens antes da demo:** `docker compose pull && docker compose build`.
