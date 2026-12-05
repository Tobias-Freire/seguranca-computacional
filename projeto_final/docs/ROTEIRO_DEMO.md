# Roteiro da demonstração (6 a 7 min)

Apresentação ao vivo do ciclo **ataque → captura → visualização → bloqueio**. Rode com
`make demo ARGS="--pause"` (pausa entre as etapas) ou siga manualmente os comandos abaixo.
Tudo foi ensaiado para caber em 7 minutos a partir de um laboratório **já construído**
(`docker compose build` feito antes).

## Antes de começar (fora do cronômetro)

- `docker compose pull && docker compose build` com antecedência.
- `make up` e confirmar no painel (http://127.0.0.1:8501) a mensagem "Sem dados ainda".
- Deixar um terminal em `tests/smoke/` e o painel abertos.

## Minuto a minuto

| Tempo | Etapa | Ação | Fala-chave |
|---|---|---|---|
| 0:00–0:45 | Contexto | Mostrar a arquitetura (1 slide ou `docs/ARQUITETURA.md`). | "Atacantes isolados, honeypot Cowrie, análise em SQLite, painel e uma contramedida real." |
| 0:45–2:15 | Baseline | `make attack SCENARIO=baseline`. | "Força bruta com Hydra; as 4 credenciais fracas caem. Depois, um bot executa comandos e baixa um arquivo." |
| 2:15–3:45 | Painel | Mostrar cartões, série por minuto (marca do cenário), top usuários/senhas, origens com o nome do container. | "Quais credenciais tentam primeiro, quantas por minuto e de onde." |
| 3:45–4:30 | Pós-login | Abrir o replay de uma sessão e os arquivos capturados (SHA-256). | "O que fazem após entrar: recon, download do `sample.sh`. Nada é executado de fato." |
| 4:30–6:00 | Contramedida | `make attack SCENARIO=against_hardened`; depois `python3 -m analyzer ingest-hardened`. | "Mesmo ataque, agora contra OpenSSH com fail2ban. Após 5 falhas em 60 s, o IP é banido." |
| 6:00–6:45 | Comparativo | No painel, seção "Comparativo da contramedida": marca do ban e tabela do experimento. `python3 -m analyzer experiment`. | "Tentativas até o ban ≤ 5, tempo até o ban, tentativas bloqueadas depois." |
| 6:45–7:00 | Fecho | `make report` (ou mostrar `reports/relatorio.md`). | "Relatório reproduzível; tudo isolado, sem nada exposto à internet." |

## Se algo falhar (plano B)

- **Docker/rede fora do ar:** usar o modo replay, sem subir containers:
  ```bash
  REPLAY_DB=data/samples/honeypot.db SCENARIOS_LOG=data/samples/scenarios.jsonl \
    streamlit run dashboard/app.py
  ```
  O painel abre com a rodada gravada (honeypot + hardened, com o ban). Todas as seções,
  inclusive o comparativo, funcionam.
- **O cenário trava ou demora:** interromper (Ctrl-C) e seguir pelo modo replay.
- **O ban não aparece a tempo:** mostrar o experimento no replay; explicar `maxretry=5`,
  `findtime=60`, `bantime=300` (ajustáveis no `.env`).
- **Painel não atualiza:** recarregar a página; o cache tem TTL de `DASHBOARD_REFRESH` s.

## Encerramento

`make down` (ou `make clean` para apagar os dados gerados, preservando `data/samples/`).
