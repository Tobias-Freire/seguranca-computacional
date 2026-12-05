# Resultados

Os números abaixo vêm da rodada gravada em `data/samples/` (plano B da demo), reproduzível
com `python3 -m analyzer report --db data/samples/honeypot.db`. Numa rodada ao vivo, os
valores são maiores, mas a forma das tabelas e os gráficos são os mesmos. As imagens em
`docs/img/` são exportadas do painel durante o ensaio.

![Painel do honeypot SSH](img/painel.png)

## Honeypot (Cowrie)

**Resumo da amostra:** 26 eventos, 11 tentativas de login, 2 sucessos, 2 origens, 4 sessões,
1 arquivo baixado.

**Top usuários (tentativas):**

| usuário | tentativas |
|---|---|
| admin | 4 |
| root | 4 |
| oracle, pi, ubuntu, … | 1 cada |

**Top senhas:** `123456`, `admin`, `admin1`, `pi`, `root`, … (as 4 credenciais válidas do
honeypot aparecem entre as mais tentadas).

**Classificação das sessões (regras, ver ARQUITETURA):**

| sessão | origem | comportamento |
|---|---|---|
| s1 | 198.51.100.10 | dropper (entrou e baixou arquivo) |
| s2 | 198.51.100.11 | bruteforcer (≥ 5 falhas) |
| s3 | 198.51.100.10 | scanner (sondou e saiu) |
| s4 | 198.51.100.11 | intruder (entrou, sem download) |

**Arquivo capturado:** `sample.sh`, SHA-256 `b3a7705a…`, em `data/cowrie/downloads` com modo
644 (sem execução). Nunca é executado.

## Contramedida (hardened-ssh + fail2ban)

Métricas do experimento (`python3 -m analyzer experiment --db data/samples/honeypot.db`):

| métrica | valor (amostra) |
|---|---|
| Tentativas até o ban | 5 |
| Tempo até o ban (s) | 5,0 |
| Tentativas bloqueadas após o ban | 0 |
| Senhas testadas (hardened) | 6 |
| Senhas testadas (honeypot) | 11 |

Com `maxretry=5`, `findtime=60` e `bantime=300` (padrão do `.env`), o IP do atacante é banido
após 5 falhas e passa a receber *connection refused*. No honeypot, sem contramedida, todas as
tentativas seguem sendo aceitas e registradas — daí a diferença no número de senhas testadas.

## Desempenho

- Ingestão: benchmark de 50 mil eventos acima de 5.000 eventos/s (teste `slow`).
- Painel: as consultas agregadas sobre 100 mil eventos rodam em ~0,25 s (meta ≤ 3 s).

## Limitações

- Os ataques são **sintéticos** (gerados por nós): as estatísticas não representam o tráfego
  real da internet.
- O Cowrie é de **interação média**; um atacante sofisticado pode identificá-lo como honeypot.
- O **bloqueio por IP** do fail2ban não protege contra ataques distribuídos de baixa
  frequência (vários IPs, poucas tentativas cada). O `pam_faillock` (bloqueio por conta)
  complementaria essa lacuna — documentado em ARQUITETURA, ativação opcional.
- Extensões fora do escopo: exposição controlada à internet em VM descartável, GeoIP real,
  integração com ELK/Grafana, consulta de hashes no VirusTotal, honeypot Telnet ativo.
