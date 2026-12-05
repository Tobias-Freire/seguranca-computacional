#!/usr/bin/env bash
# Roteiro automatizado da demonstração: ataque -> captura -> painel -> contramedida -> resumo.
#
# Uso: scripts/demo.sh [--pause] [--fast] [--help]
#   --pause  espera ENTER entre as etapas (apresentação ao vivo)
#   --fast   reduz as esperas (para teste automatizado)
set -euo pipefail

PAUSE=0
FAST=0
for arg in "$@"; do
  case "$arg" in
    --pause) PAUSE=1 ;;
    --fast) FAST=1 ;;
    -h | --help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "ERRO: opção desconhecida '$arg'" >&2; exit 1 ;;
  esac
done

cd "$(dirname "$0")/.."
DB=data/analysis/honeypot.db
ESPERA_INGESTAO=$([ "$FAST" = 1 ] && echo 3 || echo 8)
# Usa o Python do .venv quando existir (onde estão as dependências); senão, o do sistema.
PY="python3"
[ -x .venv/bin/python ] && PY=".venv/bin/python"

etapa() { echo; echo "===== $* ====="; }
pausa() { [ "$PAUSE" = 1 ] && read -rp "  (ENTER para continuar) " _ || true; }

aguarda_servico() {  # aguarda <serviço> <tentativas>
  local servico=$1 tentativas=${2:-30}
  for _ in $(seq "$tentativas"); do
    docker compose ps --status running --services 2>/dev/null | grep -qx "$servico" && return 0
    sleep 1
  done
  echo "ERRO: serviço '$servico' não subiu" >&2
  return 1
}

etapa "0/5 Preparando o ambiente"
test -f .env || cp .env.example .env
mkdir -p data/cowrie/log data/cowrie/downloads data/hardened/log data/analysis
chmod 777 data/cowrie/log data/cowrie/downloads
LAB_UID=$(id -u) LAB_GID=$(id -g) docker compose up -d --build
aguarda_servico honeypot
aguarda_servico hardened-ssh
aguarda_servico dashboard
pausa

etapa "1/5 Cenário baseline no honeypot (força bruta + sessão pós-login)"
$PY attack/run_scenario.py baseline
sleep "$ESPERA_INGESTAO"  # dá tempo ao analyzer de ingerir
pausa

etapa "2/5 Painel ao vivo"
echo "  Abra: http://127.0.0.1:8501"
echo "  Cartões, série temporal, top 10, origens, comandos capturados e o arquivo com SHA-256."
pausa

etapa "3/5 Ataque ao hardened-ssh (fail2ban)"
$PY attack/run_scenario.py against_hardened
sleep "$ESPERA_INGESTAO"
$PY -m analyzer ingest-hardened \
  --auth-log data/hardened/log/auth.log \
  --f2b-log data/hardened/log/fail2ban.log \
  --db "$DB"
pausa

etapa "4/5 Resumo: relatório e métricas do experimento"
$PY -m analyzer ingest --log data/cowrie/log/cowrie.json --db "$DB" || true
$PY -m analyzer report --db "$DB" --out reports/relatorio.md
$PY -m analyzer experiment --db "$DB"
echo "  Relatório em reports/relatorio.md"
pausa

etapa "5/5 Fim"
echo "  Painel: http://127.0.0.1:8501  |  Encerrar: make down"
