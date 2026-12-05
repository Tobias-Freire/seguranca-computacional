#!/usr/bin/env bash
# Teste ponta a ponta (requer Docker): sobe o laboratório, roda a demo em modo --fast e
# verifica os critérios de aceite (eventos de cada tipo, ban registrado, painel respondendo,
# nenhuma porta publicada além de 127.0.0.1:8501).
# Uso: tests/e2e/test_demo.sh [--help]
set -uo pipefail

if [[ "${1:-}" == "--help" ]]; then
  sed -n '2,5p' "$0" | sed 's/^# //'
  exit 0
fi

cd "$(dirname "$0")/../.."
DB=data/analysis/honeypot.db
falhas=0

verifica() {
  local descricao=$1
  shift
  if "$@" >/dev/null 2>&1; then
    echo "OK    $descricao"
  else
    echo "FALHA $descricao"
    falhas=$((falhas + 1))
  fi
}

echo "-> executando a demo em modo --fast"
bash scripts/demo.sh --fast

sql() { python3 -c "import sqlite3,sys;print(sqlite3.connect('$DB').execute(sys.argv[1]).fetchone()[0])" "$1"; }

tem_evento() { [ "$(sql "SELECT COUNT(*) FROM events WHERE eventid='$1'")" -gt 0 ]; }

verifica "eventos cowrie.login.failed"        tem_evento cowrie.login.failed
verifica "eventos cowrie.login.success"       tem_evento cowrie.login.success
verifica "eventos cowrie.command.input"       tem_evento cowrie.command.input
verifica "eventos cowrie.session.file_download" tem_evento cowrie.session.file_download
verifica "ban registrado (fail2ban.ban)"      tem_evento fail2ban.ban
verifica "dois sensores no banco" bash -c "[ \"\$(python3 -c \"import sqlite3;print(sqlite3.connect('$DB').execute('SELECT COUNT(DISTINCT sensor) FROM events').fetchone()[0])\")\" -ge 2 ]"

verifica "painel responde 200" bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8501)\" = 200 ]"

porta_indevida() {
  docker compose ps --format '{{.Ports}}' | tr ',' '\n' | grep -- '->' \
    | grep -v '127.0.0.1:8501->'
}
if porta_indevida | grep -q .; then
  echo "FALHA porta publicada indevidamente:"; porta_indevida
  falhas=$((falhas + 1))
else
  echo "OK    nenhuma porta publicada além de 127.0.0.1:8501"
fi

exit $((falhas > 0))
