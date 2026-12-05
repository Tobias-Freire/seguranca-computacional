#!/usr/bin/env bash
# Teste de fumaça da contramedida: fail2ban bane o atacante após poucas falhas e o
# bloqueio é efetivo dentro do laboratório.
# Uso: tests/smoke/test_hardened.sh [--help]
set -uo pipefail

if [[ "${1:-}" == "--help" ]]; then
  sed -n '2,4p' "$0" | sed 's/^# //'
  exit 0
fi

cd "$(dirname "$0")/../.."
ATTACKER1_IP=172.30.0.21
ATTACKER2_IP=172.30.0.22
falhas=0

verifica() {  # verifica <descrição> <comando...>
  local descricao=$1
  shift
  if "$@" >/dev/null 2>&1; then
    echo "OK    $descricao"
  else
    echo "FALHA $descricao"
    falhas=$((falhas + 1))
  fi
}

hardened_rodando() { docker compose ps --status running --services | grep -qx hardened-ssh; }

forca_bruta() {  # dispara falhas suficientes para o ban (nenhuma senha da lista é válida)
  docker compose exec -T "$1" hydra -l alice -P /attack/wordlists/demo_passwords.txt \
    -t 4 -W 1 ssh://hardened-ssh
}

status_jail() { docker compose exec -T hardened-ssh fail2ban-client status sshd; }
ip_banido() { status_jail | grep -q "$1"; }
porta_alcancavel() { docker compose exec -T "$1" nc -zv -w 3 hardened-ssh 22; }
unban_tudo() { docker compose exec -T hardened-ssh fail2ban-client unban --all; }

verifica "hardened-ssh em execução" hardened_rodando

echo "-> disparando força bruta a partir de attacker1 (espera-se ban)"
forca_bruta attacker1 >/dev/null 2>&1
sleep 5

verifica "fail2ban baniu o IP do attacker1" ip_banido "$ATTACKER1_IP"
verifica "attacker1 não alcança mais a porta 22" bash -c '! docker compose exec -T attacker1 nc -zv -w 3 hardened-ssh 22'
verifica "attacker2 (outro IP) não foi banido" bash -c "! docker compose exec -T hardened-ssh fail2ban-client status sshd | grep -q $ATTACKER2_IP"
verifica "attacker2 ainda alcança a porta 22" porta_alcancavel attacker2

echo "-> unban --all"
unban_tudo >/dev/null 2>&1
sleep 2
verifica "após unban, attacker1 volta a alcançar a porta 22" porta_alcancavel attacker1

exit $((falhas > 0))
