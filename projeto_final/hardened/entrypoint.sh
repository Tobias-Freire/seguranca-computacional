#!/bin/sh
# Prepara e inicia o OpenSSH e o fail2ban do servidor endurecido.
set -eu

F2B_MAXRETRY="${F2B_MAXRETRY:-5}"
F2B_FINDTIME="${F2B_FINDTIME:-60}"
F2B_BANTIME="${F2B_BANTIME:-300}"
HARDENED_USERS="${HARDENED_USERS:-alice bob}"
HARDENED_PASSWORD="${HARDENED_PASSWORD:-Str0ng-P@ssw0rd-2026!}"
HARDENED_WEAK_USER="${HARDENED_WEAK_USER:-0}"
export F2B_MAXRETRY F2B_FINDTIME F2B_BANTIME

echo "[entrypoint] renderizando jail.local (maxretry=$F2B_MAXRETRY findtime=$F2B_FINDTIME bantime=$F2B_BANTIME)"
envsubst '${F2B_MAXRETRY} ${F2B_FINDTIME} ${F2B_BANTIME}' \
    < /etc/fail2ban/jail.local.template > /etc/fail2ban/jail.local

create_user() {
    user="$1"
    password="$2"
    if ! id "$user" >/dev/null 2>&1; then
        useradd --create-home --shell /bin/bash "$user"
    fi
    echo "${user}:${password}" | chpasswd
    echo "[entrypoint] usuário '$user' pronto"
}

for user in $HARDENED_USERS; do
    create_user "$user" "$HARDENED_PASSWORD"
done

# Usuário de senha fraca apenas em cenário separado (R35).
if [ "$HARDENED_WEAK_USER" = "1" ]; then
    create_user weakuser 123456
    echo "[entrypoint] ATENÇÃO: weakuser com senha fraca habilitado"
fi

# Chaves de host e arquivos de log que o fail2ban acompanha.
ssh-keygen -A >/dev/null
touch /var/log/auth.log /var/log/fail2ban.log

echo "[entrypoint] iniciando rsyslog e sshd"
rsyslogd
/usr/sbin/sshd

echo "[entrypoint] iniciando fail2ban (primeiro plano)"
exec fail2ban-server -f -x
