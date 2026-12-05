# Servidor OpenSSH real com fail2ban, usado como alvo com contramedida ativa.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server fail2ban iptables rsyslog gettext-base procps iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    # Usa o backend nftables do iptables (padrão do Docker moderno).
    && update-alternatives --set iptables /usr/sbin/iptables-nft \
    && update-alternatives --set ip6tables /usr/sbin/ip6tables-nft

RUN mkdir -p /run/sshd /var/log

COPY sshd_config /etc/ssh/sshd_config
COPY fail2ban/jail.local.template /etc/fail2ban/jail.local.template
COPY rsyslog-auth.conf /etc/rsyslog.d/00-auth.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
