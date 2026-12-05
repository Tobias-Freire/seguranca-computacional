"""Métricas do experimento de contramedida (honeypot sem fail2ban vs. hardened com fail2ban)."""

import sqlite3

import pandas as pd

SSH_ATTEMPT = "('ssh.login.failed', 'ssh.login.success')"
COWRIE_ATTEMPT = "('cowrie.login.failed', 'cowrie.login.success')"


def _scalar(conn: sqlite3.Connection, sql: str, params: tuple = ()):
    return conn.execute(sql, params).fetchone()[0]


def first_ban_ts(conn: sqlite3.Connection) -> str | None:
    return _scalar(conn, "SELECT MIN(ts) FROM events WHERE eventid = 'fail2ban.ban'")


def experiment_metrics(conn: sqlite3.Connection) -> dict:
    """Calcula as métricas de R36 a partir dos eventos do hardened e do honeypot."""
    ban_ts = first_ban_ts(conn)
    failed_total = _scalar(conn, "SELECT COUNT(*) FROM events WHERE eventid = 'ssh.login.failed'")
    first_attempt = _scalar(conn, f"SELECT MIN(ts) FROM events WHERE eventid IN {SSH_ATTEMPT}")

    if ban_ts is not None:
        attempts_until_ban = _scalar(
            conn,
            "SELECT COUNT(*) FROM events WHERE eventid = 'ssh.login.failed' AND ts <= ?",
            (ban_ts,),
        )
        attempts_after_ban = _scalar(
            conn,
            "SELECT COUNT(*) FROM events WHERE eventid = 'ssh.login.failed' AND ts > ?",
            (ban_ts,),
        )
        time_to_ban_s = (
            _scalar(conn, "SELECT (julianday(?) - julianday(?)) * 86400.0", (ban_ts, first_attempt))
            if first_attempt
            else None
        )
    else:
        attempts_until_ban = failed_total
        attempts_after_ban = 0
        time_to_ban_s = None

    passwords_hardened = _scalar(
        conn, f"SELECT COUNT(*) FROM events WHERE eventid IN {SSH_ATTEMPT}"
    )
    passwords_honeypot = _scalar(
        conn, f"SELECT COUNT(*) FROM events WHERE eventid IN {COWRIE_ATTEMPT}"
    )

    return {
        "instante_ban": ban_ts,
        "tentativas_ate_ban": attempts_until_ban,
        "tempo_ate_ban_s": round(time_to_ban_s, 2) if time_to_ban_s is not None else None,
        "tentativas_apos_ban": attempts_after_ban,
        "senhas_testadas_hardened": passwords_hardened,
        "senhas_testadas_honeypot": passwords_honeypot,
    }


_LABELS = {
    "instante_ban": "Instante do ban",
    "tentativas_ate_ban": "Tentativas até o ban",
    "tempo_ate_ban_s": "Tempo até o ban (s)",
    "tentativas_apos_ban": "Tentativas bloqueadas após o ban",
    "senhas_testadas_hardened": "Senhas testadas (hardened)",
    "senhas_testadas_honeypot": "Senhas testadas (honeypot)",
}


def experiment_table(conn: sqlite3.Connection) -> pd.DataFrame:
    metrics = experiment_metrics(conn)
    return pd.DataFrame(
        [{"métrica": _LABELS[key], "valor": value} for key, value in metrics.items()]
    )
