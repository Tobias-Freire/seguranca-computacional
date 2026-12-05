"""Consultas de métricas sobre o banco. Cada função é pura e devolve um DataFrame."""

import sqlite3

import pandas as pd

FAILED = "('cowrie.login.failed', 'ssh.login.failed')"
SUCCESS = "('cowrie.login.success', 'ssh.login.success')"
ATTEMPT = "('cowrie.login.failed', 'cowrie.login.success', 'ssh.login.failed', 'ssh.login.success')"


def _df(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> pd.DataFrame:
    return pd.read_sql_query(sql, conn, params=params)


def _ip_filter(src_ips: list[str] | None) -> tuple[str, tuple]:
    """Cláusula opcional `AND src_ip IN (...)` usada pelos filtros do painel."""
    if not src_ips:
        return "", ()
    placeholders = ",".join("?" for _ in src_ips)
    return f" AND src_ip IN ({placeholders})", tuple(src_ips)


def top_usernames(
    conn: sqlite3.Connection, limit: int = 10, src_ips: list[str] | None = None
) -> pd.DataFrame:
    clause, params = _ip_filter(src_ips)
    return _df(
        conn,
        f"SELECT username, COUNT(*) AS tentativas FROM events "
        f"WHERE eventid IN {ATTEMPT} AND username IS NOT NULL{clause} "
        f"GROUP BY username ORDER BY tentativas DESC, username LIMIT ?",
        (*params, limit),
    )


def top_passwords(
    conn: sqlite3.Connection, limit: int = 10, src_ips: list[str] | None = None
) -> pd.DataFrame:
    clause, params = _ip_filter(src_ips)
    return _df(
        conn,
        f"SELECT password, COUNT(*) AS tentativas FROM events "
        f"WHERE eventid IN {ATTEMPT} AND password IS NOT NULL{clause} "
        f"GROUP BY password ORDER BY tentativas DESC, password LIMIT ?",
        (*params, limit),
    )


def top_pairs(
    conn: sqlite3.Connection, limit: int = 10, src_ips: list[str] | None = None
) -> pd.DataFrame:
    clause, params = _ip_filter(src_ips)
    return _df(
        conn,
        f"SELECT username, password, COUNT(*) AS tentativas FROM events "
        f"WHERE eventid IN {ATTEMPT} AND username IS NOT NULL{clause} "
        f"GROUP BY username, password ORDER BY tentativas DESC, username LIMIT ?",
        (*params, limit),
    )


def attempts_per_minute(conn: sqlite3.Connection, src_ips: list[str] | None = None) -> pd.DataFrame:
    clause, params = _ip_filter(src_ips)
    return _df(
        conn,
        f"SELECT substr(ts, 1, 16) AS minuto, COUNT(*) AS tentativas FROM events "
        f"WHERE eventid IN {ATTEMPT}{clause} GROUP BY minuto ORDER BY minuto",
        params,
    )


def attempts_per_hour(conn: sqlite3.Connection) -> pd.DataFrame:
    return _df(
        conn,
        f"SELECT substr(ts, 1, 13) AS hora, COUNT(*) AS tentativas FROM events "
        f"WHERE eventid IN {ATTEMPT} GROUP BY hora ORDER BY hora",
    )


def attempts_per_ip(conn: sqlite3.Connection) -> pd.DataFrame:
    return _df(
        conn,
        f"SELECT src_ip, COUNT(*) AS tentativas FROM events "
        f"WHERE eventid IN {ATTEMPT} AND src_ip IS NOT NULL "
        f"GROUP BY src_ip ORDER BY tentativas DESC",
    )


def success_rate_by_source(conn: sqlite3.Connection) -> pd.DataFrame:
    return _df(
        conn,
        f"SELECT src_ip, "
        f"SUM(eventid IN {SUCCESS}) AS sucessos, "
        f"SUM(eventid IN {ATTEMPT}) AS tentativas, "
        f"1.0 * SUM(eventid IN {SUCCESS}) / NULLIF(SUM(eventid IN {ATTEMPT}), 0) AS taxa "
        f"FROM events WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY tentativas DESC",
    )


def top_commands(conn: sqlite3.Connection, limit: int = 10) -> pd.DataFrame:
    return _df(
        conn,
        "SELECT command, COUNT(*) AS frequencia FROM events "
        "WHERE eventid IN ('cowrie.command.input', 'cowrie.command.failed') "
        "AND command IS NOT NULL GROUP BY command ORDER BY frequencia DESC, command LIMIT ?",
        (limit,),
    )


def session_commands(conn: sqlite3.Connection, session: str) -> pd.DataFrame:
    """Sequência de comandos de uma sessão (replay textual)."""
    return _df(
        conn,
        "SELECT ts, command FROM events "
        "WHERE session = ? AND eventid IN ('cowrie.command.input', 'cowrie.command.failed') "
        "ORDER BY ts, id",
        (session,),
    )


def downloaded_files(conn: sqlite3.Connection) -> pd.DataFrame:
    return _df(
        conn,
        "SELECT url, sha256, COUNT(*) AS frequencia FROM events "
        "WHERE eventid = 'cowrie.session.file_download' AND sha256 IS NOT NULL "
        "GROUP BY url, sha256 ORDER BY frequencia DESC",
    )


def time_to_first_success(conn: sqlite3.Connection) -> pd.DataFrame:
    """Segundos entre a primeira tentativa e o primeiro sucesso, por origem."""
    return _df(
        conn,
        f"""
        SELECT src_ip,
               MIN(CASE WHEN eventid IN {ATTEMPT} THEN ts END) AS primeira_tentativa,
               MIN(CASE WHEN eventid IN {SUCCESS} THEN ts END) AS primeiro_sucesso,
               (julianday(MIN(CASE WHEN eventid IN {SUCCESS} THEN ts END))
                - julianday(MIN(CASE WHEN eventid IN {ATTEMPT} THEN ts END))) * 86400.0
                AS segundos_ate_sucesso
        FROM events WHERE src_ip IS NOT NULL
        GROUP BY src_ip HAVING primeiro_sucesso IS NOT NULL
        ORDER BY segundos_ate_sucesso
        """,
    )


def behavior_counts(conn: sqlite3.Connection) -> pd.DataFrame:
    return _df(
        conn,
        "SELECT COALESCE(behavior, 'nao classificado') AS comportamento, COUNT(*) AS sessoes "
        "FROM sessions GROUP BY behavior ORDER BY sessoes DESC",
    )


def summary(conn: sqlite3.Connection) -> dict:
    """Totais para os cartões do painel e o cabeçalho do relatório."""
    row = conn.execute(f"""
        SELECT
            (SELECT COUNT(*) FROM events) AS eventos,
            (SELECT COUNT(*) FROM events WHERE eventid IN {ATTEMPT}) AS tentativas,
            (SELECT COUNT(*) FROM events WHERE eventid IN {SUCCESS}) AS sucessos,
            (SELECT COUNT(DISTINCT src_ip) FROM events WHERE src_ip IS NOT NULL) AS origens,
            (SELECT COUNT(*) FROM sessions) AS sessoes,
            (SELECT COUNT(*) FROM events WHERE eventid = 'cowrie.session.file_download')
                AS downloads
        """).fetchone()
    return dict(row)


ALL_TABLES = {
    "top_usuarios": top_usernames,
    "top_senhas": top_passwords,
    "top_pares": top_pairs,
    "tentativas_por_minuto": attempts_per_minute,
    "tentativas_por_hora": attempts_per_hour,
    "tentativas_por_ip": attempts_per_ip,
    "taxa_sucesso_por_origem": success_rate_by_source,
    "top_comandos": top_commands,
    "arquivos_baixados": downloaded_files,
    "tempo_ate_primeiro_sucesso": time_to_first_success,
    "comportamento_das_sessoes": behavior_counts,
}
