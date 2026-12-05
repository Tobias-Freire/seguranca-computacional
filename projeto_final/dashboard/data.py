"""Acesso a dados do painel: resolução do banco, cache com TTL e leitura das métricas.

Reutiliza `analyzer.queries`. Em modo replay o banco vem de `data/samples/` (variável
`REPLAY_DB`); caso contrário, do banco ao vivo (`ANALYZER_DB`). As funções são separadas
da renderização para poderem ser testadas sem o Streamlit.
"""

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer import queries

DEFAULT_LIVE_DB = "data/analysis/honeypot.db"
DEFAULT_SCENARIOS = "data/analysis/scenarios.jsonl"
REFRESH_SECONDS = int(os.environ.get("DASHBOARD_REFRESH", "5"))

# Mapa IP -> nome do container. Cobre os IPs fixos da lab_net e os das amostras.
DEFAULT_CONTAINER_NAMES = {
    "172.30.0.21": "attacker1",
    "172.30.0.22": "attacker2",
    "198.51.100.10": "attacker1",
    "198.51.100.11": "attacker2",
}


def is_replay() -> bool:
    return bool(os.environ.get("REPLAY_DB"))


def resolve_db_path() -> str:
    """Em replay usa `REPLAY_DB`; senão o banco ao vivo (`ANALYZER_DB`)."""
    replay = os.environ.get("REPLAY_DB")
    if replay:
        return replay
    return os.environ.get("ANALYZER_DB", DEFAULT_LIVE_DB)


def scenarios_path() -> str:
    explicit = os.environ.get("SCENARIOS_LOG")
    if explicit:
        return explicit
    replay = os.environ.get("REPLAY_DB")
    if replay:
        return str(Path(replay).with_name("scenarios.jsonl"))
    return DEFAULT_SCENARIOS


def container_name(ip: str | None) -> str:
    if ip is None:
        return "desconhecido"
    overrides = os.environ.get("CONTAINER_MAP")
    mapping = dict(DEFAULT_CONTAINER_NAMES)
    if overrides:
        try:
            mapping.update(json.loads(overrides))
        except json.JSONDecodeError:
            pass
    return mapping.get(ip, ip)


def db_mtime(path: str) -> float:
    """mtime do banco; serve de chave de cache (muda quando o analyzer escreve)."""
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


@st.cache_data(ttl=REFRESH_SECONDS)
def has_events(path: str, mtime: float) -> bool:
    if not Path(path).exists():
        return False
    try:
        with closing(_connect(path)) as conn:
            return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] > 0
    except sqlite3.DatabaseError:
        return False


@st.cache_data(ttl=REFRESH_SECONDS)
def summary(path: str, mtime: float) -> dict:
    with closing(_connect(path)) as conn:
        return queries.summary(conn)


@st.cache_data(ttl=REFRESH_SECONDS)
def attempts_per_minute(path: str, mtime: float, src_ips: tuple[str, ...]) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return queries.attempts_per_minute(conn, list(src_ips) or None)


@st.cache_data(ttl=REFRESH_SECONDS)
def top_usernames(path: str, mtime: float, src_ips: tuple[str, ...]) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return queries.top_usernames(conn, src_ips=list(src_ips) or None)


@st.cache_data(ttl=REFRESH_SECONDS)
def top_passwords(path: str, mtime: float, src_ips: tuple[str, ...]) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return queries.top_passwords(conn, src_ips=list(src_ips) or None)


@st.cache_data(ttl=REFRESH_SECONDS)
def top_pairs(path: str, mtime: float, src_ips: tuple[str, ...]) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return queries.top_pairs(conn, src_ips=list(src_ips) or None)


@st.cache_data(ttl=REFRESH_SECONDS)
def sources_table(path: str, mtime: float) -> pd.DataFrame:
    """Origens com tentativas, taxa de sucesso, comportamento e nome do container."""
    with closing(_connect(path)) as conn:
        attempts = queries.attempts_per_ip(conn)
        rates = queries.success_rate_by_source(conn)
        behavior = pd.read_sql_query(
            "SELECT src_ip, "
            "GROUP_CONCAT(DISTINCT behavior) AS comportamentos, "
            "COUNT(*) AS sessoes FROM sessions WHERE src_ip IS NOT NULL GROUP BY src_ip",
            conn,
        )
    df = attempts.merge(rates[["src_ip", "sucessos", "taxa"]], on="src_ip", how="left")
    df = df.merge(behavior, on="src_ip", how="left")
    df.insert(0, "container", df["src_ip"].map(container_name))
    return df


@st.cache_data(ttl=REFRESH_SECONDS)
def downloaded_files(path: str, mtime: float) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return queries.downloaded_files(conn)


@st.cache_data(ttl=REFRESH_SECONDS)
def list_sessions(path: str, mtime: float) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return pd.read_sql_query(
            "SELECT session, src_ip, behavior, login_success, duration_s "
            "FROM sessions ORDER BY start_ts",
            conn,
        )


@st.cache_data(ttl=REFRESH_SECONDS)
def session_commands(path: str, mtime: float, session: str) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return queries.session_commands(conn, session)


@st.cache_data(ttl=REFRESH_SECONDS)
def source_ips(path: str, mtime: float) -> list[str]:
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            "SELECT DISTINCT src_ip FROM events WHERE src_ip IS NOT NULL ORDER BY src_ip"
        ).fetchall()
    return [row[0] for row in rows]


@st.cache_data(ttl=REFRESH_SECONDS)
def has_hardened(path: str, mtime: float) -> bool:
    with closing(_connect(path)) as conn:
        return (
            conn.execute("SELECT COUNT(*) FROM events WHERE sensor = 'hardened'").fetchone()[0] > 0
        )


@st.cache_data(ttl=REFRESH_SECONDS)
def attempts_per_minute_sensor(path: str, mtime: float, sensor: str) -> pd.DataFrame:
    with closing(_connect(path)) as conn:
        return pd.read_sql_query(
            f"SELECT substr(ts, 1, 16) AS minuto, COUNT(*) AS tentativas FROM events "
            f"WHERE sensor = ? AND eventid IN {queries.ATTEMPT} "
            f"GROUP BY minuto ORDER BY minuto",
            conn,
            params=(sensor,),
        )


@st.cache_data(ttl=REFRESH_SECONDS)
def ban_ts(path: str, mtime: float) -> str | None:
    from analyzer.experiment import first_ban_ts

    with closing(_connect(path)) as conn:
        return first_ban_ts(conn)


@st.cache_data(ttl=REFRESH_SECONDS)
def experiment_table(path: str, mtime: float) -> pd.DataFrame:
    from analyzer.experiment import experiment_table as build_table

    with closing(_connect(path)) as conn:
        return build_table(conn)


def load_scenario_marks(path: str) -> pd.DataFrame:
    """Lê os marcos de início de cenário de scenarios.jsonl (para a série temporal)."""
    file = Path(path)
    if not file.exists():
        return pd.DataFrame(columns=["scenario", "event", "ts"])
    records = []
    for line in file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(records, columns=["scenario", "event", "ts"])
