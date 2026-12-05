"""Geração do relatório Markdown e exportação CSV a partir das consultas."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from . import queries


def df_to_markdown(df: pd.DataFrame) -> str:
    """Tabela Markdown sem depender de `tabulate`. Vazia vira um aviso."""
    if df.empty:
        return "_sem dados_"
    columns = list(df.columns)
    header = "| " + " | ".join(str(c) for c in columns) + " |"
    separator = "| " + " | ".join("---" for _ in columns) + " |"
    rows = []
    for record in df.itertuples(index=False, name=None):
        cells = ["" if value is None else str(value) for value in record]
        rows.append("| " + " | ".join(cells) + " |")
    return "\n".join([header, separator, *rows])


def _section(title: str, df: pd.DataFrame) -> str:
    return f"## {title}\n\n{df_to_markdown(df)}\n"


def build_report(conn: sqlite3.Connection) -> str:
    """Monta o relatório completo em Markdown."""
    summary = queries.summary(conn)
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    parts = [
        "# Relatório do honeypot SSH",
        "",
        f"Gerado em {generated}.",
        "",
        "## Resumo",
        "",
        f"- Eventos: {summary['eventos']}",
        f"- Tentativas de login: {summary['tentativas']}",
        f"- Logins bem-sucedidos: {summary['sucessos']}",
        f"- Origens distintas: {summary['origens']}",
        f"- Sessões: {summary['sessoes']}",
        f"- Arquivos baixados: {summary['downloads']}",
        "",
        _section("Top usuários", queries.top_usernames(conn)),
        _section("Top senhas", queries.top_passwords(conn)),
        _section("Top pares usuário/senha", queries.top_pairs(conn)),
        _section("Tentativas por minuto", queries.attempts_per_minute(conn)),
        _section("Tentativas por origem", queries.attempts_per_ip(conn)),
        _section("Taxa de sucesso por origem", queries.success_rate_by_source(conn)),
        _section("Top comandos", queries.top_commands(conn)),
        _section("Arquivos baixados", queries.downloaded_files(conn)),
        _section("Tempo até o primeiro sucesso", queries.time_to_first_success(conn)),
        _section("Classificação das sessões", queries.behavior_counts(conn)),
    ]
    return "\n".join(parts).rstrip() + "\n"


def write_report(conn: sqlite3.Connection, out_path: str | Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(build_report(conn), encoding="utf-8")
    return out_path


def export_csv(conn: sqlite3.Connection, out_dir: str | Path) -> list[Path]:
    """Grava um CSV por consulta em `out_dir`. Devolve os caminhos criados."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, query in queries.ALL_TABLES.items():
        path = out_dir / f"{name}.csv"
        query(conn).to_csv(path, index=False)
        written.append(path)
    return written
