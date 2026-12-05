"""Classificação de sessões por regras, com precedência e limiares configuráveis.

Precedência (da mais forte para a mais fraca): dropper > intruder > bruteforcer > scanner.
- dropper: baixou ao menos um arquivo.
- intruder: autenticou com sucesso.
- bruteforcer: acumulou `bruteforce_failed` ou mais falhas de login.
- scanner: apenas sondou (poucas tentativas, sem sucesso nem download).
"""

import sqlite3
from dataclasses import dataclass

DEFAULT_BRUTEFORCE_FAILED = 5


@dataclass(frozen=True)
class Thresholds:
    bruteforce_failed: int = DEFAULT_BRUTEFORCE_FAILED


@dataclass(frozen=True)
class SessionStats:
    failed: int = 0
    success: bool = False
    commands: int = 0
    downloads: int = 0


def classify_session(stats: SessionStats, thresholds: Thresholds = Thresholds()) -> str:
    if stats.downloads > 0:
        return "dropper"
    if stats.success:
        return "intruder"
    if stats.failed >= thresholds.bruteforce_failed:
        return "bruteforcer"
    return "scanner"


_STATS_SQL = """
SELECT session,
    SUM(eventid IN ('cowrie.login.failed', 'ssh.login.failed')) AS failed,
    MAX(eventid IN ('cowrie.login.success', 'ssh.login.success')) AS success,
    SUM(eventid IN ('cowrie.command.input', 'cowrie.command.failed')) AS commands,
    SUM(eventid = 'cowrie.session.file_download') AS downloads
FROM events WHERE session IS NOT NULL GROUP BY session
"""


def classify_all(conn: sqlite3.Connection, thresholds: Thresholds = Thresholds()) -> dict[str, str]:
    """Classifica todas as sessões e grava o rótulo na coluna `behavior`. Devolve o mapa."""
    labels: dict[str, str] = {}
    for row in conn.execute(_STATS_SQL).fetchall():
        stats = SessionStats(
            failed=row["failed"] or 0,
            success=bool(row["success"]),
            commands=row["commands"] or 0,
            downloads=row["downloads"] or 0,
        )
        labels[row["session"]] = classify_session(stats, thresholds)
    conn.executemany(
        "UPDATE sessions SET behavior = ? WHERE session = ?",
        [(label, session) for session, label in labels.items()],
    )
    conn.commit()
    return labels
