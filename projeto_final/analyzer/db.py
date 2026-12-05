"""Esquema SQLite e operações de baixo nível (eventos, sessões, estado de ingestão)."""

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    ts         TEXT NOT NULL,
    session    TEXT,
    eventid    TEXT NOT NULL,
    src_ip     TEXT,
    username   TEXT,
    password   TEXT,
    command    TEXT,
    url        TEXT,
    sha256     TEXT,
    sensor     TEXT NOT NULL DEFAULT 'cowrie',
    raw_json   TEXT NOT NULL,
    line_hash  TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_events_ts      ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src_ip  ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_eventid ON events(eventid);

CREATE TABLE IF NOT EXISTS sessions (
    session        TEXT PRIMARY KEY,
    src_ip         TEXT,
    start_ts       TEXT,
    end_ts         TEXT,
    duration_s     REAL,
    login_success  INTEGER,
    client_version TEXT,
    behavior       TEXT
);

CREATE TABLE IF NOT EXISTS ingest_state (
    path   TEXT PRIMARY KEY,
    inode  INTEGER,
    offset INTEGER,
    size   INTEGER
);
"""

INSERT_EVENT = """
INSERT OR IGNORE INTO events
    (ts, session, eventid, src_ip, username, password, command, url, sha256, sensor,
     raw_json, line_hash)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

# Recalcula uma ou todas as sessões a partir dos eventos já inseridos. duration_s usa o
# campo `duration` do session.closed quando existe, senão a diferença entre o primeiro e o
# último evento. client_version e duration são extraídos do raw_json (não têm coluna própria).
_UPDATE_SESSIONS = """
INSERT INTO sessions (session, src_ip, start_ts, end_ts, duration_s, login_success,
                      client_version)
SELECT
    e.session,
    MAX(e.src_ip),
    MIN(e.ts),
    MAX(e.ts),
    COALESCE(
        MAX(CASE WHEN e.eventid IN ('cowrie.session.closed')
                 THEN json_extract(e.raw_json, '$.duration') END),
        (julianday(MAX(e.ts)) - julianday(MIN(e.ts))) * 86400.0
    ),
    MAX(CASE WHEN e.eventid IN ('cowrie.login.success', 'ssh.login.success')
             THEN 1 ELSE 0 END),
    MAX(CASE WHEN e.eventid = 'cowrie.client.version'
             THEN json_extract(e.raw_json, '$.version') END)
FROM events e
WHERE e.session IS NOT NULL {session_filter}
GROUP BY e.session
ON CONFLICT(session) DO UPDATE SET
    src_ip         = excluded.src_ip,
    start_ts       = excluded.start_ts,
    end_ts         = excluded.end_ts,
    duration_s     = excluded.duration_s,
    login_success  = excluded.login_success,
    client_version = excluded.client_version
"""


def connect(path: str | Path) -> sqlite3.Connection:
    """Abre (ou cria) o banco em modo WAL, com o esquema aplicado e Row como fábrica."""
    path = Path(path)
    if path.parent != Path("") and str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    return conn


def insert_events(conn: sqlite3.Connection, rows: list[tuple]) -> int:
    """Insere um lote (INSERT OR IGNORE) e devolve quantas linhas foram realmente inseridas."""
    if not rows:
        return 0
    before = conn.total_changes
    conn.executemany(INSERT_EVENT, rows)
    return conn.total_changes - before


def update_sessions(conn: sqlite3.Connection, sessions: set[str] | None = None) -> None:
    """Recalcula a tabela `sessions`. Se `sessions` for dado, limita o recálculo a elas."""
    if sessions:
        placeholders = ",".join("?" for _ in sessions)
        sql = _UPDATE_SESSIONS.format(session_filter=f"AND e.session IN ({placeholders})")
        conn.execute(sql, tuple(sessions))
    else:
        conn.execute(_UPDATE_SESSIONS.format(session_filter=""))


def get_ingest_state(conn: sqlite3.Connection, path: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM ingest_state WHERE path = ?", (path,)).fetchone()


def set_ingest_state(
    conn: sqlite3.Connection, path: str, inode: int, offset: int, size: int
) -> None:
    conn.execute(
        """
        INSERT INTO ingest_state (path, inode, offset, size)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(path) DO UPDATE SET inode=excluded.inode, offset=excluded.offset,
                                        size=excluded.size
        """,
        (path, inode, offset, size),
    )
