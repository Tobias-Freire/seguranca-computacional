"""Adaptador que leva o auth.log do sshd e o fail2ban.log ao mesmo esquema de `events`.

Os eventos entram com `sensor='hardened'`. A idempotência vem do `line_hash` (SHA-256 da
linha original), igual à ingestão do Cowrie: reprocessar os arquivos não duplica eventos.
"""

import logging
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from . import db
from .ingest import IngestStats
from .models import EventRow, hardened_row

logger = logging.getLogger("analyzer.ingest_hardened")

_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
    )
}

# auth.log: "<ts> host sshd[pid]: Failed|Accepted password for [invalid user ]<user> from <ip>".
# O regex do evento não depende do formato do timestamp (extraído à parte).
_AUTH_RE = re.compile(
    r"sshd(?:\[\d+\])?:\s+(?P<result>Failed|Accepted)\s+password\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

# O timestamp do auth.log pode ser ISO 8601 (rsyslog moderno) ou syslog clássico (sem ano).
_ISO_TS_RE = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
_SYSLOG_TS_RE = re.compile(r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")

# fail2ban.log: "2026-11-24 10:00:30,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 172.30.0.21"
_F2B_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}),\d+\s+.*\[sshd\]\s+"
    r"(?P<action>Ban|Unban)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

_AUTH_EVENTID = {"Failed": "ssh.login.failed", "Accepted": "ssh.login.success"}
_F2B_EVENTID = {"Ban": "fail2ban.ban", "Unban": "fail2ban.unban"}


def _auth_timestamp(line: str, year: int) -> str | None:
    """Normaliza o timestamp do auth.log para ISO 'YYYY-MM-DDTHH:MM:SS' (sem fração nem fuso)."""
    iso = _ISO_TS_RE.match(line)
    if iso:
        return iso.group("iso")
    classic = _SYSLOG_TS_RE.match(line)
    if classic:
        month = _MONTHS[classic["mon"]]
        return datetime(
            year, month, int(classic["day"]), *map(int, classic["time"].split(":"))
        ).isoformat()
    return None


def parse_auth_line(line: str, year: int) -> EventRow | None:
    match = _AUTH_RE.search(line)
    if not match:
        return None
    ts = _auth_timestamp(line, year)
    if ts is None:
        return None
    return hardened_row(_AUTH_EVENTID[match["result"]], ts, match["ip"], match["user"], line)


def parse_f2b_line(line: str) -> EventRow | None:
    match = _F2B_RE.search(line)
    if not match:
        return None
    ts = f"{match['date']}T{match['time']}"
    return hardened_row(_F2B_EVENTID[match["action"]], ts, match["ip"], None, line)


def _ingest(conn: sqlite3.Connection, path: Path, parse, stats: IngestStats) -> None:
    if not path.exists():
        logger.warning("arquivo do hardened ausente: %s", path)
        return
    batch: list[tuple] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        row = parse(line)
        if row is None:
            stats.invalid += 1  # linha não reconhecida (ignorada)
            continue
        batch.append(row.as_tuple())
    inserted = db.insert_events(conn, batch)
    stats.ingested += inserted
    stats.duplicates += len(batch) - inserted


def ingest_hardened(
    conn: sqlite3.Connection,
    auth_log: str | Path,
    f2b_log: str | Path,
    year: int | None = None,
) -> IngestStats:
    """Ingere o auth.log e o fail2ban.log. `year` completa a data do syslog (sem ano)."""
    year = year or datetime.now().year
    stats = IngestStats()
    _ingest(conn, Path(auth_log), lambda line: parse_auth_line(line, year), stats)
    _ingest(conn, Path(f2b_log), parse_f2b_line, stats)
    conn.commit()
    logger.info(
        "ingestão hardened: %d novos, %d duplicados, %d linhas ignoradas",
        stats.ingested,
        stats.duplicates,
        stats.invalid,
    )
    return stats
