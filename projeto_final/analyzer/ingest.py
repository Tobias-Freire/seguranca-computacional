"""Ingestão incremental, idempotente e tolerante a rotação do log para o SQLite."""

import json
import logging
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from . import db
from .models import parse_event

logger = logging.getLogger("analyzer.ingest")

BATCH_SIZE = 1000


@dataclass
class IngestStats:
    ingested: int = 0
    duplicates: int = 0
    invalid: int = 0

    def merge(self, other: "IngestStats") -> None:
        self.ingested += other.ingested
        self.duplicates += other.duplicates
        self.invalid += other.invalid


def read_new_lines(path: Path, offset: int) -> tuple[list[str], int]:
    """Lê as linhas completas a partir de `offset`.

    Uma linha parcial no fim (sem `\\n`) não é devolvida nem consumida: fica para a
    próxima passagem, quando estiver completa. Devolve as linhas e o novo deslocamento.
    """
    with path.open("rb") as handle:
        handle.seek(offset)
        chunk = handle.read()
    if not chunk:
        return [], offset
    last_newline = chunk.rfind(b"\n")
    if last_newline == -1:
        return [], offset  # ainda não há uma linha completa
    complete = chunk[: last_newline + 1]
    lines = [raw.decode("utf-8", errors="replace") for raw in complete.split(b"\n") if raw.strip()]
    return lines, offset + len(complete)


def resolve_offset(path: Path, state: sqlite3.Row | None) -> tuple[int, int]:
    """Decide de onde ler. Detecta rotação (inode mudou) e truncamento (tamanho < offset)."""
    stat = path.stat()
    if state is not None and state["inode"] == stat.st_ino and stat.st_size >= state["offset"]:
        return state["offset"], stat.st_ino
    return 0, stat.st_ino  # arquivo novo, rotacionado ou truncado: recomeça do início


def _flush(conn: sqlite3.Connection, batch: list[tuple], stats: IngestStats) -> None:
    if not batch:
        return
    inserted = db.insert_events(conn, batch)
    stats.ingested += inserted
    stats.duplicates += len(batch) - inserted


def ingest_file(
    conn: sqlite3.Connection,
    log_path: str | Path,
    default_sensor: str = "cowrie",
    batch_size: int = BATCH_SIZE,
) -> IngestStats:
    """Faz uma passagem completa sobre o log, do deslocamento salvo até o fim."""
    path = Path(log_path)
    state = db.get_ingest_state(conn, str(path))
    offset, inode = resolve_offset(path, state)
    lines, new_offset = read_new_lines(path, offset)

    stats = IngestStats()
    touched: set[str] = set()
    batch: list[tuple] = []
    for line in lines:
        try:
            row = parse_event(line, default_sensor=default_sensor)
        except (json.JSONDecodeError, ValidationError):
            stats.invalid += 1
            logger.warning("linha inválida ignorada: %s", line[:120])
            continue
        batch.append(row.as_tuple())
        if row.session:
            touched.add(row.session)
        if len(batch) >= batch_size:
            _flush(conn, batch, stats)
            batch = []
    _flush(conn, batch, stats)

    db.update_sessions(conn, touched or None)
    db.set_ingest_state(conn, str(path), inode, new_offset, path.stat().st_size)
    conn.commit()

    logger.info(
        "ingestão de %s: %d novos, %d duplicados, %d inválidos",
        path,
        stats.ingested,
        stats.duplicates,
        stats.invalid,
    )
    return stats


def follow(
    conn: sqlite3.Connection,
    log_path: str | Path,
    default_sensor: str = "cowrie",
    interval: float = 2.0,
    sleep_fn=time.sleep,
    should_continue=lambda: True,
) -> IngestStats:
    """Acompanha o log em laço (tail), reingerindo a cada `interval` segundos."""
    total = IngestStats()
    path = Path(log_path)
    while should_continue():
        if path.exists():
            total.merge(ingest_file(conn, path, default_sensor=default_sensor))
        if should_continue():
            sleep_fn(interval)
    return total
