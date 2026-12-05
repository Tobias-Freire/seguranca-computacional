import json
import time

import pytest

from analyzer import db
from analyzer.ingest import follow, ingest_file, read_new_lines, resolve_offset

from .conftest import write_jsonl


def event(ts, eventid="cowrie.login.failed", session="s1", **extra):
    base = {
        "eventid": eventid,
        "timestamp": f"2026-11-24T10:00:{ts:02d}.000000Z",
        "session": session,
        "src_ip": "10.0.0.1",
    }
    base.update(extra)
    return base


def test_ingests_all_sample_events(sample_db):
    count = sample_db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    assert count == 26


def test_invalid_line_is_counted_and_ingestion_continues(conn, tmp_path):
    log = tmp_path / "c.json"
    log.write_text(
        json.dumps(event(1)) + "\n" + "linha quebrada {\n" + json.dumps(event(2)) + "\n",
        encoding="utf-8",
    )
    stats = ingest_file(conn, log)
    assert stats.ingested == 2
    assert stats.invalid == 1


def test_truncated_last_line_waits_for_completion(conn, tmp_path):
    log = tmp_path / "c.json"
    full = json.dumps(event(1))
    log.write_text(full + "\n" + '{"eventid":"cowrie.login.fa', encoding="utf-8")  # parcial
    assert ingest_file(conn, log).ingested == 1

    with log.open("a", encoding="utf-8") as handle:
        handle.seek(0, 2)
    # completa a linha parcial
    log.write_text(full + "\n" + json.dumps(event(2)) + "\n", encoding="utf-8")
    assert ingest_file(conn, log).ingested == 1
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_reingestion_does_not_duplicate(conn, tmp_path):
    log = tmp_path / "c.json"
    write_jsonl(log, [event(1), event(2)])
    assert ingest_file(conn, log).ingested == 2
    second = ingest_file(conn, log)
    assert second.ingested == 0
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_duplicate_lines_within_file_are_ignored(conn, tmp_path):
    log = tmp_path / "c.json"
    write_jsonl(log, [event(1), event(1)])  # linha idêntica repetida
    stats = ingest_file(conn, log)
    assert stats.ingested == 1
    assert stats.duplicates == 1


def test_rotation_resumes_without_losing_events(conn, tmp_path):
    log = tmp_path / "c.json"
    write_jsonl(log, [event(1), event(2), event(3)])
    assert ingest_file(conn, log).ingested == 3
    # o arquivo é rotacionado: substituído por um menor, com eventos novos
    write_jsonl(log, [event(4), event(5)])
    assert ingest_file(conn, log).ingested == 2
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 5


def test_sessions_compute_duration_and_login_success(conn, tmp_path):
    log = tmp_path / "c.json"
    write_jsonl(
        log,
        [
            event(0, "cowrie.session.connect", "x"),
            event(5, "cowrie.login.success", "x", username="root", password="123456"),
            event(20, "cowrie.session.closed", "x", duration=20.0),
        ],
    )
    ingest_file(conn, log)
    row = conn.execute(
        "SELECT duration_s, login_success FROM sessions WHERE session='x'"
    ).fetchone()
    assert row["duration_s"] == 20.0
    assert row["login_success"] == 1


def test_sessions_without_success_are_marked_zero(sample_db):
    row = sample_db.execute("SELECT login_success FROM sessions WHERE session='s2'").fetchone()
    assert row["login_success"] == 0


def test_sessions_client_version_extracted(sample_db):
    row = sample_db.execute("SELECT client_version FROM sessions WHERE session='s1'").fetchone()
    assert row["client_version"] == "SSH-2.0-libssh2_1.9.0"


def test_read_new_lines_returns_only_complete_lines(tmp_path):
    log = tmp_path / "c.json"
    log.write_bytes(b'{"a":1}\n{"b":2}\n{"partial"')
    lines, offset = read_new_lines(log, 0)
    assert lines == ['{"a":1}', '{"b":2}']
    assert offset == len(b'{"a":1}\n{"b":2}\n')


def test_resolve_offset_detects_truncation(conn, tmp_path):
    log = tmp_path / "c.json"
    write_jsonl(log, [event(1), event(2)])
    ingest_file(conn, log)
    state = db.get_ingest_state(conn, str(log))
    assert state["offset"] > 0
    log.write_text("", encoding="utf-8")  # truncado
    offset, _ = resolve_offset(log, state)
    assert offset == 0


def test_follow_stops_when_should_continue_false(conn, tmp_path):
    log = tmp_path / "c.json"
    write_jsonl(log, [event(1)])
    calls = {"n": 0}

    def should_continue():
        calls["n"] += 1
        return calls["n"] <= 1

    total = follow(conn, log, interval=0, sleep_fn=lambda _: None, should_continue=should_continue)
    assert total.ingested == 1


@pytest.mark.slow
def test_ingestion_throughput(conn, tmp_path):
    log = tmp_path / "big.json"
    with log.open("w", encoding="utf-8") as handle:
        for i in range(50_000):
            handle.write(json.dumps(event(i % 60, session=f"s{i % 500}", seq=i)) + "\n")
    start = time.perf_counter()
    stats = ingest_file(conn, log)
    elapsed = time.perf_counter() - start
    assert stats.ingested == 50_000
    rate = stats.ingested / elapsed
    assert rate >= 5_000, f"taxa de {rate:.0f} eventos/s abaixo de 5.000"
