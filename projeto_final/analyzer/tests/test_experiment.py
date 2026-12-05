import pytest

from analyzer import db, experiment
from analyzer.models import hardened_row


@pytest.fixture
def hardened_db(conn):
    """5 falhas, ban após a 5ª e 2 tentativas bloqueadas depois; mais tráfego no honeypot."""
    rows = []
    for i in range(5):
        line = f"Failed password for alice from 172.30.0.21 port {50000 + i}"
        rows.append(
            hardened_row(
                "ssh.login.failed", f"2026-11-24T10:00:0{i}", "172.30.0.21", "alice", line
            ).as_tuple()
        )
    rows.append(
        hardened_row(
            "fail2ban.ban", "2026-11-24T10:00:05", "172.30.0.21", None, "Ban 172.30.0.21"
        ).as_tuple()
    )
    for i in range(2):
        line = f"Failed password for alice from 172.30.0.21 port {60000 + i}"
        rows.append(
            hardened_row(
                "ssh.login.failed", f"2026-11-24T10:00:1{i}", "172.30.0.21", "alice", line
            ).as_tuple()
        )
    # honeypot: 10 tentativas (sensor cowrie) para o comparativo de senhas testadas
    for i in range(10):
        raw = f'{{"eventid":"cowrie.login.failed","timestamp":"2026-11-24T09:00:0{i}","seq":{i}}}'
        rows.append(
            (
                f"2026-11-24T09:00:0{i}",
                None,
                "cowrie.login.failed",
                "198.51.100.10",
                "root",
                "x",
                None,
                None,
                None,
                "cowrie",
                raw,
                f"hp{i}",
            )
        )
    db.insert_events(conn, rows)
    conn.commit()
    return conn


def test_first_ban_ts(hardened_db):
    assert experiment.first_ban_ts(hardened_db) == "2026-11-24T10:00:05"


def test_metrics_attempts_until_ban(hardened_db):
    m = experiment.experiment_metrics(hardened_db)
    assert m["tentativas_ate_ban"] == 5
    assert m["tentativas_apos_ban"] == 2


def test_metrics_time_to_ban(hardened_db):
    m = experiment.experiment_metrics(hardened_db)
    assert m["tempo_ate_ban_s"] == pytest.approx(5.0, abs=0.1)


def test_metrics_password_comparison(hardened_db):
    m = experiment.experiment_metrics(hardened_db)
    assert m["senhas_testadas_hardened"] == 7  # 5 + 2 falhas ssh
    assert m["senhas_testadas_honeypot"] == 10


def test_metrics_without_ban(conn):
    rows = [
        hardened_row(
            "ssh.login.failed",
            "2026-11-24T10:00:00",
            "172.30.0.21",
            "alice",
            "Failed password for alice from 172.30.0.21 port 1",
        ).as_tuple()
    ]
    db.insert_events(conn, rows)
    conn.commit()
    m = experiment.experiment_metrics(conn)
    assert m["instante_ban"] is None
    assert m["tempo_ate_ban_s"] is None
    assert m["tentativas_ate_ban"] == 1


def test_experiment_table_has_all_rows(hardened_db):
    table = experiment.experiment_table(hardened_db)
    assert len(table) == 6
    assert "valor" in table.columns
