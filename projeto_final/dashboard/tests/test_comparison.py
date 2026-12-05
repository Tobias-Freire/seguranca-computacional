from pathlib import Path

import charts
from streamlit.testing.v1 import AppTest

import data

APP = str(Path(__file__).resolve().parents[1] / "app.py")


def run_app(monkeypatch, db_path):
    monkeypatch.setenv("ANALYZER_DB", db_path)
    monkeypatch.delenv("REPLAY_DB", raising=False)
    return AppTest.from_file(APP, default_timeout=30).run()


def test_warning_when_no_hardened_events(monkeypatch, seed_db):
    at = run_app(monkeypatch, seed_db)
    assert not at.exception
    assert any("hardened" in w.value.lower() for w in at.warning)


def test_has_hardened_true_with_hardened_db(seed_db_hardened):
    assert data.has_hardened(seed_db_hardened, data.db_mtime(seed_db_hardened)) is True


def test_ban_mark_matches_fail2ban_ban(seed_db_hardened):
    # O instante usado na marca do gráfico vem do evento fail2ban.ban da amostra.
    assert data.ban_ts(seed_db_hardened, data.db_mtime(seed_db_hardened)) == "2026-11-24T10:10:05"


def test_experiment_table_numbers(seed_db_hardened):
    mtime = data.db_mtime(seed_db_hardened)
    table = data.experiment_table(seed_db_hardened, mtime)
    values = dict(zip(table["métrica"], table["valor"], strict=False))
    assert values["Tentativas até o ban"] == 5
    assert values["Instante do ban"] == "2026-11-24T10:10:05"


def test_ban_comparison_chart_builds(seed_db_hardened):
    mtime = data.db_mtime(seed_db_hardened)
    hp = data.attempts_per_minute_sensor(seed_db_hardened, mtime, "cowrie")
    hd = data.attempts_per_minute_sensor(seed_db_hardened, mtime, "hardened")
    fig = charts.ban_comparison(hp, hd, data.ban_ts(seed_db_hardened, mtime))
    assert len(fig.data) == 2  # duas séries (honeypot e hardened)


def test_comparison_renders_with_hardened(monkeypatch, seed_db_hardened):
    at = run_app(monkeypatch, seed_db_hardened)
    assert not at.exception
    # sem o aviso de "sem dados do hardened"
    assert not any("Sem dados do hardened" in w.value for w in at.warning)
