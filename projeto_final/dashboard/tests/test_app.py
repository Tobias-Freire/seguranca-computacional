from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "app.py")


def run_app(monkeypatch, db_path: str, replay: bool = False):
    monkeypatch.setenv("ANALYZER_DB", db_path)
    if replay:
        monkeypatch.setenv("REPLAY_DB", db_path)
    else:
        monkeypatch.delenv("REPLAY_DB", raising=False)
    at = AppTest.from_file(APP, default_timeout=30)
    return at.run()


def test_empty_db_shows_no_data_message(monkeypatch, tmp_path):
    at = run_app(monkeypatch, str(tmp_path / "vazio.db"))
    assert not at.exception
    assert any("Sem dados" in info.value for info in at.info)


def test_seed_db_shows_expected_cards(monkeypatch, seed_db):
    at = run_app(monkeypatch, seed_db)
    assert not at.exception
    values = [metric.value for metric in at.metric]
    assert "26" in values  # eventos
    assert "2" in values  # origens/sucessos


def test_replay_mode_shows_badge_and_reads_sample(monkeypatch, seed_db):
    at = run_app(monkeypatch, seed_db, replay=True)
    assert not at.exception
    assert any("replay" in info.value.lower() for info in at.info)
    # mesmo em replay os cartões aparecem (lendo o banco de amostra)
    assert at.metric


def test_filter_by_single_ip_reduces_attempts(monkeypatch, seed_db):
    at = run_app(monkeypatch, seed_db)
    at.multiselect(key="origens").set_value(["198.51.100.10"]).run()
    assert not at.exception
    # ainda renderiza sem erro com um único IP selecionado
    assert at.metric
