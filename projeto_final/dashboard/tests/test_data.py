import data


def test_resolve_db_path_live(monkeypatch):
    monkeypatch.delenv("REPLAY_DB", raising=False)
    monkeypatch.setenv("ANALYZER_DB", "data/analysis/honeypot.db")
    assert data.resolve_db_path() == "data/analysis/honeypot.db"
    assert data.is_replay() is False


def test_resolve_db_path_replay_does_not_use_live(monkeypatch):
    monkeypatch.setenv("REPLAY_DB", "data/samples/honeypot.db")
    monkeypatch.setenv("ANALYZER_DB", "data/analysis/honeypot.db")
    assert data.resolve_db_path() == "data/samples/honeypot.db"
    assert data.is_replay() is True


def test_scenarios_path_follows_replay(monkeypatch):
    monkeypatch.delenv("SCENARIOS_LOG", raising=False)
    monkeypatch.setenv("REPLAY_DB", "data/samples/honeypot.db")
    assert data.scenarios_path() == "data/samples/scenarios.jsonl"


def test_container_name_maps_known_ips(monkeypatch):
    monkeypatch.delenv("CONTAINER_MAP", raising=False)
    assert data.container_name("198.51.100.10") == "attacker1"
    assert data.container_name("1.2.3.4") == "1.2.3.4"
    assert data.container_name(None) == "desconhecido"


def test_has_events_true_for_seed(seed_db):
    assert data.has_events(seed_db, data.db_mtime(seed_db)) is True


def test_has_events_false_for_missing(tmp_path):
    missing = str(tmp_path / "nao_existe.db")
    assert data.has_events(missing, 0.0) is False


def test_summary_from_seed(seed_db):
    s = data.summary(seed_db, data.db_mtime(seed_db))
    assert s["eventos"] == 26
    assert s["origens"] == 2


def test_source_ips(seed_db):
    assert data.source_ips(seed_db, data.db_mtime(seed_db)) == [
        "198.51.100.10",
        "198.51.100.11",
    ]


def test_ip_filter_reduces_tables(seed_db):
    mtime = data.db_mtime(seed_db)
    full = data.top_usernames(seed_db, mtime, ())
    one_ip = data.top_usernames(seed_db, mtime, ("198.51.100.10",))
    assert one_ip["tentativas"].sum() < full["tentativas"].sum()


def test_sources_table_has_container_column(seed_db):
    df = data.sources_table(seed_db, data.db_mtime(seed_db))
    assert "container" in df.columns
    assert set(df["container"]) == {"attacker1", "attacker2"}


def test_downloaded_files_from_seed(seed_db):
    df = data.downloaded_files(seed_db, data.db_mtime(seed_db))
    assert len(df) == 1


def test_session_commands_replay(seed_db):
    df = data.session_commands(seed_db, data.db_mtime(seed_db), "s1")
    assert list(df["command"]) == ["uname -a", "whoami", "cat /etc/passwd"]


def test_load_scenario_marks(tmp_path):
    log = tmp_path / "scenarios.jsonl"
    log.write_text(
        '{"scenario": "baseline", "event": "start", "ts": "2026-11-24T10:00:00+00:00"}\n'
        '{"scenario": "baseline", "event": "end", "ts": "2026-11-24T10:05:00+00:00"}\n',
        encoding="utf-8",
    )
    marks = data.load_scenario_marks(str(log))
    assert len(marks) == 2
    assert set(marks["event"]) == {"start", "end"}


def test_load_scenario_marks_missing_file(tmp_path):
    marks = data.load_scenario_marks(str(tmp_path / "ausente.jsonl"))
    assert marks.empty
