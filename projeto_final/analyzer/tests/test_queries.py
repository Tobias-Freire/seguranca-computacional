from analyzer import queries


def test_summary_totals(sample_db):
    s = queries.summary(sample_db)
    assert s["eventos"] == 26
    assert s["sucessos"] == 2  # s1 e s4
    assert s["origens"] == 2
    assert s["sessoes"] == 4
    assert s["downloads"] == 1


def test_top_usernames_orders_by_attempts(sample_db):
    df = queries.top_usernames(sample_db)
    counts = dict(zip(df["username"], df["tentativas"], strict=False))
    assert counts["root"] == 4  # s1: 2 falhas + 1 sucesso; s2: 1 falha root/root
    assert counts["admin"] >= 2


def test_top_passwords_includes_valid_credential(sample_db):
    df = queries.top_passwords(sample_db)
    assert "123456" in set(df["password"])


def test_top_pairs_has_username_and_password_columns(sample_db):
    df = queries.top_pairs(sample_db)
    assert list(df.columns) == ["username", "password", "tentativas"]
    assert ("root", "123456") in set(zip(df["username"], df["password"], strict=False))


def test_attempts_per_minute_groups_by_minute(sample_db):
    df = queries.attempts_per_minute(sample_db)
    assert df["tentativas"].sum() == queries.summary(sample_db)["tentativas"]
    assert df["minuto"].is_monotonic_increasing


def test_attempts_per_ip(sample_db):
    df = queries.attempts_per_ip(sample_db)
    counts = dict(zip(df["src_ip"], df["tentativas"], strict=False))
    assert counts["198.51.100.11"] == 7  # s2 (6) + s4 (1 sucesso)


def test_success_rate_by_source(sample_db):
    df = queries.success_rate_by_source(sample_db)
    rates = dict(zip(df["src_ip"], df["taxa"], strict=False))
    assert 0 < rates["198.51.100.10"] <= 1


def test_top_commands(sample_db):
    df = queries.top_commands(sample_db)
    counts = dict(zip(df["command"], df["frequencia"], strict=False))
    assert counts["uname -a"] == 2  # s1 e s4


def test_session_commands_in_order(sample_db):
    df = queries.session_commands(sample_db, "s1")
    assert list(df["command"]) == ["uname -a", "whoami", "cat /etc/passwd"]


def test_downloaded_files(sample_db):
    df = queries.downloaded_files(sample_db)
    assert len(df) == 1
    assert df.iloc[0]["frequencia"] == 1
    assert df.iloc[0]["sha256"].startswith("b3a7705a")


def test_time_to_first_success_only_sources_with_success(sample_db):
    df = queries.time_to_first_success(sample_db)
    assert set(df["src_ip"]) == {"198.51.100.10", "198.51.100.11"}
    assert (df["segundos_ate_sucesso"] >= 0).all()


def test_all_tables_runnable(sample_db):
    for query in queries.ALL_TABLES.values():
        assert query(sample_db) is not None
