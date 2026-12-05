from analyzer import ingest_hardened as ih

AUTH_LINES = """\
Nov 24 10:00:01 hardened-ssh sshd[101]: Failed password for alice from 172.30.0.21 port 50001 ssh2
Nov 24 10:00:02 hardened-ssh sshd[102]: Failed password for invalid user bob from 172.30.0.21 port 50002 ssh2
Nov 24 10:00:03 hardened-ssh sshd[103]: Accepted password for alice from 172.30.0.22 port 50003 ssh2
Nov 24 10:00:04 hardened-ssh sshd[104]: pam_unix(sshd:session): session opened for user alice
"""

F2B_LINES = """\
2026-11-24 10:00:00,000 fail2ban.filter [1]: INFO    [sshd] Found 172.30.0.21
2026-11-24 10:00:05,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 172.30.0.21
2026-11-24 10:05:05,456 fail2ban.actions [1]: NOTICE  [sshd] Unban 172.30.0.21
"""


def test_parse_failed_password():
    row = ih.parse_auth_line(AUTH_LINES.splitlines()[0], 2026)
    assert row.eventid == "ssh.login.failed"
    assert row.username == "alice"
    assert row.src_ip == "172.30.0.21"
    assert row.sensor == "hardened"
    assert row.ts == "2026-11-24T10:00:01"


def test_parse_failed_invalid_user():
    row = ih.parse_auth_line(AUTH_LINES.splitlines()[1], 2026)
    assert row.eventid == "ssh.login.failed"
    assert row.username == "bob"


def test_parse_accepted_password():
    row = ih.parse_auth_line(AUTH_LINES.splitlines()[2], 2026)
    assert row.eventid == "ssh.login.success"
    assert row.src_ip == "172.30.0.22"


def test_parse_unknown_auth_line_returns_none():
    assert ih.parse_auth_line(AUTH_LINES.splitlines()[3], 2026) is None


def test_parse_iso_timestamp_auth_line():
    line = (
        "2026-12-05T14:43:35.379494+00:00 hardened-ssh sshd[47]: "
        "Failed password for alice from 172.30.0.21 port 50001 ssh2"
    )
    row = ih.parse_auth_line(line, 2026)
    assert row.eventid == "ssh.login.failed"
    assert row.username == "alice"
    assert row.src_ip == "172.30.0.21"
    assert row.ts == "2026-12-05T14:43:35"


def test_pam_authentication_failure_line_is_ignored():
    line = (
        "2026-12-05T14:43:35.379494+00:00 hardened-ssh sshd[47]: "
        "pam_unix(sshd:auth): authentication failure; rhost=172.30.0.21 user=alice"
    )
    assert ih.parse_auth_line(line, 2026) is None


def test_parse_ban_and_unban():
    ban = ih.parse_f2b_line(F2B_LINES.splitlines()[1])
    unban = ih.parse_f2b_line(F2B_LINES.splitlines()[2])
    assert ban.eventid == "fail2ban.ban" and ban.src_ip == "172.30.0.21"
    assert ban.ts == "2026-11-24T10:00:05"
    assert unban.eventid == "fail2ban.unban"


def test_parse_unknown_f2b_line_returns_none():
    assert ih.parse_f2b_line(F2B_LINES.splitlines()[0]) is None


def _write(tmp_path):
    auth = tmp_path / "auth.log"
    f2b = tmp_path / "fail2ban.log"
    auth.write_text(AUTH_LINES, encoding="utf-8")
    f2b.write_text(F2B_LINES, encoding="utf-8")
    return auth, f2b


def test_ingest_counts_and_ignores_unknown(conn, tmp_path):
    auth, f2b = _write(tmp_path)
    stats = ih.ingest_hardened(conn, auth, f2b, year=2026)
    assert stats.ingested == 5  # 3 auth + 2 fail2ban
    assert stats.invalid == 2  # 1 linha auth + 1 linha fail2ban ignoradas
    kinds = dict(conn.execute("SELECT eventid, COUNT(*) FROM events GROUP BY eventid").fetchall())
    assert kinds["ssh.login.failed"] == 2
    assert kinds["ssh.login.success"] == 1
    assert kinds["fail2ban.ban"] == 1


def test_ingest_is_idempotent(conn, tmp_path):
    auth, f2b = _write(tmp_path)
    ih.ingest_hardened(conn, auth, f2b, year=2026)
    second = ih.ingest_hardened(conn, auth, f2b, year=2026)
    assert second.ingested == 0
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 5


def test_ingest_marks_sensor_hardened(conn, tmp_path):
    auth, f2b = _write(tmp_path)
    ih.ingest_hardened(conn, auth, f2b, year=2026)
    sensors = {r[0] for r in conn.execute("SELECT DISTINCT sensor FROM events")}
    assert sensors == {"hardened"}


def test_missing_files_are_tolerated(conn, tmp_path):
    stats = ih.ingest_hardened(conn, tmp_path / "x.log", tmp_path / "y.log", year=2026)
    assert stats.ingested == 0
