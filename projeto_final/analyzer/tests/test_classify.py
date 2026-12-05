import pytest

from analyzer.classify import SessionStats, Thresholds, classify_all, classify_session


def test_scanner_when_few_attempts():
    assert classify_session(SessionStats(failed=1)) == "scanner"


def test_bruteforcer_at_threshold():
    assert classify_session(SessionStats(failed=5)) == "bruteforcer"


def test_four_failures_is_not_bruteforcer():
    assert classify_session(SessionStats(failed=4)) == "scanner"


def test_threshold_is_configurable():
    low = Thresholds(bruteforce_failed=3)
    assert classify_session(SessionStats(failed=3), low) == "bruteforcer"


def test_intruder_when_login_succeeds():
    assert classify_session(SessionStats(failed=10, success=True)) == "intruder"


def test_dropper_takes_precedence_over_intruder():
    stats = SessionStats(failed=2, success=True, commands=3, downloads=1)
    assert classify_session(stats) == "dropper"


def test_dropper_even_without_success_record():
    # precedência: download define dropper mesmo sem login.success na mesma sessão
    assert classify_session(SessionStats(downloads=1)) == "dropper"


@pytest.mark.parametrize(
    "session,expected",
    [("s1", "dropper"), ("s2", "bruteforcer"), ("s3", "scanner"), ("s4", "intruder")],
)
def test_classify_all_on_sample(sample_db, session, expected):
    labels = classify_all(sample_db)
    assert labels[session] == expected
    row = sample_db.execute(
        "SELECT behavior FROM sessions WHERE session = ?", (session,)
    ).fetchone()
    assert row["behavior"] == expected
