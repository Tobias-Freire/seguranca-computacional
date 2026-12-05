import json

import pytest
from pydantic import ValidationError

from analyzer.models import COWRIE_EVENTIDS, line_hash, parse_event


def make(eventid, **extra):
    base = {
        "eventid": eventid,
        "timestamp": "2026-11-24T10:00:00.000000Z",
        "session": "abc",
        "src_ip": "10.0.0.1",
    }
    base.update(extra)
    return json.dumps(base)


@pytest.mark.parametrize("eventid", sorted(COWRIE_EVENTIDS))
def test_parses_every_supported_eventid(eventid):
    row = parse_event(make(eventid))
    assert row.eventid == eventid
    assert row.session == "abc"
    assert row.src_ip == "10.0.0.1"


def test_login_fields_go_to_username_and_password():
    row = parse_event(make("cowrie.login.failed", username="root", password="123456"))
    assert (row.username, row.password) == ("root", "123456")


def test_command_input_goes_to_command():
    row = parse_event(make("cowrie.command.input", input="uname -a"))
    assert row.command == "uname -a"


def test_file_download_keeps_url_and_sha256():
    row = parse_event(make("cowrie.session.file_download", url="http://x/s.sh", shasum="deadbeef"))
    assert row.url == "http://x/s.sh"
    assert row.sha256 == "deadbeef"


def test_missing_optional_field_becomes_null():
    row = parse_event(make("cowrie.command.input"))  # sem 'input'
    assert row.command is None


def test_default_sensor_applied_when_absent():
    assert parse_event(make("cowrie.login.failed")).sensor == "cowrie"


def test_cowrie_sensor_field_is_overridden_by_default():
    # O Cowrie grava sensor=hostname; nosso esquema usa sempre o default ('cowrie').
    row = parse_event(make("cowrie.login.failed", sensor="srv-backup01"))
    assert row.sensor == "cowrie"


def test_default_sensor_is_configurable():
    row = parse_event(make("cowrie.login.failed", sensor="srv-backup01"), default_sensor="outro")
    assert row.sensor == "outro"


def test_unknown_eventid_is_still_parsed():
    row = parse_event(make("cowrie.direct-tcpip.request"))
    assert row.eventid == "cowrie.direct-tcpip.request"
    assert row.command is None


def test_invalid_json_raises():
    with pytest.raises(json.JSONDecodeError):
        parse_event("{nao e json}")


def test_missing_required_field_raises():
    with pytest.raises(ValidationError):
        parse_event(json.dumps({"session": "x"}))  # sem eventid/timestamp


def test_line_hash_is_stable_and_unique():
    assert line_hash("a") == line_hash("a")
    assert line_hash("a") != line_hash("b")
