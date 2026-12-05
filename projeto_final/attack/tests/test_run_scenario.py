import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import run_scenario as rs  # noqa: E402
from allowlist import TargetNotAllowedError  # noqa: E402

SCENARIOS_DIR = Path(__file__).resolve().parent.parent / "scenarios"


@pytest.fixture
def allowlist(tmp_path: Path) -> Path:
    path = tmp_path / "allowed.txt"
    path.write_text("honeypot\nhardened-ssh\n", encoding="utf-8")
    return path


def write_scenario(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "scenario.yml"
    path.write_text(text, encoding="utf-8")
    return path


def test_load_valid_scenario(tmp_path):
    path = write_scenario(
        tmp_path,
        "name: baseline\nsteps:\n"
        "  - type: bruteforce\n    container: attacker1\n    target: honeypot\n    threads: 8\n"
        "  - type: post_login\n    target: honeypot\n    seed: 1\n",
    )
    scenario = rs.load_scenario(path)
    assert scenario.name == "baseline"
    assert [step.type for step in scenario.steps] == ["bruteforce", "post_login"]
    assert scenario.steps[0].options == {"threads": 8}
    assert scenario.steps[1].options == {"seed": 1}


def test_repository_scenarios_load():
    for name in ("baseline", "distributed", "stealth", "against_hardened"):
        scenario = rs.load_scenario(SCENARIOS_DIR / f"{name}.yml")
        assert scenario.name == name
        assert scenario.steps


def test_against_hardened_resets_fail2ban_first():
    scenario = rs.load_scenario(SCENARIOS_DIR / "against_hardened.yml")
    assert scenario.steps[0].type == "reset_fail2ban"
    assert scenario.steps[0].container == "hardened-ssh"


def test_against_hardened_bruteforce_allows_failure():
    scenario = rs.load_scenario(SCENARIOS_DIR / "against_hardened.yml")
    bruteforce = next(step for step in scenario.steps if step.type == "bruteforce")
    assert bruteforce.allow_failure is True


def test_allow_failure_swallows_called_process_error():
    import subprocess

    step = rs.Step(type="bruteforce", target="honeypot", allow_failure=True)

    def failing(_cmd):
        raise subprocess.CalledProcessError(255, "hydra")

    rs.run_step(step, failing, sleep_fn=lambda _: None)  # não deve levantar


def test_failure_propagates_without_allow_failure():
    import subprocess

    step = rs.Step(type="bruteforce", target="honeypot")

    def failing(_cmd):
        raise subprocess.CalledProcessError(1, "hydra")

    with pytest.raises(subprocess.CalledProcessError):
        rs.run_step(step, failing, sleep_fn=lambda _: None)


def test_build_command_reset_fail2ban():
    step = rs.Step(type="reset_fail2ban", container="hardened-ssh")
    assert rs.build_command(step) == [
        "docker",
        "compose",
        "exec",
        "-T",
        "hardened-ssh",
        "fail2ban-client",
        "unban",
        "--all",
    ]


def test_unknown_step_type_is_rejected(tmp_path):
    path = write_scenario(tmp_path, "name: x\nsteps:\n  - type: nmap\n    target: honeypot\n")
    with pytest.raises(rs.ScenarioError):
        rs.load_scenario(path)


def test_bruteforce_step_requires_target(tmp_path):
    path = write_scenario(tmp_path, "name: x\nsteps:\n  - type: bruteforce\n")
    with pytest.raises(rs.ScenarioError):
        rs.load_scenario(path)


def test_sleep_step_requires_seconds(tmp_path):
    path = write_scenario(tmp_path, "name: x\nsteps:\n  - type: sleep\n")
    with pytest.raises(rs.ScenarioError):
        rs.load_scenario(path)


def test_scenario_without_steps_is_rejected(tmp_path):
    path = write_scenario(tmp_path, "name: x\nsteps: []\n")
    with pytest.raises(rs.ScenarioError):
        rs.load_scenario(path)


def test_invalid_target_fails_before_running_any_step(tmp_path, allowlist):
    scenario = rs.Scenario(
        name="bad",
        steps=[
            rs.Step(type="bruteforce", target="honeypot"),
            rs.Step(type="bruteforce", target="8.8.8.8"),
        ],
    )
    calls: list[list[str]] = []
    with pytest.raises(TargetNotAllowedError):
        rs.run_scenario(
            scenario,
            executor=calls.append,
            sleep_fn=lambda _: None,
            log_path=tmp_path / "s.jsonl",
            allowlist=allowlist,
        )
    assert calls == []
    assert not (tmp_path / "s.jsonl").exists()


def test_build_command_bruteforce():
    step = rs.Step(
        type="bruteforce",
        container="attacker2",
        target="honeypot",
        options={
            "threads": 4,
            "users": "/attack/wordlists/demo_users.txt",
            "stop_on_success": True,
        },
    )
    command = rs.build_command(step)
    assert command[:6] == ["docker", "compose", "exec", "-T", "attacker2", "/attack/bruteforce.sh"]
    assert command[6] == "honeypot"
    assert "--threads" in command and "4" in command
    assert "--users" in command
    assert command[-1] == "--stop-on-success"


def test_build_command_post_login():
    step = rs.Step(type="post_login", target="honeypot", options={"seed": 3, "profile": "stealthy"})
    command = rs.build_command(step)
    assert "/attack/post_login_bot.py" in command
    assert command[command.index("--target") + 1] == "honeypot"
    assert command[command.index("--seed") + 1] == "3"


def test_build_command_sleep_is_none():
    assert rs.build_command(rs.Step(type="sleep", options={"seconds": 2})) is None


def test_group_steps_keeps_order_and_groups_parallel():
    steps = [
        rs.Step(type="bruteforce", target="honeypot"),  # grupo 0
        rs.Step(type="bruteforce", target="honeypot", parallel=True),  # grupo 1
        rs.Step(type="bruteforce", target="honeypot", parallel=True),  # grupo 1
        rs.Step(type="post_login", target="honeypot"),  # grupo 2
    ]
    groups = list(rs.group_steps(steps))
    assert [len(group) for group in groups] == [1, 2, 1]


def test_sleep_step_calls_sleep_not_executor(tmp_path, allowlist):
    scenario = rs.Scenario(name="s", steps=[rs.Step(type="sleep", options={"seconds": 1.5})])
    calls: list[list[str]] = []
    slept: list[float] = []
    rs.run_scenario(
        scenario,
        executor=calls.append,
        sleep_fn=slept.append,
        log_path=tmp_path / "s.jsonl",
        allowlist=allowlist,
    )
    assert calls == []
    assert slept == [1.5]


def test_run_scenario_appends_to_log(tmp_path, allowlist):
    scenario = rs.Scenario(name="baseline", steps=[rs.Step(type="bruteforce", target="honeypot")])
    log = tmp_path / "scenarios.jsonl"
    executor = lambda _: None  # noqa: E731
    rs.run_scenario(scenario, executor=executor, log_path=log, allowlist=allowlist)
    rs.run_scenario(scenario, executor=executor, log_path=log, allowlist=allowlist)
    lines = log.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4
    events = [line for line in lines]
    assert '"event": "start"' in events[0] and '"event": "end"' in events[1]


def test_run_scenario_executes_all_commands(tmp_path, allowlist):
    scenario = rs.Scenario(
        name="s",
        steps=[
            rs.Step(type="bruteforce", target="honeypot"),
            rs.Step(type="post_login", target="honeypot"),
        ],
    )
    calls: list[list[str]] = []
    rs.run_scenario(
        scenario, executor=calls.append, log_path=tmp_path / "s.jsonl", allowlist=allowlist
    )
    assert len(calls) == 2
    assert calls[0][5] == "/attack/bruteforce.sh"
    assert "/attack/post_login_bot.py" in calls[1]


def test_resolve_scenario_path_by_name():
    assert rs.resolve_scenario_path("baseline") == SCENARIOS_DIR / "baseline.yml"


def test_resolve_scenario_path_unknown():
    with pytest.raises(rs.ScenarioError):
        rs.resolve_scenario_path("inexistente")
