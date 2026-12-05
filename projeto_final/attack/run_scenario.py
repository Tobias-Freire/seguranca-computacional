#!/usr/bin/env python3
"""Orquestrador de cenários de ataque: lê um YAML, valida os alvos e executa os passos.

Roda no host e dispara os passos dentro dos containers atacantes via `docker compose exec`.
Passos consecutivos marcados com `parallel: true` são executados simultaneamente.
"""

import argparse
import json
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

import yaml
from allowlist import TargetNotAllowedError, require_allowed_target

ATTACK_DIR = Path(__file__).resolve().parent
SCENARIOS_DIR = ATTACK_DIR / "scenarios"
ANALYSIS_LOG = ATTACK_DIR.parent / "data" / "analysis" / "scenarios.jsonl"

VALID_TYPES = {"bruteforce", "post_login", "sleep", "reset_fail2ban"}
KNOWN_KEYS = {"type", "container", "target", "parallel", "allow_failure"}
BRUTEFORCE_FLAGS = ("users", "passwords", "threads", "port")
POST_LOGIN_FLAGS = ("user", "password", "fileserver", "sessions", "interval", "profile", "seed")

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_REFUSED = 2
EXIT_STEP_FAILED = 3


class ScenarioError(Exception):
    """Erro de validação ou de execução de um cenário."""


@dataclass(frozen=True)
class Step:
    type: str
    container: str = "attacker1"
    target: str | None = None
    parallel: bool = False
    allow_failure: bool = False  # tolera código ≠ 0 (ex.: Hydra abortado pelo ban)
    options: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Scenario:
    name: str
    steps: list[Step]


def _parse_step(raw: dict) -> Step:
    if "type" not in raw:
        raise ScenarioError("cada passo precisa de 'type'")
    step_type = raw["type"]
    if step_type not in VALID_TYPES:
        raise ScenarioError(
            f"tipo de passo desconhecido: '{step_type}' (use {sorted(VALID_TYPES)})"
        )
    options = {key: value for key, value in raw.items() if key not in KNOWN_KEYS}
    target = raw.get("target")
    if step_type in {"bruteforce", "post_login"} and not target:
        raise ScenarioError(f"o passo '{step_type}' exige 'target'")
    if step_type == "sleep" and "seconds" not in options:
        raise ScenarioError("o passo 'sleep' exige 'seconds'")
    return Step(
        type=step_type,
        container=raw.get("container", "attacker1"),
        target=target,
        parallel=bool(raw.get("parallel", False)),
        allow_failure=bool(raw.get("allow_failure", False)),
        options=options,
    )


def load_scenario(path: Path) -> Scenario:
    """Lê e valida a estrutura de um cenário YAML (sem contactar a lista branca)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "name" not in data:
        raise ScenarioError(f"cenário inválido em {path}: falta a chave 'name'")
    steps = [_parse_step(raw) for raw in (data.get("steps") or [])]
    if not steps:
        raise ScenarioError(f"cenário '{data['name']}' não tem passos")
    return Scenario(name=str(data["name"]), steps=steps)


def scenario_targets(scenario: Scenario) -> list[str]:
    """Todos os alvos citados pelos passos (ordem de aparição, sem repetição)."""
    seen: dict[str, None] = {}
    for step in scenario.steps:
        if step.target:
            seen.setdefault(step.target, None)
    return list(seen)


def validate_targets(scenario: Scenario, allowlist: Path | None = None) -> None:
    """Recusa o cenário inteiro se qualquer alvo estiver fora da lista branca."""
    for target in scenario_targets(scenario):
        require_allowed_target(target, allowlist)


def build_command(step: Step) -> list[str] | None:
    """Monta o argv do `docker compose exec` para o passo; devolve None para 'sleep'."""
    if step.type == "sleep":
        return None
    base = ["docker", "compose", "exec", "-T", step.container]
    if step.type == "reset_fail2ban":
        return base + ["fail2ban-client", "unban", "--all"]
    if step.type == "bruteforce":
        command = base + ["/attack/bruteforce.sh", step.target]
        for flag in BRUTEFORCE_FLAGS:
            if flag in step.options:
                command += [f"--{flag}", str(step.options[flag])]
        if step.options.get("stop_on_success"):
            command.append("--stop-on-success")
        return command
    command = base + ["python3", "/attack/post_login_bot.py", "--target", step.target]
    for flag in POST_LOGIN_FLAGS:
        if flag in step.options:
            command += [f"--{flag}", str(step.options[flag])]
    return command


def group_steps(steps: list[Step]) -> Iterator[list[Step]]:
    """Agrupa passos `parallel` consecutivos; cada passo sequencial forma seu próprio grupo."""
    parallel_group: list[Step] = []
    for step in steps:
        if step.parallel:
            parallel_group.append(step)
            continue
        if parallel_group:
            yield parallel_group
            parallel_group = []
        yield [step]
    if parallel_group:
        yield parallel_group


Executor = Callable[[list[str]], None]


def _default_executor(command: list[str]) -> None:
    subprocess.run(command, check=True)


def run_step(step: Step, executor: Executor, sleep_fn: Callable[[float], None]) -> None:
    if step.type == "sleep":
        sleep_fn(float(step.options["seconds"]))
        return
    try:
        executor(build_command(step))
    except subprocess.CalledProcessError as error:
        if not step.allow_failure:
            raise
        print(
            f"  passo '{step.type}' retornou {error.returncode}, tolerado (allow_failure). "
            "Esperado quando o ban interrompe o ataque."
        )


def _run_group(group: list[Step], executor: Executor, sleep_fn: Callable[[float], None]) -> None:
    if len(group) == 1:
        run_step(group[0], executor, sleep_fn)
        return
    errors: list[BaseException] = []

    def worker(step: Step) -> None:
        try:
            run_step(step, executor, sleep_fn)
        except BaseException as error:  # noqa: BLE001 - propagado após o join
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(step,)) for step in group]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise errors[0]


def _record(scenario: str, event: str, log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"scenario": scenario, "event": event, "ts": datetime.now(timezone.utc).isoformat()}
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def run_scenario(
    scenario: Scenario,
    executor: Executor = _default_executor,
    sleep_fn: Callable[[float], None] = time.sleep,
    log_path: Path = ANALYSIS_LOG,
    allowlist: Path | None = None,
) -> None:
    """Valida os alvos, registra início/fim em `scenarios.jsonl` e executa os grupos em ordem."""
    validate_targets(scenario, allowlist)
    _record(scenario.name, "start", log_path)
    try:
        for group in group_steps(scenario.steps):
            _run_group(group, executor, sleep_fn)
    finally:
        _record(scenario.name, "end", log_path)


def resolve_scenario_path(name: str) -> Path:
    """Aceita um nome ('baseline') ou um caminho para o arquivo .yml."""
    candidate = Path(name)
    if candidate.suffix in {".yml", ".yaml"} and candidate.exists():
        return candidate
    path = SCENARIOS_DIR / f"{name}.yml"
    if not path.exists():
        raise ScenarioError(f"cenário não encontrado: {path}")
    return path


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Executa um cenário de ataque YAML contra os alvos do laboratório."
    )
    parser.add_argument("scenario", help="nome do cenário (ex.: baseline) ou caminho .yml")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        path = resolve_scenario_path(args.scenario)
        scenario = load_scenario(path)
    except ScenarioError as error:
        print(f"ERRO: {error}", file=sys.stderr)
        return EXIT_USAGE
    try:
        validate_targets(scenario)
    except TargetNotAllowedError as error:
        print(f"ERRO: {error}", file=sys.stderr)
        return EXIT_REFUSED

    print(f"Cenário '{scenario.name}': {len(scenario.steps)} passo(s)")
    try:
        run_scenario(scenario)
    except subprocess.CalledProcessError as error:
        print(
            f"ERRO: passo falhou (código {error.returncode}). "
            "Os containers estão de pé? Rode 'make up'.",
            file=sys.stderr,
        )
        return EXIT_STEP_FAILED
    print(f"Cenário '{scenario.name}' concluído.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
