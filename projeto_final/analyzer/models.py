"""Modelos pydantic dos eventos e normalização para uma linha da tabela `events`.

Cada linha do `cowrie.json` é validada por `CowrieEvent`. Os campos específicos de cada
`eventid` são opcionais: um evento sem o campo esperado (ex.: `command.input` sem `input`)
é aceito com valores nulos. Eventos com `eventid` desconhecido ainda são armazenados, mas
só com os campos comuns e o `raw_json`.
"""

import hashlib
import json
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict

# Eventos do Cowrie que têm tratamento específico. Os demais entram só como raw_json.
COWRIE_EVENTIDS = {
    "cowrie.session.connect",
    "cowrie.session.closed",
    "cowrie.client.version",
    "cowrie.login.success",
    "cowrie.login.failed",
    "cowrie.command.input",
    "cowrie.command.failed",
    "cowrie.session.file_download",
    "cowrie.session.file_upload",
}


# Eventos normalizados do servidor endurecido (auth.log do sshd e fail2ban.log).
HARDENED_EVENTIDS = {
    "ssh.login.failed",
    "ssh.login.success",
    "fail2ban.ban",
    "fail2ban.unban",
}


class CowrieEvent(BaseModel):
    """Campos que interessam de um evento do Cowrie; ignora os demais."""

    model_config = ConfigDict(extra="ignore")

    eventid: str
    timestamp: str
    session: str | None = None
    src_ip: str | None = None
    sensor: str | None = None
    username: str | None = None
    password: str | None = None
    input: str | None = None
    url: str | None = None
    shasum: str | None = None


@dataclass(frozen=True)
class EventRow:
    """Uma linha normalizada pronta para a tabela `events`."""

    ts: str
    session: str | None
    eventid: str
    src_ip: str | None
    username: str | None
    password: str | None
    command: str | None
    url: str | None
    sha256: str | None
    sensor: str
    raw_json: str
    line_hash: str

    def as_tuple(self) -> tuple:
        return (
            self.ts,
            self.session,
            self.eventid,
            self.src_ip,
            self.username,
            self.password,
            self.command,
            self.url,
            self.sha256,
            self.sensor,
            self.raw_json,
            self.line_hash,
        )


def line_hash(raw_line: str) -> str:
    """SHA-256 da linha crua; é a chave de idempotência (coluna UNIQUE)."""
    return hashlib.sha256(raw_line.encode("utf-8")).hexdigest()


def hardened_row(
    eventid: str, timestamp: str, src_ip: str | None, username: str | None, raw_line: str
) -> EventRow:
    """Monta uma linha normalizada para um evento do servidor endurecido (sensor='hardened')."""
    stripped = raw_line.strip()
    return EventRow(
        ts=timestamp,
        session=None,
        eventid=eventid,
        src_ip=src_ip,
        username=username,
        password=None,
        command=None,
        url=None,
        sha256=None,
        sensor="hardened",
        raw_json=stripped,
        line_hash=line_hash(stripped),
    )


def parse_event(raw_line: str, default_sensor: str = "cowrie") -> EventRow:
    """Valida e normaliza uma linha JSON.

    Levanta `json.JSONDecodeError` para JSON inválido e `pydantic.ValidationError`
    quando faltam os campos obrigatórios (`eventid`, `timestamp`).

    O `sensor` da linha é sempre `default_sensor` ('cowrie'): o campo `sensor` do próprio
    Cowrie é o hostname (ex.: 'srv-backup01') e não serve para separar honeypot de hardened,
    que é o papel da coluna `sensor` no nosso esquema.
    """
    stripped = raw_line.strip()
    data = json.loads(stripped)
    event = CowrieEvent(**data)
    return EventRow(
        ts=event.timestamp,
        session=event.session,
        eventid=event.eventid,
        src_ip=event.src_ip,
        username=event.username,
        password=event.password,
        command=event.input,
        url=event.url,
        sha256=event.shasum,
        sensor=default_sensor,
        raw_json=stripped,
        line_hash=line_hash(stripped),
    )
