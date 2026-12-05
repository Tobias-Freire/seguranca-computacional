import json
from pathlib import Path

import pytest

from analyzer import db

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE = REPO_ROOT / "data" / "samples" / "cowrie_sample.json"


@pytest.fixture
def conn():
    connection = db.connect(":memory:")
    yield connection
    connection.close()


@pytest.fixture
def sample_db(conn):
    """Banco em memória com o cowrie_sample.json ingerido."""
    from analyzer.ingest import ingest_file

    ingest_file(conn, SAMPLE)
    return conn


def write_jsonl(path: Path, events: list[dict]) -> None:
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
