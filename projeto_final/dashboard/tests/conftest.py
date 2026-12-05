import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_DIR = REPO_ROOT / "dashboard"
SAMPLE = REPO_ROOT / "data" / "samples" / "cowrie_sample.json"
AUTH_SAMPLE = REPO_ROOT / "data" / "samples" / "hardened_auth.log"
F2B_SAMPLE = REPO_ROOT / "data" / "samples" / "hardened_fail2ban.log"

# Permite importar `data`/`charts` (dashboard) e o pacote `analyzer`.
for path in (str(REPO_ROOT), str(DASHBOARD_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

from analyzer import db  # noqa: E402
from analyzer.classify import classify_all  # noqa: E402
from analyzer.ingest import ingest_file  # noqa: E402


@pytest.fixture
def seed_db(tmp_path):
    """Caminho de um banco SQLite com o cowrie_sample.json ingerido e classificado."""
    path = tmp_path / "honeypot.db"
    conn = db.connect(path)
    ingest_file(conn, SAMPLE)
    classify_all(conn)
    conn.close()
    return str(path)


@pytest.fixture
def seed_db_hardened(tmp_path):
    """Banco com eventos do Cowrie e do hardened (inclui um ban)."""
    from analyzer.ingest_hardened import ingest_hardened

    path = tmp_path / "honeypot.db"
    conn = db.connect(path)
    ingest_file(conn, SAMPLE)
    ingest_hardened(conn, AUTH_SAMPLE, F2B_SAMPLE, year=2026)
    classify_all(conn)
    conn.close()
    return str(path)


@pytest.fixture(autouse=True)
def clear_cache():
    """Limpa o cache do Streamlit entre testes para não vazar dados de um banco a outro."""
    import streamlit as st

    st.cache_data.clear()
    yield
    st.cache_data.clear()
