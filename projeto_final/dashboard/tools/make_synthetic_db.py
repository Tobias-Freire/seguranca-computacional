#!/usr/bin/env python3
"""Gera um banco SQLite sintético para testar o desempenho do painel (padrão: 100 mil eventos).

Uso: python dashboard/tools/make_synthetic_db.py [--events 100000] [--out /tmp/synthetic.db]
"""

import argparse
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from analyzer import db  # noqa: E402
from analyzer.classify import classify_all  # noqa: E402
from analyzer.models import line_hash  # noqa: E402

USERS = ["root", "admin", "pi", "ubuntu", "oracle", "test", "user", "git"]
PASSWORDS = ["123456", "admin", "raspberry", "ubuntu", "password", "toor", "1234", "root"]
IPS = [f"198.51.100.{i}" for i in range(10, 20)]
COMMANDS = ["uname -a", "whoami", "ls -la", "cat /etc/passwd", "cat /proc/cpuinfo"]


def generate(out_path: str, total: int, seed: int = 1) -> None:
    rng = random.Random(seed)
    conn = db.connect(out_path)
    start = datetime(2026, 11, 24, 10, 0, 0, tzinfo=timezone.utc)
    rows = []
    touched = set()
    for i in range(total):
        ts = (start + timedelta(seconds=i // 10)).isoformat()
        session = f"s{i // 20}"
        touched.add(session)
        src_ip = rng.choice(IPS)
        roll = rng.random()
        user, pwd, cmd = None, None, None
        if roll < 0.8:
            eventid, user, pwd = "cowrie.login.failed", rng.choice(USERS), rng.choice(PASSWORDS)
        elif roll < 0.85:
            eventid, user, pwd = "cowrie.login.success", rng.choice(USERS), rng.choice(PASSWORDS)
        else:
            eventid, cmd = "cowrie.command.input", rng.choice(COMMANDS)
        raw = f'{{"eventid":"{eventid}","timestamp":"{ts}","session":"{session}","seq":{i}}}'
        rows.append(
            (
                ts,
                session,
                eventid,
                src_ip,
                user,
                pwd,
                cmd,
                None,
                None,
                "cowrie",
                raw,
                line_hash(raw),
            )
        )
        if len(rows) >= 1000:
            db.insert_events(conn, rows)
            rows = []
    db.insert_events(conn, rows)
    db.update_sessions(conn)
    classify_all(conn)
    conn.commit()
    count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    conn.close()
    print(f"{count} eventos gravados em {out_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gera um banco SQLite sintético para o painel.")
    parser.add_argument("--events", type=int, default=100_000)
    parser.add_argument("--out", default="data/samples/synthetic.db")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    generate(args.out, args.events, args.seed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
