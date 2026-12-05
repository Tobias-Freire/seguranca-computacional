"""CLI do analyzer: ingestão do log do Cowrie para o SQLite.

Subcomandos adicionais (report, export) são acrescentados na Parte 7.
"""

import argparse
import logging
import sys
from pathlib import Path

from . import db, report
from .classify import classify_all
from .experiment import experiment_table
from .ingest import follow, ingest_file
from .ingest_hardened import ingest_hardened

DEFAULT_DB = "data/analysis/honeypot.db"
DEFAULT_LOG = "data/cowrie/log/cowrie.json"
DEFAULT_REPORT = "reports/relatorio.md"
DEFAULT_AUTH_LOG = "data/hardened/log/auth.log"
DEFAULT_F2B_LOG = "data/hardened/log/fail2ban.log"


def _add_ingest_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("ingest", help="ingere o cowrie.json no SQLite")
    parser.add_argument("--log", default=DEFAULT_LOG, help="caminho do cowrie.json")
    parser.add_argument("--db", default=DEFAULT_DB, help="caminho do banco SQLite")
    parser.add_argument("--sensor", default="cowrie", help="rótulo do sensor de origem")
    parser.add_argument("--follow", action="store_true", help="acompanha o log (tail)")
    parser.add_argument("--interval", type=float, default=2.0, help="segundos entre passagens")


def _run_ingest(args: argparse.Namespace) -> int:
    conn = db.connect(args.db)
    try:
        if args.follow:
            follow(conn, args.log, default_sensor=args.sensor, interval=args.interval)
            return 0
        if not Path(args.log).exists():
            print(f"ERRO: log não encontrado: {args.log}", file=sys.stderr)
            return 1
        stats = ingest_file(conn, args.log, default_sensor=args.sensor)
        print(
            f"Ingeridos {stats.ingested}, duplicados {stats.duplicates}, "
            f"inválidos {stats.invalid}."
        )
        return 0
    finally:
        conn.close()


def _add_report_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("report", help="gera o relatório Markdown")
    parser.add_argument("--db", default=DEFAULT_DB, help="caminho do banco SQLite")
    parser.add_argument("--out", default=DEFAULT_REPORT, help="arquivo Markdown de saída")


def _add_export_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("export", help="exporta um CSV por métrica")
    parser.add_argument("--db", default=DEFAULT_DB, help="caminho do banco SQLite")
    parser.add_argument("--csv", required=True, help="pasta de destino dos CSVs")


def _check_db(path: str) -> bool:
    if Path(path).exists():
        return True
    print(
        f"ERRO: banco não encontrado: {path}. Rode 'python -m analyzer ingest' antes.",
        file=sys.stderr,
    )
    return False


def _run_report(args: argparse.Namespace) -> int:
    if not _check_db(args.db):
        return 1
    conn = db.connect(args.db)
    try:
        classify_all(conn)
        path = report.write_report(conn, args.out)
        print(f"Relatório escrito em {path}.")
        return 0
    finally:
        conn.close()


def _run_export(args: argparse.Namespace) -> int:
    if not _check_db(args.db):
        return 1
    conn = db.connect(args.db)
    try:
        classify_all(conn)
        paths = report.export_csv(conn, args.csv)
        print(f"{len(paths)} CSVs escritos em {args.csv}.")
        return 0
    finally:
        conn.close()


def _add_ingest_hardened_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "ingest-hardened", help="ingere auth.log e fail2ban.log do servidor endurecido"
    )
    parser.add_argument("--auth-log", default=DEFAULT_AUTH_LOG)
    parser.add_argument("--f2b-log", default=DEFAULT_F2B_LOG)
    parser.add_argument("--db", default=DEFAULT_DB)
    parser.add_argument("--year", type=int, default=None, help="ano que o auth.log não registra")


def _add_experiment_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("experiment", help="mostra as métricas da contramedida")
    parser.add_argument("--db", default=DEFAULT_DB)


def _run_ingest_hardened(args: argparse.Namespace) -> int:
    conn = db.connect(args.db)
    try:
        stats = ingest_hardened(conn, args.auth_log, args.f2b_log, year=args.year)
        print(
            f"Ingeridos {stats.ingested}, duplicados {stats.duplicates}, "
            f"ignorados {stats.invalid}."
        )
        return 0
    finally:
        conn.close()


def _run_experiment(args: argparse.Namespace) -> int:
    if not _check_db(args.db):
        return 1
    conn = db.connect(args.db)
    try:
        table = experiment_table(conn)
        print(table.to_string(index=False))
        return 0
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m analyzer", description="Pipeline de análise do honeypot."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    _add_ingest_parser(subparsers)
    _add_report_parser(subparsers)
    _add_export_parser(subparsers)
    _add_ingest_hardened_parser(subparsers)
    _add_experiment_parser(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    handlers = {
        "ingest": _run_ingest,
        "report": _run_report,
        "export": _run_export,
        "ingest-hardened": _run_ingest_hardened,
        "experiment": _run_experiment,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
