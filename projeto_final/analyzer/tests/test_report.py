import pandas as pd

from analyzer import report
from analyzer.classify import classify_all
from analyzer.queries import ALL_TABLES


def test_df_to_markdown_renders_table():
    df = pd.DataFrame({"a": [1, 2], "b": ["x", "y"]})
    md = report.df_to_markdown(df)
    assert "| a | b |" in md
    assert "| 1 | x |" in md


def test_df_to_markdown_empty():
    assert report.df_to_markdown(pd.DataFrame({"a": []})) == "_sem dados_"


def test_report_contains_expected_sections(sample_db):
    classify_all(sample_db)
    md = report.build_report(sample_db)
    for section in (
        "# Relatório do honeypot SSH",
        "## Resumo",
        "## Top usuários",
        "## Top senhas",
        "## Tentativas por minuto",
        "## Classificação das sessões",
        "## Arquivos baixados",
    ):
        assert section in md
    assert "dropper" in md  # classificação presente


def test_write_report_creates_file(sample_db, tmp_path):
    out = tmp_path / "sub" / "relatorio.md"
    path = report.write_report(sample_db, out)
    assert path.exists()
    assert path.read_text(encoding="utf-8").startswith("# Relatório")


def test_export_csv_one_file_per_table(sample_db, tmp_path):
    paths = report.export_csv(sample_db, tmp_path)
    assert len(paths) == len(ALL_TABLES)
    for name in ALL_TABLES:
        assert (tmp_path / f"{name}.csv").exists()
