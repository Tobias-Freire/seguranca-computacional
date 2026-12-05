import pandas as pd

from dashboard import charts


def _timeline_df():
    return pd.DataFrame(
        {
            "minuto": ["2026-12-05 14:59", "2026-12-05 15:00", "2026-12-05 15:01"],
            "tentativas": [170, 10, 160],
        }
    )


def _annotations_text(fig):
    return [a.text for a in fig.layout.annotations]


def test_timeline_without_marks_has_no_annotations():
    fig = charts.attempts_timeline(_timeline_df(), None)
    assert _annotations_text(fig) == []


def test_marks_in_same_minute_are_merged_into_one_annotation():
    marks = pd.DataFrame(
        {
            "event": ["start", "start", "start"],
            "ts": [
                "2026-12-05T14:59:00",
                "2026-12-05T15:00:00",  # baseline e against_hardened no mesmo minuto
                "2026-12-05T15:00:30",
            ],
            "scenario": ["baseline", "baseline", "against_hardened"],
        }
    )
    fig = charts.attempts_timeline(_timeline_df(), marks)
    texts = _annotations_text(fig)
    # Dois minutos distintos (14:59 e 15:00) -> duas legendas, sem empilhar.
    assert len(texts) == 2
    assert "baseline<br>against_hardened" in texts


def test_only_start_events_become_annotations():
    marks = pd.DataFrame(
        {
            "event": ["start", "end"],
            "ts": ["2026-12-05T14:59:00", "2026-12-05T15:05:00"],
            "scenario": ["baseline", "baseline"],
        }
    )
    fig = charts.attempts_timeline(_timeline_df(), marks)
    assert _annotations_text(fig) == ["baseline"]
