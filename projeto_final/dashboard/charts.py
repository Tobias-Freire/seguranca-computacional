"""Gráficos plotly do painel (sem dependências de rede em tempo de execução)."""

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go


def attempts_timeline(df: pd.DataFrame, marks: pd.DataFrame | None = None) -> go.Figure:
    """Série de tentativas por minuto, com linhas verticais nos inícios de cenário."""
    fig = px.line(
        df,
        x="minuto",
        y="tentativas",
        markers=True,
        labels={"minuto": "Minuto", "tentativas": "Tentativas"},
    )
    # Espaco extra no topo para as legendas das marcas, que ficam acima da area.
    fig.update_layout(margin=dict(l=10, r=10, t=60, b=10), height=320)
    if marks is not None and not marks.empty:
        starts = marks[marks["event"] == "start"].copy()
        # Varios cenarios podem comecar no mesmo minuto; agrupa para nao empilhar
        # legendas no mesmo ponto. A ordem de aparicao e preservada.
        starts["minute"] = starts["ts"].astype(str).str[:16]
        grouped = starts.groupby("minute", sort=True)["scenario"].apply(
            lambda s: "<br>".join(dict.fromkeys(s))
        )
        # Alterna a altura das legendas de minutos vizinhos para que nao colidam.
        for i, (minute, label) in enumerate(grouped.items()):
            fig.add_vline(
                x=minute,
                line_dash="dash",
                line_color="#d62728",
                annotation_text=label,
                annotation_position="top",
                annotation_yshift=0 if i % 2 == 0 else 22,
            )
    return fig


def horizontal_bar(df: pd.DataFrame, label_col: str, value_col: str, title: str) -> go.Figure:
    """Barras horizontais (top N) ordenadas da maior para a menor."""
    ordered = df.sort_values(value_col).copy()
    # Rotulos puramente numericos (ex.: senhas "123456") viram eixo numerico no
    # Plotly e achatam as barras; forcar texto mantem cada valor como categoria.
    ordered[label_col] = ordered[label_col].astype(str)
    fig = px.bar(
        ordered,
        x=value_col,
        y=label_col,
        orientation="h",
        title=title,
        labels={value_col: "Tentativas", label_col: ""},
    )
    fig.update_yaxes(type="category", categoryorder="array", categoryarray=ordered[label_col])
    fig.update_layout(margin=dict(l=10, r=10, t=40, b=10), height=320)
    return fig


def ban_comparison(honeypot: pd.DataFrame, hardened: pd.DataFrame, ban_ts: str | None) -> go.Figure:
    """Tentativas acumuladas honeypot vs. hardened, com a marca do instante do ban."""
    fig = go.Figure()
    for name, df in (("honeypot", honeypot), ("hardened", hardened)):
        if df is not None and not df.empty:
            cumulative = df["tentativas"].cumsum()
            fig.add_trace(go.Scatter(x=df["minuto"], y=cumulative, mode="lines+markers", name=name))
    if ban_ts:
        fig.add_vline(
            x=str(ban_ts)[:16],
            line_dash="dash",
            line_color="#d62728",
            annotation_text="ban",
            annotation_position="top",
        )
    fig.update_layout(
        margin=dict(l=10, r=10, t=30, b=10),
        height=320,
        yaxis_title="Tentativas acumuladas",
        xaxis_title="Minuto",
    )
    return fig
