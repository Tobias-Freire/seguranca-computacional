"""Painel Streamlit do honeypot SSH (página única, em português).

Atualiza automaticamente (DASHBOARD_REFRESH), filtra por origem e tem modo apresentação.
Em modo replay (`REPLAY_DB`) lê o banco gravado em `data/samples/`, sem tocar no banco ao vivo.
"""

import sys
from pathlib import Path

import streamlit as st

# Garante que o pacote `analyzer` seja importável ao rodar via `streamlit run`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import charts  # noqa: E402

import data  # noqa: E402

st.set_page_config(page_title="Painel Honeypot SSH", page_icon="🛡️", layout="wide")


def _summary_cards(stats: dict) -> None:
    cols = st.columns(5)
    cols[0].metric("Eventos", stats["eventos"])
    cols[1].metric("Tentativas", stats["tentativas"])
    cols[2].metric("Sucessos", stats["sucessos"])
    cols[3].metric("Origens", stats["origens"])
    cols[4].metric("Downloads", stats["downloads"])


def _top_charts(db: str, mtime: float, src: tuple[str, ...]) -> None:
    c1, c2, c3 = st.columns(3)
    with c1:
        st.plotly_chart(
            charts.horizontal_bar(
                data.top_usernames(db, mtime, src), "username", "tentativas", "Top usuários"
            ),
            use_container_width=True,
        )
    with c2:
        st.plotly_chart(
            charts.horizontal_bar(
                data.top_passwords(db, mtime, src), "password", "tentativas", "Top senhas"
            ),
            use_container_width=True,
        )
    with c3:
        pairs = data.top_pairs(db, mtime, src)
        pairs = pairs.assign(
            par=pairs["username"].fillna("") + " / " + pairs["password"].fillna("")
        )
        st.plotly_chart(
            charts.horizontal_bar(pairs, "par", "tentativas", "Top pares"),
            use_container_width=True,
        )


def render() -> None:
    db = data.resolve_db_path()
    mtime = data.db_mtime(db)

    st.sidebar.header("Controles")
    st.sidebar.toggle("Modo apresentação", value=False, key="apresentacao")
    if data.is_replay():
        st.sidebar.info("Modo replay (data/samples/)")
    st.sidebar.caption(f"Atualização automática a cada {data.REFRESH_SECONDS}s")

    st.title("🛡️ Painel do honeypot SSH")

    if not data.has_events(db, mtime):
        st.info("Sem dados ainda. Suba o laboratório (make up) e rode um cenário (make attack).")
        return

    ips = data.source_ips(db, mtime)
    selected = st.sidebar.multiselect("Origens", ips, default=ips, key="origens")
    src = tuple(selected)

    _summary_cards(data.summary(db, mtime))

    st.subheader("Tentativas por minuto")
    marks = data.load_scenario_marks(data.scenarios_path())
    st.plotly_chart(
        charts.attempts_timeline(data.attempts_per_minute(db, mtime, src), marks),
        use_container_width=True,
    )

    st.subheader("Top 10")
    _top_charts(db, mtime, src)

    st.subheader("Origens")
    st.dataframe(data.sources_table(db, mtime), use_container_width=True, hide_index=True)

    st.subheader("Arquivos capturados")
    files = data.downloaded_files(db, mtime)
    if files.empty:
        st.caption("Nenhum arquivo capturado ainda.")
    else:
        st.dataframe(files, use_container_width=True, hide_index=True)

    st.subheader("Replay de sessão")
    sessions = data.list_sessions(db, mtime)
    if sessions.empty:
        st.caption("Nenhuma sessão registrada.")
    else:
        chosen = st.selectbox("Sessão", list(sessions["session"]), key="sessao")
        commands = data.session_commands(db, mtime, chosen)
        if commands.empty:
            st.caption("Sessão sem comandos registrados.")
        else:
            st.table(commands)

    _comparison(db, mtime)


def _comparison(db: str, mtime: float) -> None:
    st.subheader("Comparativo da contramedida (honeypot vs. hardened)")
    if not data.has_hardened(db, mtime):
        st.warning(
            "Sem dados do hardened-ssh ainda. Rode o cenário against_hardened "
            "(make attack SCENARIO=against_hardened) e ingira os logs do hardened."
        )
        return
    honeypot = data.attempts_per_minute_sensor(db, mtime, "cowrie")
    hardened = data.attempts_per_minute_sensor(db, mtime, "hardened")
    instante_ban = data.ban_ts(db, mtime)
    st.plotly_chart(
        charts.ban_comparison(honeypot, hardened, instante_ban), use_container_width=True
    )
    st.table(data.experiment_table(db, mtime))


# Atualização automática sem recarregar a página.
_fragment = st.fragment(run_every=data.REFRESH_SECONDS)(render)
_fragment()
