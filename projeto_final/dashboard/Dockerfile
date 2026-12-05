# Painel Streamlit. Contexto de build = raiz do projeto (precisa do pacote analyzer).
FROM python:3.12-slim

WORKDIR /opt

COPY dashboard/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# O pacote analyzer é reutilizado pelas consultas; o dashboard o importa de /opt.
COPY analyzer /opt/analyzer
COPY dashboard /opt/dashboard

ENV ANALYZER_DB=/data/analysis/honeypot.db
ENV SCENARIOS_LOG=/data/analysis/scenarios.jsonl

WORKDIR /opt/dashboard
EXPOSE 8501
CMD ["streamlit", "run", "app.py", \
     "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
