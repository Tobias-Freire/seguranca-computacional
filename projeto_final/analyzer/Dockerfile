# Analyzer: acompanha o cowrie.json e ingere no SQLite (data/analysis/honeypot.db).
FROM python:3.12-slim

WORKDIR /opt

# Dependências fixadas (cache de camada separado do código).
RUN pip install --no-cache-dir "pydantic>=2.6,<3" "pandas>=2.2,<4"

# O pacote é copiado como /opt/analyzer para ser executado com `python -m analyzer`.
COPY . /opt/analyzer

# Acompanha o log continuamente; os caminhos vêm montados por volume no compose.
CMD ["python", "-m", "analyzer", "ingest", \
     "--log", "/data/cowrie/log/cowrie.json", \
     "--db", "/data/analysis/honeypot.db", \
     "--follow", "--interval", "2"]
