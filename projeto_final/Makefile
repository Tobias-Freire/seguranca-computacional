.DEFAULT_GOAL := help
SCENARIO ?= baseline

.PHONY: help up down watch attack report demo clean test

help: ## Lista os alvos disponíveis
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

up: ## Sobe o laboratório
	@test -f .env || cp .env.example .env
	@mkdir -p data/cowrie/log data/cowrie/downloads data/hardened/log data/analysis
	@chmod 777 data/cowrie/log data/cowrie/downloads  # o Cowrie roda como uid 999
	docker compose up -d --build

down: ## Derruba os containers
	docker compose down

watch: ## Acompanha os eventos do honeypot em tempo real (logins, comandos, downloads)
	@tail -n 0 -F data/cowrie/log/cowrie.json | jq -c --unbuffered 'select(.eventid|test("login|command.input|file_download")) | {evento:(.eventid|sub("cowrie\\.";"")), ip:.src_ip, usuario:.username, senha:.password, comando:.input, sha256:.shasum} | with_entries(select(.value != null))'

attack: ## Executa um cenário: make attack SCENARIO=baseline
	python3 attack/run_scenario.py $(SCENARIO)

report: ## Ingere o log atual e gera reports/relatorio.md
	-python3 -m analyzer ingest --log data/cowrie/log/cowrie.json --db data/analysis/honeypot.db
	python3 -m analyzer report --db data/analysis/honeypot.db --out reports/relatorio.md

demo: ## Roda o roteiro completo da demonstração (use ARGS="--pause" ou ARGS="--fast")
	bash scripts/demo.sh $(ARGS)

clean: ## Remove containers e dados gerados (preserva data/samples)
	docker compose down -v --remove-orphans
	find data/cowrie/log data/cowrie/downloads data/analysis data/hardened -mindepth 1 ! -name .gitkeep -delete

test: ## Roda a suíte de testes Python (use PYTEST_ARGS para extras, ex.: -m slow)
	python3 -m pytest -q $(PYTEST_ARGS)
