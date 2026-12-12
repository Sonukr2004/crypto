VENV ?= .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
UVICORN := $(VENV)/bin/uvicorn
PORT ?= 8000
BASE ?= http://127.0.0.1:$(PORT)

.PHONY: install run seed test interop clean export docker

install:
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev]"

run:
	SV_DATA_DIR=$${SV_DATA_DIR:-data} $(UVICORN) securevault.server:create_app \
		--factory --host 127.0.0.1 --port $(PORT) --reload

seed:
	SV_URL=$(BASE) $(PY) scripts/seed_demo.py

test:
	$(VENV)/bin/pytest -q

interop:
	$(PY) scripts/interop_check.py

export:
	chmod +x scripts/export_zip.sh
	./scripts/export_zip.sh

docker:
	docker compose up --build

clean:
	rm -rf data .demo-data .pytest_cache htmlcov .coverage
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
