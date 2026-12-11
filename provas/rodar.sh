#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export UV_OFFLINE=1 UV_PYTHON_DOWNLOADS=never PYTHONDONTWRITEBYTECODE=1
uv run --offline --with pytest pytest -q
for prova in provas/*.py; do
    "${HARNESS2_PYTHON:-python3.12}" "$prova"
done
