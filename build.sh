#!/usr/bin/env bash
# Автосборка одиночного бинарника Viy.
#   ./build.sh          — собрать на этой машине  → dist/viy
#   ./build.sh docker   — собрать в контейнере Debian 11 (glibc 2.31, запустится почти везде)
set -euo pipefail
cd "$(dirname "$0")"
if [[ "${1:-}" == "docker" ]]; then
  docker run --rm -v "$PWD":/src -w /src python:3.12-bullseye bash -c \
    "apt-get update -qq && apt-get install -y -qq binutils >/dev/null && ./build.sh && chown -R $(id -u):$(id -g) dist build viy.spec .venv-build 2>/dev/null || true"
  exit
fi
python3 -m venv .venv-build
. .venv-build/bin/activate
pip install -q -r requirements.txt pyinstaller
pyinstaller --onefile --name viy --strip --exclude-module tkinter --exclude-module unittest viy.py --log-level WARN
echo "Готово: $(pwd)/dist/viy ($(du -h dist/viy | cut -f1))"
