#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null || { echo "Install Docker with Compose"; exit 1; }
docker info >/dev/null
python3 scripts/setup.py
docker compose up -d --build
printf 'Console: http://localhost:3000\nWait for services; check docker compose ps and logs.\n'
