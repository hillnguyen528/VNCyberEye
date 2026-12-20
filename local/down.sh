#!/usr/bin/env bash
# Gỡ bản dựng local. -v: xoá luôn dữ liệu (volume).
cd "$(dirname "$0")/.."
COMPOSE_PROJECT_NAME=vncybereye-local COMPOSE_FILE=compose.yml:local/compose.local.yml docker compose down "$@"
