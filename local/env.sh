# source local/env.sh → mo-phong.sh, security-init.sh, docker compose ... trỏ vào bản local
# SOC_EXTRA_COMPOSE=<file> để chồng thêm một override (ví dụ đo mốc với cấu hình cũ)
export COMPOSE_PROJECT_NAME=vncybereye-local COMPOSE_FILE=compose.yml:local/compose.local.yml${SOC_EXTRA_COMPOSE:+:$SOC_EXTRA_COMPOSE}
