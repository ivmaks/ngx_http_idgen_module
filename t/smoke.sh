#!/bin/sh
# Сборка модуля и smoke-тесты в одноразовом контейнере (podman/docker).
#
# Использование:
#   t/smoke.sh                      # nginx 1.30.8 (текущая stable)
#   NGINX_VERSION=1.26.3 t/smoke.sh # другая версия nginx
#
# Внутри контейнера запускается t/smoke_container.sh, который:
#   - собирает nginx + ngx_http_idgen_module с -Werror;
#   - проверяет формат и производность ULID/UUIDv4/UUIDv7 от $request_id;
#   - сверяет заголовки ответа с access_log;
#   - убеждается, что удалённая директива idgen_timestamp_source
#     отвергается как unknown directive;
#   - валидирует example.nginx.conf.
set -eu

NGINX_VERSION="${NGINX_VERSION:-1.30.8}"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if command -v podman >/dev/null 2>&1; then
    RUNNER=podman
elif command -v docker >/dev/null 2>&1; then
    RUNNER=docker
else
    echo "FAIL: не найден ни podman, ни docker" >&2
    exit 1
fi

exec "$RUNNER" run --rm \
    -e NGINX_VERSION="$NGINX_VERSION" \
    -v "$SRC_DIR":/src:ro \
    docker.io/library/alpine:3.22 \
    sh /src/t/smoke_container.sh
