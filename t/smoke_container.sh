#!/bin/sh
# Запускается внутри alpine-контейнера; вызывается из t/smoke.sh.
set -eu

NGINX_VERSION="${NGINX_VERSION:-1.30.8}"
PREFIX=/tmp/ngx
PORT=8180

echo "==> nginx ${NGINX_VERSION}: сборка"

apk add --no-cache build-base pcre2-dev zlib-dev linux-headers \
    curl python3 >/dev/null

cd /tmp
curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 -o nginx.tar.gz \
    "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz"
tar xzf nginx.tar.gz
cd "nginx-${NGINX_VERSION}"

./configure --prefix="$PREFIX" --add-module=/src >/dev/null
if ! make -j"$(nproc)" >/tmp/make.log 2>&1; then
    cat /tmp/make.log
    echo "FAIL: сборка не удалась"
    exit 1
fi

if grep -nE 'warning:|error:' /tmp/make.log; then
    echo "FAIL: предупреждения/ошибки компилятора"
    exit 1
fi

make install >/dev/null
mkdir -p "$PREFIX/logs"

cat > "$PREFIX/conf/nginx.conf" <<EOF
worker_processes 1;
error_log logs/error.log warn;
pid logs/nginx.pid;
events { worker_connections 128; }
http {
    log_format idlog '\$request_id \$request_ulid \$request_uuidv4 \$request_uuidv7';
    access_log logs/access.log idlog;

    server {
        listen 127.0.0.1:${PORT};
        location / {
            add_header X-ULID \$request_ulid always;
            add_header X-REQ-ID \$request_id always;
            add_header X-UUIDv4 \$request_uuidv4 always;
            add_header X-UUIDv7 \$request_uuidv7 always;
            return 200;
        }
    }
}
EOF

"$PREFIX/sbin/nginx" -t -p "$PREFIX" -c conf/nginx.conf

echo "==> переменные: формат, производность от request_id, уникальность"

"$PREFIX/sbin/nginx" -p "$PREFIX" -c conf/nginx.conf
trap '"$PREFIX/sbin/nginx" -s stop -p "$PREFIX" -c conf/nginx.conf 2>/dev/null || true' EXIT
sleep 1

fetch() {
    curl -s -D - -o /dev/null "http://127.0.0.1:${PORT}/" \
        | tr -d '\r' | awk -F': ' '/^X-/ { print $2 }'
}

fetch > /tmp/ids1.txt
fetch > /tmp/ids2.txt
cat /tmp/ids1.txt

python3 /src/t/check_id.py /tmp/ids1.txt
python3 /src/t/check_id.py /tmp/ids2.txt

if cmp -s /tmp/ids1.txt /tmp/ids2.txt; then
    echo "FAIL: идентификаторы двух запросов совпадают"
    exit 1
fi
echo "OK: идентификаторы уникальны между запросами"

echo "==> согласованность с access_log"

sleep 0.2
rid=$(sed -n '2p' /tmp/ids2.txt)
ulid=$(sed -n '1p' /tmp/ids2.txt)
v4=$(sed -n '3p' /tmp/ids2.txt)
v7=$(sed -n '4p' /tmp/ids2.txt)
logline="$(tail -n 1 "$PREFIX/logs/access.log")"

if [ "$logline" != "$rid $ulid $v4 $v7" ]; then
    echo "FAIL: access_log не совпадает с заголовками: $logline"
    exit 1
fi
echo "OK: access_log совпадает с заголовками"

"$PREFIX/sbin/nginx" -s stop -p "$PREFIX" -c conf/nginx.conf
trap - EXIT

echo "==> удалённая директива idgen_timestamp_source"

cat > "$PREFIX/conf/nginx.conf" <<EOF
events { worker_connections 128; }
http {
    server {
        listen 127.0.0.1:${PORT};
        idgen_timestamp_source msec;
    }
}
EOF

if "$PREFIX/sbin/nginx" -t -p "$PREFIX" -c conf/nginx.conf 2>/tmp/t.err; then
    echo "FAIL: idgen_timestamp_source принята конфигурацией"
    exit 1
fi

if ! grep -q 'unknown directive "idgen_timestamp_source"' /tmp/t.err; then
    echo "FAIL: неожиданная ошибка конфигурации:"
    cat /tmp/t.err
    exit 1
fi
echo "OK: idgen_timestamp_source отвергается (unknown directive)"

echo "==> example.nginx.conf"

adduser -D nginx >/dev/null 2>&1 || true
mkdir -p /etc/nginx /var/log/nginx
cp "$PREFIX/conf/mime.types" /etc/nginx/mime.types

"$PREFIX/sbin/nginx" -t -p "$PREFIX" -c /src/example.nginx.conf
echo "OK: example.nginx.conf валиден"

echo
echo "ALL TESTS PASSED (nginx ${NGINX_VERSION})"
