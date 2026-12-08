# syntax=docker/dockerfile:1
#
# Тестовый образ: nginx стабильной ветки + ngx_http_idgen_module.
#
#   docker build -t ngx-http-idgen .
#   docker run --rm -p 8080:80 ngx-http-idgen
#   curl -sI http://127.0.0.1:8080/
#
# Версия nginx фиксируется ARG для воспроизводимости; актуальная
# стабильная версия — https://nginx.org/en/download.html
ARG NGINX_VERSION=1.30.8

FROM nginx:${NGINX_VERSION} AS builder

ARG NGINX_VERSION

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        build-essential \
        libpcre2-dev \
        libssl-dev \
        zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/nginx

RUN curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
        -o nginx.tar.gz \
 && tar -xzf nginx.tar.gz --strip-components=1 \
 && rm nginx.tar.gz

COPY config ngx_http_idgen_module.c /usr/src/ngx_http_idgen_module/

RUN ./configure \
        --prefix=/etc/nginx \
        --sbin-path=/usr/sbin/nginx \
        --modules-path=/usr/lib/nginx/modules \
        --conf-path=/etc/nginx/nginx.conf \
        --error-log-path=/var/log/nginx/error.log \
        --http-log-path=/var/log/nginx/access.log \
        --pid-path=/var/run/nginx.pid \
        --lock-path=/var/run/nginx.lock \
        --http-client-body-temp-path=/var/cache/nginx/client_temp \
        --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
        --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp \
        --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp \
        --http-scgi-temp-path=/var/cache/nginx/scgi_temp \
        --with-http_ssl_module \
        --with-http_v2_module \
        --add-module=/usr/src/ngx_http_idgen_module \
 && make -j"$(nproc)" \
 && install -m 755 objs/nginx /usr/sbin/nginx

FROM nginx:${NGINX_VERSION}

COPY --from=builder /usr/sbin/nginx /usr/sbin/nginx
COPY docker/default.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
    CMD curl -fsS http://127.0.0.1/ >/dev/null || exit 1

CMD ["nginx", "-g", "daemon off;"]
