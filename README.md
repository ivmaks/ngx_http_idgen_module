# Модуль ngx_http_idgen_module

[![ci](https://github.com/ivmaks/ngx_http_idgen_module/actions/workflows/ci.yml/badge.svg)](https://github.com/ivmaks/ngx_http_idgen_module/actions/workflows/ci.yml)
[![ghcr](https://img.shields.io/badge/container-ghcr.io-2496ed?logo=docker&logoColor=white)](https://github.com/ivmaks/ngx_http_idgen_module/pkgs/container/ngx_http_idgen_module)

Модуль `ngx_http_idgen_module` предоставляет генерацию ULID, UUIDv4 и UUIDv7 на основе стандартного `request_id` nginx.

Модуль разработан с учетом практик хранения логов в ClickHouse. Первоначально предполагалось реализовать только UUIDv7, поскольку он позволяет эффективно задействовать индексы пропуска данных типа [MinMax](https://clickhouse.com/docs/engines/table-engines/mergetree-family/mergetree#minmax). В процессе разработки для тестирования была добавлена поддержка UUIDv4, а позже в документации ClickHouse была обнаружена информация о [ULID](https://clickhouse.com/docs/sql-reference/functions/ulid-functions).

Таким образом, при использовании ClickHouse для хранения логов с временной партицией, применение MinMax-индекса по полям ULID или UUIDv7 обеспечит высокую эффективность поиска по id.

Как оказалось, MinMax в ClickHouse работает коряво с форматом UUID, поэтому для получения преимуществ придется использовать текстовые форматы полей (как для ULID так и для UUIDv7)

> Due to historical reasons, UUIDs are sorted by their second half.

https://clickhouse.com/docs/sql-reference/data-types/uuid

## Преимущества идентификаторов

### ULID (Universally Unique Lexicographically Sortable Identifier)

* **Сортируемость**: Сортировка по времени создания
* **Хронология**: Встроенная временная метка с точностью до миллисекунд
* **Уникальность**: 80 бит случайности + 48 бит времени (128 бит всего)
* **Читаемость**: Безопасные символы для URL и файловых систем

### UUIDv4

* **Стандартизация**: Соответствие RFC 4122
* **Случайность**: 122 бита псевдослучайности, детерминированно выведенной из `request_id` (см. «Детерминизм и корреляция»)
* **Независимость**: Не требует синхронизации времени

### UUIDv7

* **Сортируемость**: Сортировка по времени создания
* **Хронология**: Встроенная временная метка с точностью до миллисекунд
* **Совместимость**: Соответствие RFC 9562
* **Эффективность**: Компромисс между временем и случайностью

### Преимущества реализации

* **Детерминированность**: Генерация основана на стандартном `request_id`
* **Производительность**: Минимальные накладные расходы

## Детерминизм и корреляция

Все три идентификатора одного запроса выводятся из одного `request_id` и взаимно восстановимы:

| Идентификатор | Биты `request_id` | Дополнительно |
|---|---|---|
| ULID | 80 (первые 10 байт) | 48 бит времени |
| UUIDv4 | 122 | 6 бит перезаписаны версией/вариантом |
| UUIDv7 | 74 | 48 бит времени + 6 бит версии/варианта |

Следствия:

* зная `request_id` (он же логируется), можно вычислить все три идентификатора, и наоборот — идентификаторы не являются независимыми источниками энтропии и не должны использоваться как секреты/токены
* энтропия наследуется от `request_id`: nginx строит его через SipHash с ключом из `RAND_bytes`; при сборке nginx без OpenSSL ключ выводится из `ngx_random` с предсказуемым сидом (`time`/`pid`)

## Переменные

### $request_ulid

Содержит ULID
Формат: `01K5GG7A0YB93D3413W1X4F167` (26 символов)

### $request_uuidv4

Содержит UUIDv4
Формат: `5a46d190-23e0-4a47-84c7-00211a09229b` (36 символов)

### $request_uuidv7

Содержит UUIDv7
Формат: `01996103-a81e-7a47-84c7-00211a09229b` (36 символов)

## Пример конфигурации

```nginx
http {
    log_format json_combined '{'
        '"time": "$time_iso8601",'
        '"remote_addr": "$remote_addr",'
        '"request_id": "$request_id",'
        '"ulid": "$request_ulid",'
        '"uuidv4": "$request_uuidv4",'
        '"uuidv7": "$request_uuidv7",'
        '"status": "$status"'
    '}';

    access_log logs/access.json json_combined;

    server {
        listen 7080;
        server_name localhost;
        server_tokens off;

        location / {
            add_header X-ULID $request_ulid;
            add_header X-UUIDv4 $request_uuidv4;
            add_header X-UUIDv7 $request_uuidv7;
            add_header X-REQ-ID $request_id;
            add_header X-connection-time $connection_time;
            add_header X-msec $msec;

            return 200;
        }
    }

}
```

## Особенности реализации

### Источник времени

Временная метка ULID и UUIDv7 — это время начала обработки запроса (`r->start_sec * 1000 + r->start_msec`). Это не `$connection_time` и не момент записи в лог.

Директива `idgen_timestamp_source` (`connection_time` | `msec`) существовала в ранних версиях, но была нерабочей: `ngx_conf_set_enum_slot` требует `NGX_CONF_UNSET_UINT`, поэтому любое её использование валило конфигурацию с `directive is duplicate`. Директива объявлена устаревшей и удалена; попытка её использовать теперь даёт `unknown directive`. Модуль всегда использует время начала запроса.

### Генерация идентификаторов

Модуль использует стандартный `request_id` nginx в качестве источника случайности:

* Если `request_id` доступен (32 hex символа) — используется для генерации
* Если `request_id` недоступен, его длина не равна 32 или это не корректная hex-строка — используются 16 нулевых байт

Подстановка нулей — осознанное решение по дизайну, а не ошибка: так модуль остаётся работоспособным без `request_id`, а нулевые идентификаторы служат явным признаком отсутствия `request_id`. Следствия, которые нужно учитывать при эксплуатации:

* ULID будет `00000000000000000000000000`, UUIDv4 — `00000000-0000-4000-8000-000000000000`, UUIDv7 — `00000000-0000-7000-8000-000000000000` для всех таких запросов
* гарантия уникальности и сортируемости в этом режиме не выполняется

В штатной конфигурации nginx (1.11.0+) `$request_id` доступен всегда, поэтому ветка является защитной и на практике не активируется.

### Производительность

* Идентификаторы генерируются лениво (по первому обращению)
* Результаты кэшируются в контексте запроса
* `$request_id` извлекается по индексу переменной и кэшируется nginx'ом — значение совпадает с тем, что видят `log_format` и `add_header`
* Минимальное использование памяти

## Сборка и тесты

Статическая сборка:

```bash
./configure --add-module=/path/to/ngx_http_idgen_module
```

Динамический модуль:

```bash
./configure --add-dynamic-module=/path/to/ngx_http_idgen_module
# nginx.conf:
# load_module modules/ngx_http_idgen_module.so;
```

Smoke-тесты (сборка nginx + модуля и проверка переменных в контейнере, требуется podman или docker):

```bash
t/smoke.sh                      # nginx 1.30.8 (текущая stable)
NGINX_VERSION=1.26.3 t/smoke.sh # другая версия nginx
```

Локально проверена сборка и работа модуля на nginx 1.24.0, 1.26.3, 1.28.0, 1.30.8 и 1.31.10 (mainline). CI прогоняет smoke-тесты для 1.24.0, 1.26.3, 1.28.0 и 1.30.8 (`.github/workflows/ci.yml`).

## Тестовый Docker-образ

Готовый образ публикуется в GitHub Container Registry (workflow `docker-publish`, теги `main`, `latest` и `v*`):

```bash
docker pull ghcr.io/ivmaks/ngx_http_idgen_module:latest
docker run --rm -p 8080:80 ghcr.io/ivmaks/ngx_http_idgen_module:latest
curl -sI http://127.0.0.1:8080/
```

Собрать локально из репозитория:

```bash
docker build -t ngx-http-idgen .
docker run --rm -p 8080:80 ngx-http-idgen
```

Ожидаемые заголовки:

```text
X-Request-ID: d19e071b371e417829a76a52a87f6e16
X-ULID: 01M9BN6JDVT6F0E6SQ3S0QGAD7
X-UUIDv4: d19e071b-371e-4178-a9a7-6a52a87f6e16
X-UUIDv7: 01a25753-49bb-7178-a9a7-6a52a87f6e16
```

Версия nginx фиксируется build-arg (по умолчанию `1.30.8`):

```bash
docker build --build-arg NGINX_VERSION=1.31.10 -t ngx-http-idgen .
```

Образ тестовый: конфигурация демонстрационная и не предназначена для продакшена. CI собирает образ и проверяет заголовки и `access_log` через `t/check_id.py`.

Пакет появляется в разделе **Packages** на главной странице репозитория после первого запуска workflow `docker-publish` (связь задаётся label `org.opencontainers.image.source`). Впервые созданный пакет по умолчанию приватный: если репозиторий публичный и нужен анонимный `docker pull`, включи Public visibility в настройках пакета (профиль/организация → Packages → пакет → Package settings → Change visibility).

## Требования

* **Nginx**: 1.11.0 или выше
* **Система**: поддержка 64-битных
* **Конфигурация**: работоспособность [request_id](https://nginx.org/en/docs/http/ngx_http_core_module.html)

## Changelog

### 2026-12-08

* `idgen_timestamp_source` объявлена устаревшей и удалена (была нерабочей с самого начала)
* `$request_id` извлекается по индексу переменной; некорректная hex-строка обрабатывается как отсутствие `request_id` (нулевой fallback по дизайну)
* Убраны лишние аллокации (`uuid_data` теперь на стеке), объявления приведены к C89-стилю nginx, `ngx_http_idgen_encode_ulid` стал `void`
* README: уточнены параметры случайности (ULID — 80 бит, UUIDv4 — производная `request_id`) и описана корреляция идентификаторов
* Добавлены smoke-тесты (`t/`) и CI (`.github/workflows/ci.yml`)
* Проверена совместимость с nginx 1.30.8 (stable): изменений в используемых API нет, сборка с `-Werror` и все smoke-тесты проходят; CI-матрица расширена до 1.24.0/1.26.3/1.28.0/1.30.8
* Добавлен `Dockerfile` тестового образа (nginx stable + модуль, демо-конфигурация) и проверка образа в CI
* Добавлена публикация образа в GitHub Container Registry (`ghcr.io/ivmaks/ngx_http_idgen_module`) и бейджи в README