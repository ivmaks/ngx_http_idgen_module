/*
 * Copyright (C) 2025
 * Модуль для генерации ULID, UUIDv4 и UUIDv7 на основе request_id
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#define NGX_HTTP_IDGEN_ULID_LEN    26
#define NGX_HTTP_IDGEN_UUID_LEN    36

typedef enum {
    NGX_HTTP_IDGEN_VAR_ULID = 0,
    NGX_HTTP_IDGEN_VAR_UUIDV4,
    NGX_HTTP_IDGEN_VAR_UUIDV7
} ngx_http_idgen_var_e;

typedef struct {
    u_char                     *ulid;
    u_char                     *uuidv4;
    u_char                     *uuidv7;
    ngx_str_t                   request_id;
    unsigned                    request_id_set:1;
} ngx_http_idgen_ctx_t;

/* Объявления функций */
static ngx_int_t ngx_http_idgen_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_idgen_add_variables(ngx_conf_t *cf);

static ngx_int_t ngx_http_idgen_get_request_id(ngx_http_request_t *r,
    ngx_http_idgen_ctx_t *ctx);
static ngx_int_t ngx_http_idgen_generate_ulid(ngx_http_request_t *r,
    ngx_http_idgen_ctx_t *ctx);
static ngx_int_t ngx_http_idgen_generate_uuidv4(ngx_http_request_t *r,
    ngx_http_idgen_ctx_t *ctx);
static ngx_int_t ngx_http_idgen_generate_uuidv7(ngx_http_request_t *r,
    ngx_http_idgen_ctx_t *ctx);

static void ngx_http_idgen_encode_ulid(u_char *ulid, uint64_t timestamp,
    u_char *random_data);
static void ngx_http_idgen_format_uuid(u_char *dst, u_char *src);

/* Имена переменных */
static ngx_str_t  ngx_http_idgen_ulid_name = ngx_string("request_ulid");
static ngx_str_t  ngx_http_idgen_uuidv4_name = ngx_string("request_uuidv4");
static ngx_str_t  ngx_http_idgen_uuidv7_name = ngx_string("request_uuidv7");

/*
 * Индекс переменной request_id; вычисляется на этапе загрузки
 * конфигурации (см. ngx_http_idgen_add_variables).
 */
static ngx_int_t  ngx_http_idgen_request_id_index = NGX_ERROR;

/*
 * Директива idgen_timestamp_source удалена: она была нерабочей
 * (ngx_conf_set_enum_slot требовал NGX_CONF_UNSET_UINT) и объявлена
 * устаревшей. Временная метка всегда берётся из начала запроса.
 */
static ngx_command_t ngx_http_idgen_commands[] = {
    ngx_null_command
};

/* Контекст модуля */
static ngx_http_module_t ngx_http_idgen_module_ctx = {
    ngx_http_idgen_add_variables,          /* предварительная конфигурация */
    NULL,                                  /* постконфигурация */

    NULL,                                  /* создание основной конфигурации */
    NULL,                                  /* инициализация основной конфигурации */

    NULL,                                  /* создание конфигурации сервера */
    NULL,                                  /* объединение конфигурации сервера */

    NULL,                                  /* создание конфигурации локации */
    NULL                                   /* объединение конфигурации локации */
};

/* Определение модуля */
ngx_module_t ngx_http_idgen_module = {
    NGX_MODULE_V1,
    &ngx_http_idgen_module_ctx,            /* контекст модуля */
    ngx_http_idgen_commands,               /* директивы модуля */
    NGX_HTTP_MODULE,                       /* тип модуля */
    NULL,                                  /* инициализация master */
    NULL,                                  /* инициализация модуля */
    NULL,                                  /* инициализация процесса */
    NULL,                                  /* инициализация потока */
    NULL,                                  /* завершение потока */
    NULL,                                  /* завершение процесса */
    NULL,                                  /* завершение master */
    NGX_MODULE_V1_PADDING
};

static ngx_int_t
ngx_http_idgen_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var;
    ngx_str_t             request_id_name = ngx_string("request_id");

    /* Переменная ULID */
    var = ngx_http_add_variable(cf, &ngx_http_idgen_ulid_name, NGX_HTTP_VAR_CHANGEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_idgen_variable;
    var->data = NGX_HTTP_IDGEN_VAR_ULID;

    /* Переменная UUIDv4 */
    var = ngx_http_add_variable(cf, &ngx_http_idgen_uuidv4_name, NGX_HTTP_VAR_CHANGEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_idgen_variable;
    var->data = NGX_HTTP_IDGEN_VAR_UUIDV4;

    /* Переменная UUIDv7 */
    var = ngx_http_add_variable(cf, &ngx_http_idgen_uuidv7_name, NGX_HTTP_VAR_CHANGEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_idgen_variable;
    var->data = NGX_HTTP_IDGEN_VAR_UUIDV7;

    /*
     * Индексируем request_id: значение кэшируется в запросе и потому
     * совпадает с $request_id, который видят log_format и add_header.
     */
    ngx_http_idgen_request_id_index =
        ngx_http_get_variable_index(cf, &request_id_name);
    if (ngx_http_idgen_request_id_index == NGX_ERROR) {
        return NGX_ERROR;
    }

    return NGX_OK;
}

/* Обработчик переменных */
static ngx_int_t
ngx_http_idgen_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_http_idgen_ctx_t   *ctx;
    ngx_int_t               rc;

    ctx = ngx_http_get_module_ctx(r, ngx_http_idgen_module);

    if (ctx == NULL) {
        ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_idgen_ctx_t));
        if (ctx == NULL) {
            return NGX_ERROR;
        }

        ngx_http_set_ctx(r, ctx, ngx_http_idgen_module);
    }

    switch (data) {

    case NGX_HTTP_IDGEN_VAR_ULID:
        if (ctx->ulid == NULL) {
            rc = ngx_http_idgen_generate_ulid(r, ctx);
            if (rc != NGX_OK) {
                return NGX_ERROR;
            }
        }
        v->data = ctx->ulid;
        v->len = NGX_HTTP_IDGEN_ULID_LEN;
        break;

    case NGX_HTTP_IDGEN_VAR_UUIDV4:
        if (ctx->uuidv4 == NULL) {
            rc = ngx_http_idgen_generate_uuidv4(r, ctx);
            if (rc != NGX_OK) {
                return NGX_ERROR;
            }
        }
        v->data = ctx->uuidv4;
        v->len = NGX_HTTP_IDGEN_UUID_LEN;
        break;

    case NGX_HTTP_IDGEN_VAR_UUIDV7:
        if (ctx->uuidv7 == NULL) {
            rc = ngx_http_idgen_generate_uuidv7(r, ctx);
            if (rc != NGX_OK) {
                return NGX_ERROR;
            }
        }
        v->data = ctx->uuidv7;
        v->len = NGX_HTTP_IDGEN_UUID_LEN;
        break;

    default:
        return NGX_ERROR;
    }

    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}

/* получение request_id из основного модуля nginx */
static ngx_int_t
ngx_http_idgen_get_request_id(ngx_http_request_t *r, ngx_http_idgen_ctx_t *ctx)
{
    u_char                     buf[16];
    u_char                    *p;
    ngx_int_t                  byte;
    ngx_uint_t                 i, valid;
    ngx_http_variable_value_t *vv;

    if (ctx->request_id_set) {
        return NGX_OK;
    }

    vv = ngx_http_get_indexed_variable(r, ngx_http_idgen_request_id_index);

    valid = (vv != NULL && !vv->not_found && vv->len == 32);

    if (valid) {
        p = buf;

        for (i = 0; i < 32; i += 2) {
            byte = ngx_hextoi(&vv->data[i], 2);

            if (byte == NGX_ERROR) {
                valid = 0;
                break;
            }

            *p++ = (u_char) byte;
        }
    }

    ctx->request_id.data = ngx_pcalloc(r->pool, 16);
    if (ctx->request_id.data == NULL) {
        return NGX_ERROR;
    }

    ctx->request_id.len = 16;

    if (valid) {
        ngx_memcpy(ctx->request_id.data, buf, 16);

    } else {
        /*
         * Осознанное поведение по дизайну (см. README, "Отсутствие
         * request_id"): если request_id недоступен, имеет неверную
         * длину или не является корректной hex-строкой, буфер,
         * уже занулённый ngx_pcalloc, остаётся нулевым. Все
         * идентификаторы в этом случае детерминированы и совпадают;
         * штатная конфигурация nginx (>= 1.11.0) такую ветку
         * не активирует.
         */
    }

    ctx->request_id_set = 1;
    return NGX_OK;
}

/* Генерация ULID */
static ngx_int_t
ngx_http_idgen_generate_ulid(ngx_http_request_t *r, ngx_http_idgen_ctx_t *ctx)
{
    uint64_t  timestamp;

    /* Временная метка - начало обработки запроса */
    timestamp = (uint64_t) r->start_sec * 1000 + r->start_msec;

    /* Получаем случайные данные из request_id */
    if (ngx_http_idgen_get_request_id(r, ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    ctx->ulid = ngx_pnalloc(r->pool, NGX_HTTP_IDGEN_ULID_LEN + 1);
    if (ctx->ulid == NULL) {
        return NGX_ERROR;
    }

    ngx_http_idgen_encode_ulid(ctx->ulid, timestamp, ctx->request_id.data);

    ctx->ulid[NGX_HTTP_IDGEN_ULID_LEN] = '\0';
    return NGX_OK;
}

/* Генерация UUIDv4 */
static ngx_int_t
ngx_http_idgen_generate_uuidv4(ngx_http_request_t *r, ngx_http_idgen_ctx_t *ctx)
{
    u_char  uuid_data[16];

    /* Получаем случайные данные из request_id */
    if (ngx_http_idgen_get_request_id(r, ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    ctx->uuidv4 = ngx_pnalloc(r->pool, NGX_HTTP_IDGEN_UUID_LEN + 1);
    if (ctx->uuidv4 == NULL) {
        return NGX_ERROR;
    }

    /* Копируем данные request_id */
    ngx_memcpy(uuid_data, ctx->request_id.data, 16);

    /* Устанавливаем версию UUIDv4 (4) и вариант */
    uuid_data[6] = (uuid_data[6] & 0x0f) | 0x40;  /* Версия 4 */
    uuid_data[8] = (uuid_data[8] & 0x3f) | 0x80;  /* Вариант 10xx */

    ngx_http_idgen_format_uuid(ctx->uuidv4, uuid_data);
    ctx->uuidv4[NGX_HTTP_IDGEN_UUID_LEN] = '\0';

    return NGX_OK;
}

/* Генерация UUIDv7 */
static ngx_int_t
ngx_http_idgen_generate_uuidv7(ngx_http_request_t *r, ngx_http_idgen_ctx_t *ctx)
{
    u_char    uuid_data[16];
    uint64_t  timestamp;

    /* Временная метка - начало обработки запроса */
    timestamp = (uint64_t) r->start_sec * 1000 + r->start_msec;

    /* Получаем случайные данные из request_id */
    if (ngx_http_idgen_get_request_id(r, ctx) != NGX_OK) {
        return NGX_ERROR;
    }

    ctx->uuidv7 = ngx_pnalloc(r->pool, NGX_HTTP_IDGEN_UUID_LEN + 1);
    if (ctx->uuidv7 == NULL) {
        return NGX_ERROR;
    }

    /* Копируем данные request_id для случайной части */
    ngx_memcpy(uuid_data, ctx->request_id.data, 16);

    /* 
     * Устанавливаем временную метку в первых 6 байтах (48 бит)
     * Согласно RFC 9562 для UUIDv7:
     * - Байты 0-5: 48-битная временная метка в миллисекундах (big-endian)
     */
    uuid_data[0] = (timestamp >> 40) & 0xff;
    uuid_data[1] = (timestamp >> 32) & 0xff;
    uuid_data[2] = (timestamp >> 24) & 0xff;
    uuid_data[3] = (timestamp >> 16) & 0xff;
    uuid_data[4] = (timestamp >> 8) & 0xff;
    uuid_data[5] = timestamp & 0xff;

    /* Устанавливаем версию UUIDv7 (7) и вариант */
    uuid_data[6] = (uuid_data[6] & 0x0f) | 0x70;  /* Версия 7 */
    uuid_data[8] = (uuid_data[8] & 0x3f) | 0x80;  /* Вариант 10xx */

    ngx_http_idgen_format_uuid(ctx->uuidv7, uuid_data);
    ctx->uuidv7[NGX_HTTP_IDGEN_UUID_LEN] = '\0';

    return NGX_OK;
}

/*
 * Кодирование ULID:
 * - Первые 10 символов: base32 закодированная временная метка (48 бит)
 * - Последние 16 символов: base32 закодированные случайные данные (80 бит)
 */
/*
 * Кодирование ULID:
 * - Первые 10 символов: base32 закодированная временная метка (48 бит)
 * - Последние 16 символов: base32 закодированные случайные данные (80 бит)
 */
static void
ngx_http_idgen_encode_ulid(u_char *ulid, uint64_t timestamp, u_char *random_data)
{
    static const u_char  base32_chars[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const u_char        *r = random_data;
    uint64_t             ts = timestamp;
    int                  i;

    /* Кодируем временную метку (48 бит) - 10 символов */
    for (i = 9; i >= 0; i--) {
        ulid[i] = base32_chars[ts & 0x1f];
        ts >>= 5;
    }

    /*
     * Кодируем первые 10 байт случайности (80 бит)
     * в 16 символов base32
     */
    ulid[10 + 0] = base32_chars[(r[0] >> 3) & 0x1f];
    ulid[10 + 1] = base32_chars[((r[0] & 0x07) << 2) | ((r[1] >> 6) & 0x03)];
    ulid[10 + 2] = base32_chars[(r[1] >> 1) & 0x1f];
    ulid[10 + 3] = base32_chars[((r[1] & 0x01) << 4) | ((r[2] >> 4) & 0x0f)];
    ulid[10 + 4] = base32_chars[((r[2] & 0x0f) << 1) | ((r[3] >> 7) & 0x01)];
    ulid[10 + 5] = base32_chars[(r[3] >> 2) & 0x1f];
    ulid[10 + 6] = base32_chars[((r[3] & 0x03) << 3) | ((r[4] >> 5) & 0x07)];
    ulid[10 + 7] = base32_chars[r[4] & 0x1f];
    ulid[10 + 8] = base32_chars[(r[5] >> 3) & 0x1f];
    ulid[10 + 9] = base32_chars[((r[5] & 0x07) << 2) | ((r[6] >> 6) & 0x03)];
    ulid[10 +10] = base32_chars[(r[6] >> 1) & 0x1f];
    ulid[10 +11] = base32_chars[((r[6] & 0x01) << 4) | ((r[7] >> 4) & 0x0f)];
    ulid[10 +12] = base32_chars[((r[7] & 0x0f) << 1) | ((r[8] >> 7) & 0x01)];
    ulid[10 +13] = base32_chars[(r[8] >> 2) & 0x1f];
    ulid[10 +14] = base32_chars[((r[8] & 0x03) << 3) | ((r[9] >> 5) & 0x07)];
    ulid[10 +15] = base32_chars[r[9] & 0x1f];
}

/*
 * Форматирование бинарных данных UUID в строковое представление
 * xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
 */
static void
ngx_http_idgen_format_uuid(u_char *dst, u_char *src)
{
    static const u_char hex[] = "0123456789abcdef";
    int i, j;

    j = 0;
    for (i = 0; i < 4; i++) {
        dst[j++] = hex[src[i] >> 4];
        dst[j++] = hex[src[i] & 0x0f];
    }
    dst[j++] = '-';

    for (i = 4; i < 6; i++) {
        dst[j++] = hex[src[i] >> 4];
        dst[j++] = hex[src[i] & 0x0f];
    }
    dst[j++] = '-';

    for (i = 6; i < 8; i++) {
        dst[j++] = hex[src[i] >> 4];
        dst[j++] = hex[src[i] & 0x0f];
    }
    dst[j++] = '-';

    for (i = 8; i < 10; i++) {
        dst[j++] = hex[src[i] >> 4];
        dst[j++] = hex[src[i] & 0x0f];
    }
    dst[j++] = '-';

    for (i = 10; i < 16; i++) {
        dst[j++] = hex[src[i] >> 4];
        dst[j++] = hex[src[i] & 0x0f];
    }
    
    dst[j] = '\0';
}
