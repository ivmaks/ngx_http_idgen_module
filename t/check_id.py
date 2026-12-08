#!/usr/bin/env python3
"""Проверка ULID/UUIDv4/UUIDv7, сгенерированных ngx_http_idgen_module.

Аргумент — файл с четырьмя строками в порядке выдачи add_header:

    1. $request_ulid
    2. $request_id
    3. $request_uuidv4
    4. $request_uuidv7

Проверяется формат каждого идентификатора, принадлежность timestamp
ULID/UUIDv7 текущему времени и побитовая производность всех трёх
идентификаторов от request_id.
"""

import re
import sys
import time

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

# допустимое расхождение timestamp с текущим временем
MAX_SKEW_MS = 5 * 60 * 1000


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def main():
    lines = [l.strip() for l in open(sys.argv[1]).read().splitlines()]
    if len(lines) < 4 or any(not l for l in lines[:4]):
        fail(f"ожидалось 4 непустые строки, получено: {lines!r}")

    ulid, rid, v4, v7 = lines[:4]

    # --- формат ---
    if not re.fullmatch(f"[{CROCKFORD}]{{26}}", ulid):
        fail(f"ULID не соответствует Crockford base32: {ulid}")

    if not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", v4
    ):
        fail(f"UUIDv4 некорректен: {v4}")

    if not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", v7
    ):
        fail(f"UUIDv7 некорректен: {v7}")

    if not re.fullmatch(r"[0-9a-f]{32}", rid):
        fail(f"request_id некорректен: {rid}")

    now_ms = int(time.time() * 1000)
    rid_bin = bytes.fromhex(rid)

    # --- ULID: timestamp + первые 10 байт request_id ---
    ts = 0
    for ch in ulid[:10]:
        ts = (ts << 5) | CROCKFORD.index(ch)

    if not (now_ms - MAX_SKEW_MS <= ts <= now_ms + MAX_SKEW_MS):
        fail(f"timestamp ULID вне окна ±{MAX_SKEW_MS} мс: {ts}")

    rnd = 0
    for ch in ulid[10:]:
        rnd = (rnd << 5) | CROCKFORD.index(ch)

    if rnd.to_bytes(10, "big") != rid_bin[:10]:
        fail(
            "случайная часть ULID != request_id[0:10]: "
            f"{rnd.to_bytes(10, 'big').hex()} vs {rid_bin[:10].hex()}"
        )

    # --- UUIDv4: request_id с перезаписанными версией и вариантом ---
    v4_bin = bytes.fromhex(v4.replace("-", ""))
    expected = bytearray(rid_bin)
    expected[6] = (expected[6] & 0x0F) | 0x40
    expected[8] = (expected[8] & 0x3F) | 0x80

    if v4_bin != bytes(expected):
        fail(
            f"UUIDv4 != request_id c version/variant: "
            f"{v4_bin.hex()} vs {bytes(expected).hex()}"
        )

    # --- UUIDv7: timestamp из начала запроса + случайная часть request_id ---
    v7_bin = bytes.fromhex(v7.replace("-", ""))
    ts7 = int.from_bytes(v7_bin[:6], "big")

    if not (now_ms - MAX_SKEW_MS <= ts7 <= now_ms + MAX_SKEW_MS):
        fail(f"timestamp UUIDv7 вне окна ±{MAX_SKEW_MS} мс: {ts7}")

    if (v7_bin[6] & 0x0F) != (rid_bin[6] & 0x0F):
        fail("rand_a UUIDv7 не совпадает с request_id")

    if v7_bin[7] != rid_bin[7]:
        fail("байт 7 UUIDv7 не совпадает с request_id")

    if (v7_bin[8] & 0x3F) != (rid_bin[8] & 0x3F):
        fail("старшие биты rand_b UUIDv7 не совпадают с request_id")

    if v7_bin[9:] != rid_bin[9:]:
        fail("rand_b UUIDv7 не совпадает с request_id")

    print(f"OK: {ulid} {rid} {v4} {v7}")


if __name__ == "__main__":
    main()
