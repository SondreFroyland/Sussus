# endoflife.date sample responses (API v1, schema_version 1.2.1)

Fetched 2026-12-02 (about 13:02-13:06 UTC) with plain `curl`, no API key, no authentication.
Every response carried `"generated_at":"2026-12-02T03:10:49+00:00"`.

Data licence: MIT ("Copyright 2020 endoflife.date contributors"),
<https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE>.
The MIT text requires the copyright notice and permission notice to accompany copies.

| File | Source URL | Trimming |
|---|---|---|
| `products.trimmed.json` | <https://endoflife.date/api/v1/products> | `result` cut to the first 5 of 490 products. `total` is left at the original value 490, so `total != len(result)` in this file. Re-serialised as compact JSON (no trailing newline). |
| `product_apache-http-server.json` | <https://endoflife.date/api/v1/products/apache-http-server> | None. Byte-identical to the response (2030 bytes, ends with LF). |
| `product_nginx.json` | <https://endoflife.date/api/v1/products/nginx> | None. Byte-identical (9376 bytes). |
| `product_redis.json` | <https://endoflife.date/api/v1/products/redis> | None. Byte-identical (5542 bytes). Has `isEoas` / `eoasFrom`. |
| `product_debian.json` | <https://endoflife.date/api/v1/products/debian> | None. Byte-identical (7239 bytes). Has `codename`, `isEoas` / `eoasFrom`, `isEoes` / `eoesFrom` (including `null` values). |
| `product_ubuntu.json` | <https://endoflife.date/api/v1/products/ubuntu> | None. Fetched 2026-12-06 (`generated_at` 2026-12-06T12:02:39Z, 17481 bytes, ends with LF); a fetch later that day was equal apart from `generated_at`. |
| `product_alpine-linux.json` | <https://endoflife.date/api/v1/products/alpine-linux> | None. Fetched 2026-12-06 (same `generated_at`, 9556 bytes, ends with LF); checked the same way. |
| `product_rhel.json` | <https://endoflife.date/api/v1/products/rhel> | None. Fetched 2026-12-08 (`generated_at` 2026-12-07T21:36:59Z, 3675 bytes). |
| `product_rocky-linux.json` | <https://endoflife.date/api/v1/products/rocky-linux> | None. Fetched 2026-12-08 (`generated_at` 2026-12-07T21:36:59Z, 1632 bytes). |
| `product_almalinux.json` | <https://endoflife.date/api/v1/products/almalinux> | None. Fetched 2026-12-08 (`generated_at` 2026-12-07T21:36:59Z, 1629 bytes). |
| `product_centos.json` | <https://endoflife.date/api/v1/products/centos> | None. Fetched 2026-12-08 (`generated_at` 2026-12-07T21:36:59Z, 2003 bytes). |
| `product_centos-stream.json` | <https://endoflife.date/api/v1/products/centos-stream> | None. Fetched 2026-12-08 (`generated_at` 2026-12-07T21:36:59Z, 1323 bytes). |
| `product_iphone.trimmed.json` | <https://endoflife.date/api/v1/products/iphone> | `result.releases` cut to the first 2 and the last 1 of the original list. Re-serialised as compact JSON. Shows `isDiscontinued` / `discontinuedFrom`, `"latest": null`, a non-null `custom` object and an empty `identifiers` array. |
| `identifiers_cpe.trimmed.json` | <https://endoflife.date/api/v1/identifiers/cpe> | `result` cut to the first 6 of 510 entries. `total` left at 510. Re-serialised as compact JSON. |

Not saved here (too large or not record data):

- `https://endoflife.date/api/v1/products/full` - the full dump, 3,079,205 bytes uncompressed
  (HEAD `Content-Length`). Only bytes 0-2999 were read with a Range request to confirm the layout:
  same envelope as `/products`, with each `result` item being the product object found under
  `result` in the single-product responses (no `uri`, no `last_modified`).
- `https://endoflife.date/docs/api/v1/openapi.yml` - the OpenAPI 3.1.1 description (32,897 bytes).
