"""endoflife.date: the full dump of products and release cycles, replaced as a whole.

Endpoint and field names are taken from docs/data-sources.md
("endoflife.date", checked 2026-12-02), not from memory. Per-product endpoints
are never used: asking for one product would reveal what a target runs.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sussus.discovery.cpe import ANY, NA, cpe22_uri_to_23, parse_cpe23
from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import EolProduct, EolRelease
from sussus.vulndb.source import SourceError, SyncResult

FULL_URL = "https://endoflife.date/api/v1/products/full"
MAX_BYTES = 32 * 1024 * 1024  # the dump is 3.1 MB
# `total` is set by the same server as the list, so it cannot show a dump that
# is well-formed but nearly empty. Fewer products than this share of the stored
# count is refused, so EOL findings do not silently disappear.
MIN_PRODUCT_SHARE = 0.9

_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_PRINTABLE = re.compile(r"[\x20-\x7e]{1,128}")


def _printable(value: object) -> str:
    """``value`` if it is short printable ASCII, else "".

    For the few downloaded values that reach the operator's terminal or are
    sent back in a request header: no control characters, bounded length.
    """
    return value if isinstance(value, str) and _PRINTABLE.fullmatch(value) else ""


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _date(value: object) -> str:
    """The date as given; "" when the key is absent, null or not a date."""
    return value if isinstance(value, str) and _DATE.fullmatch(value) else ""


def _flag(value: object) -> bool | None:
    """The boolean as the source states it; None when absent or null.

    Never derived from a date: a cycle can be past its EOL date and still be
    maintained (paid extended support), and the source says which.
    """
    return value if isinstance(value, bool) else None


def cpe_pair(identifier: str) -> tuple[str, str] | None:
    """(vendor, product) of a CPE identifier in either spelling, else None.

    endoflife.date gives vendor:product prefixes ("cpe:/a:apache:http_server",
    "cpe:2.3:a:apache:http_server"). They go through the project's CPE parser
    so the pair is spelled exactly like the names the matcher looks up.
    """
    if identifier.startswith("cpe:/"):
        full = cpe22_uri_to_23(identifier)
    else:
        full = identifier + ":*" * (12 - identifier.count(":"))  # pad to a full name
    try:
        cpe = parse_cpe23(full or "")
    except ValueError:
        return None
    if {cpe.vendor, cpe.product} & {ANY, NA}:
        return None
    return cpe.vendor.lower(), cpe.product.lower()


def _release(raw: object) -> EolRelease | None:
    item = _obj(raw)
    name = _str(item.get("name"))
    if not name:
        return None
    # eoasFrom / eoesFrom are absent for products without that phase and null
    # when unknown or not applicable; both are stored as "" (no date known).
    return EolRelease(
        name=name,  # not always a version: "18-pro", "11-24h2-iot-lts"
        label=_str(item.get("label")),
        release_date=_date(item.get("releaseDate")),
        eol_from=_date(item.get("eolFrom")),
        eoas_from=_date(item.get("eoasFrom")),
        eoes_from=_date(item.get("eoesFrom")),
        is_eol=_flag(item.get("isEol")),
        is_maintained=_flag(item.get("isMaintained")),
        latest=_str(_obj(item.get("latest")).get("name")),
        lts=item.get("isLts") is True,
    )


def parse_dump(body: bytes) -> tuple[list[EolProduct], str, str, int]:
    """Return (products, schema_version, generated_at, malformed records skipped).

    Raises SourceError when the file must be refused. Unknown fields and
    unknown category values are accepted, as the API description requires.
    """
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise SourceError("the dump is not valid JSON") from exc
    envelope = _obj(data)
    schema = _printable(envelope.get("schema_version"))
    if schema.split(".")[0] != "1":
        raise SourceError(f"unsupported schema_version {schema!r} (only 1.x is understood)")
    result, total = envelope.get("result"), envelope.get("total")
    # `total` is the only integrity check the source offers.
    if not isinstance(result, list) or type(total) is not int or total != len(result):
        raise SourceError("total does not equal the number of products (truncated dump?)")
    products: list[EolProduct] = []
    skipped = 0
    names: set[str] = set()
    for raw in result:
        item = _obj(raw)
        name = _str(item.get("name"))
        # Names are the database keys: a repeated one would merge two products.
        if not name or name in names:
            skipped += 1
            continue
        names.add(name)
        raw_releases = item.get("releases")
        releases: dict[str, EolRelease] = {}
        for raw_release in raw_releases if isinstance(raw_releases, list) else []:
            parsed = _release(raw_release)
            if parsed is None or parsed.name in releases:  # a repeat: the first one is kept
                skipped += 1
            else:
                releases[parsed.name] = parsed
        raw_ids = item.get("identifiers")
        pairs = [
            cpe_pair(_str(i.get("id")))
            for i in (raw_ids if isinstance(raw_ids, list) else [])
            if _obj(i).get("type") == "cpe"
        ]
        products.append(
            EolProduct(
                name=name,
                label=_str(item.get("label")),
                category=_str(item.get("category")),
                link=_str(_obj(item.get("links")).get("html")),
                # What "eol" means differs per product ("Debian LTS", "Security Support").
                eol_label=_str(_obj(item.get("labels")).get("eol")),
                # Both spellings of one CPE give the same pair: keep it once.
                identifiers=tuple(dict.fromkeys(p for p in pairs if p is not None)),
                releases=tuple(releases.values()),
            )
        )
    if not products:
        raise SourceError("the dump holds no usable product")
    return products, schema, _printable(envelope.get("generated_at")), skipped


class EolSource:
    name = "eol"
    # MIT licence: the copyright notice must accompany copies of the data.
    attribution = (
        "End-of-life dates: endoflife.date (https://endoflife.date), MIT License, "
        "Copyright 2020 endoflife.date contributors."
    )

    def sync(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
    ) -> SyncResult:
        state = db.sync_state(self.name)
        # The ETag is weak or strong depending on the content encoding, so it
        # is stored and sent back exactly as received.
        etag = state.cursor.get("etag", "")
        progress("fetching the full dump from endoflife.date")
        try:
            response = client.get(
                FULL_URL, headers={"If-None-Match": etag} if etag else None, max_bytes=MAX_BYTES
            )
            if response.status == 200:  # raw copy first, so a refused file can be inspected
                (cache_dir / "products_full.json").write_bytes(response.body)
        except (SyncHttpError, OSError) as exc:
            raise SourceError(str(exc)) from exc
        if response.status == 304 and etag:
            with db.transaction():  # only last_success moves
                db.set_sync_state(
                    self.name, cursor=state.cursor, records=state.records, detail=state.detail
                )
            return SyncResult(self.name, False, 0, state.detail)
        if response.status != 200:
            # 404 and 301 bodies are HTML or text, never parsed.
            raise SourceError(f"HTTP {response.status} from endoflife.date")

        products, schema, generated, skipped = parse_dump(response.body)
        if len(products) < state.records * MIN_PRODUCT_SHARE:
            raise SourceError(
                f"the dump holds only {len(products)} products, {state.records} are stored; "
                "refusing to replace the stored data"
            )
        detail = f"schema {schema}, generated {generated or '?'}, {len(products)} products"
        if skipped:
            detail += f", {skipped} malformed records skipped"
        cursor = {
            "etag": _printable(response.headers.get("etag")),
            "schema_version": schema,
            "generated_at": generated,
        }
        with db.transaction():
            db.replace_eol(products)
            db.set_sync_state(self.name, cursor=cursor, records=len(products), detail=detail)
        return SyncResult(self.name, True, len(products), detail)
