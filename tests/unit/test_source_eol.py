"""endoflife.date adapter: the full dump, replaced as a whole."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import EolProduct, EolRelease, SyncState
from sussus.vulndb.source import SourceError
from sussus.vulndb.sources import eol
from sussus.vulndb.sources.eol import FULL_URL, EolSource, cpe_pair, parse_dump
from tests.helpers import FakeSyncClient

FIXTURES = Path(__file__).parent.parent / "fixtures" / "vulndb" / "eol"
SAMPLES = ("apache-http-server", "nginx", "redis", "debian", "iphone.trimmed")
ETAG = 'W/"07eea4533f5c72821c9142bd7f0f41ea-ssl"'  # weak, as served on compressed responses


def recorded(name: str) -> dict[str, Any]:
    """The product object of a recorded single-product response."""
    data = json.loads((FIXTURES / f"product_{name}.json").read_bytes())
    result: dict[str, Any] = data["result"]
    return result


def dump(products: list[Any] | None = None, **envelope: object) -> bytes:
    """A full dump in the documented layout: the list envelope around whole product objects.

    The real dump (3 MB) is not saved; its items are the objects found under
    ``result`` in the single-product samples.
    """
    result = [recorded(name) for name in SAMPLES] if products is None else products
    data: dict[str, object] = {
        "schema_version": "1.2.1",
        "generated_at": "2026-12-02T03:10:49+00:00",
        "total": len(result),
        "result": result,
    }
    data.update(envelope)
    return json.dumps(data).encode()


def product(name: str = "widget", **fields: object) -> dict[str, object]:
    """A synthetic product with one release."""
    return {
        "name": name,
        "label": "Widget",
        "category": "app",
        "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:example:widget"}],
        "labels": {"eol": "Security Support"},
        "links": {"html": "https://endoflife.date/widget"},
        "releases": [release("1.0")],
        **fields,
    }


def release(name: str, **fields: object) -> dict[str, object]:
    return {"name": name, "isEol": False, "eolFrom": None, "isMaintained": True, **fields}


def serve(body: bytes, status: int = 200) -> FakeSyncClient:
    return FakeSyncClient({FULL_URL: (status, {"ETag": ETAG}, body)})


def run(db: VulnDb, client: FakeSyncClient, tmp_path: Path) -> tuple[bool, int, str]:
    result = EolSource().sync(client, db, tmp_path, lambda line: None)
    return result.changed, result.records, result.detail


@pytest.fixture
def db(tmp_path: Path) -> VulnDb:
    return VulnDb(tmp_path / "vulndb.sqlite")


def loaded(db: VulnDb, tmp_path: Path) -> SyncState:
    """Sync the recorded samples and return the state they left behind."""
    run(db, serve(dump()), tmp_path)
    return db.sync_state("eol")


def only(db: VulnDb, vendor: str, name: str) -> EolProduct:
    (found,) = db.eol_products_for(vendor, name)
    return found


def cycle(found: EolProduct, name: str) -> EolRelease:
    (match,) = [r for r in found.releases if r.name == name]
    return match


def test_recorded_samples_are_stored(db: VulnDb, tmp_path: Path) -> None:
    client = serve(dump())
    changed, records, detail = run(db, client, tmp_path)

    assert (changed, records) == (True, 5)
    assert detail == "schema 1.2.1, generated 2026-12-02T03:10:49+00:00, 5 products"
    assert client.requests == [(FULL_URL, {})]  # one request, never a per-product one

    apache = only(db, "apache", "http_server")
    assert (apache.name, apache.label, apache.category) == (
        "apache-http-server",
        "Apache HTTP Server",
        "server-app",
    )
    assert apache.link == "https://endoflife.date/apache-http-server"
    assert apache.eol_label == "Security Support"
    assert [r.name for r in apache.releases] == ["1.3", "2.0", "2.2", "2.4"]
    assert cycle(apache, "2.2") == EolRelease(
        name="2.2",
        label="2.2",
        release_date="2005-12-01",
        eol_from="2017-07-11",
        is_eol=True,
        is_maintained=False,
        latest="2.2.34",
    )
    # nginx is listed under vendor f5 only, and has both "1.3" and "1.31".
    nginx = only(db, "f5", "nginx")
    assert len(nginx.releases) == 32
    assert cycle(nginx, "1.3").latest != cycle(nginx, "1.31").latest == "1.31.10"
    assert db.eol_products_for("nginx", "nginx") == []

    state = db.sync_state("eol")
    assert state.records == 5 and state.detail == detail and state.last_success
    assert state.cursor == {
        "etag": ETAG,
        "schema_version": "1.2.1",
        "generated_at": "2026-12-02T03:10:49+00:00",
    }
    assert (tmp_path / "products_full.json").read_bytes() == dump()


def test_optional_dates_keep_absent_null_and_value_apart_from_a_guess(
    db: VulnDb, tmp_path: Path
) -> None:
    loaded(db, tmp_path)
    # Absent pair (apache has no "active support" phase) and null eolFrom: no date, no guess.
    current = cycle(only(db, "apache", "http_server"), "2.4")
    assert (current.eol_from, current.eoas_from, current.eoes_from) == ("", "", "")
    assert (current.is_eol, current.is_maintained) == (False, True)
    # Present with null (redis 8.12) and present with a value (redis 5.0).
    redis = only(db, "redis", "redis")
    assert cycle(redis, "8.12").eoas_from == ""
    assert cycle(redis, "5.0").eoas_from == "2020-04-30"

    debian = only(db, "debian", "debian_linux")
    assert debian.eol_label == "Debian LTS"  # "eol" means end of LTS for this product
    trixie = cycle(debian, "13")
    assert (trixie.label, trixie.latest) == ("13 (Trixie)", "13.8")
    assert (trixie.eoas_from, trixie.eol_from, trixie.eoes_from) == (
        "2028-08-09",
        "2030-06-30",
        "2035-06-30",
    )
    # Past its EOL date and still maintained (ELTS): both are stored as the source states them.
    buster = cycle(debian, "10")
    assert (buster.is_eol, buster.is_maintained, buster.eoes_from) == (True, True, "2029-06-30")
    assert cycle(debian, "1.1").eoes_from == ""  # isEoes and eoesFrom are null


def test_release_names_that_are_not_versions_and_null_latest() -> None:
    products, _, _, skipped = parse_dump(dump([recorded("iphone.trimmed")]))
    (iphone,) = products
    assert skipped == 0
    assert iphone.identifiers == ()  # an empty identifiers array: no EOL verdict by CPE
    assert iphone.eol_label == "Supported"
    assert [r.name for r in iphone.releases] == ["duo", "18-pro", "1"]
    assert all(r.latest == "" for r in iphone.releases)  # "latest": null
    assert iphone.releases[0].eol_from == "" and iphone.releases[0].is_eol is False
    assert iphone.releases[2].eol_from == "2010-06-20" and iphone.releases[2].is_eol is True


def test_both_cpe_spellings_give_one_identifier() -> None:
    products, _, _, _ = parse_dump(dump())
    by_name = {p.name: p for p in products}
    assert by_name["apache-http-server"].identifiers == (("apache", "http_server"),)
    assert by_name["debian"].identifiers == (("debian", "debian_linux"),)
    assert by_name["redis"].identifiers == (("redis", "redis"),)  # purl and repology ignored

    recorded_ids = json.loads((FIXTURES / "identifiers_cpe.trimmed.json").read_bytes())["result"]
    assert [cpe_pair(item["identifier"]) for item in recorded_ids] == [
        ("akeneo", "product_information_management"),
        ("akeneo", "product_information_management"),
        ("almalinux", "almalinux"),
        ("almalinux", "almalinux"),
        ("alpinelinux", "alpine_linux"),
        ("alpinelinux", "alpine_linux"),
    ]


@pytest.mark.parametrize(
    "identifier",
    [
        "",
        "pkg:deb/debian/nginx",
        "cpe:/a:apache",  # no product
        "cpe:2.3:a:apache",
        "cpe:2.3:a:*:http_server",
        "cpe:2.3:a:apache:-",
        "cpe:/x:apache:http_server",
        "cpe:2.3:a:apache:http server",
        "cpe:2.3:a:apaché:http_server",
        "cpe:2.3:a:apache:http_server:2.4:*:*:*:*:*:*:*:*",  # one field too many
        "cpe:2.3:" + ":" * 5000,
    ],
)
def test_unusable_cpe_identifier_gives_no_pair(identifier: str) -> None:
    assert cpe_pair(identifier) is None


def test_several_cpe_vendors_and_shared_cpes(db: VulnDb, tmp_path: Path) -> None:
    # Synthetic, after the live cases: mongodb has two vendors, and
    # a:redhat:ansible belongs to both ansible and ansible-core.
    ids = [
        {"type": "cpe", "id": "cpe:2.3:a:redhat:ansible"},
        {"type": "cpe", "id": "cpe:/a:Other:Ansible"},
        {"type": "cpe", "id": "not a cpe"},
        {"type": "cpe"},
        {"type": "purl", "id": "pkg:pypi/ansible"},
        "cpe:2.3:a:stray:string",
    ]
    products = [
        product("ansible", identifiers=ids),
        product("ansible-core", identifiers=[{"type": "cpe", "id": "cpe:/a:redhat:ansible"}]),
    ]
    run(db, serve(dump(products)), tmp_path)

    assert [p.name for p in db.eol_products_for("redhat", "ansible")] == [
        "ansible",
        "ansible-core",
    ]
    assert [p.name for p in db.eol_products_for("other", "ansible")] == ["ansible"]
    assert db.eol_products_for("stray", "string") == []


def test_missing_null_and_mistyped_fields_become_unknown_not_a_guess() -> None:
    # Synthetic: three states of each optional field, plus values of the wrong type.
    releases = [
        release("absent"),
        release("null", isEoas=None, eoasFrom=None, isEoes=None, eoesFrom=None, latest=None),
        release("value", isEoas=True, eoasFrom="2025-01-31", isEoes=False, eoesFrom="2030-01-31"),
        {"name": "bare"},
        release("mistyped", isEol="true", isMaintained=1, eolFrom=20250131, isLts="yes"),
        release("not-a-date", eolFrom="soon", releaseDate="2025-13-45T00:00"),
        release("lts", isLts=True, latest={"name": "1.2.3", "date": None, "link": None}),
    ]
    products, _, _, skipped = parse_dump(dump([product(releases=releases)]))
    by_name = {r.name: r for r in products[0].releases}

    assert skipped == 0
    assert by_name["absent"] == EolRelease("absent", is_eol=False, is_maintained=True)
    assert by_name["null"] == by_name["absent"].__class__("null", is_eol=False, is_maintained=True)
    assert (by_name["value"].eoas_from, by_name["value"].eoes_from) == (
        "2025-01-31",
        "2030-01-31",
    )
    assert by_name["bare"] == EolRelease("bare")  # is_eol and is_maintained stay None
    assert by_name["mistyped"] == EolRelease("mistyped")
    assert by_name["not-a-date"] == EolRelease("not-a-date", is_eol=False, is_maintained=True)
    assert (by_name["lts"].lts, by_name["lts"].latest) == (True, "1.2.3")


def test_unknown_fields_and_categories_are_tolerated(db: VulnDb, tmp_path: Path) -> None:
    extra = product(
        category="quantum-computer",
        somethingNew={"a": 1},
        releases=[release("1.0", isWithdrawn=True, custom={"x": None})],
    )
    bare = {"name": "bare"}  # the /products list shape has no releases or identifiers
    body = dump([extra, bare], schema_version="1.9.0", somethingNewOnTop=[1, 2])

    assert run(db, serve(body), tmp_path) == (
        True,
        2,
        "schema 1.9.0, generated 2026-12-02T03:10:49+00:00, 2 products",
    )
    assert only(db, "example", "widget").category == "quantum-computer"


def test_malformed_records_are_skipped_and_counted(db: VulnDb, tmp_path: Path) -> None:
    products = [
        "a string",
        None,
        {"label": "no name"},
        {"name": 7},
        product("kept", releases=[release("1.0"), {"label": "no name"}, "x", release("")]),
        product("releases-not-a-list", releases={"1.0": {}}, identifiers="cpe:/a:x:y"),
    ]
    changed, records, detail = run(db, serve(dump(products)), tmp_path)

    assert (changed, records) == (True, 2)
    assert detail.endswith("2 products, 7 malformed records skipped")
    kept = only(db, "example", "widget")
    assert kept.name == "kept" and [r.name for r in kept.releases] == ["1.0"]
    # Kept as a product, but with nothing taken from the fields of the wrong type.
    other = parse_dump(dump(products))[0][1]
    assert (other.name, other.releases, other.identifiers) == ("releases-not-a-list", (), ())
    assert db.counts()["eol_product"] == 2


def test_second_sync_is_conditional_and_304_changes_nothing(db: VulnDb, tmp_path: Path) -> None:
    before = loaded(db, tmp_path)
    client = FakeSyncClient({FULL_URL: (304, {}, b"")})

    assert run(db, client, tmp_path) == (False, 0, before.detail)
    assert client.requests == [(FULL_URL, {"If-None-Match": ETAG})]  # verbatim, weak prefix kept
    assert only(db, "f5", "nginx").name == "nginx"
    after = db.sync_state("eol")
    assert (after.cursor, after.records, after.detail) == (
        before.cursor,
        before.records,
        before.detail,
    )


def test_new_dump_replaces_products_releases_and_identifiers(db: VulnDb, tmp_path: Path) -> None:
    loaded(db, tmp_path)
    products = [product(f"widget-{n}") for n in range(5)]
    assert run(db, serve(dump(products)), tmp_path)[:2] == (True, 5)
    assert db.eol_products_for("apache", "http_server") == []
    assert db.counts()["eol_release"] == 5


def test_repeated_product_and_release_names_are_skipped_and_counted(
    db: VulnDb, tmp_path: Path
) -> None:
    # Synthetic (not seen live): names are the keys the database replaces on, so a
    # repeat would merge two products' releases or drop a release's isEol statement.
    products = [
        product("p", releases=[release("1", isEol=True), release("1")]),
        product("p", identifiers=[], releases=[release("9")]),
        product("q"),
    ]
    changed, records, detail = run(db, serve(dump(products)), tmp_path)

    assert (changed, records) == (True, 2)
    assert detail.endswith("2 products, 2 malformed records skipped")
    first, other = db.eol_products_for("example", "widget")
    assert (first.name, other.name) == ("p", "q")
    assert [(r.name, r.is_eol) for r in first.releases] == [("1", True)]
    assert db.counts()["eol_product"] == 2


def test_dump_with_far_fewer_products_than_stored_is_refused(db: VulnDb, tmp_path: Path) -> None:
    before = loaded(db, tmp_path)  # five products
    with pytest.raises(SourceError, match="only 4 products, 5 are stored"):
        run(db, serve(dump([product(f"widget-{n}") for n in range(4)])), tmp_path)
    assert only(db, "apache", "http_server").name == "apache-http-server"
    assert db.sync_state("eol") == before


# What is served after the recorded samples were stored, and the reason expected.
BAD_DUMPS: dict[str, tuple[bytes, str]] = {
    "html error page": (b"<!DOCTYPE html><html>Page not found</html>", "not valid JSON"),
    "empty": (b"", "not valid JSON"),
    "truncated": (dump()[:3000], "not valid JSON"),
    "nested too deep": (b"[" * 200_000, "not valid JSON"),
    "a list": (b"[]", "schema_version"),
    "schema major 2": (dump([product()], schema_version="2.0.0"), "schema_version '2.0.0'"),
    "schema major 10": (dump([product()], schema_version="10.2.1"), "schema_version"),
    "schema major 0": (dump([product()], schema_version="0.9"), "schema_version"),
    "schema version missing": (dump([product()], schema_version=None), "schema_version"),
    "schema version is a number": (dump([product()], schema_version=1), "schema_version"),
    "schema version with control characters": (
        dump([product()], schema_version="1.2\x1b[2J"),
        "schema_version ''",
    ),
    # The trimmed list sample is like this: total 490 with five products.
    "fewer products than total": (dump([product()], total=490), "total"),
    "total missing": (dump([product()], total=None), "total"),
    "total is true": (dump([product()], total=True), "total"),
    "result is not a list": (dump([product()], result={"widget": {}}, total=1), "total"),
    "no usable product": (dump(["x", {"label": "no name"}]), "no usable product"),
    "no products": (dump([]), "no usable product"),
}


@pytest.mark.parametrize("name", BAD_DUMPS)
def test_refused_dump_leaves_data_and_cursor_intact(db: VulnDb, tmp_path: Path, name: str) -> None:
    before = loaded(db, tmp_path)
    body, reason = BAD_DUMPS[name]
    with pytest.raises(SourceError, match=reason):
        run(db, serve(body), tmp_path)
    assert only(db, "apache", "http_server").name == "apache-http-server"
    assert db.eol_products_for("example", "widget") == []
    assert db.sync_state("eol") == before


def test_trimmed_list_sample_as_recorded_fails_the_total_check(db: VulnDb, tmp_path: Path) -> None:
    body = (FIXTURES / "products.trimmed.json").read_bytes()
    with pytest.raises(SourceError, match="total"):
        run(db, serve(body), tmp_path)
    assert db.sync_state("eol") == SyncState("eol")


@pytest.mark.parametrize("status", [301, 304, 404, 429, 502])
def test_unexpected_status_is_an_error(db: VulnDb, tmp_path: Path, status: int) -> None:
    # A renamed endpoint (301) fails loudly; 304 without a stored ETag means
    # no validator was sent.
    with pytest.raises(SourceError, match=f"HTTP {status}"):
        run(db, serve(dump(), status), tmp_path)
    assert db.sync_state("eol") == SyncState("eol")
    assert not (tmp_path / "products_full.json").exists()


def test_oversized_body_is_refused(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = loaded(db, tmp_path)
    monkeypatch.setattr(eol, "MAX_BYTES", 1000)
    with pytest.raises(SourceError, match="larger than 1000 bytes"):
        run(db, serve(dump()), tmp_path)
    assert db.sync_state("eol") == before


def test_attribution_carries_the_mit_notice() -> None:
    assert EolSource.name == "eol"
    assert "endoflife.date" in EolSource.attribution
    assert "MIT License" in EolSource.attribution
    assert "Copyright 2020 endoflife.date contributors" in EolSource.attribution
