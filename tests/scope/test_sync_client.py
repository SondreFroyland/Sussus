"""The db-sync client reaches the listed data-source hosts and nothing else.

It is the only object besides the scan client that sends traffic, so these
tests prove the other half of rule 6: it cannot be pointed at a scan target.
Nothing here touches the network: every request ends in ``MockTransport``.
"""

from __future__ import annotations

import gzip
import hashlib
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from sussus.net import sync_client
from sussus.net.sync_client import ALLOWED_HOSTS, SyncClient, SyncHttpError, SyncNotModified

UA = "Sussus/test (vulnerability database sync)"
ASSET = "https://github.com/CVEProject/cvelistV5/releases/download/tag/delta.zip"
SIGNED = "https://release-assets.githubusercontent.com/blob/1?se=2026-12-02&sig=TOKEN"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DATA = bytes(range(256)) * 40  # 10,240 bytes, no two halves alike

type Handler = Callable[[httpx.Request], httpx.Response]


class Chunks(httpx.SyncByteStream):
    """A body as it comes from a socket: undecoded, in pieces, read lazily."""

    def __init__(self, *chunks: bytes, then: Exception | None = None) -> None:
        self._chunks = chunks
        self._then = then
        self.served = 0

    def __iter__(self) -> Iterator[bytes]:
        for chunk in self._chunks:
            self.served += 1
            yield chunk
        if self._then is not None:
            raise self._then


def make(handler: Handler) -> tuple[SyncClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    return SyncClient(UA, transport=httpx.MockTransport(record)), seen


def redirect_to(location: str, status: int = 302) -> httpx.Response:
    return httpx.Response(status, headers={"Location": location})


def serve(data: bytes) -> Handler:
    """A file server that honours ``Range: bytes=N-`` the way the asset hosts do."""

    def handler(request: httpx.Request) -> httpx.Response:
        asked = request.headers.get("range")
        if asked is None:
            return httpx.Response(200, content=data)
        start = int(asked.removeprefix("bytes=").removesuffix("-"))
        if start >= len(data):
            return httpx.Response(416, headers={"Content-Range": f"bytes */{len(data)}"})
        span = f"bytes {start}-{len(data) - 1}/{len(data)}"
        return httpx.Response(206, headers={"Content-Range": span}, content=data[start:])

    return handler


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- no request ever leaves for anything that is not a listed data source ---

REFUSED_URLS = [
    # an arbitrary hostname, e.g. a scan target
    "https://scanme.example.org/",
    "https://www.lab.test/login",
    "https://localhost/",
    # private and public IP literals, IPv4 and IPv6, and spellings of them
    "https://10.20.0.5/",
    "https://192.168.1.1:443/x",
    "https://127.0.0.1/",
    "https://8.8.8.8/",
    "https://[::1]/",
    "https://[fd00::5]/x",
    "https://[2001:4860:4860::8888]/",
    "https://[::ffff:10.20.0.5]/",
    "https://2130706433/",
    "https://0x7f.1/",
    # http, also to a listed host
    "http://github.com/CVEProject/cvelistV5",
    "http://10.20.0.5/",
    "ftp://github.com/x",
    "//github.com/x",
    "github.com/x",
    # look-alikes of a listed host
    "https://github.com.evil.test/",
    "https://evilgithub.com/",
    "https://github.com./",
    "https://xn--gthub-cza.com/",
    # credentials, and a listed name used as the user of another host
    "https://user:pw@github.com/x",
    "https://github.com@10.20.0.5/",
    "https://github.com:443@scanme.example.org/",
    "https://github.com\\@scanme.example.org/",
    # another port on a listed host
    "https://github.com:8443/x",
    "https://endoflife.date:80/",
    # not a URL
    "",
    "https://",
    "https://[::1",
    "https://github.com/\n",
]


@pytest.mark.parametrize("url", REFUSED_URLS)
def test_anything_but_a_listed_https_host_is_refused_with_no_request(
    url: str, tmp_path: Path
) -> None:
    client, seen = make(lambda request: httpx.Response(200, content=b"never served"))
    with pytest.raises(SyncHttpError):
        client.get(url)
    with pytest.raises(SyncHttpError):
        client.download(url, tmp_path / "file", max_bytes=1000)
    assert seen == []
    assert list(tmp_path.iterdir()) == []


def test_an_ip_address_is_refused_even_when_someone_lists_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    listed = {**ALLOWED_HOSTS, "10.20.0.5": frozenset[str](), "::1": frozenset[str]()}
    monkeypatch.setattr(sync_client, "ALLOWED_HOSTS", listed)
    client, seen = make(lambda request: httpx.Response(200))
    for url in ("https://10.20.0.5/", "https://[::1]/"):
        with pytest.raises(SyncHttpError, match="IP address"):
            client.get(url)
    assert seen == []


def test_the_allow_list_is_the_data_sources_and_nothing_else() -> None:
    # Pinned on purpose: a new host is a decision, backed by docs/data-sources.md.
    assert set(ALLOWED_HOSTS) == {
        "api.github.com",
        "github.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
        "nvd.nist.gov",
        "services.nvd.nist.gov",
        "www.cisa.gov",
        "epss.empiricalsecurity.com",
        "endoflife.date",
        "storage.googleapis.com",
        "security-metadata.canonical.com",
        "api.msrc.microsoft.com",
    }
    for targets in ALLOWED_HOSTS.values():
        assert targets <= set(ALLOWED_HOSTS)


def test_credentials_in_a_refused_url_are_not_repeated() -> None:
    client, _ = make(lambda request: httpx.Response(200))
    with pytest.raises(SyncHttpError) as caught:
        client.get("https://user:hunter2@github.com/x")
    assert "hunter2" not in str(caught.value)


# --- what is sent ---


def test_every_request_is_a_get_with_our_user_agent_and_nothing_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client, seen = make(serve(DATA))
    client.get(KEV, headers={"If-Modified-Since": "Tue, 01 Dec 2026 10:00:00 GMT"})
    client.download(ASSET, tmp_path / "delta.zip", max_bytes=len(DATA))
    assert [request.method for request in seen] == ["GET", "GET"]
    assert [request.headers["user-agent"] for request in seen] == [UA, UA]
    assert seen[0].headers["if-modified-since"] == "Tue, 01 Dec 2026 10:00:00 GMT"
    assert [request.headers["accept-encoding"] for request in seen] == ["gzip", "identity"]
    assert [request.headers["accept"] for request in seen] == ["*/*", "*/*"]
    assert all(request.content == b"" for request in seen)
    assert all("cookie" not in r.headers and "authorization" not in r.headers for r in seen)
    # The client offers no way to send anything else.
    public = {name for name in vars(SyncClient) if not name.startswith("_")}
    assert public == {"get", "download", "close"}

    # Proxy settings in the environment are not picked up by the real transport.
    monkeypatch.setenv("HTTPS_PROXY", "http://10.20.0.5:3128")
    monkeypatch.setenv("ALL_PROXY", "http://10.20.0.5:3128")
    real = SyncClient(UA)
    try:
        assert real._client.trust_env is False
        assert real._client.timeout == httpx.Timeout(60.0)
        assert real._client.follow_redirects is False
        assert not real._client._mounts
    finally:
        real.close()


@pytest.mark.parametrize(
    "headers",
    [
        {"User-Agent": "Mozilla/5.0"},
        {"user-agent": "Mozilla/5.0"},
        {"Host": "10.20.0.5"},
        {"Range": "bytes=0-"},
        {"Accept-Encoding": "br"},
        {"X-Bad Name": "x"},
        {"X-Key": "value\r\nHost: 10.20.0.5"},
        {"X-Key": "secret-å"},
        {"X-Key": " secret"},
        {"X-Key": "secret	"},
    ],
)
def test_a_caller_cannot_replace_our_headers_or_inject_one(
    headers: dict[str, str], tmp_path: Path
) -> None:
    client, seen = make(lambda request: httpx.Response(200))
    with pytest.raises(ValueError, match="request header") as caught:
        client.get(KEV, headers=headers)
    with pytest.raises(ValueError, match="request header"):
        client.download(KEV, tmp_path / "file", max_bytes=10, headers=headers)
    assert seen == []
    assert "secret" not in str(caught.value)


def test_a_user_agent_that_could_split_a_header_is_refused() -> None:
    for bad in ("", "Sussus\r\nHost: 10.20.0.5", "Sussus å"):
        with pytest.raises(ValueError, match="User-Agent"):
            SyncClient(bad, transport=httpx.MockTransport(lambda request: httpx.Response(200)))


def test_cookies_are_not_kept() -> None:
    client, seen = make(
        lambda request: httpx.Response(200, headers={"Set-Cookie": "session=abc; Path=/"})
    )
    client.get(KEV)
    client.get(KEV)
    assert len(seen) == 2
    assert "cookie" not in seen[1].headers


def test_a_negative_cap_is_a_caller_error(tmp_path: Path) -> None:
    client, seen = make(lambda request: httpx.Response(200))
    with pytest.raises(ValueError, match="max_bytes"):
        client.get(KEV, max_bytes=-1)
    with pytest.raises(ValueError, match="max_bytes"):
        client.download(KEV, tmp_path / "file", max_bytes=-1)
    assert seen == []


# --- redirects ---


def test_an_allowed_redirect_is_followed_and_caller_headers_stay_on_the_first_host() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return redirect_to(SIGNED)
        return httpx.Response(200, content=b"zip bytes")

    client, seen = make(handler)
    response = client.get(ASSET, headers={"X-Api-Key": "s3cret"})
    assert (response.status, response.body, response.url) == (200, b"zip bytes", SIGNED)
    assert [str(request.url) for request in seen] == [ASSET, SIGNED]
    assert seen[0].headers["x-api-key"] == "s3cret"
    assert "x-api-key" not in seen[1].headers
    assert seen[1].headers["user-agent"] == UA


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_relative_location_is_resolved_against_the_current_url(status: int) -> None:
    # What the EPSS host does: "-current" answers with a bare file name.
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("-current.csv.gz"):
            return redirect_to("epss_scores-2026-12-02.csv.gz", status)
        return httpx.Response(200, content=b"csv")

    client, seen = make(handler)
    response = client.get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
    assert response.url == "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz"
    assert len(seen) == 2


REFUSED_LOCATIONS = [
    "https://scanme.example.org/x",  # an unlisted host
    "https://10.20.0.5/x",  # IP literals
    "https://8.8.8.8/",
    "https://[fd00::5]/x",
    "//10.20.0.5/x",
    "//scanme.example.org/x",
    "http://github.com/x",  # downgrade on the same host
    "http://10.20.0.5/",
    "https://raw.githubusercontent.com/x",  # a data source, but not one github.com may go to
    "https://github.com:8443/x",
    "https://user:pw@github.com/x",
    "https://github.com@10.20.0.5/",
    "https://release-assets.githubusercontent.com.evil.test/",
    "ftp://github.com/x",
    "https://xn--gthub-cza.com/",  # punycode that is not valid IDNA
]


@pytest.mark.parametrize("location", ["https://[::1", "https://[zz]/", "https://github.com:x/"])
def test_a_location_that_is_not_a_url_ends_the_request(location: str) -> None:
    client, seen = make(lambda request: redirect_to(location))
    with pytest.raises(SyncHttpError) as caught:
        client.get(ASSET)
    assert str(caught.value).startswith(ASSET)
    assert len(seen) == 1


@pytest.mark.parametrize("location", REFUSED_LOCATIONS)
def test_a_redirect_anywhere_else_is_refused_without_requesting_the_target(
    location: str, tmp_path: Path
) -> None:
    client, seen = make(lambda request: redirect_to(location))
    with pytest.raises(SyncHttpError, match="redirect") as caught:
        client.get(ASSET)
    assert [str(request.url) for request in seen] == [ASSET]
    # The message names what the caller asked for, never the server's Location.
    assert str(caught.value).startswith(ASSET)
    with pytest.raises(SyncHttpError, match="redirect"):
        client.download(ASSET, tmp_path / "file", max_bytes=1000)
    assert [str(request.url) for request in seen] == [ASSET, ASSET]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_every_redirect_status_is_checked(status: int) -> None:
    client, seen = make(lambda request: redirect_to("https://10.20.0.5/", status))
    with pytest.raises(SyncHttpError, match="IP address"):
        client.get(KEV)
    assert len(seen) == 1


def test_the_allowance_belongs_to_the_host_the_caller_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # github.com may hand over to the asset host. What the asset host could do if
    # it were asked directly does not count: the allowance is not inherited per hop.
    asset_host = "release-assets.githubusercontent.com"
    listed = {**ALLOWED_HOSTS, asset_host: frozenset({"raw.githubusercontent.com"})}
    monkeypatch.setattr(sync_client, "ALLOWED_HOSTS", listed)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return redirect_to(SIGNED)
        return redirect_to("https://raw.githubusercontent.com/x")

    client, seen = make(handler)
    with pytest.raises(SyncHttpError, match="redirect refused"):
        client.get(ASSET)
    assert [request.url.host for request in seen] == [
        "github.com",
        "release-assets.githubusercontent.com",
    ]


def test_a_signed_location_is_not_repeated_in_the_error() -> None:
    client, _ = make(lambda request: redirect_to(SIGNED))
    with pytest.raises(SyncHttpError) as caught:
        client.get(KEV)  # www.cisa.gov may not redirect to the asset host
    assert "TOKEN" not in str(caught.value)


def test_two_different_locations_are_refused() -> None:
    answer = httpx.Response(
        302, headers=[("Location", "/a"), ("Location", "https://scanme.example.org/")]
    )
    client, seen = make(lambda request: answer)
    with pytest.raises(SyncHttpError, match="Location"):
        client.get(KEV)
    assert len(seen) == 1


@pytest.mark.parametrize(("hops", "allowed"), [(3, True), (4, False)])
def test_at_most_three_hops(hops: int, allowed: bool) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        step = int(request.url.path.strip("/") or 0)
        return redirect_to(f"/{step + 1}") if step < hops else httpx.Response(200, content=b"end")

    client, seen = make(handler)
    if allowed:
        assert client.get("https://endoflife.date/").body == b"end"
    else:
        with pytest.raises(SyncHttpError, match="more than 3 redirects"):
            client.get("https://endoflife.date/")
    assert [request.url.path for request in seen] == ["/", "/1", "/2", "/3"]


def test_a_redirect_status_without_location_is_the_final_answer(tmp_path: Path) -> None:
    client, seen = make(lambda request: httpx.Response(302))
    assert client.get(KEV).status == 302
    with pytest.raises(SyncHttpError, match="HTTP 302"):
        client.download(KEV, tmp_path / "file", max_bytes=10)
    assert len(seen) == 2


# --- get ---


@pytest.mark.parametrize("status", [200, 304, 403, 404, 429, 503])
def test_get_returns_any_final_status_with_lower_case_header_names(status: int) -> None:
    client, _ = make(
        lambda request: httpx.Response(
            status, headers={"ETag": '"abc"', "Retry-After": "30"}, content=b"body"
        )
    )
    response = client.get(KEV)
    assert (response.status, response.body, response.url) == (status, b"body", KEV)
    assert response.headers["etag"] == '"abc"'
    assert response.headers["retry-after"] == "30"
    assert all(name == name.lower() for name in response.headers)


def test_get_decodes_gzip_and_caps_the_decoded_size() -> None:
    text = b'{"vulnerabilities": []}' * 1000
    blob = gzip.compress(text)
    assert len(blob) < 1000 < len(text)

    def handler(request: httpx.Request) -> httpx.Response:
        body = Chunks(blob[:7], blob[7:50], blob[50:])
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=body)

    client, _ = make(handler)
    assert client.get(KEV).body == text
    assert client.get(KEV, max_bytes=len(text)).body == text
    with pytest.raises(SyncHttpError, match="larger than"):
        client.get(KEV, max_bytes=len(text) - 1)


def test_get_stops_inflating_a_compression_bomb_at_the_cap() -> None:
    blob = gzip.compress(bytes(32 * 1024 * 1024))
    body = Chunks(*(blob[i : i + 1024] for i in range(0, len(blob), 1024)))
    client, _ = make(
        lambda request: httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=body)
    )
    with pytest.raises(SyncHttpError, match="larger than 1048576 bytes"):
        client.get(KEV, max_bytes=1024 * 1024)
    assert body.served <= 4 < len(blob) // 1024


def test_get_stops_reading_as_soon_as_the_cap_is_exceeded() -> None:
    body = Chunks(*[b"x" * 1000] * 10)
    client, _ = make(lambda request: httpx.Response(200, stream=body))
    with pytest.raises(SyncHttpError, match="larger than 2500 bytes"):
        client.get(KEV, max_bytes=2500)
    assert body.served == 3


def test_get_accepts_a_body_of_exactly_the_cap() -> None:
    client, _ = make(lambda request: httpx.Response(200, stream=Chunks(b"x" * 600, b"y" * 400)))
    assert len(client.get(KEV, max_bytes=1000).body) == 1000


@pytest.mark.parametrize("encoding", ["GZIP", " gzip "])
def test_get_reads_the_content_encoding_whatever_its_case(encoding: str) -> None:
    client, _ = make(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": encoding}, stream=Chunks(gzip.compress(b"text"))
        )
    )
    assert client.get(KEV).body == b"text"


def test_get_accepts_a_gzip_answer_with_no_body() -> None:
    # A 304 repeats the headers of the 200 it stands for and has no body at all.
    client, _ = make(lambda request: httpx.Response(304, headers={"Content-Encoding": "gzip"}))
    response = client.get(KEV)
    assert (response.status, response.body) == (304, b"")


@pytest.mark.parametrize(
    ("encoding", "chunks"),
    [
        ("gzip", [b"this is not gzip"]),
        ("gzip", [gzip.compress(b"cut short" * 100)[:-12]]),
        ("gzip", [gzip.compress(b"one"), b"trailing bytes"]),
        ("br", [b"\x0b\x02\x80abc\x03"]),
        ("gzip, gzip", [gzip.compress(gzip.compress(b"twice"))]),
    ],
)
def test_get_refuses_a_body_it_cannot_decode_safely(encoding: str, chunks: list[bytes]) -> None:
    client, _ = make(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": encoding}, stream=Chunks(*chunks)
        )
    )
    with pytest.raises(SyncHttpError) as caught:
        client.get(KEV)
    assert str(caught.value).startswith(KEV)


# --- transport errors ---


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("[Errno 111] Connection refused"),
        httpx.ConnectError("proxy said: SERVER BODY"),
        httpx.ConnectTimeout("timed out"),
        httpx.ReadTimeout("timed out"),
        httpx.RemoteProtocolError("peer sent: <html>SERVER BODY</html>"),
    ],
)
def test_a_transport_error_becomes_a_sync_error_naming_the_url(
    error: Exception, tmp_path: Path
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise error

    client, _ = make(handler)
    for call in (
        lambda: client.get(KEV, headers={"X-Api-Key": "s3cret"}),
        lambda: client.download(KEV, tmp_path / "file", max_bytes=10),
    ):
        with pytest.raises(SyncHttpError) as caught:
            call()
        message = str(caught.value)
        assert message.startswith(KEV)
        assert type(error).__name__ in message
        assert "SERVER BODY" not in message
        assert "s3cret" not in message
        # Not chained: the httpx exception holds the request and its headers.
        assert caught.value.__cause__ is None
        assert caught.value.__suppress_context__


def test_an_error_while_reading_the_body_is_a_sync_error_too() -> None:
    body = Chunks(b"partial", then=httpx.ReadError("connection reset"))
    client, _ = make(lambda request: httpx.Response(200, stream=body))
    with pytest.raises(SyncHttpError, match="ReadError"):
        client.get(KEV)


# --- download ---


def test_download_writes_the_file_and_reports_size_and_digest(tmp_path: Path) -> None:
    client, seen = make(serve(DATA))
    dest = tmp_path / "raw" / "cvelist" / "delta.zip"
    result = client.download(ASSET, dest, max_bytes=len(DATA))
    assert dest.read_bytes() == DATA
    assert (result.path, result.size, result.sha256) == (dest, len(DATA), sha256(DATA))
    assert (result.url, result.headers["content-length"]) == (ASSET, str(len(DATA)))
    assert [path.name for path in dest.parent.iterdir()] == ["delta.zip"]
    assert "range" not in seen[0].headers


def test_download_tells_not_modified_from_other_statuses(tmp_path: Path) -> None:
    client, seen = make(lambda request: httpx.Response(304))
    condition = {"If-Modified-Since": "Fri, 25 Dec 2026 18:34:02 GMT"}
    with pytest.raises(SyncNotModified):
        client.download(ASSET, tmp_path / "f", max_bytes=10, headers=condition)
    assert seen[0].headers["if-modified-since"] == condition["If-Modified-Since"]
    with pytest.raises(SyncHttpError, match="HTTP 304") as refused:  # nobody asked for that
        client.download(ASSET, tmp_path / "f", max_bytes=10)
    assert not isinstance(refused.value, SyncNotModified)
    assert not list(tmp_path.iterdir())


def test_download_follows_the_asset_redirect_and_resumes_there(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "github.com":
            return redirect_to(SIGNED)
        return serve(DATA)(request)

    dest = tmp_path / "delta.zip"
    (tmp_path / "delta.zip.part").write_bytes(DATA[:4000])
    client, seen = make(handler)
    result = client.download(ASSET, dest, max_bytes=len(DATA))
    assert dest.read_bytes() == DATA
    # The digest covers the bytes already on disk, not just the ones received now.
    assert (result.size, result.sha256, result.url) == (len(DATA), sha256(DATA), SIGNED)
    assert [request.url.host for request in seen] == [
        "github.com",
        "release-assets.githubusercontent.com",
    ]
    assert [request.headers["range"] for request in seen] == ["bytes=4000-", "bytes=4000-"]
    assert not (tmp_path / "delta.zip.part").exists()


def test_download_restarts_from_zero_when_the_server_ignores_range(tmp_path: Path) -> None:
    dest = tmp_path / "kev.json"
    (tmp_path / "kev.json.part").write_bytes(b"stale bytes from another version")
    client, seen = make(lambda request: httpx.Response(200, content=DATA))
    result = client.download(KEV, dest, max_bytes=len(DATA))
    assert seen[0].headers["range"] == "bytes=32-"
    assert dest.read_bytes() == DATA
    assert result.sha256 == sha256(DATA)


@pytest.mark.parametrize(
    "content_range",
    [
        "bytes 0-10239/10240",  # the whole file again
        "bytes 3999-10239/10240",  # one byte early
        "bytes 4001-10239/10240",  # one byte late
        "bytes */10240",
        "items 4000-10239/10240",
        None,
    ],
)
def test_download_refuses_a_206_that_does_not_continue_the_part(
    content_range: str | None, tmp_path: Path
) -> None:
    dest = tmp_path / "delta.zip"
    part = tmp_path / "delta.zip.part"
    part.write_bytes(DATA[:4000])
    headers = {} if content_range is None else {"Content-Range": content_range}
    client, _ = make(lambda request: httpx.Response(206, headers=headers, content=DATA[4000:]))
    with pytest.raises(SyncHttpError, match="206"):
        client.download(ASSET, dest, max_bytes=len(DATA))
    assert not dest.exists()
    assert part.read_bytes() == DATA[:4000]


def test_download_refuses_a_206_nobody_asked_for(tmp_path: Path) -> None:
    answer = {"Content-Range": "bytes 0-9/10240"}
    client, _ = make(lambda request: httpx.Response(206, headers=answer, content=DATA[:10]))
    with pytest.raises(SyncHttpError, match="206"):
        client.download(ASSET, tmp_path / "delta.zip", max_bytes=len(DATA))
    assert list(tmp_path.iterdir()) == []


def test_download_discards_the_part_on_416_and_restarts_once(tmp_path: Path) -> None:
    dest = tmp_path / "delta.zip"
    (tmp_path / "delta.zip.part").write_bytes(DATA + b"longer than the remote file")
    client, seen = make(serve(DATA))
    result = client.download(ASSET, dest, max_bytes=len(DATA))
    assert [request.headers.get("range") for request in seen] == ["bytes=10267-", None]
    assert dest.read_bytes() == DATA
    assert result.sha256 == sha256(DATA)


def test_download_gives_up_after_a_second_416(tmp_path: Path) -> None:
    dest = tmp_path / "delta.zip"
    (tmp_path / "delta.zip.part").write_bytes(b"part")
    client, seen = make(lambda request: httpx.Response(416))
    with pytest.raises(SyncHttpError, match="HTTP 416"):
        client.download(ASSET, dest, max_bytes=len(DATA))
    assert len(seen) == 2
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", [204, 304, 403, 404, 429, 500])
def test_download_raises_for_any_other_status_and_keeps_the_part(
    status: int, tmp_path: Path
) -> None:
    dest = tmp_path / "delta.zip"
    part = tmp_path / "delta.zip.part"
    part.write_bytes(DATA[:100])
    client, _ = make(lambda request: httpx.Response(status, content=b"<html>error page</html>"))
    with pytest.raises(SyncHttpError, match=f"HTTP {status}") as caught:
        client.download(ASSET, dest, max_bytes=len(DATA))
    assert "error page" not in str(caught.value)
    assert not dest.exists()
    assert part.read_bytes() == DATA[:100]


def test_download_stops_at_the_cap_and_leaves_nothing_behind(tmp_path: Path) -> None:
    body = Chunks(*[b"x" * 1000] * 10)
    client, _ = make(lambda request: httpx.Response(200, stream=body))
    with pytest.raises(SyncHttpError, match="larger than 2500 bytes"):
        client.download(ASSET, tmp_path / "delta.zip", max_bytes=2500)
    assert body.served == 3
    assert list(tmp_path.iterdir()) == []


def test_download_cap_counts_the_bytes_already_on_disk(tmp_path: Path) -> None:
    (tmp_path / "delta.zip.part").write_bytes(DATA[:4000])
    client, _ = make(serve(DATA))
    with pytest.raises(SyncHttpError, match="larger than"):
        client.download(ASSET, tmp_path / "delta.zip", max_bytes=len(DATA) - 1)
    assert list(tmp_path.iterdir()) == []
    assert client.download(ASSET, tmp_path / "delta.zip", max_bytes=len(DATA)).size == len(DATA)


def test_an_interrupted_download_keeps_its_part_and_the_next_call_completes_it(
    tmp_path: Path,
) -> None:
    dest = tmp_path / "all.zip"
    part = tmp_path / "all.zip.part"
    attempts = [
        # The connection drops after 3,000 bytes; then a body shorter than announced.
        lambda request: httpx.Response(
            200, stream=Chunks(DATA[:3000], then=httpx.ReadError("connection reset"))
        ),
        lambda request: httpx.Response(
            206,
            headers={"Content-Range": "bytes 3000-10239/10240"},
            stream=Chunks(DATA[3000:5000]),
        ),
        serve(DATA),
    ]
    client, seen = make(lambda request: attempts[len(seen) - 1](request))
    with pytest.raises(SyncHttpError, match="ReadError"):
        client.download(ASSET, dest, max_bytes=len(DATA))
    assert (dest.exists(), part.read_bytes()) == (False, DATA[:3000])
    with pytest.raises(SyncHttpError, match="incomplete, 5000 of 10240 bytes"):
        client.download(ASSET, dest, max_bytes=len(DATA))
    assert (dest.exists(), part.read_bytes()) == (False, DATA[:5000])
    result = client.download(ASSET, dest, max_bytes=len(DATA))
    assert [request.headers.get("range") for request in seen] == [
        None,
        "bytes=3000-",
        "bytes=5000-",
    ]
    assert dest.read_bytes() == DATA
    assert (result.size, result.sha256) == (len(DATA), sha256(DATA))
    assert not part.exists()


def test_download_refuses_a_short_200_body(tmp_path: Path) -> None:
    client, _ = make(
        lambda request: httpx.Response(
            200, headers={"Content-Length": "10240"}, stream=Chunks(DATA[:100])
        )
    )
    with pytest.raises(SyncHttpError, match="incomplete"):
        client.download(ASSET, tmp_path / "delta.zip", max_bytes=len(DATA))
    assert not (tmp_path / "delta.zip").exists()


def test_download_refuses_an_encoded_body(tmp_path: Path) -> None:
    # Saved as it is, the file would not be the one that was asked for.
    blob = gzip.compress(DATA)
    client, _ = make(
        lambda request: httpx.Response(
            200, headers={"Content-Encoding": "gzip"}, stream=Chunks(blob)
        )
    )
    with pytest.raises(SyncHttpError, match="content encoding"):
        client.download(ASSET, tmp_path / "delta.zip", max_bytes=len(DATA))
    assert list(tmp_path.iterdir()) == []


def test_download_replaces_an_older_complete_file(tmp_path: Path) -> None:
    dest = tmp_path / "epss.csv.gz"
    dest.write_bytes(b"yesterday")
    client, _ = make(serve(DATA))
    client.download(
        "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz", dest, max_bytes=20000
    )
    assert dest.read_bytes() == DATA
