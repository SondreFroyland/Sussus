"""EPSS adapter: the daily gzip CSV, validated and replaced as a whole."""

from __future__ import annotations

import gzip
from collections.abc import Mapping
from pathlib import Path

import pytest

from sussus.net.sync_client import SyncResponse
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import SyncState
from sussus.vulndb.source import SourceError
from sussus.vulndb.sources import epss
from sussus.vulndb.sources.epss import CURRENT_URL, EpssSource, parse_scores
from tests.helpers import FakeSyncClient

FIXTURES = Path(__file__).parent.parent / "fixtures" / "vulndb" / "epss"
SAMPLE = (FIXTURES / "epss_scores-2026-12-02.head20.csv").read_bytes()
DATED_URL = "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz"
ETAG = '"23cc8fa884ed45751f83be00146f6c80"'  # as served for the 2026-12-02 file
COMMENT = b"#model_version:v2026.06.15,score_date:2026-12-02T12:00:21Z\n"
HEADER = b"cve,epss,percentile\n"


def gz(text: bytes) -> bytes:
    return gzip.compress(text, mtime=0)


def csv(*rows: str, comment: bytes = COMMENT, header: bytes = HEADER) -> bytes:
    return gz(comment + header + "".join(row + "\n" for row in rows).encode())


def filler(count: int) -> list[str]:
    return [f"CVE-2020-{number:04d},0.5,0.5" for number in range(count)]


class RedirectedClient(FakeSyncClient):
    """Answers like the real host: "-current" redirects, the final URL is the dated file."""

    def __init__(
        self, body: bytes, *, status: int = 200, final_url: str = DATED_URL, etag: str = ETAG
    ) -> None:
        super().__init__({CURRENT_URL: (status, {"ETag": etag} if etag else {}, body)})
        self.final_url = final_url

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> SyncResponse:
        response = super().get(url, headers=headers, max_bytes=max_bytes)
        return SyncResponse(self.final_url, response.status, response.headers, response.body)


def run(db: VulnDb, client: FakeSyncClient, tmp_path: Path) -> tuple[bool, int, str]:
    result = EpssSource().sync(client, db, tmp_path, lambda line: None)
    return result.changed, result.records, result.detail


@pytest.fixture
def db(tmp_path: Path) -> VulnDb:
    return VulnDb(tmp_path / "vulndb.sqlite")


def loaded(db: VulnDb, tmp_path: Path) -> SyncState:
    """Sync the recorded sample (18 rows) and return the state it left behind."""
    run(db, RedirectedClient(gz(SAMPLE)), tmp_path)
    return db.sync_state("epss")


def test_recorded_sample_is_stored_with_model_version_and_score_date(
    db: VulnDb, tmp_path: Path
) -> None:
    client = RedirectedClient(gz(SAMPLE))
    changed, records, detail = run(db, client, tmp_path)

    assert (changed, records) == (True, 18)
    assert detail == "model v2026.06.15, score date 2026-12-02T12:00:21Z, 18 rows"
    assert client.requests == [(CURRENT_URL, {})]  # the lookup API is never asked
    assert db.epss("CVE-1999-0001") == (0.04753, 0.92088)
    assert db.epss("CVE-1999-0003") == (0.2438, 0.97911)  # trailing zeros are stripped
    assert db.epss("CVE-1999-0018") == (0.10483, 0.95868)
    assert db.epss("CVE-2021-41773") is None
    state = db.sync_state("epss")
    assert state.records == 18 and state.detail == detail and state.last_success
    assert state.cursor == {
        "model_version": "v2026.06.15",
        "score_date": "2026-12-02T12:00:21Z",
        "file": "epss_scores-2026-12-02.csv.gz",
        "etag": ETAG,
    }
    assert (tmp_path / "epss_scores-current.csv.gz").read_bytes() == gz(SAMPLE)


def test_unsorted_rows_old_number_formats_and_multi_member_gzip(db: VulnDb, tmp_path: Path) -> None:
    # Synthetic, built from what the second check saw in the 2022-02-04 and
    # 2023-03-07 files: the comment line in a gzip member of its own, "+0000",
    # scientific notation, 18 decimals, a bare "1", and an order in which an
    # id that is a prefix of another comes after it.
    rows = (
        b"CVE-2002-20001,4.3e-4,0.06968\n"
        b"CVE-2002-20002,0.045469999999999997,1\n"
        b"CVE-2002-2000,1E-05,0\n"
        b"CVE-2002-2001,0.9813,0.99878\n"
    )
    body = gz(b"#model_version:v2023.03.01,score_date:2023-03-07T00:00:00+0000\n") + gz(
        HEADER + rows
    )
    changed, records, detail = run(db, RedirectedClient(body), tmp_path)

    assert (changed, records) == (True, 4)
    assert detail == "model v2023.03.01, score date 2023-03-07T00:00:00+0000, 4 rows"
    assert db.epss("CVE-2002-20001") == (0.00043, 0.06968)
    assert db.epss("CVE-2002-20002") == (0.045469999999999997, 1.0)
    assert db.epss("CVE-2002-2000") == (0.00001, 0.0)
    assert db.epss("CVE-2002-2001") == (0.9813, 0.99878)


def test_second_sync_is_conditional_and_304_changes_nothing(db: VulnDb, tmp_path: Path) -> None:
    before = loaded(db, tmp_path)
    client = RedirectedClient(b"", status=304)

    assert run(db, client, tmp_path) == (False, 0, before.detail)
    assert client.requests == [(CURRENT_URL, {"If-None-Match": ETAG})]
    assert db.epss("CVE-1999-0001") == (0.04753, 0.92088)
    after = db.sync_state("epss")
    assert (after.cursor, after.records, after.detail) == (
        before.cursor,
        before.records,
        before.detail,
    )


def test_new_file_replaces_every_score(db: VulnDb, tmp_path: Path) -> None:
    loaded(db, tmp_path)
    rows = ["CVE-1999-0001,0.5,0.75", *filler(17)]  # 18 again, CVE-1999-0002.. gone
    client = RedirectedClient(
        csv(*rows),
        final_url="https://epss.empiricalsecurity.com/epss_scores-2026-12-03.csv.gz",
        etag='"next"',
    )
    assert run(db, client, tmp_path)[:2] == (True, 18)
    assert db.epss("CVE-1999-0001") == (0.5, 0.75)
    assert db.epss("CVE-1999-0002") is None
    assert db.sync_state("epss").cursor["file"] == "epss_scores-2026-12-03.csv.gz"
    assert db.sync_state("epss").cursor["etag"] == '"next"'


def test_malformed_rows_are_skipped_and_counted(db: VulnDb, tmp_path: Path) -> None:
    bad = [
        "CVE-1999-0001,nan,0.5",
        "CVE-1999-0002,inf,0.5",
        "CVE-1999-0003,0_1,0.5",  # float() would read this as 1.0
        "CVE-1999-0004, 0.1,0.5",
        "CVE-1999-0005,1.5,0.5",
        "CVE-1999-0006,0.5,-0.1",
        "CVE-1999-0007,0.5",
        "CVE-1999-0008,0.5,0.5,0.5",
        "CVE-1999-0009,,0.5",
        "CVE-1999-0010,0.5,e",
        "cve-1999-0011,0.5,0.5",
        "CVE-1999-12,0.5,0.5",
        "0.5,0.5,CVE-1999-0013",
        "," * 10_000,
        "9" * 10_000 + ",0.5,0.5",
    ]
    changed, records, detail = run(db, RedirectedClient(csv(*bad, *filler(20))), tmp_path)

    assert (changed, records) == (True, 20)
    assert detail.endswith("20 rows, 15 malformed rows skipped")
    assert all(db.epss(f"CVE-1999-{number:04d}") is None for number in range(1, 14))
    assert db.epss("CVE-2020-0019") == (0.5, 0.5)


BAD_FILES = {
    "not gzip": SAMPLE,
    "empty": b"",
    "truncated gzip": gz(SAMPLE)[:-12],
    "garbage after the gzip stream": gz(SAMPLE) + b"<html>",
    "no comment line (2021 layout)": gz(b"cve,epss\nCVE-1999-0001,0.04753\n"),
    "comment without score date": csv(*filler(18), comment=b"#model_version:v2026.06.15\n"),
    "comment with a control character": csv(
        *filler(18), comment=b"#model_version:v1\x1b[2J,score_date:2026-12-02T12:00:21Z\n"
    ),
    "header without percentile": csv(*filler(18), header=b"cve,epss\n"),
    "header with an extra column": csv(*filler(18), header=b"cve,epss,percentile,date\n"),
    "header in another order": csv(*filler(18), header=b"cve,percentile,epss\n"),
    "CRLF line endings": gz(SAMPLE.replace(b"\n", b"\r\n")),
    "only the comment line": gz(COMMENT),
    "no rows": csv(),
    "too few rows": csv(*filler(16)),  # 18 stored: below nine tenths
    "more malformed than usable rows": csv(*filler(18), *["x,y,z"] * 19),
}


@pytest.mark.parametrize("name", BAD_FILES)
def test_refused_file_leaves_data_and_cursor_intact(db: VulnDb, tmp_path: Path, name: str) -> None:
    before = loaded(db, tmp_path)
    with pytest.raises(SourceError):
        run(db, RedirectedClient(BAD_FILES[name], etag='"other"'), tmp_path)
    assert db.epss("CVE-1999-0001") == (0.04753, 0.92088)
    assert db.epss("CVE-2020-0001") is None
    assert db.sync_state("epss") == before


def test_row_count_may_drop_a_little(db: VulnDb, tmp_path: Path) -> None:
    loaded(db, tmp_path)
    assert run(db, RedirectedClient(csv(*filler(17))), tmp_path)[:2] == (True, 17)


@pytest.mark.parametrize(
    "final_url",
    [
        CURRENT_URL,  # no redirect happened
        "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv",
        "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz?x=1",
        "https://epss.empiricalsecurity.com/a/epss_scores-2026-12-02.csv.gz",
        "https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz\n",
        "https://epss.empiricalsecurity.com.example.net/epss_scores-2026-12-02.csv.gz",
        "https://raw.githubusercontent.com/epss_scores-2026-12-02.csv.gz",
        "http://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz",
    ],
)
def test_final_url_must_be_a_dated_file_on_the_epss_host(
    db: VulnDb, tmp_path: Path, final_url: str
) -> None:
    with pytest.raises(SourceError, match="expected a redirect to a dated score file"):
        run(db, RedirectedClient(gz(SAMPLE), final_url=final_url), tmp_path)
    assert db.epss("CVE-1999-0001") is None
    assert db.sync_state("epss") == SyncState("epss")


@pytest.mark.parametrize("status", [304, 403, 404, 503])
def test_unexpected_status_is_an_error(db: VulnDb, tmp_path: Path, status: int) -> None:
    # 403 is what the host answers for any missing file; 304 without a stored
    # ETag means no validator was sent.
    with pytest.raises(SourceError, match=f"HTTP {status}"):
        run(db, RedirectedClient(gz(SAMPLE), status=status), tmp_path)
    assert db.sync_state("epss") == SyncState("epss")
    assert not (tmp_path / "epss_scores-current.csv.gz").exists()


def test_oversized_download_is_refused(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = loaded(db, tmp_path)
    monkeypatch.setattr(epss, "MAX_BYTES", 100)
    with pytest.raises(SourceError, match="larger than 100 bytes"):
        run(db, RedirectedClient(gz(SAMPLE)), tmp_path)
    assert db.sync_state("epss") == before


def test_decompression_bomb_is_refused(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = loaded(db, tmp_path)
    monkeypatch.setattr(epss, "MAX_DECODED", 10_000)
    bomb = gz(COMMENT + HEADER + b"0" * 5_000_000)
    assert len(bomb) < 10_000
    with pytest.raises(SourceError, match="decompresses to more than 10000 bytes"):
        run(db, RedirectedClient(bomb), tmp_path)
    assert db.sync_state("epss") == before


def test_model_version_change_is_reported(db: VulnDb, tmp_path: Path) -> None:
    loaded(db, tmp_path)
    lines: list[str] = []
    body = csv(*filler(18), comment=b"#model_version:v2027.01.01,score_date:2027-01-05T12:00:00Z\n")
    EpssSource().sync(RedirectedClient(body), db, tmp_path, lines.append)

    assert "model version changed from v2026.06.15 to v2027.01.01" in lines
    assert db.sync_state("epss").cursor["model_version"] == "v2027.01.01"


def test_unusable_etag_is_not_stored(db: VulnDb, tmp_path: Path) -> None:
    # It would be sent back in a request header next time.
    run(db, RedirectedClient(gz(SAMPLE), etag='"a b"\x7f'), tmp_path)
    assert db.sync_state("epss").cursor["etag"] == ""
    client = RedirectedClient(gz(SAMPLE))
    run(db, client, tmp_path)
    assert client.requests == [(CURRENT_URL, {})]


def test_parse_scores_keeps_the_last_of_duplicate_rows() -> None:
    model, score_date, scores, malformed = parse_scores(
        csv("CVE-2020-0001,0.1,0.2", "CVE-2020-0001,0.3,0.4")
    )
    assert (model, score_date, malformed) == ("v2026.06.15", "2026-12-02T12:00:21Z", 0)
    assert scores == {"CVE-2020-0001": (0.3, 0.4)}


def test_attribution_credits_first_and_the_generator() -> None:
    assert EpssSource.name == "epss"
    assert "FIRST.org EPSS SIG" in EpssSource.attribution
    assert "Empirical Security" in EpssSource.attribution
