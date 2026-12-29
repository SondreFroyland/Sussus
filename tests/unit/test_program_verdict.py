"""Whether an installed program has a flaw: hand-made answers on real records
(tests/cases/windows_programs/README.md), and the ten rules one by one."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sussus.matching.program_flaws import ProgramData, load
from sussus.matching.program_verdict import (
    Judged,
    Verdict,
    Why,
    is_extended_stable,
    judge,
    judge_all,
)
from sussus.matching.windows_programs import (
    PROGRAMS,
    Entry,
    Program,
    at,
    installed,
    recognise,
)
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, EolProduct, EolRelease

CASES = Path(__file__).parents[1] / "cases" / "windows_programs"


def _read(name: str) -> Any:
    return json.loads((CASES / name).read_text(encoding="utf-8"))


VERDICTS = _read("verdicts.json")
RECORDS = _read("database.json")
LINES = _read("lines.json")
TODAY = "2026-12-29"
ANSWER = {
    "hit": "affected",
    "possible": "possible",
    "no": "not_affected",
    "undecided": "not_settled",
}


def program_lines(name: str) -> EolProduct:
    return EolProduct(
        name,
        releases=tuple(
            EolRelease(
                line,
                release_date=begun,
                eol_from=end,
                eoes_from=paid,
                latest=latest,
                lts=lts,
                eoas_from=active[0] if active else "",
            )
            for line, begun, end, paid, latest, lts, *active in LINES[name]
        ),
    )


def fill(db: VulnDb, records: dict[str, Any]) -> None:
    with db.transaction():
        for family in ("cvelist", "nvd"):
            db.upsert_cves(
                family,
                [
                    CveRecord(
                        cve,
                        published=one.get("published", "2026-06-01"),
                        description=one.get("text", ""),
                        tags=tuple(one.get("tags", ())),
                        affected=tuple(
                            Affected(**{"vendor": "", **row})
                            for row in one["rows"]
                            if (row["source"] == "nvd") == (family == "nvd")
                        ),
                    )
                    for cve, one in records.items()
                ],
            )


@pytest.fixture(scope="module")
def real(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, ProgramData]]:
    with VulnDb(tmp_path_factory.mktemp("programs") / "v.sqlite") as db:
        fill(db, RECORDS)
        with db.transaction():
            db.replace_eol([program_lines(name) for name in LINES])
        yield {program.key: load(db, program) for program in PROGRAMS}


@pytest.mark.parametrize(
    "case", VERDICTS, ids=lambda case: f"{case['name']} {case['version']} {case['cve']}"
)
def test_a_version_has_the_flaws_that_the_records_give_it(
    real: dict[str, ProgramData], case: dict[str, Any]
) -> None:
    program = recognise(case["name"])
    assert program is not None and program.key == case["program"]
    found = installed(program, Entry(case["name"], case["version"]))
    assert not isinstance(found, str)
    data = real[program.key]
    flaw = next((flaw for flaw in data.flaws if flaw.cve_id == case["cve"]), None)
    answer = "not_affected" if flaw is None else judge(data, found, flaw).answer
    assert answer in {ANSWER[one] for one in case["expect"]}, case["about"]


def test_every_program_of_the_table_has_a_case() -> None:
    assert {case["program"] for case in VERDICTS} == {program.key for program in PROGRAMS}


# -- the rules, on records of their own -------------------------------------------------------


class Programs:
    def __init__(self, path: Path) -> None:
        self.db = VulnDb(path)

    def data(self, key: str, *flaws: dict[str, Any]) -> ProgramData:
        fill(self.db, {f"CVE-2026-{1000 + n}": flaw for n, flaw in enumerate(flaws)})
        program = next(p for p in PROGRAMS if p.key == key)
        if program.eol:
            with self.db.transaction():
                self.db.replace_eol([program_lines(program.eol)])
        return load(self.db, program)

    def judge(self, key: str, version: str, **flaw: Any) -> Verdict:
        data = self.data(key, flaw)
        if not data.flaws:
            return Verdict("not_affected")
        return judge(data, at(data.program, version), data.flaws[0])


@pytest.fixture
def programs(tmp_path: Path) -> Iterator[Programs]:
    made = Programs(tmp_path / "v.sqlite")
    yield made
    made.db.close()


def nvd(name: str, **bounds: Any) -> dict[str, Any]:
    vendor, _, product = name.partition(":")
    edition = bounds.pop("sw_edition", "*")
    cpe = f"cpe:2.3:a:{vendor}:{product}:{bounds.get('version', '*')}:*:*:*:{edition}:*:*:*"
    return {"source": "nvd", "vendor": vendor, "product": product, "cpe": cpe, **bounds}


def cna(name: str, **bounds: Any) -> dict[str, Any]:
    vendor, _, product = name.partition(":")
    return {"source": "cna:x", "vendor": vendor, "product": product, **bounds}


SEVEN, WIRESHARK, TOMCAT = "7-zip:7-zip", "wireshark:wireshark", "apache:tomcat"


def test_another_system_does_not_count(programs: Programs) -> None:
    """Rule 1. NVD ties a flaw to Linux: only "possible" when nobody else says so."""
    linux = nvd(SEVEN, end_excl="26.00", platforms="linux:linux_kernel", conditional=True)
    silent = programs.judge("7-zip", "25.00", text="A flaw in 7-Zip.", rows=[linux])
    assert (silent.answer, silent.why) == ("possible", Why.ANOTHER_SYSTEM)
    said = programs.judge("7-zip", "25.00", text="A flaw in 7-Zip on Linux.", rows=[linux])
    assert said.answer == "not_affected"


def test_nvd_can_have_a_range_of_its_own_for_windows(programs: Programs) -> None:
    text = "Use after free in Google Chrome on Mac prior to 143.0.7499.110 allowed an attack."
    mac = nvd("google:chrome", end_excl="143.0.7499.110", platforms="apple:macos", conditional=True)
    both = "linux:linux_kernel|microsoft:windows"
    windows = nvd("google:chrome", end_excl="143.0.7499.109", platforms=both, conditional=True)
    with_both = programs.judge("chrome", "143.0.7499.40", text=text, rows=[mac, windows])
    assert (with_both.answer, with_both.why) == ("possible", Why.ANOTHER_SYSTEM)
    # The usual list of every system says nothing against the text.
    every = "apple:macos|linux:linux_kernel|microsoft:windows"
    usual = nvd("google:chrome", end_excl="143.0.7499.110", platforms=every, conditional=True)
    assert programs.judge("chrome", "143.0.7499.40", text=text, rows=[usual]).answer == (
        "not_affected"
    )


def test_the_vendor_fills_in_where_nvd_does_not_reach(programs: Programs) -> None:
    """Rule 2."""
    elsewhere = nvd(TOMCAT, start_incl="11.0.0", end_excl="11.0.10")
    own = cna(TOMCAT, start_incl="9.0.0", end_incl="9.0.100")
    assert programs.judge("tomcat", "9.0.90", rows=[elsewhere, own]).answer == "affected"
    # From nothing to another line: nobody speaks of this one. JDK 8 is not about 11 here.
    far = cna(TOMCAT, start_incl="0", end_incl="11.0.9")
    old = programs.judge("tomcat", "8.5.90", rows=[elsewhere, far])
    assert (old.answer, old.why) == ("possible", Why.ANOTHER_LINE)


def test_a_fix_that_nvd_names_in_the_line_wins_over_a_range_across_lines(
    programs: Programs,
) -> None:
    rows = [
        nvd(TOMCAT, start_incl="9.0.0", end_excl="9.0.50"),
        cna(TOMCAT, start_incl="8.5.0", end_incl="10.1.0"),
    ]
    assert programs.judge("tomcat", "9.0.49", rows=rows).answer == "affected"
    assert programs.judge("tomcat", "9.0.60", rows=rows).answer == "not_affected"


def test_the_two_disagree_about_exactly_this_version(programs: Programs) -> None:
    """Rule 3."""
    rows = [nvd(SEVEN, end_incl="25.00"), cna(SEVEN, start_incl="0", end_excl="25.00")]
    at_the_fix = programs.judge("7-zip", "25.00", rows=rows)
    assert (at_the_fix.answer, at_the_fix.why) == ("possible", Why.DISAGREE)
    assert programs.judge("7-zip", "24.09", rows=rows).answer == "affected"
    assert programs.judge("7-zip", "25.01", rows=rows).answer == "not_affected"


def test_the_vendor_names_other_supported_lines(programs: Programs) -> None:
    """Rule 4."""
    rows = [
        nvd(WIRESHARK, start_incl="4.4.0", end_excl="4.4.13"),
        nvd(WIRESHARK, start_incl="4.6.0", end_excl="4.6.3"),
        cna(WIRESHARK, start_incl="4.6.0", end_excl="4.6.3"),
    ]
    verdict = programs.judge("wireshark", "4.4.12", rows=rows)
    assert (verdict.answer, verdict.why) == ("possible", Why.OTHER_LINES)
    # Out of support when the flaw came out: then the vendor is silent on it as a rule.
    late = programs.judge("wireshark", "4.4.12", published="2026-12-20", rows=rows)
    assert late.answer == "affected"


def test_an_ended_line_between_two_that_are_affected_is_not_settled(programs: Programs) -> None:
    jdk = "oracle_corporation:oracle_java_se"
    rows = [cna(jdk, version=f"Oracle Java SE:{version}") for version in ("21.0.10", "25.0.2")]
    verdict = programs.judge("java", "24.0.2", rows=rows)
    assert (verdict.answer, verdict.why) == ("not_settled", Why.LINE_NOT_NAMED)
    assert programs.judge("java", "26.0.1", rows=rows).answer == "not_affected"  # above them
    # Released when the flaw came out, and not named: then it does not have it.
    alive = programs.judge("java", "24.0.2", published="2025-04-15", rows=rows)
    assert alive.answer == "not_affected"


def test_a_record_without_a_version_is_not_used(programs: Programs) -> None:
    """Rule 5."""
    assert programs.judge("7-zip", "25.00", rows=[nvd(SEVEN), cna(SEVEN)]).answer == "not_affected"


def test_an_old_line_of_mozillas_is_not_settled(programs: Programs) -> None:
    """Rule 6."""
    rows = [
        nvd("mozilla:firefox", end_excl="162.0"),
        cna("mozilla:firefox", version="unspecified", end_excl="162"),
        cna("mozilla:firefox_esr", version="unspecified", end_excl="153.9"),
    ]
    verdict = programs.judge("firefox", "115.40.0", rows=rows)
    assert (verdict.answer, verdict.why) == ("not_settled", Why.LINE_NOT_NAMED)
    assert programs.judge("firefox", "153.8.0", rows=rows).answer == "affected"
    assert programs.judge("firefox", "153.9.0", rows=rows).answer == "not_affected"
    assert programs.judge("firefox", "161.0", rows=rows).answer == "affected"


def test_the_installed_number_is_cut_to_the_vendors_parts(programs: Programs) -> None:
    """Rule 7. Foxit's list has 2026.2.1.39815."""
    foxit = "foxit_software_inc.:foxit_pdf_reader"
    rows = [cna(foxit, version="2026.2.1 and earlier")]
    assert programs.judge("foxit-reader", "2026.2.1.39815", rows=rows).answer == "affected"
    assert programs.judge("foxit-reader", "2026.2.2.40001", rows=rows).answer == "not_affected"


def test_a_number_far_above_all_that_are_known_is_not_compared(programs: Programs) -> None:
    """Rule 8. Silence would look like "no known flaws"."""
    data = programs.data("vlc", {"rows": [nvd("videolan:vlc_media_player", end_excl="3.0.24")]})
    assert judge_all(data, at(data.program, "255.255.65535"), TODAY) == "too_high"
    assert isinstance(judge_all(data, at(data.program, "4.0.0"), TODAY), Judged)


def test_a_chrome_of_the_slower_channel_is_told_by_its_build(programs: Programs) -> None:
    """Rule 9. Only builds that the data does not name, and only while the version is young."""
    data = programs.data(
        "chrome",
        {"rows": [nvd("google:chrome", end_excl="156.0.8078.79")]},
        {"rows": [nvd("google:chrome", end_excl="158.0.8140.52")]},
    )
    stable = at(data.program, "156.0.8078.159")
    assert is_extended_stable(data, stable, TODAY)
    judged = judge_all(data, stable, TODAY)
    assert isinstance(judged, Judged)
    assert judged.affected == []
    assert [verdict.why for _, verdict in judged.not_settled] == [Why.EXTENDED_STABLE]
    # Google often gives Windows two builds, and the record names the lower.
    assert not is_extended_stable(data, at(data.program, "156.0.8078.80"), TODAY)
    # An old Chrome that nobody updated.
    assert not is_extended_stable(data, stable, "2027-03-01")
    old = judge_all(data, stable, "2027-03-01")
    assert isinstance(old, Judged) and len(old.affected) == 1


@pytest.mark.parametrize(
    ("key", "text", "why"),
    [
        ("7-zip", "7-Zip before 26.00 has an overflow on 32-bit builds.", Why.PROCESSOR),
        ("7-zip", "** DISPUTED ** 7-Zip before 26.00 has an overflow.", Why.DISPUTED),
        (
            "7-zip",
            "The real existence of this vulnerability is still doubted at the moment.",
            Why.DISPUTED,
        ),
        ("7-zip", "7-Zip before 26.00 checks only that the 32-bit offset is 20.", None),
    ],
)
def test_what_makes_a_sure_answer_a_possible_one(
    programs: Programs, key: str, text: str, why: Why | None
) -> None:
    """Rule 10."""
    verdict = programs.judge(key, "25.00", text=text, rows=[nvd(SEVEN, end_excl="26.00")])
    assert verdict.why == why
    assert verdict.answer == ("possible" if why else "affected")


def test_a_part_that_the_windows_installer_leaves_out(programs: Programs) -> None:
    rows = [nvd("mariadb:mariadb", start_incl="10.11.0", end_excl="10.11.20")]
    text = "MariaDB Server's Galera component runs commands."
    verdict = programs.judge("mariadb", "10.11.14", text=text, rows=rows)
    assert (verdict.answer, verdict.why) == ("possible", Why.ABSENT_PART)


def test_the_text_says_which_versions_never_had_it(programs: Programs) -> None:
    rows = [nvd("postgresql:postgresql", start_incl="17.0", end_excl="17.11")]
    text = "A flaw in PostgreSQL. Versions before PostgreSQL 18 are unaffected."
    assert programs.judge("postgresql", "17.10", text=text, rows=rows).answer == "not_affected"
    assert programs.judge("postgresql", "17.10", rows=rows).answer == "affected"


def test_a_text_that_nobody_can_read_is_not_a_no(programs: Programs) -> None:
    rows = [cna(SEVEN, version="see the advisory of 2027")]
    verdict = programs.judge("7-zip", "25.00", rows=rows)
    assert (verdict.answer, verdict.why) == ("not_settled", Why.NOT_READ)


def test_a_withdrawn_cve_is_left_out(programs: Programs) -> None:
    data = programs.data("7-zip", {"rows": [nvd(SEVEN, end_excl="26.00")]})
    assert len(data.flaws) == 1
    with programs.db.transaction():
        programs.db.upsert_cves("cvelist", [CveRecord("CVE-2026-1000", state="REJECTED")])
    assert load(programs.db, data.program).flaws == ()


@pytest.mark.parametrize(
    ("key", "version", "text", "answer"),
    [
        (
            "nodejs",
            "18.3.0",
            "A vulnerability exists on Node.js on linux in versions of 18.x",
            "no",
        ),
        ("libreoffice", "26.2.4", "On Linux and other Unix-like systems, LibreOffice can", "no"),
        ("mongodb", "7.0.14", "MongoDB Server must be running on Linux Operating Systems", "no"),
        ("mariadb", "11.8.8", "MariaDB RPM packages created the mysql account", "no"),
        (
            "chrome",
            "146.0.7000.1",
            "Use after free in iOS in Google Chrome prior to 147",
            "possible",
        ),
        ("python", "3.10.8", "When running on Solaris, Python lets local users", "possible"),
        # Not only there, or about another program there.
        ("python", "3.10.8", "On Linux, and on Windows, Python lets local users", "hit"),
        ("foxit-reader", "10.1.0", "Before 10.1.1 (and before 4.1.1 on macOS)", "hit"),
        ("virtualbox", "7.0.14", "The KVM subsystem in the Linux kernel, and VirtualBox,", "hit"),
    ],
)
def test_the_text_gives_a_flaw_to_another_system(
    programs: Programs, key: str, version: str, text: str, answer: str
) -> None:
    program = next(p for p in PROGRAMS if p.key == key)
    found = programs.judge(key, version, text=text, rows=[nvd(program.names[0], end_excl="999")])
    assert found.answer == ANSWER[answer]


def test_a_start_that_only_the_text_has(programs: Programs) -> None:
    """Node.js 24.17 was out before what the flaw is in."""
    node = "nodejs:node.js"
    row = cna(node, start_incl="24.0.0", end_excl="24.22.3")
    texts = [
        "This affects Node.js 26.x (since 26.9.0) and 24.x (since 24.22.0).",
        "From 24.22.0 until 24.22.3, Node.js can",
        "Starting in version 24.22.0, Node.js",
        "The flaw was introduced since 24.22.0",
    ]
    for text in texts:
        older = programs.judge("nodejs", "24.17.0", text=text, rows=[row])
        assert (older.answer, older.why) == ("possible", Why.DISAGREE), text
        assert programs.judge("nodejs", "24.22.1", text=text, rows=[row]).answer == "affected"
    for text in ("Starting with 24.22.0, Node.js no longer does.", "Generated since 24.22.0."):
        assert programs.judge("nodejs", "24.17.0", text=text, rows=[row]).answer == "affected"


def test_the_vendor_says_everything_before_and_nvd_starts_later(programs: Programs) -> None:
    """OpenVPN 2.5.10 and CVE-2024-5594: nobody knows, so it is not a silent no."""
    vpn = "openvpn:openvpn"
    rows = [
        nvd(vpn, start_incl="2.6.0", end_excl="2.6.11"),
        cna(vpn, start_incl="0", end_excl="2.6.11"),
    ]
    found = programs.judge("openvpn", "2.5.10", published="2025-01-06", rows=rows)
    assert (found.answer, found.why) == ("not_settled", Why.DISAGREE)
    rows[1] = cna(vpn, end_excl="2.6.11")  # without the vendor's own "0"
    found = programs.judge("openvpn", "2.5.10", published="2025-01-06", rows=rows)
    assert found.answer == "not_affected"


def test_the_build_in_a_text_is_part_of_the_version(programs: Programs) -> None:
    magick = "imagemagick:imagemagick"
    data = programs.data(
        "imagemagick",
        {
            "text": "ImageMagick is free. This vulnerability is fixed in 7.1.2-21.",
            "rows": [nvd(magick, start_incl="7.0.0-0", end_excl="7.1.2-21")],
        },
        {"text": "ImageMagick 7.0.1-7.0.5", "rows": [nvd(magick, end_incl="7.0.5-0")]},
    )
    assert data.flaws[0].fixed == ("7.1.2.21",)
    git = programs.data(
        "git",
        {
            "text": "Git before 2.53.0.windows.3, 2.10.x before 2.10.5",
            "rows": [nvd("git-scm:git", end_excl="2.53.0.windows.3")],
        },
    )
    assert git.flaws[0].fixed == ("2.53.0.3", "2.10.5.1")


def test_another_product_under_the_same_name_is_left_out(programs: Programs) -> None:
    mysql = nvd("oracle:mysql", start_incl="8.0.0", end_incl="8.0.27")
    for product, answer in (("MySQL Cluster", "no"), ("MySQL Server, MySQL Cluster", "hit")):
        text = f"Vulnerability in the {product} product of Oracle MySQL (component: Cluster)."
        found = programs.judge("mysql", "8.0.20", text=text, rows=[mysql])
        assert found.answer == ANSWER[answer]


def test_acrobats_two_tracks_and_cisas_rows(programs: Programs) -> None:
    acrobat = "adobe:acrobat_reader"
    rows = [
        nvd(acrobat, start_incl="24.002.20964", end_excl="24.002.21005"),
        cna(acrobat, start_incl="0", end_incl="24.001.30123"),
        {**cna(acrobat, start_incl="0", end_incl="24.002.20991"), "source": "adp:CISA-ADP"},
    ]
    found = programs.judge("acrobat", "21.001.20135", rows=rows)
    assert (found.answer, found.source) == ("possible", "cisa")
    assert programs.judge("acrobat", "24.002.21005", rows=rows).answer == "not_affected"


HOSTILE: list[dict[str, Any]] = [
    {"rows": [cna("mozilla:firefox", version="9.9." + "9" * 200 + ".x")]},
    {"rows": [cna("mozilla:firefox", start_incl="1", end_excl="9." * 60 + "9" * 90 + ".*")]},
    {"rows": [cna("mozilla:firefox", version="9" * 256)]},
    {"rows": [nvd("mozilla:firefox", version="9" * 256)]},
    {"text": f"Firefox 7.{'1' * 5000} all versions", "rows": [nvd("mozilla:firefox")]},
    {"text": "Firefox before " + "1.1, " * 3000, "rows": [nvd("mozilla:firefox")]},
    {"text": "on Linux " * 1700, "rows": [nvd("mozilla:firefox", end_excl="1" * 4000)]},
]


@pytest.mark.parametrize("program", PROGRAMS, ids=lambda program: program.key)
def test_a_record_that_nobody_foresaw_costs_itself_only(
    programs: Programs, program: Program
) -> None:
    """Anybody with a CVE to give out can write one."""
    good = {"rows": [nvd(program.names[0], end_excl="2.99")]}
    names = program.names[0]
    bad = [
        {
            "text": flaw.get("text", "").replace("Firefox", program.name),
            "rows": [
                {**row, "vendor": names.partition(":")[0], "product": names.partition(":")[2]}
                for row in flaw["rows"]
            ],
        }
        for flaw in HOSTILE
    ]
    began = time.perf_counter()
    data = programs.data(program.key, *bad, good)
    if program.ours("2.99"):
        assert f"CVE-2026-{1000 + len(bad)}" in {flaw.cve_id for flaw in data.flaws}
    judge_all(data, at(program, "2.5.1"), TODAY)
    assert time.perf_counter() - began < 2


def test_a_record_with_thousands_of_rows_takes_no_time(programs: Programs) -> None:
    rows = [cna(TOMCAT, start_incl="1.0", end_excl=f"{40 + n}.{n}.{n}") for n in range(4000)]
    data = programs.data("tomcat", {"rows": rows})
    began = time.perf_counter()
    assert judge(data, at(data.program, "9.0.50"), data.flaws[0]).answer in ("affected", "possible")
    assert time.perf_counter() - began < 1
