"""Which program an entry in Windows' list is, and the version that is read from it: names and
versions seen in real registries (tests/cases/windows_programs)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from sussus.matching.versions import compare
from sussus.matching.windows_programs import (
    MAX_NAME_CHARS,
    MAX_VERSIONS,
    PROGRAMS,
    WAITING,
    Entry,
    at,
    installed,
    known,
    recognise,
)

CASES = Path(__file__).parents[1] / "cases" / "windows_programs"
READINGS = json.loads((CASES / "readings.json").read_text(encoding="utf-8"))
ELSEWHERE = json.loads((CASES / "waiting.json").read_text(encoding="utf-8"))["readings"]
NOT_COMPARED = ("test_version", "not_read", "other_generation")


@pytest.mark.parametrize("case", READINGS, ids=lambda case: f"{case['name']} {case['version']}")
def test_an_entry_is_read_as_the_vendor_counts(case: dict[str, str]) -> None:
    program = recognise(case["name"])
    if case["program"] == "none":
        assert program is None
        return
    assert program is not None and program.key == case["program"]
    found = installed(program, Entry(case["name"], case["version"]))
    if case["read"] == "not compared":
        assert found in NOT_COMPARED
        return
    assert not isinstance(found, str)
    assert found.version == case["read"]


@pytest.mark.parametrize("case", ELSEWHERE, ids=lambda case: f"{case['name']} {case['version']}")
def test_a_program_that_is_not_in_the_table_is_not_judged(case: dict[str, str]) -> None:
    assert recognise(case["name"]) is None


def test_the_keys_are_what_the_findings_ids_hold() -> None:
    """Never change one: a triage decision would be lost."""
    assert " ".join(p.key for p in PROGRAMS) == (
        "webview2 edge sql-server office-ltsc dotnet visual-studio-2022 visual-studio-2026 "
        "powershell chrome firefox thunderbird acrobat foxit-reader libreoffice 7-zip winrar "
        "notepad++ putty winscp keepass vlc wireshark imagemagick java-8 java nodejs python git "
        "openssl "
        "docker-desktop mysql mariadb postgresql mongodb tomcat jenkins teamviewer anydesk openvpn "
        "forticlient virtualbox plex"
    )
    assert all(name == name.lower() and name.count(":") == 1 for p in PROGRAMS for name in p.names)
    assert not any(" " in name for p in PROGRAMS for name in p.names)


def test_a_list_is_told_in_the_tables_own_words() -> None:
    """No text from the host is passed on, however it is formed."""
    found = known(
        [
            Entry("WinRAR 6.22 (64-bit)", "6.22.0"),
            Entry("WinRAR 6.22 (64-bit)", "6.22.0"),  # in both lists
            Entry("Python 3.14.1 (64-bit)", "3.14.1150.0"),
            Entry("Python 3.14.1 Test Suite (64-bit)", "3.14.1150.0"),
            Entry("VLC media player", "3.0.21-rc1"),
            Entry("PaperCut MF <script>", "24.0"),
            Entry("Wireshark Certified <b>", "1"),
            Entry("GitHub CLI", "2.63.0"),
            Entry("Some Company's Tool", "1.0"),
            Entry("", "9.9"),
        ]
    )
    assert [(i.name, i.shown) for i in found.installed] == [
        ("WinRAR", "6.22"),
        ("Python", "3.14.1"),
    ]
    assert found.not_compared == {"VLC media player": "test_version"}
    assert found.resembling == ["PaperCut", "Wireshark"]
    assert found.unknown == 3


def test_a_program_that_was_recognised_is_not_said_to_resemble_one() -> None:
    found = known([Entry("Notepad++ (64-bit x64)", "8.9.9"), Entry("Notepad++ something", "1")])
    assert [i.program.key for i in found.installed] == ["notepad++"]
    assert found.resembling == []


@pytest.mark.parametrize(
    ("name", "version", "shown"),
    [
        ("Java 8 Update 391 (64-bit)", "8.0.3910.13", "8 Update 391"),
        ("ImageMagick 7.1.2-25 Q16-HDRI (64-bit) (2026-03-01)", "7.1.2", "7.1.2-25"),
        ("Git", "2.56.1", "2.56.1"),
        ("Git", "2.56.1.2", "2.56.1.2"),
        ("Jenkins 2.426.1", "2.255.4261", "2.426.1"),
        ("OpenVPN 2.6.8-I001 amd64", "2.6.801", "2.6.8"),
    ],
)
def test_the_version_is_shown_as_the_vendor_writes_it(name: str, version: str, shown: str) -> None:
    program = recognise(name)
    assert program is not None
    found = installed(program, Entry(name, version))
    assert not isinstance(found, str) and found.shown == shown


@pytest.mark.parametrize(
    ("key", "older", "newer"),
    [
        ("acrobat", "24.001.30123", "24.002.20759"),
        ("jenkins", "2.440.3", "2.441"),
        ("teamviewer", "15.64.14", "15.65.1"),
        ("tomcat", "9.0.125", "10.1.1"),
    ],
)
def test_lines_that_get_fixes_side_by_side_are_kept_apart(key: str, older: str, newer: str) -> None:
    program = next(p for p in PROGRAMS if p.key == key)
    assert compare(older, newer) == -1
    assert program.line(older) != program.line(newer)


def test_an_esr_is_known_by_its_name_or_its_number() -> None:
    firefox = next(p for p in PROGRAMS if p.key == "firefox")
    ordinary = installed(firefox, Entry("Mozilla Firefox (x64 nb-NO)", "140.0"))
    named = installed(firefox, Entry("Mozilla Firefox ESR (x64 nb-NO)", "140.0"))
    assert not isinstance(ordinary, str) and not isinstance(named, str)
    assert (ordinary.name, ordinary.line) == ("Mozilla Firefox", "")
    assert (named.name, named.line) == ("Mozilla Firefox ESR", "140")
    assert at(firefox, "140.17.0").esr and not at(firefox, "162.0.2").esr


def test_long_and_strange_entries_take_no_time() -> None:
    """The list is written by whoever installs something on the host."""
    long = [
        "A" * 100_000,
        "Python " + "1." * 5_000,
        "LibreOffice " + "9" * 200,
        "Adobe Acrobat - " + "x" * 200,
        "TeamViewer " * 23,
        "Mozilla Firefox " + "(x64 " * 48,
        "MongoDB 1" + " SSL" * 60,
    ]
    began = time.perf_counter()
    found = known([Entry(name, version) for name in long for version in ("1" * 5_000, "1.2")])
    assert time.perf_counter() - began < 1
    assert [i.shown for i in found.installed] == ["1.2"]  # LibreOffice's version is its number
    assert recognise("7-Zip " + "2" * MAX_NAME_CHARS) is None


def test_a_made_up_list_is_cut() -> None:
    """Each version costs a judgement of its own: ten thousand would take half an hour."""
    began = time.perf_counter()
    found = known([Entry("Google Chrome", f"100.0.{n}.1") for n in range(10_000)])
    assert time.perf_counter() - began < 3
    assert len(found.installed) == MAX_VERSIONS
    assert found.not_compared == {"Google Chrome": "too_many"}


def test_no_pattern_starts_or_ends_open() -> None:
    """A recognised name is matched whole, so a pattern must not say so itself."""
    assert not any(re.search(r"^\^|\$$|\.\*$", p.entry.pattern) for p in PROGRAMS)
    # Of the others the beginning is enough, so one of them can say where it ends.
    assert not any(re.search(r"^\^|\.\*$", waiting.pattern) for _, waiting in WAITING)
