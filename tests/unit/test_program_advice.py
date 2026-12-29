"""Which release a program should be updated to. The trial's answers (``advice.json``) need every
flaw of a program, so they were compared by hand with the data of 2026-12-28 (README there)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sussus.matching.program_advice import Advice, Advisor
from sussus.matching.windows_programs import at

from .test_program_verdict import SEVEN, TODAY, TOMCAT, WIRESHARK, Programs, cna, nvd


@pytest.fixture
def programs(tmp_path: Path) -> Iterator[Programs]:
    made = Programs(tmp_path / "v.sqlite")
    yield made
    made.db.close()


def advise(programs: Programs, key: str, version: str, *flaws: Any) -> Advice | None:
    data = programs.data(key, *({"rows": rows} for rows in flaws))
    return Advisor(data, TODAY).advise(at(data.program, version))


def shown(advice: Advice | None) -> tuple[str, int, int]:
    assert advice is not None
    version = f"> {advice.version}" if advice.later_than else advice.version
    return version, len(advice.left), len(advice.maybe)


def test_the_lowest_release_of_the_line_without_a_known_flaw(programs: Programs) -> None:
    """Not 9.0.125, the newest, and not Tomcat 11."""
    flaws = [
        [nvd(TOMCAT, start_incl="9.0.0", end_excl="9.0.90")],
        [nvd(TOMCAT, start_incl="9.0.0", end_excl="9.0.110")],
        [nvd(TOMCAT, start_incl="11.0.0", end_excl="11.0.12")],
    ]
    assert shown(advise(programs, "tomcat", "9.0.80", *flaws)) == ("9.0.110", 0, 0)
    # A flaw that came later in the line takes the releases before its fix away.
    flaws.append([nvd(TOMCAT, start_incl="9.0.105", end_excl="9.0.120")])
    assert shown(advise(programs, "tomcat", "9.0.80", *flaws)) == ("9.0.120", 0, 0)


def test_an_ended_line_goes_to_the_next_that_is_supported(programs: Programs) -> None:
    flaw = [nvd(TOMCAT, start_incl="8.5.0", end_excl="9.0.90")]
    assert shown(advise(programs, "tomcat", "8.5.100", flaw)) == ("9.0.90", 0, 0)


def test_it_goes_to_long_term_support_where_there_is_some(programs: Programs) -> None:
    """From MySQL 9.1 to 9.7, and not to 26.10."""
    mysql = "oracle:mysql_server"
    flaws = [[nvd(mysql, start_incl="9.0.0", end_excl="9.7.2")]]
    assert shown(advise(programs, "mysql", "9.1.0", *flaws)) == ("9.7.2", 0, 0)


def test_jenkins_weekly_and_long_term_releases_stay_what_they_are(programs: Programs) -> None:
    flaw = [
        nvd("jenkins:jenkins", end_excl="2.588", sw_edition="-"),
        nvd("jenkins:jenkins", end_excl="2.580.2", sw_edition="lts"),
    ]
    assert shown(advise(programs, "jenkins", "2.400", flaw)) == ("2.588", 0, 0)
    assert shown(advise(programs, "jenkins", "2.440.3", flaw)) == ("2.580.2", 0, 0)


def test_paid_support_keeps_the_line(programs: Programs) -> None:
    """Oracle still releases JDK 17 for those who pay. JDK 24 had no such support."""
    jdk = "oracle_corporation:oracle_java_se"
    flaw = [cna(jdk, version="Oracle Java SE:17.0.18"), cna(jdk, version="Oracle Java SE:24.0.2")]
    assert shown(advise(programs, "java", "17.0.12", flaw)) == ("17.0.21.1", 0, 0)
    assert shown(advise(programs, "java", "24.0.2", flaw)) == ("25.0.5.1", 0, 0)


def test_the_newest_release_of_a_supported_line_is_not_outdated(programs: Programs) -> None:
    flaw = [nvd(TOMCAT, start_incl="9.0.0", end_incl="9.0.125")]
    data = programs.data("tomcat", {"rows": flaw})
    advisor = Advisor(data, TODAY)
    assert advisor.is_newest(at(data.program, "9.0.125"))
    assert advisor.advise(at(data.program, "9.0.125")) is None
    assert not advisor.is_newest(at(data.program, "8.5.100"))  # the last of an ended line
    assert shown(advisor.advise(at(data.program, "9.0.100"))) == ("9.0.125", 1, 0)


def test_a_fix_that_is_not_out_yet_is_no_advice(programs: Programs) -> None:
    """The end-of-life data has 3.12.16 as the newest 3.12, and no 3.16."""
    flaws = [
        [nvd("python:python", start_incl="3.12.0", end_excl="3.12.10")],
        [nvd("python:python", start_incl="3.12.0", end_excl="3.12.17")],
        [nvd("python:python", end_excl="3.16.0")],
    ]
    assert shown(advise(programs, "python", "3.12.3", *flaws)) == ("3.12.16", 2, 0)


def test_only_a_last_affected_release_is_known(programs: Programs) -> None:
    """KeePass has no list of releases: look for a later one at the vendor."""
    keepass = "keepass:keepass"
    flaws = [[nvd(keepass, end_excl="2.54")], [nvd(keepass, end_incl="2.61.1")]]
    assert shown(advise(programs, "keepass", "2.50", *flaws)) == ("> 2.61.1", 1, 0)
    assert shown(advise(programs, "keepass", "2.54", *flaws)) == ("> 2.61.1", 1, 0)
    assert advise(programs, "keepass", "2.62", *flaws) is None


def test_the_fix_can_stand_in_the_text_alone(programs: Programs) -> None:
    data = programs.data(
        "anydesk",
        {
            "text": "AnyDesk before 9.0.6 allows an attack.",
            "rows": [nvd("anydesk:anydesk", end_incl="9.0.4")],
        },
    )
    assert shown(Advisor(data, TODAY).advise(at(data.program, "9.0.4"))) == ("9.0.6", 0, 0)


def test_without_support_dates_the_own_line_is_left_when_it_has_no_fix(programs: Programs) -> None:
    team = "teamviewer:teamviewer"
    flaws = [
        [nvd(team, end_excl="15.70.0")],
        [nvd(team, start_incl="14.0", end_excl="14.7.48900")],
        [nvd("teamviewer:full_client_win7_8", start_incl="15.64.0", end_excl="15.64.14")],
    ]
    assert shown(advise(programs, "teamviewer", "14.7.1", *flaws))[0] == "15.70.0"
    # The line for Windows 7 and 8 stays where it is.
    kept = advise(programs, "teamviewer", "15.64.3", *flaws)
    assert kept is not None and (kept.version, kept.line) == ("15.64.14", "15.64")


def test_an_old_line_of_mozillas_goes_to_the_newest_slow_one(programs: Programs) -> None:
    """Nobody says whether Thunderbird 128 has the flaws that are fixed in 153."""
    bird = "mozilla:thunderbird"
    flaws = [
        [cna(bird, version="unspecified", end_excl=end) for end in ("128.14", "140.2", "142")],
        [cna(bird, version="unspecified", end_excl=end) for end in ("153.9", "162")],
        [cna(bird, version="unspecified", end_excl=end) for end in ("140.17", "153.4", "157")],
    ]
    assert shown(advise(programs, "thunderbird", "128.6.0", *flaws)) == ("153.9", 0, 0)
    assert shown(advise(programs, "thunderbird", "141.0", *flaws)) == ("162", 0, 0)


def test_the_classic_track_goes_to_a_later_classic_one(programs: Programs) -> None:
    acrobat = "adobe:acrobat"
    flaws = [
        [nvd(acrobat, start_incl="20.001.30005", end_excl="20.005.30838")],
        [nvd(acrobat, start_incl="24.001.30159", end_excl="24.001.30529")],
        [nvd(acrobat, end_excl="26.003.22210")],
        [cna(acrobat, start_incl="0", end_incl="24.001.30429")],
    ]
    found = advise(programs, "acrobat", "20.005.30700", *flaws)
    assert found is not None and (found.version, found.line) == ("24.001.30529", "classic 2024")
    assert shown(advise(programs, "acrobat", "22.003.20310", *flaws)) == ("26.003.22210", 0, 0)


def test_versions_that_differ_by_a_letter_are_in_order(programs: Programs) -> None:
    ssl = "openssl:openssl"
    flaws = [[nvd(ssl, start_incl="1.1.1", end_excl=f"1.1.1{letter}")] for letter in "wkazt"]
    data = programs.data("openssl", *({"rows": rows} for rows in flaws))
    ours = [version for version in data.releases if version.startswith("1.1.1")]
    assert ours == ["1.1.1a", "1.1.1k", "1.1.1t", "1.1.1w", "1.1.1z"]


def test_no_flaw_and_no_later_release_is_no_advice(programs: Programs) -> None:
    flaws = [[nvd(SEVEN, end_excl="26.00")]]
    assert advise(programs, "7-zip", "26.00", *flaws) is None
    assert shown(advise(programs, "7-zip", "25.00", *flaws)) == ("26.00", 0, 0)


def test_a_line_that_no_list_has_is_not_out(programs: Programs) -> None:
    """Wireshark's 4.7 is the development of 5.0."""
    flaw = [
        nvd(WIRESHARK, start_incl="4.0.0", end_excl="4.6.11"),
        nvd(WIRESHARK, start_incl="4.7.0", end_excl="4.7.2"),
    ]
    assert shown(advise(programs, "wireshark", "4.0.5", flaw)) == ("4.6.11", 0, 0)


def test_a_release_is_written_as_its_vendor_does(programs: Programs) -> None:
    rows = [nvd(SEVEN, end_excl="26.0.0"), cna(SEVEN, start_incl="0", end_excl="26.00")]
    assert programs.data("7-zip", {"rows": rows}).releases == ("26.00",)
