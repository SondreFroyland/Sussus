"""Version ordering and range evaluation: never a guess, None when undecidable."""

from __future__ import annotations

import pytest

from sussus.matching.versions import comparators, compare, distro_hint, in_range, release_numbers
from sussus.vulndb.models import Affected


def row(**fields: str) -> Affected:
    return Affected(source="nvd", vendor="v", product="p", **fields)  # type: ignore[arg-type]


class TestCompare:
    @pytest.mark.parametrize(
        ("older", "newer"),
        [
            ("9.2", "9.2p1"),  # portable OpenSSH patch level
            ("9.2p1", "9.2p2"),
            ("9.2p1", "9.3"),
            ("11.6.1", "11.6.1+security-01"),  # Grafana: after the release, before the next
            ("11.6.1+security-01", "11.6.1+security-02"),
            ("11.6.1+security-02", "11.6.2"),
            ("8.5p1", "9.2p1"),
            ("1.0.2", "1.0.2k"),  # OpenSSL letter releases
            ("1.0.2k", "1.0.2l"),
            ("1.0.2k", "1.0.2zh"),
            ("1.1.1k", "1.1.1w"),
            ("1.1.1w", "1.1.2"),
            ("8", "8u292"),
            ("6.1", "6.1sp2"),
            ("2.4.9", "2.4.49"),  # numeric, not text
            ("1.9", "1.10"),
            ("2.9", "2.90"),
            ("1.18.0", "1.20.1"),
            ("6.2.24", "7.0.0"),
            ("4.4.30", "4.4.31"),
            ("10.0.9999", "10.0.19041"),
            ("2026.04.1", "2026.11.0"),
            ("4.32.0", "4.32.1f"),  # real NVD bound (CVE-2024-6387, Arista EOS)
            ("3.0.0-alpha7", "3.0.0-beta1"),
            ("3.0.0-beta2", "3.0.0-rc1"),
            ("3.0.0-beta2", "3.0.0"),
            ("2.9.9", "3.0.0-beta2"),
            ("3.0.0-beta2", "3.0.0-beta10"),
            ("9.0.124", "10.1.0-M1"),  # where Tomcat's CVE records start a range
            ("10.1.0-M1", "10.1.0-M20"),
            ("9.0.0.M9", "9.0.0-M10"),
            ("10.1.0-M20", "10.1.0-rc1"),
            ("10.1.0-M20", "10.1.0"),
        ],
    )
    def test_ordering(self, older: str, newer: str) -> None:
        assert compare(older, newer) == -1
        assert compare(newer, older) == 1

    @pytest.mark.parametrize(
        ("a", "b"),
        [
            ("2.4.49", "2.4.49"),
            ("2.4", "2.4.0"),
            ("2026.04.1", "2026.4.1"),
            ("v1.2.3", "1.2.3"),
            ("9.2P1", "9.2p1"),
            ("3.0.0-beta2", "3.0.0beta2"),
            ("3.0.0-beta2", "3.0.0.beta2"),
            ("1.0.0-rc.1", "1.0.0-rc1"),
            (" 6.2.24 ", "6.2.24"),
        ],
    )
    def test_equal(self, a: str, b: str) -> None:
        assert compare(a, b) == 0

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "n/a",
            "unspecified",
            "*",
            "2.4.*",
            "2.4.x",
            "2.4.52-1ubuntu4.3",  # package revision, not a pre-release
            "0:8.7p1-38.el9_4.1",  # rpm epoch and release
            "8.9p1 Ubuntu 3ubuntu0.6",
            "1.1.0-pre1",  # no agreed position among pre-releases
            "1.0b2",  # beta or patch level, depending on the project
            "2.0.0pre1",  # glued words: before or after the release is unknown
            "2.0.0dev",
            "3.0.0preview2",
            "1.2.3snapshot",
            "1.0.0post1",
            "5.0.0m1",  # milestone for some projects
            "11.0-M030",  # a maintenance release of Windchill, after 11.0
            "1.0x3",
            "1.0.0-beta2-rc1",
            "1.0.0beta2.5",
            "1..2",
            "1.2+build5",
            "1da177e4c3f4",  # commit id
            "Apache HTTP Server 2.4 2.4.49",  # the real CNA text of CVE-2021-41773
            "\u212a1.2",  # Kelvin sign: lower() would turn it into "k"
            "\u0661.2",  # non-ASCII (Arabic-Indic) digit
            "1." * 100,
        ],
    )
    def test_unparseable_is_none_on_either_side(self, text: str) -> None:
        assert compare(text, "1.0") is None
        assert compare("1.0", text) is None

    def test_release_numbers(self) -> None:
        assert release_numbers("1.1.1w") == (1, 1, 1)
        assert release_numbers("9.2p1") == (9, 2)
        assert release_numbers("3.0.0-beta2") == (3, 0, 0)
        assert release_numbers("bookworm") is None


class TestInRange:
    def test_exact_version(self) -> None:
        assert in_range("2.4.49", row(version="2.4.49")) is True
        assert in_range("2.4.50", row(version="2.4.49")) is False
        assert in_range("2.4.49", row(version="2.4.49.0")) is True

    def test_identical_text_matches_without_parsing(self) -> None:
        assert in_range("1.1.0-pre1", row(version="1.1.0-PRE1")) is True
        assert in_range("1.1.0-pre1", row(version="1.1.0-pre2")) is None

    @pytest.mark.parametrize(
        ("version", "expected"),
        [("8.5p1", False), ("8.6", True), ("9.2p1", True), ("9.8", True), ("9.8p1", False)],
    )
    def test_inclusive_bounds(self, version: str, expected: bool) -> None:
        # As text, 9.8p1 is after 9.8. (For NVD rows the matcher passes the CPE
        # version attribute alone, see test_matcher.)
        assert in_range(version, row(start_incl="8.6", end_incl="9.8")) is expected

    @pytest.mark.parametrize(
        ("version", "expected"),
        [("5.213.0", False), ("5.213.0.1", True), ("5.213.1", False), ("5.212.9", False)],
    )
    def test_exclusive_bounds(self, version: str, expected: bool) -> None:
        # CVE-2026-133469 in NVD: versionStartExcluding 5.213.0, versionEndExcluding 5.213.1.
        assert in_range(version, row(start_excl="5.213.0", end_excl="5.213.1")) is expected

    def test_open_ended_and_unbounded(self) -> None:
        assert in_range("4.3", row(end_excl="4.4")) is True
        assert in_range("4.4", row(end_excl="4.4")) is False
        assert in_range("9.9", row(start_incl="0", end_excl="*")) is True
        assert in_range("anything", row()) is True  # "all versions" needs no ordering

    def test_undecidable(self) -> None:
        assert in_range("2.4.52-1ubuntu4", row(start_incl="2.4.0", end_excl="2.4.55")) is None
        assert in_range("2.4.49", row(version="n/a")) is None
        assert in_range("2.4.49", row(end_excl="2.4.x")) is None
        assert in_range("1.5", row(end_excl="1.*")) is None

    def test_a_decidable_bound_can_still_exclude(self) -> None:
        assert in_range("3.0", row(start_incl="weird", end_excl="2.0")) is False
        assert in_range("1.0", row(start_incl="weird", end_excl="2.0")) is None

    @pytest.mark.parametrize("kind", ["rpm", "RPM", "deb", "apk", "git", "original_commit_for_fix"])
    def test_package_and_commit_versions_are_never_compared(self, kind: str) -> None:
        assert in_range("8.7p1", row(version="8.7p1", version_type=kind)) is None
        assert in_range("8.7", row(start_incl="0", end_excl="9.0", version_type=kind)) is None
        assert in_range("8.7", row(version_type=kind)) is None

    def test_other_version_types_use_the_comparator(self) -> None:
        # The upstream OpenSSH entry of CVE-2024-6387 is versionType "custom".
        custom = row(start_incl="8.5p1", end_incl="9.7p1", version_type="custom")
        assert in_range("9.2p1", custom) is True
        assert in_range("9.8p1", custom) is False
        assert in_range("1.2.3", row(start_incl="1.0.0", end_excl="1.3.0", version_type="semver"))


class TestDistroHint:
    @pytest.mark.parametrize(
        ("os_hint", "version", "extra", "expected"),
        [
            ("Debian", "9.2p1", "", "Debian"),
            ("Linux", "2.4.49", "", ""),  # nmap's ostype is an OS family, not a packager
            ("Unix", "2.4.49", "", ""),
            ("FreeBSD", "9.2p1", "", ""),
            ("Ubuntu Linux", "8.9p1", "", "Ubuntu"),
            ("", "9.2p1 Debian 2+deb12u3", "protocol 2.0", "Debian"),
            ("", "8.9p1", "Ubuntu 3ubuntu0.6", "Ubuntu"),
            ("", "8.0", "8.0p1-19.el8_8", "el8"),
            ("", "9.2p1", "2+deb12u3", "deb12u3"),
            ("", "2.4.62", "(Rocky Linux) OpenSSL/3.2.2", "Rocky Linux"),
            ("", "2.4.62", "(AlmaLinux)", "AlmaLinux"),
            ("", "2.4.37", "(Oracle Linux Server)", "Oracle Linux"),
            ("", "1.0", "Rocky", ""),
            ("Windows", "8.1", "", ""),
            ("", "2.4.49", "(Unix)", ""),
            ("", "1.18.0", "model3 level8", ""),
        ],
    )
    def test_hint(self, os_hint: str, version: str, extra: str, expected: str) -> None:
        assert distro_hint(os_hint, version, extra) == expected


class TestComparatorText:
    """CNAs that write the range into "version" (GitHub, GitLab): forms from the CVE List
    of 2026-12-04, e.g. CVE-2026-73499 (etcd-io), CVE-2023-0508 (GitLab)."""

    @pytest.mark.parametrize(
        ("text", "pairs"),
        [
            ("< 3.5.33", (("<", "3.5.33"),)),
            (">= 3.6.0, < 3.6.14", ((">=", "3.6.0"), ("<", "3.6.14"))),
            (">= 3.7.0-alpha.0, < 3.7.1", ((">=", "3.7.0-alpha.0"), ("<", "3.7.1"))),
            (">=12.9, <15.10.8", ((">=", "12.9"), ("<", "15.10.8"))),
            (">= 2.0.0,< 2.9.4", ((">=", "2.0.0"), ("<", "2.9.4"))),
            (">= 6.0.0 < 6.7.3", ((">=", "6.0.0"), ("<", "6.7.3"))),
            ("> 1.0, <= 2.0", ((">", "1.0"), ("<=", "2.0"))),
            ("= 2.0.2", (("=", "2.0.2"),)),
            (" <  1.23.9 ", (("<", "1.23.9"),)),
        ],
    )
    def test_shapes_read(self, text: str, pairs: tuple[tuple[str, str], ...]) -> None:
        assert comparators(text) == pairs

    @pytest.mark.parametrize(
        "text",
        [
            "2.4.49",
            "< commit 2c26939",
            "< nightly 2023.09.24.003044",
            "=> 2.3.21",
            "< 7.10 to 7.11",
            ">= 2.5.0=rc1, < 2.5.8",
            "<2021.1.0, <2021.2.0, <2021.3.0,",
            "<1, <2, <3, <4, <5",
            "<",
            ">= , < 2",
            "<" + "1" * 200,
        ],
    )
    def test_other_text_is_not_comparators(self, text: str) -> None:
        assert comparators(text) is None

    @pytest.mark.parametrize(
        ("version", "expected"),
        [("3.5.32", False), ("3.6.0", True), ("3.6.13", True), ("3.6.14", False)],
    )
    def test_range_in_version_field(self, version: str, expected: bool) -> None:
        assert in_range(version, row(version=">= 3.6.0, < 3.6.14")) is expected

    def test_upper_bound_only_and_exact(self) -> None:
        assert in_range("3.4.20", row(version="< 3.5.33")) is True
        assert in_range("3.5.33", row(version="< 3.5.33")) is False
        assert in_range("2.0.2", row(version="= 2.0.2")) is True
        assert in_range("2.0.3", row(version="= 2.0.2")) is False

    def test_lower_bound_alone_is_read_only_as_unaffected(self) -> None:
        # Affected ">= 8.0.0" with nothing above it would flag every later, fixed release.
        assert in_range("9.0", row(version=">= 8.0.0")) is None
        assert in_range("9.0", row(version=">= 8.5.4", status="unaffected")) is True
        assert in_range("8.5.3", row(version=">= 8.5.4", status="unaffected")) is False

    def test_unparseable_bound_is_undecided_unless_another_excludes(self) -> None:
        assert in_range("1.5", row(version=">= 1.0.0-foo1, < 2.0")) is None
        assert in_range("2.5", row(version=">= 1.0.0-foo1, < 2.0")) is False
