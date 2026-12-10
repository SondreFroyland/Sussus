"""Engagement files built from answers: same rules as a hand-written file."""

from __future__ import annotations

import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from sussus.engagement.builder import (
    DraftError,
    EngagementDraft,
    OperatorSettings,
    SshDraftTarget,
    build,
    engagement_file,
    generate_id,
    normalize_entry,
    split_entries,
    write_engagement,
)
from sussus.engagement.models import EngagementError, load_engagement, parse_engagement
from tests.helpers import engagement_dict
from tests.unit.test_engagement_ssh import host_key_line

NOW = datetime(2026, 12, 3, 14, 15, 30, tzinfo=UTC)


def _own(**changes: object) -> EngagementDraft:
    draft = EngagementDraft(
        mode="own_system",
        targets=["192.168.1.10", "10.0.0.0/30"],
        operator_name="Ola Tester",
        operator_contact="ola@example.org",
    )
    for key, value in changes.items():
        setattr(draft, key, value)
    return draft


def test_own_system_draft_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "e.yaml"
    loaded = build(_own(), NOW, path)
    eng = loaded.engagement
    assert eng.info.basis == "own_system"
    assert eng.info.id.startswith("LAB-20261203-")
    assert eng.info.authorized_by.name == "Ola Tester"
    assert eng.info.window.start == NOW.replace(microsecond=0)
    assert eng.info.window.end - eng.info.window.start == timedelta(hours=8)
    assert not eng.scope.allow_public
    # The bytes are a complete engagement file: loading them again gives the same thing.
    assert parse_engagement(loaded.raw, path).sha256 == loaded.sha256


def test_own_system_refuses_public_addresses(tmp_path: Path) -> None:
    with pytest.raises(DraftError) as info:
        build(_own(targets=["8.8.8.8"]), NOW, tmp_path / "e.yaml")
    assert any("public" in p for p in info.value.problems)
    # The rule lives in the model, so a hand-edited file cannot get round it.
    data = engagement_dict(["8.8.8.8"], allow_public=True)
    data["engagement"]["basis"] = "own_system"
    with pytest.raises(EngagementError, match="own_system"):
        parse_engagement(yaml.safe_dump(data).encode(), tmp_path / "x.yaml")


def test_agreement_draft_needs_its_fields(tmp_path: Path) -> None:
    draft = _own(mode="agreement")
    with pytest.raises(DraftError) as info:
        build(draft, NOW, tmp_path / "e.yaml")
    text = " ".join(info.value.problems)
    assert "client" in text and "agreement_ref" in text and "authorized_by" in text
    draft.client = "ACME AS"
    draft.authorized_by_name = "Kari Nordmann"
    draft.authorized_by_contact = "kari@acme.example"
    draft.agreement_ref = "SoW 14"
    draft.targets = ["8.8.8.8"]
    draft.allow_public = True
    loaded = build(draft, NOW, tmp_path / "e.yaml")
    assert loaded.engagement.info.basis == "agreement"
    assert loaded.engagement.info.id.startswith("ACMEAS-")
    assert loaded.engagement.scope.has_public


def test_bad_targets_are_reported_one_by_one(tmp_path: Path) -> None:
    with pytest.raises(DraftError) as info:
        build(_own(targets=["10.0.0.5/24", "10.0.0.200-210"]), NOW, tmp_path / "e.yaml")
    assert len(info.value.problems) == 2
    with pytest.raises(DraftError, match="at least one target"):
        build(_own(targets=[]), NOW, tmp_path / "e.yaml")
    with pytest.raises(DraftError, match="hostname"):
        build(_own(exclusions=["router.lab"]), NOW, tmp_path / "e.yaml")


def test_urls_and_separators() -> None:
    assert split_entries("10.0.0.1, 10.0.0.2\n host.lab ;x") == [
        "10.0.0.1",
        "10.0.0.2",
        "host.lab",
        "x",
    ]
    assert normalize_entry("https://intranet.lab:8443/login")[0] == "intranet.lab"
    assert normalize_entry("http://[fd00::5]/")[0] == "fd00::5"
    assert normalize_entry("10.0.0.1") == ("10.0.0.1", None)
    assert generate_id(_own(mode="agreement", client="Bærum Kommune"), NOW) == (
        "BAERUMKOMMUNE-20261203-1415"
    )


def test_write_is_private_and_never_overwrites(tmp_path: Path) -> None:
    draft = _own(engagement_id="LAB-1")
    path = engagement_file(tmp_path, "LAB-1")
    loaded = build(draft, NOW, path)
    assert write_engagement(loaded) == path
    assert load_engagement(path).sha256 == loaded.sha256
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert write_engagement(loaded) == path  # the same bytes again: fine
    other = build(_own(engagement_id="LAB-1", targets=["10.9.9.9"]), NOW, path)
    with pytest.raises(DraftError, match="already exists"):
        write_engagement(other)
    assert load_engagement(path).sha256 == loaded.sha256


def test_operator_settings(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "operator.json"
    assert OperatorSettings.load(path) == OperatorSettings()
    settings = OperatorSettings()
    settings.remember(
        _own(mode="agreement", client="ACME", authorized_by_name="Kari", speed="gentle")
    )
    settings.save(path)
    again = OperatorSettings.load(path)
    assert again.operator_name == "Ola Tester" and again.client == "ACME"
    assert again.speed == "gentle"
    path.write_text("[1, 2]", encoding="utf-8")
    assert OperatorSettings.load(path) == OperatorSettings()


def test_own_system_confirmation_asks_about_ownership(tmp_path: Path) -> None:
    from sussus.engagement.confirm import confirm_authorization

    eng = build(_own(engagement_id="LAB-7"), NOW, tmp_path / "e.yaml").engagement
    asked: list[str] = []

    def prompt(text: str) -> str:
        asked.append(text)
        return "LAB-7"

    assert confirm_authorization(eng, supplied=None, prompt=prompt) == "interactive"
    assert "own or run every target" in asked[0]


def test_web_off_writes_no_web_section(tmp_path: Path) -> None:
    loaded = build(_own(), NOW, tmp_path / "e.yaml")
    assert b"web:" not in loaded.raw
    assert loaded.engagement.web.level == "off"


def test_web_draft_round_trips(tmp_path: Path) -> None:
    draft = _own(
        web_level="full",
        web_intrusive=True,
        web_targets=["http://192.168.1.10:8080/app/"],
        web_environment="production",
        web_forms_allow=["/app/comments"],
    )
    web = build(draft, NOW, tmp_path / "e.yaml").engagement.web
    assert (web.level, web.intrusive) == ("full", True)
    (target,) = web.targets
    assert target.label == "http://192.168.1.10:8080/app/"
    assert target.environment == "production"
    assert target.forms.allow == ("/app/comments",)


def test_web_target_outside_the_targets_is_reported(tmp_path: Path) -> None:
    draft = _own(web_level="passive", web_targets=["https://other.example/"])
    with pytest.raises(DraftError) as info:
        build(draft, NOW, tmp_path / "e.yaml")
    assert any("not listed in scope.include" in p for p in info.value.problems)


def test_session_cookie_only_on_the_targets_marked(tmp_path: Path) -> None:
    draft = _own(
        web_level="passive",
        web_targets=["http://192.168.1.10:8080/app/", "http://192.168.1.10/"],
        web_session_targets=[" http://192.168.1.10:8080/app/ "],
    )
    loaded = build(draft, NOW, tmp_path / "e.yaml")
    sessions = [t.session for t in loaded.engagement.web.targets]
    assert sessions == ["cookie", "none"]
    assert loaded.raw.count(b"session: cookie") == 1


def test_session_cookie_target_must_be_a_web_target(tmp_path: Path) -> None:
    # A typo would otherwise send the cookie nowhere, or a near miss somewhere else.
    draft = _own(
        web_level="passive",
        web_targets=["http://192.168.1.10/app/"],
        web_session_targets=["http://192.168.1.10/"],
    )
    with pytest.raises(DraftError) as info:
        build(draft, NOW, tmp_path / "e.yaml")
    assert info.value.problems == [
        "session cookie target http://192.168.1.10/ is not one of the web targets"
    ]


def test_web_exclude_applies_to_every_target(tmp_path: Path) -> None:
    draft = _own(
        web_level="passive",
        web_targets=["http://192.168.1.10/app/", "http://192.168.1.10:8080/"],
        web_exclude=["/app/private/", "/app/logout"],
    )
    targets = build(draft, NOW, tmp_path / "e.yaml").engagement.web.targets
    assert [t.exclude for t in targets] == [("/app/private/", "/app/logout")] * 2


def test_web_exclude_must_be_a_path(tmp_path: Path) -> None:
    draft = _own(
        web_level="passive", web_targets=["http://192.168.1.10/"], web_exclude=["app/private"]
    )
    with pytest.raises(DraftError) as info:
        build(draft, NOW, tmp_path / "e.yaml")
    assert info.value.problems == [
        "excluded path app/private: write a path prefix that starts with / "
        "(no host, no spaces, no ? or #)"
    ]


def test_web_exclude_per_target_adds_to_the_shared_list(tmp_path: Path) -> None:
    draft = _own(
        web_level="passive",
        web_targets=["http://192.168.1.10/app/", "http://192.168.1.10:8080/"],
        web_exclude=["/app/logout"],
        web_target_exclude={"http://192.168.1.10/app/": ["/app/private/", "/app/logout"]},
    )
    targets = build(draft, NOW, tmp_path / "e.yaml").engagement.web.targets
    assert [t.exclude for t in targets] == [("/app/logout", "/app/private/"), ("/app/logout",)]


def test_web_exclude_per_target_must_name_a_web_target(tmp_path: Path) -> None:
    draft = _own(
        web_level="passive",
        web_targets=["http://192.168.1.10/app/"],
        web_target_exclude={"http://192.168.1.10/": ["/admin/"]},
    )
    with pytest.raises(DraftError) as info:
        build(draft, NOW, tmp_path / "e.yaml")
    assert info.value.problems == [
        "excluded paths for http://192.168.1.10/: not one of the web targets"
    ]


def test_web_exclude_per_target_limit(tmp_path: Path) -> None:
    url = "http://192.168.1.10/"
    draft = _own(
        web_level="passive",
        web_targets=[url],
        web_exclude=[f"/a{i}" for i in range(30)],
        web_target_exclude={url: [f"/b{i}" for i in range(21)]},
    )
    with pytest.raises(DraftError) as info:
        build(draft, NOW, tmp_path / "e.yaml")
    assert info.value.problems == [f"excluded paths for {url}: 51, at most 50 per target"]


def test_session_cookie_targets_ignored_when_web_is_off(tmp_path: Path) -> None:
    draft = _own(web_session_targets=["http://192.168.1.10/"])
    assert b"web:" not in build(draft, NOW, tmp_path / "e.yaml").raw


# -- the ssh section (docs/ssh-ui-new-scan.md) -----------------------------------------


def _ssh_row(**changes: object) -> SshDraftTarget:
    row = SshDraftTarget(
        hosts=["192.168.1.10"],
        user="sussus-scan",
        credential="ops-key",
        host_keys=[host_key_line("root@web1")],
    )
    for key, value in changes.items():
        setattr(row, key, value)
    return row


def test_ssh_off_writes_no_ssh_section(tmp_path: Path) -> None:
    loaded = build(_own(ssh_targets=[_ssh_row()]), NOW, tmp_path / "e.yaml")
    assert "ssh" not in yaml.safe_load(loaded.raw)
    assert loaded.engagement.ssh.level == "off"


def test_ssh_draft_round_trips(tmp_path: Path) -> None:
    key = host_key_line("root@web1")
    draft = _own(
        ssh_level="config",
        ssh_sudo=True,
        ssh_targets=[
            _ssh_row(host_keys=[key, "  "]),
            SshDraftTarget(),  # an empty row is not written
            _ssh_row(hosts=["10.0.0.1"], user="root", allow_root_login=True, port=2222),
        ],
        ssh_known_hosts="~/known_hosts",
    )
    path = tmp_path / "e.yaml"
    loaded = build(draft, NOW, path)
    section = yaml.safe_load(loaded.raw)["ssh"]
    assert section["level"] == "config" and section["sudo"] is True
    assert section["known_hosts"] == str(Path("~/known_hosts").expanduser())
    first, second = section["targets"]
    # The key's comment is dropped; the default port is left out.
    assert first == {
        "hosts": ["192.168.1.10"],
        "user": "sussus-scan",
        "credential": "ops-key",
        "host_keys": [" ".join(key.split()[:2])],
    }
    assert second["port"] == 2222 and second["allow_root_login"] is True
    eng = loaded.engagement
    assert eng.ssh.level == "config" and eng.ssh.sudo
    assert [t.user for t in eng.ssh.targets] == ["sussus-scan", "root"]
    assert parse_engagement(loaded.raw, path).sha256 == loaded.sha256


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"user": "root"}, "allow_root_login"),
        ({"hosts": ["10.9.9.9"]}, "10.9.9.9"),
        ({"host_keys": []}, "host_keys or ssh.known_hosts"),
        ({"host_keys": ["ssh-ed25519 notbase64!"]}, "base64"),
        ({"credential": "has space"}, "credential"),
    ],
)
def test_ssh_problems_reach_the_form(tmp_path: Path, row: dict[str, object], expected: str) -> None:
    with pytest.raises(DraftError) as info:
        build(_own(ssh_level="inventory", ssh_targets=[_ssh_row(**row)]), NOW, tmp_path / "e.yaml")
    assert any(expected in p for p in info.value.problems), info.value.problems


def test_ssh_sudo_needs_level_config(tmp_path: Path) -> None:
    with pytest.raises(DraftError) as info:
        build(
            _own(ssh_level="inventory", ssh_sudo=True, ssh_targets=[_ssh_row()]),
            NOW,
            tmp_path / "e.yaml",
        )
    assert any("ssh.sudo" in p for p in info.value.problems)


def test_ssh_level_without_a_login_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DraftError) as info:
        build(_own(ssh_level="inventory", ssh_targets=[SshDraftTarget()]), NOW, tmp_path / "e.yaml")
    assert any("ssh.targets" in p for p in info.value.problems)
