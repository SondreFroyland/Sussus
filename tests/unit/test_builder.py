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
    build,
    engagement_file,
    generate_id,
    normalize_entry,
    split_entries,
    write_engagement,
)
from sussus.engagement.models import EngagementError, load_engagement, parse_engagement
from tests.helpers import engagement_dict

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
