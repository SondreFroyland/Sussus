"""The engagement's web section, the profile cap and the production confirmation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from sussus.engagement.confirm import (
    AuthorizationNotConfirmedError,
    confirm_production,
    production_warning,
)
from sussus.engagement.models import EngagementError, LoadedEngagement, parse_engagement
from sussus.engagement.web import Origin, WebConfig, WebTarget, lower_level
from sussus.scan.profiles import BUILTIN_PROFILES, ScanProfile
from tests.helpers import engagement_dict

INCLUDE = ["10.20.0.0/24", "fd00:20::10", "app.lab.test"]


def _target(url: str = "https://app.lab.test/app/", **extra: Any) -> dict[str, Any]:
    return {"url": url, "environment": "test"} | extra


def _load(web: dict[str, Any] | None, *, exclude: tuple[str, ...] = ()) -> LoadedEngagement:
    data = engagement_dict(INCLUDE, exclude)
    if web is not None:
        data["web"] = web
    return parse_engagement(yaml.safe_dump(data).encode(), Path("e.yaml"))


def _refused(web: dict[str, Any], match: str, **kw: Any) -> None:
    with pytest.raises(EngagementError, match=match):
        _load(web, **kw)


# -- the section ----------------------------------------------------------------------


def test_default_is_off_and_older_files_are_unchanged() -> None:
    eng = _load(None).engagement
    assert eng.web.level == "off"
    plan = eng.web.plan()
    assert not plan.enabled and plan.targets == () and not plan.auto_targets
    assert plan.describe() == "web application testing: off"


def test_a_listed_target_is_parsed() -> None:
    web = {"level": "active", "targets": [_target("https://App.Lab.Test/app/login")]}
    (target,) = _load(web).engagement.web.targets
    assert target.origin == Origin("https", "app.lab.test", 443)
    assert target.base_path == "/app/"
    assert target.label == "https://app.lab.test/app/"
    assert (target.max_pages, target.max_depth, target.session) == (100, 3, "none")


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("http://10.20.0.5", Origin("http", "10.20.0.5", 80)),
        ("http://10.20.0.5:8080/x/", Origin("http", "10.20.0.5", 8080)),
        ("https://[fd00:20::10]:8443/", Origin("https", "fd00:20::10", 8443)),
    ],
)
def test_ip_targets(url: str, origin: Origin) -> None:
    (target,) = _load({"level": "passive", "targets": [_target(url)]}).engagement.web.targets
    assert target.origin == origin


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("ftp://10.20.0.5/", "http:// or https://"),
        ("https://user:pw@app.lab.test/", "user name or password"),
        ("https://app.lab.test/#x", "fragment"),
        ("https://app.lab.test/?a=1", "query string"),
        ("https://app.lab.test:0/", "invalid port"),
        ("https://app.lab.test:99999/", "invalid port"),
        ("https://app lab.test/", "without spaces"),
        ("https://bücher.lab.test/", "ASCII"),
        ("https://-bad-.lab.test/", "not a valid hostname"),
        ("https:///path", "no host"),
    ],
)
def test_bad_urls_are_refused(url: str, reason: str) -> None:
    _refused({"level": "passive", "targets": [_target(url)]}, reason)


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("https://other.lab.test/", "not listed in scope.include"),
        ("http://10.20.1.5/", "not in scope"),
        ("http://10.20.0.1/", "not in scope"),  # excluded below
        ("http://[fd00:20::11]/", "not in scope"),
    ],
)
def test_the_url_never_widens_the_scope(url: str, reason: str) -> None:
    _refused({"level": "passive", "targets": [_target(url)]}, reason, exclude=("10.20.0.1",))


def test_markers_only_go_to_listed_targets() -> None:
    _refused({"level": "active"}, "needs at least one entry in web.targets")
    _refused({"level": "full"}, "needs at least one entry in web.targets")


def test_full_needs_listed_form_paths() -> None:
    _refused({"level": "full", "targets": [_target()]}, "forms.allow")
    web = {"level": "full", "targets": [_target(forms={"allow": ["/app/comments", "*"]})]}
    assert _load(web).engagement.web.targets[0].forms.allow == ("/app/comments", "*")


@pytest.mark.parametrize("rule", ["comments", "/a b", "/a?b=1", "**"])
def test_bad_form_paths_are_refused(rule: str) -> None:
    _refused({"level": "full", "targets": [_target(forms={"allow": [rule]})]}, "allow")


def test_intrusive_needs_active_or_full() -> None:
    _refused({"level": "passive", "intrusive": True}, "intrusive needs web.level")
    _refused({"level": "off", "intrusive": True}, "intrusive needs web.level")


def test_the_same_target_twice_is_refused() -> None:
    web = {"level": "passive", "targets": [_target(), _target("https://APP.lab.test/app/x")]}
    _refused(web, "twice")


def test_unknown_keys_are_refused() -> None:
    _refused({"level": "passive", "levle": "full"}, "levle")
    _refused({"level": "passive", "targets": [_target(enviroment="test")]}, "enviroment")


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "224.0.0.1",
        "0.0.0.0",
        "nope",
        # Milestone 8 review: never reachable by a target, or a loopback in disguise.
        "169.254.169.254",
        "fe80::1",
        "240.0.0.1",
        "255.255.255.255",
        "0.1.2.3",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
    ],
)
def test_callback_address_must_be_reachable(address: str) -> None:
    _refused({"level": "passive", "callback": {"address": address}}, "callback.address")


def test_the_web_section_is_part_of_the_hash() -> None:
    a = _load({"level": "passive"})
    b = _load({"level": "active", "targets": [_target()]})
    assert a.sha256 != b.sha256


# -- the plan of one scan ----------------------------------------------------------------


def _config(**kw: Any) -> WebConfig:
    return WebConfig.model_validate(
        {"level": "full", "targets": [_target(forms={"allow": ["*"]})]} | kw
    )


def test_a_profile_only_lowers_the_level() -> None:
    assert lower_level("full", "passive") == "passive"
    assert lower_level("passive", "full") == "passive"
    config = _config(intrusive=True)
    assert config.plan().level == "full"
    assert config.plan("active").level == "active"
    passive = config.plan("passive")
    assert passive.level == "passive"
    assert not passive.intrusive and not passive.browser
    off = config.plan("off")
    assert not off.enabled and off.targets == ()
    assert not config.plan(allow_intrusive=False).intrusive
    passive_engagement = WebConfig(level="passive")
    assert passive_engagement.plan("full").level == "passive"


def test_builtin_profiles_cap_the_web_level() -> None:
    caps = {p.id: p.web for p in BUILTIN_PROFILES}
    assert caps == {
        "discovery": "off",
        "quick": "passive",
        "basic": "full",
        "full": "full",
        "web": "full",
        "tls": "off",
        "infrastructure": "off",
        "inventory": "off",
    }


def test_custom_profile_defaults_leave_the_engagement_in_charge() -> None:
    profile = ScanProfile(id="mine", name="Mine")
    assert profile.web == "full" and profile.web_intrusive
    assert "web" in profile.record()


def test_plan_record_is_json_native() -> None:
    record = _config(intrusive=True).plan().record()
    assert record == {
        "level": "full",
        "intrusive": True,
        "browser": True,
        "auto_targets": True,
        "targets": [
            {
                "url": "https://app.lab.test/app/",
                "environment": "test",
                "label": "https://app.lab.test/app/",
            }
        ],
    }


# -- production --------------------------------------------------------------------------


def _production(**kw: Any) -> WebConfig:
    target = WebTarget.model_validate(
        _target(environment="production", forms={"allow": ["/app/comments"]})
    )
    staging = WebTarget.model_validate(
        _target("https://app.lab.test/other/", environment="staging")
    )
    return WebConfig.model_validate(
        {"level": "full", "targets": [target.model_dump(), staging.model_dump()]} | kw
    )


def test_which_targets_need_the_production_yes() -> None:
    labels = [t.label for t in _production().plan().production_targets]
    assert labels == ["https://app.lab.test/app/"]  # the staging target needs nothing
    assert _production(intrusive=True).plan("active").production_targets
    # Inert markers and crawling need no extra yes, even on production.
    assert not _production().plan("active").production_targets
    assert not _production().plan("passive").production_targets


def test_production_warning_says_what_will_happen() -> None:
    text = production_warning(_production(intrusive=True).plan())
    assert "PRODUCTION" in text and "https://app.lab.test/app/" in text
    assert "forms will be submitted" in text and "intrusive probes" in text


def _engagement_with(web: WebConfig) -> Any:
    loaded = _load(None)
    return loaded.engagement.model_copy(update={"web": web})


def test_production_confirmation() -> None:
    plan = _production().plan()
    eng = _engagement_with(_production())
    asked: list[str] = []

    def answer(text: str) -> Any:
        def prompt(question: str) -> str:
            asked.append(question)
            return text

        return prompt

    assert confirm_production(eng, plan, supplied=None, prompt=answer("yes")) == "interactive"
    assert confirm_production(eng, plan, supplied=None, prompt=answer(" JA ")) == "interactive"
    assert "WARNING" in asked[0]
    for no in ("", "no", "y", "LAB-2026-001"):
        with pytest.raises(AuthorizationNotConfirmedError, match="not confirmed"):
            confirm_production(eng, plan, supplied=None, prompt=answer(no))
    assert confirm_production(eng, plan, supplied="LAB-2026-001", prompt=None) == "flag"
    with pytest.raises(AuthorizationNotConfirmedError, match="does not match"):
        confirm_production(eng, plan, supplied="LAB-2026-002", prompt=None)
    with pytest.raises(AuthorizationNotConfirmedError, match="--confirm-production"):
        confirm_production(eng, plan, supplied=None, prompt=None)


def test_no_production_target_asks_nothing() -> None:
    eng = _engagement_with(_config())

    def never(_question: str) -> str:
        raise AssertionError("asked")

    assert confirm_production(eng, _config().plan(), supplied=None, prompt=never) is None


@pytest.mark.parametrize("address", ["10.20.0.99", "192.0.2.10", "2001:db8::5"])
def test_callback_address_may_be_any_unicast_address(address: str) -> None:
    web = WebConfig.model_validate({"level": "passive", "callback": {"address": address}})
    assert web.callback.address == address
