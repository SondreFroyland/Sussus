"""Scan profiles: built-ins, custom files, check selection and the CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.plugins.loader import load_plugins
from sussus.scan.profiles import (
    BUILTIN_IDS,
    BUILTIN_PROFILES,
    DEFAULT_PROFILE,
    CheckSelection,
    ProfileError,
    ScanProfile,
    delete_profile,
    get_profile,
    load_profiles,
    parse_profile,
    save_profile,
    select_plugins,
)
from tests.helpers import engagement_dict, program_check

runner = CliRunner()
PLUGINS = load_plugins()


def test_builtin_profiles_are_valid_and_select_checks() -> None:
    assert DEFAULT_PROFILE in BUILTIN_IDS
    assert len(BUILTIN_IDS) == len(BUILTIN_PROFILES)
    for profile in BUILTIN_PROFILES:
        chosen = select_plugins(PLUGINS, profile)
        if profile.id in ("discovery", "inventory"):
            assert chosen is None
        else:
            assert chosen, profile.id
        assert profile.text("nb").name != profile.text("en").name or profile.id == "tls"


def test_builtin_profiles_cap_the_ssh_level() -> None:
    caps = {p.id: p.ssh for p in BUILTIN_PROFILES}
    assert caps == {
        "discovery": "off",
        "quick": "off",
        "basic": "config",
        "full": "config",
        "web": "off",
        "tls": "off",
        "infrastructure": "config",
        "inventory": "config",
    }
    inventory = next(p for p in BUILTIN_PROFILES if p.id == "inventory")
    assert (inventory.ports, inventory.web, inventory.checks.enabled) == ("22", "off", False)


def test_category_profiles_select_only_their_categories() -> None:
    profiles = load_profiles(None)
    web = select_plugins(PLUGINS, profiles["web"])
    assert web is not None
    assert {p.meta.category for p in web} == {"web", "tls"}
    tls = select_plugins(PLUGINS, profiles["tls"])
    assert tls is not None and {p.meta.category for p in tls} == {"tls"}
    infra = select_plugins(PLUGINS, profiles["infrastructure"])
    assert infra is not None
    assert not {p.meta.category for p in infra} & {"web", "tls"}
    everything = select_plugins(PLUGINS, profiles["basic"])
    assert everything is not None and len(everything) == len(PLUGINS)


def test_include_exclude_and_errors() -> None:
    profile = ScanProfile(
        id="mine",
        name="Mine",
        checks=CheckSelection(
            categories=("tls",), include=("ssh-weak-cipher",), exclude=("tls-weak-key",)
        ),
    )
    chosen = select_plugins(PLUGINS, profile)
    assert chosen is not None
    ids = {p.meta.id for p in chosen}
    assert "ssh-weak-cipher" in ids and "tls-weak-key" not in ids
    assert all(p.meta.category == "tls" or p.meta.id == "ssh-weak-cipher" for p in chosen)

    typo = ScanProfile(id="typo", name="Typo", checks=CheckSelection(include=("no-such-check",)))
    with pytest.raises(ProfileError, match="unknown check"):
        select_plugins(PLUGINS, typo)
    empty = ScanProfile(id="empty", name="Empty", checks=CheckSelection(categories=()))
    with pytest.raises(ProfileError, match="selects no checks"):
        select_plugins(PLUGINS, empty)


def test_the_checks_of_a_program_come_with_the_check_that_finds_it() -> None:
    row = program_check(id="example-no-login")
    plugins = [*PLUGINS, row]

    def ids(**selection: tuple[str, ...]) -> set[str]:
        checks = CheckSelection(**selection)
        chosen = select_plugins(plugins, ScanProfile(id="mine", name="Mine", checks=checks))
        assert chosen is not None
        return {p.meta.id for p in chosen}

    assert ids(categories=(), include=("example-no-login",)) == {"example-no-login", "web-product"}
    without = ids(categories=("web",), exclude=("web-product",))
    assert without and not without & {"example-no-login", "web-product"}
    with pytest.raises(ProfileError, match=r"excludes web-product, which .*: example-no-login"):
        ids(categories=("web",), include=("example-no-login",), exclude=("web-product",))


def test_invalid_ports_and_fields_are_refused() -> None:
    with pytest.raises(ProfileError, match="ports"):
        parse_profile("id: bad\nname: Bad\nports: 0-99999\n", "x")
    with pytest.raises(ProfileError, match="Extra inputs"):
        parse_profile("id: bad\nname: Bad\nsurprise: 1\n", "x")
    with pytest.raises(ProfileError, match="duplicate key"):
        parse_profile("id: bad\nname: Bad\nname: Again\n", "x")
    with pytest.raises(ProfileError, match="categories"):
        parse_profile("id: bad\nname: Bad\nchecks:\n  categories: [nonsense]\n", "x")


def test_custom_profiles_round_trip(tmp_path: Path) -> None:
    profile = ScanProfile(
        id="ssh-only",
        name="SSH only",
        description="Port 22, SSH checks",
        ports="22,2222",
        checks=CheckSelection(categories=("ssh",)),
    )
    path = save_profile(tmp_path, profile)
    assert path == tmp_path / "ssh-only.yaml"
    loaded = load_profiles(tmp_path)
    assert loaded["ssh-only"] == profile
    assert get_profile(loaded, "ssh-only").ports == "22,2222"
    delete_profile(tmp_path, "ssh-only")
    assert "ssh-only" not in load_profiles(tmp_path)


def test_custom_profiles_cannot_shadow_builtins(tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="built-in"):
        save_profile(tmp_path, ScanProfile(id="basic", name="Mine"))
    with pytest.raises(ProfileError, match="built-in"):
        delete_profile(tmp_path, "web")
    (tmp_path / "web.yaml").write_text("id: web\nname: Fake web\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="built-in"):
        load_profiles(tmp_path)
    (tmp_path / "web.yaml").unlink()
    (tmp_path / "other.yaml").write_text("id: mine\nname: Mine\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="named after its id"):
        load_profiles(tmp_path)
    with pytest.raises(ProfileError, match="unknown profile"):
        get_profile(load_profiles(None), "nope")


def _engagement(tmp_path: Path) -> Path:
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(engagement_dict(["10.20.0.0/30"])), encoding="utf-8")
    return path


def test_cli_dry_run_records_the_profile(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    args = ["scan", str(_engagement(tmp_path)), "--dry-run", "--audit-dir", str(audit)]
    result = runner.invoke(app, [*args, "--profile", "web", "--json"])
    assert result.exit_code == 0, result.output
    plan = json.loads(result.stdout)
    assert plan["profile"] == "web"
    assert plan["ports"]["raw"].startswith("80,443")
    web = select_plugins(PLUGINS, load_profiles(None)["web"])
    assert web is not None
    assert plan["checks"] == [p.meta.id for p in web]
    assert plan["stages"][-1] == f"checks: {len(web)} selected"
    record = json.loads((audit / "LAB-2026-001.jsonl").read_text("utf-8").splitlines()[-1])
    assert record["data"]["profile"] == "web"
    assert record["data"]["checks"] == plan["checks"]

    # --ports overrides the profile; discovery runs no checks.
    result = runner.invoke(app, [*args, "--profile", "discovery", "--ports", "22", "--json"])
    assert result.exit_code == 0, result.output
    plan = json.loads(result.stdout)
    assert plan["ports"]["raw"] == "22"
    assert plan["checks"] is None

    text = runner.invoke(app, [*args, "--profile", "tls"])
    assert text.exit_code == 0, text.output
    assert "Profile    : tls (TLS/SSL)" in text.output


def test_the_default_scan_asks_on_the_port_of_every_check(tmp_path: Path) -> None:
    """Nmap's thousand most common ports leave out Redis, MongoDB, the Docker API and most
    programs of a home server: their checks never ran in the default scan."""
    args = ["scan", str(_engagement(tmp_path)), "--dry-run", "--audit-dir", str(tmp_path / "a")]
    for profile in ("basic", "infrastructure"):
        result = runner.invoke(app, [*args, "--profile", profile, "--json"])
        assert result.exit_code == 0, result.output
        plan = json.loads(result.stdout)
        chosen = select_plugins(PLUGINS, load_profiles(None)[profile]) or []
        asked = {port for check in chosen for port in check.meta.applies_to.ports}
        assert plan["ports"]["raw"] == "top-1000+checks"
        assert set(plan["ports"]["ports"]) == asked
        assert {6379, 27017, 2375, 11211} <= asked
        assert ({8096, 8989, 11434, 32400} <= asked) is (profile == "basic")
        assert "and every port the checks are for" in plan["stages"][1]
    # A list given by hand is the list.
    result = runner.invoke(app, [*args, "--ports", "top-1000", "--json"])
    assert json.loads(result.stdout)["ports"]["ports"] == []


def test_cli_refuses_an_unknown_or_broken_profile(tmp_path: Path) -> None:
    file = str(_engagement(tmp_path))
    result = runner.invoke(app, ["scan", file, "--dry-run", "--profile", "nope"])
    assert result.exit_code == 2
    assert "unknown profile 'nope'" in result.output
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "typo.yaml").write_text(
        "id: typo\nname: Typo\nchecks:\n  include: [no-such-check]\n", encoding="utf-8"
    )
    result = runner.invoke(
        app,
        ["scan", file, "--dry-run", "--profile", "typo", "--profiles-dir", str(profiles)],
    )
    assert result.exit_code == 2
    assert "unknown check(s): no-such-check" in result.output


def test_cli_profiles_list_and_show(tmp_path: Path) -> None:
    listed = runner.invoke(app, ["profiles", "list", "--profiles-dir", str(tmp_path)])
    assert listed.exit_code == 0, listed.output
    for profile_id in BUILTIN_IDS:
        assert profile_id in listed.output
    nb = runner.invoke(app, ["profiles", "list", "--lang", "nb", "--profiles-dir", str(tmp_path)])
    assert "Webapplikasjoner" in nb.output
    shown = runner.invoke(app, ["profiles", "show", "tls", "--profiles-dir", str(tmp_path)])
    assert shown.exit_code == 0, shown.output
    assert "# checks: tls-" in shown.output
    body = "\n".join(line for line in shown.output.splitlines() if not line.startswith("#"))
    assert parse_profile(body, "shown").id == "tls"


def test_example_profile_is_valid() -> None:
    examples = Path(__file__).parents[2] / "examples" / "profiles"
    profiles = load_profiles(examples)
    custom = [p for p in profiles.values() if p.id not in BUILTIN_IDS]
    assert [p.id for p in custom] == ["web-and-ssh"]
    chosen = select_plugins(PLUGINS, custom[0])
    assert chosen is not None
    assert {p.meta.category for p in chosen} == {"web", "tls", "ssh"}
    assert "web-app-versions" not in {p.meta.id for p in chosen}
