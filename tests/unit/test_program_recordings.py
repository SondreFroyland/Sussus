"""The checks of recognised web programs against answers recorded from the programs.

Each file in tests/fixtures/programs/ is the transcript of ``web-product`` on one service,
with what the checks of the program asked for after it, recorded with ``sussus scan
--record-dir --record-secrets`` from a container in the state that ``expect.note`` names.
Keys and cookies were taken out by hand. ``expect.checks`` is what each check said, for each
name the service was asked by ("" by address).
"""

from __future__ import annotations

import base64
import contextlib
import copy
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from sussus.findings.models import Confidence
from sussus.plugins.api import MAX_VERSION_PATHS, NoResult, Severity
from sussus.plugins.loader import load_plugins
from sussus.plugins.programs import (
    MAX_ASKED,
    PRODUCT_CHECK,
    START,
    Judged,
    Outcome,
    ProgramCheck,
    observations,
    run_checks,
)
from sussus.plugins.replay import ReplayContext
from sussus.recognition.products import PRODUCTS, secrets_of

FIXTURES = Path(__file__).parents[1] / "fixtures" / "programs"
ROWS = Path(__file__).parents[2] / "docs" / "web-weaknesses-rows.md"
PLUGINS = {plugin.meta.id: plugin for plugin in load_plugins()}
CHECKS = [plugin for plugin in PLUGINS.values() if isinstance(plugin, ProgramCheck)]
RECORDINGS = sorted(FIXTURES.glob("*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}
SECRET = re.compile(rb"(?i)api_?key\W{1,8}(?!0{32})[0-9a-f]{32}")
# What was made for one visitor or tells about the machine they were recorded on.
LEFT = re.compile(
    rb"phc_[A-Za-z0-9]{20}|-fc-v\d|Intel\(R\) Xeon"
    rb"|\"theme_token\":\"(?!removed)|name=\"_signup_form\" value=\"(?!removed)"
    rb"|\"(?:uid|guid|machine_guid|mg|nd)\"\s*:\s*\"(?!0{8}-)[0-9a-f]{8}-?[0-9a-f]{4}"
)


def said() -> dict[str, set[str]]:
    """What the recordings expect of each check."""
    out: dict[str, set[str]] = {}
    for data in DATA.values():
        for checks in data["expect"]["checks"].values():
            for check, outcome in checks.items():
                out.setdefault(check, set()).add(outcome)
    return out


async def replay(data: dict[str, Any]) -> tuple[ReplayContext, list[Judged]]:
    ctx, judged = ReplayContext(data), list[Judged]()
    with contextlib.suppress(NoResult):  # what it saw before it gave up counts
        await PLUGINS[PRODUCT_CHECK].run(ctx)
    # A check that is newer than the recording may ask for what it does not hold.
    then = {check for checks in data["expect"]["checks"].values() for check in checks}
    checks = [c for c in CHECKS if c.meta.id in then] if then else CHECKS
    await run_checks(checks, ctx.visit, ctx.for_check, judged)
    ctx.finish()
    return ctx, judged


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.stem)
async def test_replay(path: Path) -> None:
    expect = DATA[path]["expect"]
    ctx, judged = await replay(DATA[path])
    programs = {
        site.name or "": [[p.name, p.version] for p in site.programs] for site in ctx.visit.sites
    }
    assert programs == expect["programs"], expect["note"]
    checks: dict[str, dict[str, str]] = {}
    for one in judged:
        checks.setdefault(one.site.name or "", {})[one.check.meta.id] = one.outcome
    assert checks == expect["checks"], [(o.check.meta.id, o.detail) for o in judged if o.detail]
    # A finding says which signs held, in the words of the row.
    for check, _, found in observations(judged):
        assert found.summary.startswith(check.spec.summary) and found.excerpt.count("\n") >= 1


async def test_one_program_with_three_names_is_one_finding() -> None:
    # Heimdall writes the name asked and a new token into each page.
    _, judged = await replay(DATA[FIXTURES / "heimdall-open-three-names.json"])
    ((check, sites, found),) = observations(judged)
    assert check.meta.id == "heimdall-no-password"
    assert set(sites) == {"", "one.p3a.test", "two.p3a.test"} and found.discriminator == ""


def answer_with(data: dict[str, Any], path: str, status: int, body: bytes, to: str = "") -> None:
    """Let another server have given the answer to ``path``."""
    (event,) = (e for e in data["events"] if e["path"] == path)
    headers = [["Location", to]] if to else [["Content-Type", "text/html"]]
    said = {"status": status, "headers": headers, "body": base64.b64encode(body).decode()}
    event["response"] |= said


@pytest.mark.parametrize(
    ("status", "body", "to"),
    [
        (401, b"", ""),
        (403, b"Forbidden", ""),
        (404, b"404 page not found", ""),
        (502, b"Bad gateway", ""),
        (200, b"<title>Sign in</title>", ""),
        (302, b"", "https://login.example/?next=%2Fuser%2Fsign_up"),
    ],
)
async def test_only_giteas_own_answer_says_that_it_was_set_up(
    status: int, body: bytes, to: str
) -> None:
    """Before 1.14 the start page does not tell. A proxy that refuses the second page, or
    another server that has it, is no reason to close a critical finding."""
    data = copy.deepcopy(DATA[FIXTURES / "gitea-not-installed-1.13.json"])
    answer_with(data, "/user/sign_up", status, body, to)
    _, judged = await replay(data)
    outcomes = {one.check.meta.id: one.outcome for one in judged}
    assert outcomes["gitea-setup-open"] == Outcome.UNCLEAR


async def test_a_second_database_server_with_a_login_form_is_closed_too() -> None:
    """The first has auth_type http. Both pages are phpMyAdmin's own, of two servers."""
    data = copy.deepcopy(DATA[FIXTURES / "phpmyadmin-second-server-open-http.json"])
    form = DATA[FIXTURES / "phpmyadmin-login.json"]["events"][0]["response"]
    answer_with(data, "/index.php?server=2", 200, base64.b64decode(form["body"]))
    _, (judged,) = await replay(data)
    assert judged.outcome == Outcome.SAFE


def test_every_check_has_a_recording_of_the_weak_and_of_the_closed_state() -> None:
    recorded, missing = said(), []
    for check in CHECKS:
        wanted = {check.spec.access} | ({"safe"} if check.spec.safe is not None else set())
        if left := wanted - recorded.get(check.meta.id, set()):
            missing.append(f"{check.meta.id}: {sorted(left)}")
    assert missing == []


def test_the_checks_are_of_programs_that_are_recognised_and_ask_for_little() -> None:
    known = {row.name for row in PRODUCTS}
    for check in CHECKS:
        spec = check.spec
        assert spec.program in known, spec.id
        of_program = {c.meta.id for c in CHECKS if c.spec.program == spec.program}
        assert set(spec.unless) <= of_program
    # As many as the owner approved (docs/web-weaknesses.md, section 4), for each name. The
    # rows of these name three together: the engine then leaves one out ("cannot tell").
    paths: dict[str, set[str]] = {}
    for check in CHECKS:
        paths.setdefault(check.spec.program, set()).update(check.spec.ask)
    more = {program for program, asked in paths.items() if len(asked - {START}) > MAX_ASKED}
    assert more == {"Forgejo", "Gitea", "WordPress"}
    assert MAX_ASKED == MAX_VERSION_PATHS == 2
    for path, data in DATA.items():
        asked = Counter(e.get("hostname", "") for e in data["events"] if e.get("check"))
        assert max(asked.values(), default=0) <= MAX_ASKED, path.name


def test_the_severity_follows_the_scale_of_the_design_note() -> None:
    # docs/web-weaknesses.md, section 3: Info has no score, and a set-up nobody finished is
    # not less than high.
    for check in CHECKS:
        assert (check.meta.score is None) == (check.meta.severity is Severity.INFO)
        if check.spec.access == "setup" and check.meta.severity is not Severity.INFO:
            assert check.meta.score is not None and check.meta.score >= 7.3


def test_the_marks_of_the_rows_are_those_of_the_plan() -> None:
    """The recordings do not show them: each one changes what is closed, promised or kept.
    The letters are those of docs/web-weaknesses-rows.md."""

    def reads_a_secret(check: ProgramCheck) -> bool:
        reads = {place.removeprefix("HEAD ") for place in check.spec.ask} | {START}
        return check.spec.secret or bool(reads & set(secrets_of(check.spec.program)))

    marks = {
        "K": {c.meta.id for c in CHECKS if c.spec.login_covers_all},
        "L": {c.meta.id for c in CHECKS if c.spec.after_refusal},
        "N": {c.meta.id for c in CHECKS if c.spec.safe is None},
        "P": {c.meta.id for c in CHECKS if c.spec.confidence is Confidence.PROBABLE},
        "S": {c.meta.id for c in CHECKS if reads_a_secret(c)},
    }
    assert marks == {
        "K": {"alertmanager-no-login", "mailpit-no-login", "syncthing-no-password"},
        "L": {
            "activemq-api-open",
            "activemq-console-open",
            "drupal-registration-open",
            "freshrss-registration-open",
            "node-red-public-read",
            "phpmyadmin-no-login",
            "pi-hole-5-no-password",
            "pi-hole-no-password",
            "teamcity-guest-login",
            "teamcity-registration-open",
        },
        "N": {
            "alertmanager-no-login",
            "mailpit-no-login",
            "n8n-no-login",
            "ollama-no-login",
            "redis-insight-no-login",
        },
        "P": {
            "cacti-setup-open",
            "calibre-web-setup-open",
            "drupal-setup-open",
            "forgejo-no-user",
            "gitea-no-user",
            "glpi-setup-open",
            "joomla-setup-open",
            "openbao-dev-mode",
            "plex-no-login",
            "roundcube-installer-open",
            "vault-dev-mode",
        },
        "S": {
            "activemq-console-open",
            "adguard-home-no-login",
            "alertmanager-no-login",
            "cacti-guest-access",
            "calibre-web-public-library",
            "calibre-web-registration-open",
            "dozzle-no-login",
            "dozzle-no-login-control",
            "forgejo-no-user",
            "forgejo-registration-open",
            "forgejo-setup-open",
            "freshrss-no-login",
            "freshrss-public-read",
            "freshrss-registration-open",
            "freshrss-setup-open",
            "gitea-no-user",
            "gitea-registration-open",
            "gitea-setup-open",
            "grafana-anonymous-admin",
            "grafana-anonymous-read",
            "grafana-registration-open",
            "jupyter-no-login",
            "keycloak-master-registration-open",
            "keycloak-no-admin",
            "mailpit-no-login",
            "metabase-setup-open",
            "netdata-no-login",
            "nextcloud-setup-open",
            "nexus-anonymous-read",
            "owncloud-setup-open",
            "phpmyadmin-no-login",
            "plex-no-login",
            "plex-unclaimed",
            "qbittorrent-no-login",
            "redis-insight-databases",
            "sabnzbd-no-password",
            "sabnzbd-setup-open",
            "superset-public-admin",
            "superset-public-rights",
            "superset-registration-open",
            "syncthing-no-password",
            "traefik-rest-open",
            "vaultwarden-admin-open",
        },
    }
    tables = ROWS.read_text("utf-8").partition("## P3a")[2].partition("\n## Recognition")[0]
    rows = [row for row in tables.splitlines() if row.startswith("| ")]
    cells = [re.split(r"(?<!\\)\|", row) for row in rows]
    assert {len(row) for row in cells} == {8 + 2}, "a vertical bar in a cell is written \\|"
    letters = [row[-2].split() for row in cells if row[1].strip() != "Program"]
    assert len(letters) == len(CHECKS)
    for letter, checks in marks.items():
        assert sum(letter in row for row in letters) == len(checks), letter
    (syncthing,) = (c for c in CHECKS if c.meta.id == "syncthing-no-password")
    covers = syncthing.spec.login_covers_all
    assert covers is not None and covers.hold("1.23.4") and not covers.hold("1.26.0")


def test_the_recordings_hold_no_keys() -> None:
    for path, data in DATA.items():
        for event in data["events"]:
            response = event.get("response", {})
            body = base64.b64decode(response.get("body", ""))
            assert not SECRET.search(body), path.name
            assert (left := LEFT.search(body)) is None, f"{path.name}: {left and left[0]!r}"
            for name, value in response.get("headers", ()):
                if name.lower() == "set-cookie":
                    assert re.match(r"[^=]+=removed(;|$)", value), path.name


def test_outcomes_are_the_words_of_the_store() -> None:
    assert {word for words in said().values() for word in words} <= set(Outcome)
