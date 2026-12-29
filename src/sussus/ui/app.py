"""The web UI: routing, forms and pages. No socket here (see ``sussus.net.ui_server``).

Every live action goes through the same code as the CLI: the engagement
builder and model, ``sussus.service.scan`` (time window, the operator typing
the engagement id, scope guard, audit log) and the report writers. The UI adds
no way around any of them.
"""

from __future__ import annotations

import re
import secrets
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import structlog
from jinja2 import Environment, PackageLoader, StrictUndefined
from pydantic import ValidationError

from sussus import __version__
from sussus.audit.log import AuditError, AuditLog
from sussus.engagement.builder import (
    DraftError,
    EngagementDraft,
    Mode,
    OperatorSettings,
    Speed,
    SshDraftTarget,
    build_in,
    engagement_file,
    normalize_entry,
    split_entries,
    write_engagement,
)
from sussus.engagement.models import (
    EngagementError,
    LoadedEngagement,
    load_engagement,
    parse_engagement,
)
from sussus.engagement.ssh import SshPlan, parse_host_key
from sussus.engagement.web import WebPlan
from sussus.findings.verdict import LEVELS
from sussus.logging import add_secrets
from sussus.plugins.api import Plugin
from sussus.report.diff import ScanSnapshot, diff_scans, render_diff_text
from sussus.report.html import since_elsewhere, since_rows
from sussus.report.i18n import t as report_t
from sussus.report.i18n import verdict_reason_text
from sussus.report.since import since_scan
from sussus.report.verdict import host_verdicts
from sussus.scan.profiles import (
    BUILTIN_IDS,
    CATEGORIES,
    DEFAULT_PROFILE,
    CheckSelection,
    ProfileError,
    ScanProfile,
    delete_profile,
    load_profiles,
    save_profile,
    select_plugins,
)
from sussus.schedule import model as schedule_model
from sussus.schedule import notice as schedule_notice
from sussus.scope.addresses import classify_network
from sussus.scope.targets import HostnameTarget
from sussus.service.report import (
    ACTIONS_SUFFIX,
    FORMATS,
    ReportError,
    report_name,
    report_stem,
    write_reports,
)
from sussus.service.scan import (
    KeyRequest,
    OfferedKey,
    PlannedScan,
    ScanRefused,
    ScanRequest,
    audit_path_for,
    checks_for,
    confirm,
    dry_run_record,
    fetch_host_keys,
    load_checks,
    open_scan,
    plan_scan,
    ssh_confirmation_lines,
    ssh_credential_names,
    ssh_plan,
    store_path_for,
    web_plan,
    write_dry_run,
)
from sussus.service.watch import WatchError, last_compared
from sussus.ssh.credentials import (
    Credentials,
    CredentialsFileError,
    SecretsNeeded,
    load_credentials,
    prompt_text,
)
from sussus.store.db import EngagementStore, ScanRecord, VerdictRecord
from sussus.ui.http import UiRequest, UiResponse, html, json_response, redirect
from sussus.ui.i18n import Lang, t
from sussus.ui.jobs import ScanJob, progress
from sussus.ui.security import REPORT_CSP, Gate, harden
from sussus.web.session import SessionCookie, SessionFileError, read_session_file

log = structlog.get_logger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
_ENGAGEMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SCAN_ID = re.compile(r"^[0-9a-f]{12}$")
_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
_REPORT_FILE = re.compile(r"^[A-Za-z0-9._-]{1,120}\.(html|json|csv)$")
_STATIC = {"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8"}
_CREDENTIAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SECRET_KINDS = ("passphrase", "password")
MAX_ASKED = 50
PENDING_TTL = timedelta(hours=1)
MAX_PENDING = 50

_ENV = Environment(
    loader=PackageLoader("sussus.ui", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


class _HttpError(Exception):
    def __init__(self, status: int, key: str) -> None:
        super().__init__(key)
        self.status = status
        self.key = key


class _SshInput(Exception):
    """The SSH credentials could not be loaded: the page asks again.

    ``asked`` is every (credential, kind) the page should offer a password
    field for. The message never holds a secret."""

    def __init__(self, message: str, asked: list[tuple[str, str]]) -> None:
        super().__init__(message)
        self.message = message
        self.asked = asked


def _asked(form: dict[str, list[str]]) -> list[tuple[str, str]]:
    """The password fields the page showed (hidden ``ssh_ask`` = "name:kind")."""
    asked: list[tuple[str, str]] = []
    for value in form.get("ssh_ask", [])[:MAX_ASKED]:
        name, _, kind = value.partition(":")
        if _CREDENTIAL.fullmatch(name) and kind in _SECRET_KINDS and (name, kind) not in asked:
            asked.append((name, kind))
    return asked


@dataclass(slots=True)
class UiConfig:
    data_dir: Path = Path("engagements")
    audit_dir: Path = Path("audit")
    profiles_dir: Path = Path("profiles")
    reports_dir: Path = Path("reports")
    vulndb_path: Path = Path("vulndb") / "vulndb.sqlite"
    settings_path: Path = Path.home() / ".sussus" / "operator.json"
    engine: str = "auto"
    os_user: str = "unknown"


@dataclass(slots=True)
class Pending:
    """A previewed scan waiting for the operator's confirmation. Start uses exactly this."""

    id: str
    loaded: LoadedEngagement
    planned: PlannedScan
    profile: ScanProfile
    plugins: list[Plugin] | None
    skip_discovery: bool
    operator: str
    new_file: bool
    draft: EngagementDraft | None
    created: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(slots=True)
class EngagementEntry:
    id: str
    path: Path
    loaded: LoadedEngagement | None
    error: str | None
    scans: list[ScanRecord]


def _production(form: dict[str, list[str]]) -> Callable[[str], str]:
    """The answer to the production warning: the page's checkbox."""
    ticked = _first(form, "confirm_production") == "on"
    return lambda _question: "yes" if ticked else ""


def _session_targets(plan: WebPlan) -> list[str]:
    """Web targets of a scan that get the operator's session cookie."""
    return [t.url for t in plan.targets if t.session == "cookie"] if plan.enabled else []


def _web_session(plan: WebPlan, form: dict[str, list[str]]) -> SessionCookie | None:
    """The session file named on the page, read as the CLI reads --web-session-file.
    None when no target wants one; the request's own check refuses a file then."""
    if not _session_targets(plan):
        return None
    raw = _first(form, "web_session_file")
    if not raw:
        raise ScanRefused(t("web_session_missing"))
    try:
        return read_session_file(Path(raw).expanduser())
    except SessionFileError as exc:
        raise ScanRefused(f"Session file: {exc}") from None


def _per_target(text: str) -> dict[str, list[str]]:
    """``<url> <path> <path> ...`` per line: the paths one web target never requests.
    A URL given on two lines gets the paths of both."""
    result: dict[str, list[str]] = {}
    for line in text.splitlines():
        words = split_entries(line)
        if words:
            result.setdefault(words[0], []).extend(words[1:])
    return result


def _first(form: dict[str, list[str]], name: str, default: str = "") -> str:
    values = form.get(name)
    return values[-1].strip() if values else default


MAX_SSH_ROWS = 50  # the model's limit on ssh.targets
# Fields that only steer one request of the New-scan form; never carried on.
_NOT_CARRIED = frozenset({"csrf", "action", "confirm", "pick", "pending"})


def _ssh_rows(form: dict[str, list[str]] | None) -> list[dict[str, str]]:
    """The login rows of the New-scan form, as typed (docs/ssh-ui-new-scan.md)."""
    form = form or {}
    try:
        count = int(_first(form, "ssh_rows", "1"))
    except ValueError:
        count = 1
    count = min(max(count, 1), MAX_SSH_ROWS)
    return [
        {
            "hosts": _first(form, f"ssh_hosts.{i}"),
            "user": _first(form, f"ssh_user.{i}"),
            "credential": _first(form, f"ssh_credential.{i}"),
            "port": _first(form, f"ssh_port.{i}", "22") or "22",
            "keys": "\n".join(
                line.strip() for line in _raw(form, f"ssh_keys.{i}").splitlines() if line.strip()
            ),
            "root": _first(form, f"ssh_root.{i}"),
        }
        for i in range(count)
    ]


def _raw(form: dict[str, list[str]], name: str) -> str:
    values = form.get(name)
    return values[-1] if values else ""


def _port(text: str) -> int:
    """A typed port; 0 (which the model refuses with its own text) when not one."""
    return int(text) if text.isdigit() and 0 < int(text) < 65536 else 0


def _ssh_draft_rows(form: dict[str, list[str]]) -> list[SshDraftTarget]:
    return [
        SshDraftTarget(
            hosts=split_entries(row["hosts"]),
            user=row["user"],
            credential=row["credential"],
            port=_port(row["port"]),
            host_keys=row["keys"].splitlines(),
            allow_root_login=row["root"] == "on",
        )
        for row in _ssh_rows(form)
    ]


def _carry(form: dict[str, list[str]], **changes: str) -> list[tuple[str, str]]:
    """The New-scan form's fields, to carry through the host-key pages."""
    values = {k: _raw(form, k) for k in form if k not in _NOT_CARRIED}
    values.update(changes)
    return sorted(values.items())


def _local_input(value: str) -> datetime | None:
    """A ``datetime-local`` field, read in this machine's time zone."""
    if not value:
        return None
    try:
        naive = datetime.fromisoformat(value)
    except ValueError:
        return None
    return naive.astimezone() if naive.tzinfo is None else naive


class UiApp:
    def __init__(self, config: UiConfig, gate: Gate) -> None:
        self.config = config
        self.gate = gate
        self._lock = threading.Lock()
        self._pending: dict[str, Pending] = {}
        self.job: ScanJob | None = None
        self._plugins: list[Plugin] | None = None

    # -- entry point ----------------------------------------------------------

    def __call__(self, request: UiRequest) -> UiResponse:
        return self.handle(request)

    def handle(self, request: UiRequest) -> UiResponse:
        if not self.gate.host_ok(request):
            return harden(self._error(400, "bad_host"))
        if request.method not in ("GET", "POST"):
            return harden(UiResponse(405, b"", [("Allow", "GET, POST")]))
        path = request.path
        if path.startswith("/static/") and request.method == "GET":
            return harden(self._static(path.removeprefix("/static/")))
        if path == "/" and request.method == "GET" and "token" in request.query:
            if not self.gate.token_ok(request.query["token"]):
                return harden(self._error(403, "forbidden", title="forbidden_title"))
            response = redirect("/")
            response.headers.append(("Set-Cookie", self.gate.session_cookie()))
            return harden(response)
        if not self.gate.signed_in(request):
            return harden(self._error(403, "forbidden", title="forbidden_title"))
        form: dict[str, list[str]] = {}
        if request.method == "POST":
            form = request.form()
            if not self.gate.post_ok(request, form):
                return harden(self._error(403, "bad_post"))
        try:
            response = self._route(request, form)
        except _HttpError as exc:
            response = self._error(exc.status, exc.key)
        if path.startswith("/reports/") and response.status == 200:
            return harden(response, csp=REPORT_CSP)
        return harden(response)

    def _route(self, request: UiRequest, form: dict[str, list[str]]) -> UiResponse:
        method, parts = request.method, [p for p in request.path.split("/") if p]
        get, post = method == "GET", method == "POST"
        match parts:
            case [] if get:
                return self._dashboard()
            case ["new"] if get:
                if "profile" in request.query:
                    return self._new_form(request.query["profile"], None, [])
                return self._choose_profile()
            case ["new"] if post:
                return self._new_preview(form)
            case ["start"] if post:
                return self._start(form)
            case ["engagements", "import"] if post:
                return self._import(form)
            case ["engagements", eid] if get:
                return self._engagement_page(self._engagement_id(eid))
            case ["engagements", eid, "scan"] if get:
                return self._rescan_form(self._engagement_id(eid), [])
            case ["engagements", eid, "scan"] if post:
                return self._rescan_preview(self._engagement_id(eid), form)
            case ["engagements", eid, "diff"] if get:
                return self._diff(self._engagement_id(eid), request.query)
            case ["scans", eid, sid] if get:
                return self._scan_page(self._engagement_id(eid), self._scan_id(sid), [])
            case ["api", "scans", eid, sid] if get:
                return json_response(self._progress(self._engagement_id(eid), self._scan_id(sid)))
            case ["scans", eid, sid, "stop"] if post:
                return self._stop(self._engagement_id(eid), self._scan_id(sid))
            case ["scans", eid, sid, "resume"] if post:
                return self._resume(self._engagement_id(eid), self._scan_id(sid), form)
            case ["scans", eid, sid, "verdict"] if post:
                return self._verdict(self._engagement_id(eid), self._scan_id(sid), form)
            case ["scans", eid, sid, "report"] if post:
                return self._report(self._engagement_id(eid), self._scan_id(sid), form)
            case ["reports", eid, name] if get:
                return self._report_file(self._engagement_id(eid), name)
            case ["profiles"] if get:
                return self._profiles_page(request.query.get("msg", ""))
            case ["profiles", "edit"] if get:
                return self._profile_form(request.query.get("id"), request.query, [])
            case ["profiles", "save"] if post:
                return self._profile_save(form)
            case ["profiles", pid, "delete"] if post:
                return self._profile_delete(pid)
        raise _HttpError(404, "not_found")

    # -- helpers ------------------------------------------------------------------

    def _render(self, template: str, status: int = 200, **values: Any) -> UiResponse:
        page = _ENV.get_template(template).render(
            t=t,
            lang="en",
            csrf=self.gate.csrf,
            version=__version__,
            job=self._job_summary(),
            shown_status=self._shown_status,
            **values,
        )
        return html(page, status)

    def _error(self, status: int, key: str, *, title: str = "error") -> UiResponse:
        return self._render("error.html.j2", status, title=t(title), message=t(key))

    def _static(self, name: str) -> UiResponse:
        kind = _STATIC.get(name)
        if kind is None:
            return UiResponse(404, b"not found\n")
        body = (STATIC_DIR / name).read_bytes()
        return UiResponse(200, body, [("Content-Type", kind), ("Cache-Control", "no-store")])

    def _engagement_id(self, value: str) -> str:
        if not _ENGAGEMENT_ID.fullmatch(value):
            raise _HttpError(404, "not_found")
        return value

    def _scan_id(self, value: str) -> str:
        if not _SCAN_ID.fullmatch(value):
            raise _HttpError(404, "not_found")
        return value

    def _plugins_all(self) -> list[Plugin]:
        if self._plugins is None:
            self._plugins = load_checks([])
        return self._plugins

    def _profiles(self) -> tuple[dict[str, ScanProfile], str | None]:
        try:
            return load_profiles(self.config.profiles_dir), None
        except ProfileError as exc:
            return load_profiles(None), str(exc)

    def _checks_label(self, profile: ScanProfile) -> str:
        try:
            chosen = select_plugins(self._plugins_all(), profile)
        except ProfileError as exc:
            return str(exc)
        return t("no_checks") if chosen is None else t("n_checks", n=len(chosen))

    def _settings(self) -> OperatorSettings:
        return OperatorSettings.load(self.config.settings_path)

    def _job_summary(self) -> dict[str, str] | None:
        job = self.job
        if job is None or not job.alive:
            return None
        return {"engagement_id": job.engagement_id, "scan_id": job.scan_id, "state": job.state}

    def _shown_status(self, scan: ScanRecord) -> str:
        """A scan recorded as running without a live job here stopped unexpectedly."""
        job = self.job
        if scan.status == "running" and not (
            job is not None and job.alive and job.scan_id == scan.id
        ):
            return "lost"
        return scan.status

    def _store_path(self, engagement_id: str) -> Path:
        return store_path_for(self.config.data_dir, engagement_id)

    def _load_engagement(self, engagement_id: str) -> LoadedEngagement:
        path = engagement_file(self.config.data_dir, engagement_id)
        if not path.is_file():
            raise _HttpError(404, "not_found")
        try:
            return load_engagement(path)
        except (EngagementError, RecursionError) as exc:
            raise ScanRefused(str(exc)) from exc

    def _scans(self, engagement_id: str) -> list[ScanRecord]:
        try:
            store = EngagementStore.read_only(self._store_path(engagement_id))
        except sqlite3.Error:
            return []
        try:
            return store.scans(engagement_id)
        except sqlite3.Error:
            return []
        finally:
            store.close()

    def _engagements(self) -> list[EngagementEntry]:
        entries: list[EngagementEntry] = []
        base = self.config.data_dir
        if not base.is_dir():
            return entries
        for directory in sorted(base.iterdir()):
            path = directory / "engagement.yaml"
            if not _ENGAGEMENT_ID.fullmatch(directory.name) or not path.is_file():
                continue
            try:
                loaded: LoadedEngagement | None = load_engagement(path)
                error = None
            except (EngagementError, RecursionError) as exc:
                loaded, error = None, str(exc)
            entries.append(
                EngagementEntry(directory.name, path, loaded, error, self._scans(directory.name))
            )
        entries.sort(key=lambda e: e.scans[-1].started_at if e.scans else "", reverse=True)
        return entries

    def _scope_rows(self, loaded: LoadedEngagement) -> list[tuple[str, str]]:
        rows = []
        for target in loaded.engagement.scope.include:
            if isinstance(target, HostnameTarget):
                rows.append((target.raw, "hostname"))
                continue
            nets = target.networks()
            classes = sorted({classify_network(n).value for n in nets})
            count = sum(n.num_addresses for n in nets)
            rows.append((target.raw, f"{'/'.join(classes)}, {count}"))
        return rows

    # -- dashboard -------------------------------------------------------------------

    def _dashboard(self, *, import_errors: list[str] | None = None) -> UiResponse:
        return self._render(
            "dashboard.html.j2",
            engagements=self._engagements(),
            import_errors=import_errors or [],
        )

    def _import(self, form: dict[str, list[str]]) -> UiResponse:
        raw = _first(form, "yaml").replace("\r\n", "\n").encode("utf-8") + b"\n"
        try:
            probe = parse_engagement(raw, Path("pasted.yaml"))
            loaded = parse_engagement(
                raw, engagement_file(self.config.data_dir, probe.engagement.info.id)
            )
            write_engagement(loaded)
        except EngagementError as exc:
            return self._dashboard(import_errors=str(exc).splitlines())
        except DraftError as exc:
            return self._dashboard(import_errors=exc.problems)
        except RecursionError:
            return self._dashboard(import_errors=["nested too deeply"])
        return redirect(f"/engagements/{loaded.engagement.info.id}")

    # -- new scan ----------------------------------------------------------------------

    def _choose_profile(self) -> UiResponse:
        profiles, problem = self._profiles()
        cards = [
            {
                "profile": p,
                "text": p.text("en"),
                "checks": self._checks_label(p),
                "builtin": p.id in BUILTIN_IDS,
            }
            for p in profiles.values()
        ]
        return self._render("choose.html.j2", cards=cards, problem=problem)

    def _draft_from(self, form: dict[str, list[str]]) -> EngagementDraft:
        mode: Mode = "agreement" if _first(form, "mode") == "agreement" else "own_system"
        speed_text = _first(form, "speed", "normal")
        speed: Speed = (
            "gentle" if speed_text == "gentle" else "fast" if speed_text == "fast" else "normal"
        )
        draft = EngagementDraft(
            mode=mode,
            targets=split_entries(_first(form, "targets")),
            exclusions=split_entries(_first(form, "exclusions")),
            allow_public=_first(form, "allow_public") == "on",
            engagement_id=_first(form, "engagement_id"),
            operator_name=_first(form, "operator_name"),
            operator_contact=_first(form, "operator_contact"),
            client=_first(form, "client"),
            authorized_by_name=_first(form, "auth_name"),
            authorized_by_role=_first(form, "auth_role"),
            authorized_by_contact=_first(form, "auth_contact"),
            agreement_ref=_first(form, "agreement_ref"),
            speed=speed,
            language="en" if _first(form, "language") == "en" else "nb",
        )
        level = _first(form, "web_level", "off")
        draft.web_level = (
            "passive"
            if level == "passive"
            else "active"
            if level == "active"
            else "full"
            if level == "full"
            else "off"
        )
        environment = _first(form, "web_environment", "test")
        draft.web_environment = (
            "production"
            if environment == "production"
            else "staging"
            if environment == "staging"
            else "test"
        )
        draft.web_targets = split_entries(_first(form, "web_targets"))
        draft.web_intrusive = _first(form, "web_intrusive") == "on"
        draft.web_forms_allow = split_entries(_first(form, "web_forms_allow"))
        draft.web_session_targets = split_entries(_first(form, "web_session_targets"))
        draft.web_exclude = split_entries(_first(form, "web_exclude"))
        draft.web_target_exclude = _per_target(_first(form, "web_target_exclude"))
        ssh_level = _first(form, "ssh_level", "off")
        draft.ssh_level = (
            "inventory"
            if ssh_level == "inventory"
            else "config"
            if ssh_level == "config"
            else "off"
        )
        draft.ssh_sudo = _first(form, "ssh_sudo") == "on"
        draft.ssh_known_hosts = _first(form, "ssh_known_hosts")
        draft.ssh_targets = _ssh_draft_rows(form)
        if _first(form, "window") == "custom":
            draft.window_start = _local_input(_first(form, "window_start"))
            draft.window_end = _local_input(_first(form, "window_end"))
        else:
            try:
                hours = float(_first(form, "window_hours", "8").replace(",", "."))
            except ValueError:
                hours = 8
            hours = min(max(hours, 0.25), 24 * 30)
            start = datetime.now(UTC)
            draft.window_start = start
            draft.window_end = start + timedelta(hours=hours)
        return draft

    def _new_form(
        self,
        profile_id: str,
        form: dict[str, list[str]] | None,
        errors: list[str],
        notes: list[str] | None = None,
    ) -> UiResponse:
        profiles, problem = self._profiles()
        if profile_id not in profiles:
            profile_id = DEFAULT_PROFILE
        settings = self._settings()
        values: dict[str, str] = {
            "mode": "own_system",
            "targets": "",
            "exclusions": "",
            "operator_name": settings.operator_name,
            "operator_contact": settings.operator_contact,
            "client": settings.client,
            "auth_name": settings.authorized_by_name,
            "auth_role": settings.authorized_by_role,
            "auth_contact": settings.authorized_by_contact,
            "agreement_ref": "",
            "engagement_id": "",
            "allow_public": "",
            "window": "now",
            "window_hours": "8",
            "window_start": "",
            "window_end": "",
            "speed": settings.speed if settings.speed in ("gentle", "normal", "fast") else "normal",
            "language": settings.language,
            "ports": "",
            "skip_discovery": "",
            "profile": profile_id,
            "web_level": "off",
            "web_targets": "",
            "web_environment": "test",
            "web_intrusive": "",
            "web_forms_allow": "",
            "web_session_targets": "",
            "web_exclude": "",
            "web_target_exclude": "",
            "ssh_level": "off",
            "ssh_sudo": "",
            "ssh_known_hosts": "",
        }
        if form is not None:
            values.update({k: v[-1] for k, v in form.items() if k in values})
        return self._render(
            "new.html.j2",
            values=values,
            errors=errors + ([problem] if problem else []),
            profiles=[(p.id, p.text("en").name) for p in profiles.values()],
            profile=profiles[profile_id] if profile_id in profiles else profiles[DEFAULT_PROFILE],
            profile_text=profiles[profile_id].text("en"),
            ssh_rows=_ssh_rows(form),
            notes=notes or [],
        )

    def _new_preview(self, form: dict[str, list[str]]) -> UiResponse:
        profile_id = _first(form, "profile", DEFAULT_PROFILE)
        action = _first(form, "action")
        if action == "add_ssh_row":
            more = dict(form)
            more["ssh_rows"] = [str(min(len(_ssh_rows(form)) + 1, MAX_SSH_ROWS))]
            return self._new_form(profile_id, more, [])
        if action == "edit":
            return self._new_form(profile_id, form, [])
        if action in ("fetch_keys", "fetch_confirm"):
            return self._fetch_keys(profile_id, form, confirmed=action == "fetch_confirm")
        if action == "use_keys":
            return self._use_keys(profile_id, form)
        profiles, _ = self._profiles()
        draft = self._draft_from(form)
        notes = [
            note
            for entry in draft.targets + draft.exclusions
            if (note := normalize_entry(entry)[1])
        ]
        errors: list[str] = []
        if profile_id not in profiles:
            errors.append(f"unknown profile {profile_id!r}")
        if _first(form, "window") == "custom" and (
            draft.window_start is None or draft.window_end is None
        ):
            errors.append("window: give both start and end")
        if errors:
            return self._new_form(profile_id, form, errors)
        try:
            loaded = build_in(self.config.data_dir, draft, datetime.now(UTC))
        except DraftError as exc:
            return self._new_form(profile_id, form, exc.problems)
        return self._preview(
            loaded,
            profiles[profile_id],
            ports=_first(form, "ports"),
            skip_discovery=_first(form, "skip_discovery") == "on",
            operator=draft.operator_name,
            draft=draft,
            notes=notes,
            back=self._new_form,
            back_args=(profile_id, form),
        )

    # -- host keys for the form's login rows (docs/ssh-ui-new-scan.md) ----------------

    def _fetch_keys(
        self, profile_id: str, form: dict[str, list[str]], *, confirmed: bool
    ) -> UiResponse:
        """Fetch host keys: first the confirmation page, then key exchange only.
        The engagement is the form's without its ssh section: the rows have no
        pins yet, and the scope and the time window decide what is contacted."""
        draft = self._draft_from(form)
        rows = [r for r in draft.ssh_targets if r.hosts]
        if not rows:
            return self._new_form(profile_id, form, [t("ssh_fetch_none")])
        try:
            loaded = build_in(
                self.config.data_dir,
                replace(draft, ssh_level="off", ssh_targets=[]),
                datetime.now(UTC),
            )
        except DraftError as exc:
            return self._new_form(profile_id, form, exc.problems)
        eng = loaded.engagement
        # The id is kept from here on: the fetch, the preview and the scan name the
        # same engagement, in the same audit file.
        carry = _carry(form, engagement_id=eng.info.id)
        requests = [
            KeyRequest(
                tuple(normalize_entry(h)[0] for h in row.hosts),
                row.port,
                frozenset(_fingerprints(row.host_keys)),
            )
            for row in rows
        ]
        hosts = [f"{h}:{r.port}" for r in requests for h in r.hosts]
        if not confirmed:
            return self._render(
                "ssh_keys.html.j2", eng=eng, carry=carry, hosts=hosts, results=None, errors=[]
            )
        operator = draft.operator_name.strip() or self.config.os_user
        try:
            offered = fetch_host_keys(
                loaded,
                requests,
                identity={"os_user": self.config.os_user, "operator": operator},
                audit_path=audit_path_for(self.config.audit_dir, eng.info.id),
                confirmation=_first(form, "confirm"),
                prompt=None,
                via="web-ui",
            )
        except ScanRefused as exc:
            return self._render(
                "ssh_keys.html.j2", eng=eng, carry=carry, hosts=hosts, results=None,
                errors=[exc.message],
            )  # fmt: skip
        return self._render(
            "ssh_keys.html.j2",
            eng=eng,
            carry=carry,
            hosts=hosts,
            results=_key_rows(offered, requests),
            errors=[],
        )

    def _use_keys(self, profile_id: str, form: dict[str, list[str]]) -> UiResponse:
        """Add the ticked keys to their rows. Only a valid public-key line for an
        existing row is taken: the values come back from the browser."""
        rows = _ssh_rows(form)
        changed = dict(form)
        added = 0
        for pick in form.get("pick", []):
            index_text, _, line = pick.partition("|")
            if not index_text.isdigit() or int(index_text) >= len(rows):
                continue
            try:
                key = parse_host_key(line)
            except ValueError:
                continue
            index = int(index_text)
            keys = rows[index]["keys"].splitlines()
            if key.line not in keys:
                keys.append(key.line)
                added += 1
            rows[index]["keys"] = "\n".join(keys)
            changed[f"ssh_keys.{index}"] = [rows[index]["keys"]]
        return self._new_form(profile_id, changed, [], [t("ssh_keys_added", n=added)])

    def _preview(
        self,
        loaded: LoadedEngagement,
        profile: ScanProfile,
        *,
        ports: str,
        skip_discovery: bool,
        operator: str,
        draft: EngagementDraft | None,
        notes: list[str],
        back: Callable[..., UiResponse],
        back_args: tuple[Any, ...],
    ) -> UiResponse:
        identity = {
            "os_user": self.config.os_user,
            "operator": operator.strip() or self.config.os_user,
        }
        eng = loaded.engagement
        try:
            plugins = checks_for(profile)
            planned = plan_scan(loaded, ports or profile.ports, checks=plugins, profile=profile)
            # A preview is a dry run: it is on record, like ``sussus scan --dry-run``.
            head = write_dry_run(
                audit_path_for(self.config.audit_dir, eng.info.id),
                dry_run_record(loaded, planned, identity=identity, profile=profile, checks=plugins)
                | {"via": "web-ui"},
            )
        except ScanRefused as exc:
            return back(*back_args, [exc.message])
        pending = Pending(
            id=secrets.token_urlsafe(16),
            loaded=loaded,
            planned=planned,
            profile=profile,
            plugins=plugins,
            skip_discovery=skip_discovery or profile.skip_discovery,
            operator=identity["operator"],
            new_file=draft is not None,
            draft=draft,
        )
        with self._lock:
            now = datetime.now(UTC)
            for key in [k for k, p in self._pending.items() if now - p.created > PENDING_TTL]:
                del self._pending[key]
            while len(self._pending) >= MAX_PENDING:
                del self._pending[next(iter(self._pending))]
            self._pending[pending.id] = pending
        return self._render_preview(pending, notes=notes, errors=[], audit_head=head)

    def _render_preview(
        self,
        pending: Pending,
        *,
        notes: list[str],
        errors: list[str],
        audit_head: tuple[int, str] | None = None,
        form: dict[str, list[str]] | None = None,
        asked: list[tuple[str, str]] | None = None,
    ) -> UiResponse:
        loaded = pending.loaded
        plan = ssh_plan(loaded, pending.profile)
        return self._render(
            "preview.html.j2",
            pending=pending,
            eng=loaded.engagement,
            sha256=loaded.sha256,
            plan=pending.planned.plan,
            scope_rows=self._scope_rows(loaded),
            production=[
                t.label
                for t in loaded.engagement.web.plan(
                    pending.profile.web, allow_intrusive=pending.profile.web_intrusive
                ).production_targets
            ],
            profile_text=pending.profile.text("en"),
            checks=[p.meta for p in pending.plugins or []],
            notes=notes,
            errors=errors,
            audit_head=audit_head,
            yaml_text=loaded.raw.decode("utf-8", "replace"),
            ssh=self._ssh_view(plan, form, asked) if plan.enabled else None,
            web_session=self._session_view(web_plan(loaded, pending.profile), form),
            # The engagement logs in, but this profile does not: say so.
            ssh_capped=loaded.engagement.ssh.level != "off" and not plan.enabled,
        )

    def _session_view(
        self, plan: WebPlan, form: dict[str, list[str]] | None
    ) -> dict[str, Any] | None:
        """The session-file field, when a web target has ``session: cookie``. The
        path is sent back after a failed attempt; the file's content never is."""
        targets = _session_targets(plan)
        if not targets:
            return None
        return {
            "targets": targets,
            "path": _first(form, "web_session_file") if form is not None else "",
        }

    def _ssh_view(
        self,
        plan: SshPlan,
        form: dict[str, list[str]] | None,
        asked: list[tuple[str, str]] | None,
    ) -> dict[str, Any]:
        """The SSH part of a confirmation form. Never holds a secret: a typed
        value is not sent back, so a second attempt needs it typed again."""
        if asked is None:
            asked = [] if form is None else _asked(form)
        path = _first(form, "ssh_credentials") if form is not None else ""
        return {
            "lines": [line.strip() for line in ssh_confirmation_lines(plan)],
            "known_hosts": plan.known_hosts,
            "pins": [
                (target.label, [k.fingerprint for k in target.host_keys]) for target in plan.targets
            ],
            "path": path or self._settings().ssh_credentials_path,
            "asked": [
                {"name": name, "kind": kind, "label": prompt_text(name, kind).rstrip(": ")}  # type: ignore[arg-type]
                for name, kind in asked
            ],
        }

    def _ssh_credentials(
        self, loaded: LoadedEngagement, profile: ScanProfile, form: dict[str, list[str]]
    ) -> Credentials | None:
        """Read the operator's credentials file, with the secrets typed on the
        page (docs/ssh-ui.md). None when the scan logs in nowhere."""
        if not ssh_plan(loaded, profile).enabled:
            return None
        asked = _asked(form)
        typed = {name: _first(form, f"ssh_secret.{name}") for name, _ in asked}
        # Redacted from every later log line, before anything can fail.
        for length in add_secrets([value for value in typed.values() if value]):
            log.warning("ssh_secret_too_short_to_redact", length=length)
        raw = _first(form, "ssh_credentials").strip()
        if not raw:
            raise _SshInput(t("ssh_credentials_missing"), asked)

        def prompt(name: str, kind: str) -> str | None:
            if (name, kind) not in asked:
                asked.append((name, kind))
            return typed.get(name) or None

        try:
            credentials = load_credentials(
                Path(raw).expanduser(), ssh_credential_names(loaded, profile), prompt
            )
        except SecretsNeeded as exc:
            for item in exc.needed:
                if item not in asked:
                    asked.append(item)
            names = ", ".join(name for name, _ in exc.needed)
            raise _SshInput(t("ssh_secrets_needed", names=names), asked) from None
        except CredentialsFileError as exc:
            raise _SshInput(f"SSH credentials file: {exc}", asked) from None
        settings = self._settings()
        if settings.ssh_credentials_path != raw:
            settings.ssh_credentials_path = raw
            try:
                settings.save(self.config.settings_path)
            except OSError as exc:
                log.warning("settings_not_saved", error=str(exc))
        return credentials

    def _start(self, form: dict[str, list[str]]) -> UiResponse:
        with self._lock:
            pending = self._pending.get(_first(form, "pending"))
        if pending is None:
            raise _HttpError(410, "expired")
        if self.job is not None and self.job.alive:
            return self._render_preview(pending, notes=[], errors=[t("busy")], form=form)
        loaded = pending.loaded
        eng = loaded.engagement
        request = ScanRequest(
            loaded=loaded,
            planned=pending.planned,
            identity={"os_user": self.config.os_user, "operator": pending.operator},
            audit_path=audit_path_for(self.config.audit_dir, eng.info.id),
            store_path=self._store_path(eng.info.id),
            vulndb_path=self.config.vulndb_path,
            engine=self.config.engine,
            skip_discovery=pending.skip_discovery,
            plugins=pending.plugins,
            profile=pending.profile,
        )
        typed = _first(form, "confirm")
        try:
            # Read before the confirmation, as the CLI reads --ssh-credentials.
            request.ssh_credentials = self._ssh_credentials(loaded, pending.profile, form)
        except _SshInput as exc:
            return self._render_preview(
                pending, notes=[], errors=[exc.message], form=form, asked=exc.asked
            )
        try:
            request.web_session = _web_session(request.web, form)
            # The operator typed the id on the page: the same check as the CLI prompt.
            confirmed_by = confirm(
                request, None, lambda _question: typed, production_prompt=_production(form)
            )
            if pending.new_file:
                write_engagement(loaded)
                if pending.draft is not None:
                    self._remember(pending.draft, pending.profile.id)
            session = open_scan(request, confirmed_by)
        except ScanRefused as exc:
            return self._render_preview(pending, notes=[], errors=[exc.message], form=form)
        except DraftError as exc:
            return self._render_preview(pending, notes=[], errors=exc.problems, form=form)
        with self._lock:
            self._pending.pop(pending.id, None)
        self._launch(session, eng.info.id)
        return redirect(f"/scans/{eng.info.id}/{session.scan_id}")

    def _launch(self, session: Any, engagement_id: str) -> None:
        job = ScanJob(session=session, engagement_id=engagement_id)
        self.job = job
        job.start()
        log.info("ui_scan_started", scan_id=job.scan_id, engagement_id=engagement_id)

    def _remember(self, draft: EngagementDraft, profile_id: str) -> None:
        settings = self._settings()
        settings.remember(draft)
        settings.profile = profile_id
        try:
            settings.save(self.config.settings_path)
        except OSError as exc:
            log.warning("settings_not_saved", error=str(exc))

    # -- existing engagements ----------------------------------------------------------

    def _engagement_page(self, engagement_id: str) -> UiResponse:
        try:
            loaded = self._load_engagement(engagement_id)
        except ScanRefused as exc:
            return self._render("error.html.j2", 422, title=t("error"), message=exc.message)
        scans = self._scans(engagement_id)
        reports = _report_groups(engagement_id, self._report_files(engagement_id))
        schedules = []
        for path, item in schedule_model.all_schedules(self.config.data_dir, engagement_id):
            last = schedule_model.last_run(path)
            schedules.append(
                {"name": path.stem, "problem": item}
                if isinstance(item, str)
                else {
                    "problem": "",
                    "name": item.name,
                    "every": item.every,
                    "hours": item.hours,
                    "expires": item.expires.date().isoformat(),
                    "last": None if last is None else last.isoformat(timespec="minutes"),
                }
            )
        try:
            notices = schedule_notice.read(
                schedule_notice.notices_path(self.config.data_dir, engagement_id)
            )[-5:]
            compared = last_compared(self.config.data_dir / engagement_id / "engagement.sqlite")
        except (OSError, WatchError) as exc:
            return self._render("error.html.j2", 500, title=t("error"), message=str(exc))
        return self._render(
            "engagement.html.j2",
            compared=None if compared is None else compared.date().isoformat(),
            eng=loaded.engagement,
            sha256=loaded.sha256,
            scope_rows=self._scope_rows(loaded),
            scans=list(reversed(scans)),
            reports=reports,
            yaml_text=loaded.raw.decode("utf-8", "replace"),
            schedules=schedules,
            notices=list(reversed(notices)),
        )

    def _rescan_form(self, engagement_id: str, errors: list[str]) -> UiResponse:
        try:
            loaded = self._load_engagement(engagement_id)
        except ScanRefused as exc:
            return self._render("error.html.j2", 422, title=t("error"), message=exc.message)
        profiles, problem = self._profiles()
        settings = self._settings()
        return self._render(
            "rescan.html.j2",
            eng=loaded.engagement,
            profiles=[
                (p.id, p.text("en").name, p.text("en").description, self._checks_label(p))
                for p in profiles.values()
            ],
            selected=settings.profile if settings.profile in profiles else DEFAULT_PROFILE,
            operator=settings.operator_name,
            errors=errors + ([problem] if problem else []),
        )

    def _rescan_preview(self, engagement_id: str, form: dict[str, list[str]]) -> UiResponse:
        try:
            loaded = self._load_engagement(engagement_id)
        except ScanRefused as exc:
            return self._rescan_form(engagement_id, [exc.message])
        profiles, _ = self._profiles()
        profile_id = _first(form, "profile", DEFAULT_PROFILE)
        if profile_id not in profiles:
            return self._rescan_form(engagement_id, [f"unknown profile {profile_id!r}"])

        def back(eid: str, errors: list[str]) -> UiResponse:
            return self._rescan_form(eid, errors)

        return self._preview(
            loaded,
            profiles[profile_id],
            ports=_first(form, "ports"),
            skip_discovery=_first(form, "skip_discovery") == "on",
            operator=_first(form, "operator_name"),
            draft=None,
            notes=[],
            back=back,
            back_args=(engagement_id,),
        )

    # -- a scan --------------------------------------------------------------------------

    def _progress(self, engagement_id: str, scan_id: str) -> dict[str, Any]:
        data = progress(self._store_path(engagement_id), scan_id, self.job)
        if data["status"] is None:
            raise _HttpError(404, "not_found")
        if data["status"] == "running" and not data["running"]:
            data["status"] = "lost"
        if data["running"] and data.get("job_state") == "stopping":
            data["status"] = "stopping"
        return data

    def _scan_page(
        self,
        engagement_id: str,
        scan_id: str,
        errors: list[str],
        *,
        form: dict[str, list[str]] | None = None,
        asked: list[tuple[str, str]] | None = None,
    ) -> UiResponse:
        data = self._progress(engagement_id, scan_id)
        resume_web = self._resume_web(engagement_id, scan_id)
        scans = [s for s in self._scans(engagement_id) if s.id != scan_id]
        reports = [
            g
            for g in _report_groups(engagement_id, self._report_files(engagement_id))
            if g["scan_id"] == scan_id
        ]
        return self._render(
            "scan.html.j2",
            verdicts=[] if data["running"] else self._verdict_rows(engagement_id, scan_id),
            since=None if data["running"] else self._since(engagement_id, scan_id),
            levels=[(level, report_t("en", f"level_{level}")) for level in LEVELS],
            report_language=self._settings().language,
            engagement_id=engagement_id,
            scan_id=scan_id,
            data=data,
            others=list(reversed(scans)),
            reports=reports,
            errors=errors,
            production=[
                target.label for target in (resume_web.production_targets if resume_web else [])
            ],
            web_session=self._session_view(resume_web, form) if resume_web else None,
            ssh=self._resume_ssh(engagement_id, scan_id, form, asked),
        )

    def _since(self, engagement_id: str, scan_id: str) -> dict[str, Any] | None:
        """What became known about the scan's hosts after it (``sussus watch``)."""
        try:
            store = EngagementStore.read_only(self._store_path(engagement_id))
        except sqlite3.Error:
            return None
        try:
            since = since_scan(store, scan_id, store.active_triage(datetime.now(UTC).date()))
        except (sqlite3.Error, ValueError):
            return None
        finally:
            store.close()
        if since is None:
            return None
        return {
            "compared": since.compared_at.date().isoformat(),
            "rows": since_rows(since, "en"),
            "elsewhere": since_elsewhere(since, "en"),
        }

    def _verdict_rows(self, engagement_id: str, scan_id: str) -> list[dict[str, Any]]:
        """Each host's suggested level, its basis and the operator's level, for the page."""
        try:
            store = EngagementStore.read_only(self._store_path(engagement_id))
        except sqlite3.Error:
            return []
        try:
            rows = host_verdicts(store, scan_id, datetime.now(UTC).date())
        except sqlite3.Error:
            return []
        finally:
            store.close()
        return [
            {
                "address": row.host.address,
                "level": row.level,
                "level_text": report_t("en", f"level_{row.level}"),
                "suggested": report_t("en", f"level_{row.suggested.level}"),
                "basis": [verdict_reason_text("en", r) for r in row.suggested.reasons]
                or [report_t("en", "verdict_reason_none")],
                "override": row.override,
            }
            for row in rows
        ]

    def _verdict(self, engagement_id: str, scan_id: str, form: dict[str, list[str]]) -> UiResponse:
        """Set (or clear, with level "suggested") the operator's level for one host."""
        job = self.job
        if job is not None and job.scan_id == scan_id and job.alive:
            return self._scan_page(engagement_id, scan_id, [t("verdict_running")])
        address = _first(form, "host")
        level = _first(form, "level")
        reason = _first(form, "reason").strip()
        if level != "suggested" and level not in LEVELS:
            return self._scan_page(engagement_id, scan_id, [t("verdict_bad_level")])
        if level != "suggested" and len(reason) < 3:
            return self._scan_page(engagement_id, scan_id, [t("verdict_reason_needed")])
        path = self._store_path(engagement_id)
        if not path.is_file():
            raise _HttpError(404, "not_found")
        operator = self._settings().operator_name.strip() or self.config.os_user
        try:
            store = EngagementStore(path)
            try:
                if scan_id not in {s.id for s in store.scans(engagement_id)}:
                    raise _HttpError(404, "not_found")
                if address not in {h.address for h in store.hosts(scan_id)}:
                    return self._scan_page(engagement_id, scan_id, [t("verdict_no_host")])
                if level == "suggested":
                    changed = store.clear_verdict(scan_id, address)
                    event: dict[str, Any] = {"host": address}
                else:
                    store.set_verdict(
                        VerdictRecord(
                            scan_id=scan_id,
                            host=address,
                            level=next(v for v in LEVELS if v == level),
                            reason=reason[:500],
                            operator=operator,
                            decided_at=datetime.now(UTC).isoformat(),
                        )
                    )
                    changed = True
                    event = {"host": address, "level": level, "reason": reason[:500]}
            finally:
                store.close()
            if changed:
                with AuditLog(audit_path_for(self.config.audit_dir, engagement_id)) as audit:
                    audit.write(
                        "host_verdict" if level != "suggested" else "host_verdict_cleared",
                        {
                            "engagement": engagement_id,
                            "scan_id": scan_id,
                            **event,
                            "operator": operator,
                            "os_user": self.config.os_user,
                            "via": "ui",
                        },
                        durable=True,
                    )
        except (sqlite3.Error, AuditError, OSError) as exc:
            return self._scan_page(engagement_id, scan_id, [str(exc)])
        return redirect(f"/scans/{engagement_id}/{scan_id}#verdicts")

    def _resume_ssh(
        self,
        engagement_id: str,
        scan_id: str,
        form: dict[str, list[str]] | None,
        asked: list[tuple[str, str]] | None,
    ) -> dict[str, Any] | None:
        """The SSH fields of the resume form, when the scan logged in somewhere."""
        try:
            loaded = self._load_engagement(engagement_id)
            store = EngagementStore.read_only(self._store_path(engagement_id))
        except (ScanRefused, sqlite3.Error):
            return None
        try:
            started = store.scan_info(scan_id).get("ssh")
        except sqlite3.Error:
            started = None
        finally:
            store.close()
        if not started:
            return None
        level = (started.get("plan") or {}).get("level")
        if level not in ("inventory", "config"):
            return None
        return self._ssh_view(loaded.engagement.ssh.plan(level), form, asked)

    def _resume_web(self, engagement_id: str, scan_id: str) -> WebPlan | None:
        """The web plan a resume of this scan would run (its recorded profile's cap)."""
        try:
            loaded = self._load_engagement(engagement_id)
            store = EngagementStore.read_only(self._store_path(engagement_id))
        except (ScanRefused, sqlite3.Error):
            return None
        try:
            profile = store.scan_info(scan_id).get("profile") or {}
        except sqlite3.Error:
            profile = {}
        finally:
            store.close()
        cap = profile.get("web", "full")
        return loaded.engagement.web.plan(
            cap if cap in ("off", "passive", "active", "full") else "full",
            allow_intrusive=bool(profile.get("web_intrusive", True)),
        )

    def _stop(self, engagement_id: str, scan_id: str) -> UiResponse:
        job = self.job
        if job is not None and job.scan_id == scan_id and job.alive:
            job.stop()
        return redirect(f"/scans/{engagement_id}/{scan_id}")

    def _resume(self, engagement_id: str, scan_id: str, form: dict[str, list[str]]) -> UiResponse:
        if self.job is not None and self.job.alive:
            return self._scan_page(engagement_id, scan_id, [t("busy")])
        try:
            loaded = self._load_engagement(engagement_id)
            store = EngagementStore.read_only(self._store_path(engagement_id))
            try:
                info = store.scan_info(scan_id)
                record = store.get_scan(scan_id)
            finally:
                store.close()
            if record is None:
                raise _HttpError(404, "not_found")
            profiles, _ = self._profiles()
            recorded = info.get("profile") or {}
            profile_id = recorded.get("id") if isinstance(recorded, dict) else None
            if profile_id is None:
                profile = profiles[DEFAULT_PROFILE]
            elif profile_id in profiles:
                profile = profiles[profile_id]
            else:
                raise ScanRefused(f"the profile {profile_id!r} of this scan no longer exists")
            plugins = None if info.get("checks_enabled") is False else checks_for(profile)
            ports = str(info.get("ports") or profile.ports)
            planned = plan_scan(loaded, ports, checks=plugins, profile=profile)
            request = ScanRequest(
                loaded=loaded,
                planned=planned,
                identity={
                    "os_user": self.config.os_user,
                    "operator": _first(form, "operator_name") or record.operator,
                },
                audit_path=audit_path_for(self.config.audit_dir, engagement_id),
                store_path=self._store_path(engagement_id),
                vulndb_path=self.config.vulndb_path,
                engine=self.config.engine,
                skip_discovery=bool(info.get("skip_discovery")) or profile.skip_discovery,
                plugins=plugins,
                resume=scan_id,
                accept_scope_change=_first(form, "accept_scope_change") == "on",
                profile=profile,
            )
            request.ssh_credentials = self._ssh_credentials(loaded, profile, form)
            request.web_session = _web_session(request.web, form)
            typed = _first(form, "confirm")
            confirmed_by = confirm(
                request, None, lambda _question: typed, production_prompt=_production(form)
            )
            session = open_scan(request, confirmed_by)
        except _SshInput as exc:
            return self._scan_page(
                engagement_id, scan_id, [exc.message], form=form, asked=exc.asked
            )
        except (ScanRefused, sqlite3.Error) as exc:
            message = exc.message if isinstance(exc, ScanRefused) else str(exc)
            return self._scan_page(engagement_id, scan_id, [message], form=form)
        self._launch(session, engagement_id)
        return redirect(f"/scans/{engagement_id}/{scan_id}")

    # -- reports and diff -----------------------------------------------------------------

    def _reports_dir(self, engagement_id: str) -> Path:
        return self.config.reports_dir / engagement_id

    def _report_files(self, engagement_id: str) -> list[str]:
        directory = self._reports_dir(engagement_id)
        if not directory.is_dir():
            return []
        return sorted(p.name for p in directory.iterdir() if _REPORT_FILE.fullmatch(p.name))

    def _report(self, engagement_id: str, scan_id: str, form: dict[str, list[str]]) -> UiResponse:
        report_lang: Lang = "en" if _first(form, "lang") == "en" else "nb"
        baseline = _first(form, "baseline") or None
        if baseline is not None:
            baseline = self._scan_id(baseline)
        try:
            loaded = self._load_engagement(engagement_id)
            store = EngagementStore.read_only(self._store_path(engagement_id))
            try:
                known = {s.id for s in store.scans(engagement_id)}
                if scan_id not in known or (baseline is not None and baseline not in known):
                    raise _HttpError(404, "not_found")
                written = write_reports(
                    loaded,
                    store,
                    scan_id,
                    lang=report_lang,
                    plugins={p.meta.id: p.meta for p in self._plugins_all()},
                    out_dir=self._reports_dir(engagement_id),
                    formats=FORMATS,
                    baseline=baseline,
                )
            finally:
                store.close()
        except (ScanRefused, ReportError, sqlite3.Error) as exc:
            message = exc.message if isinstance(exc, ScanRefused) else str(exc)
            return self._scan_page(engagement_id, scan_id, [message])
        html_path = next(p for p in written.paths if p.suffix == ".html")
        return redirect(f"/reports/{engagement_id}/{html_path.name}")

    def _report_file(self, engagement_id: str, name: str) -> UiResponse:
        if not _REPORT_FILE.fullmatch(name):
            raise _HttpError(404, "not_found")
        path = self._reports_dir(engagement_id) / name
        if not path.is_file():
            raise _HttpError(404, "not_found")
        kind = {
            ".html": "text/html; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".csv": "text/csv; charset=utf-8",
        }[path.suffix]
        headers = [("Content-Type", kind)]
        body = path.read_bytes()
        if path.suffix == ".html":
            body = self._with_back_bar(engagement_id, name, body)
        else:
            headers.append(("Content-Disposition", f'attachment; filename="{name}"'))
        return UiResponse(200, body, headers)

    def _with_back_bar(self, engagement_id: str, name: str, body: bytes) -> bytes:
        """Put a bar with links back into the UI at the top of a served HTML report.

        Only the response changes: the file on disk is the deliverable and stays as written.
        The bar has no script (the report's policy allows none) and is hidden when printed.
        """
        marker = b"<body>"
        at = body.find(marker)
        if at < 0:
            return body
        stem = name.removesuffix(".html")
        group = _report_group(engagement_id, stem)
        siblings = set(self._report_files(engagement_id))
        bar = (
            _ENV.get_template("_report_bar.html.j2")
            .render(
                t=t,
                engagement_id=engagement_id,
                scan_id=group["scan_id"],
                downloads=[
                    (fmt, name)
                    for fmt in ("json", "csv", "actions")
                    if (name := report_name(stem, fmt)) in siblings
                ],
            )
            .encode("utf-8")
        )
        end = at + len(marker)
        return body[:end] + bar + body[end:]

    def _diff(self, engagement_id: str, query: dict[str, str]) -> UiResponse:
        scans = self._scans(engagement_id)
        ids = [s.id for s in scans]
        old, new = query.get("old", ""), query.get("new", "")
        if not old and not new and len(ids) >= 2:
            old, new = ids[-2], ids[-1]
        result = None
        error = None
        if old and new:
            if old not in ids or new not in ids or old == new:
                error = "choose two different scans of this engagement"
            else:
                try:
                    store = EngagementStore.read_only(self._store_path(engagement_id))
                    try:
                        result = render_diff_text(
                            diff_scans(
                                ScanSnapshot.from_store(store, old),
                                ScanSnapshot.from_store(store, new),
                            ),
                            store.active_triage(datetime.now(UTC).date()),
                        )
                    finally:
                        store.close()
                except (sqlite3.Error, ValueError) as exc:
                    error = str(exc)
        return self._render(
            "diff.html.j2",
            engagement_id=engagement_id,
            scans=list(reversed(scans)),
            old=old,
            new=new,
            result=result,
            error=error,
        )

    # -- profiles --------------------------------------------------------------------------

    def _profiles_page(self, message: str) -> UiResponse:
        profiles, problem = self._profiles()
        rows = [
            {
                "profile": p,
                "text": p.text("en"),
                "checks": self._checks_label(p),
                "builtin": p.id in BUILTIN_IDS,
            }
            for p in profiles.values()
        ]
        return self._render(
            "profiles.html.j2",
            rows=rows,
            problem=problem,
            message=t(message) if message in ("saved", "deleted") else "",
        )

    def _profile_form(
        self,
        profile_id: str | None,
        query: dict[str, str],
        errors: list[str],
        values: dict[str, Any] | None = None,
    ) -> UiResponse:
        profiles, _ = self._profiles()
        plugins = self._plugins_all()
        if values is None:
            source = profiles.get(profile_id or query.get("copy", "") or "")
            selected: set[str] = set()
            if source is not None:
                try:
                    chosen = select_plugins(plugins, source)
                except ProfileError:
                    chosen = []
                selected = {p.meta.id for p in chosen or []}
            editing = source is not None and profile_id is not None and source.id not in BUILTIN_IDS
            values = {
                "id": source.id if editing and source else "",
                "name": source.text("en").name if source else "",
                "description": source.text("en").description if source else "",
                "ports": source.ports if source else "top-1000+checks",
                "checks_enabled": source.checks.enabled if source else True,
                "skip_discovery": source.skip_discovery if source else False,
                "selected": selected if source else {p.meta.id for p in plugins},
                "editing": editing,
            }
        groups = [
            (cat, [p.meta for p in plugins if p.meta.category == cat])
            for cat in CATEGORIES
            if any(p.meta.category == cat for p in plugins)
        ]
        return self._render("profile_edit.html.j2", values=values, groups=groups, errors=errors)

    def _profile_save(self, form: dict[str, list[str]]) -> UiResponse:
        plugins = self._plugins_all()
        selected = {v for v in form.get("check", []) if v}
        values: dict[str, Any] = {
            "id": _first(form, "id"),
            "name": _first(form, "name"),
            "description": _first(form, "description"),
            "ports": _first(form, "ports") or "top-1000+checks",
            "checks_enabled": _first(form, "checks_enabled") == "on",
            "skip_discovery": _first(form, "skip_discovery") == "on",
            "selected": selected,
            "editing": _first(form, "editing") == "1",
        }
        # A category chosen as a whole stays whole, so checks added to it later run too.
        categories = [
            cat
            for cat in CATEGORIES
            if (ids := {p.meta.id for p in plugins if p.meta.category == cat}) and ids <= selected
        ]
        include = sorted(
            p.meta.id
            for p in plugins
            if p.meta.id in selected and p.meta.category not in categories
        )
        errors: list[str] = []
        if not _PROFILE_ID.fullmatch(values["id"]):
            errors.append(t("profile_id") + ": " + t("profile_id_help"))
            return self._profile_form(None, {}, errors, values)
        name = values["name"] or values["id"]
        try:
            profile = ScanProfile(
                id=values["id"],
                name=name,
                description=values["description"],
                translations={},
                ports=values["ports"],
                checks=CheckSelection(
                    enabled=values["checks_enabled"],
                    categories=tuple(categories),
                    include=tuple(include),
                ),
                skip_discovery=values["skip_discovery"],
            )
            if profile.checks.enabled:
                select_plugins(plugins, profile)
        except ValidationError as exc:
            errors += [
                f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in exc.errors()
            ]
            return self._profile_form(None, {}, errors, values)
        except ProfileError as exc:
            return self._profile_form(None, {}, [str(exc)], values)
        if profile.id in BUILTIN_IDS:
            errors.append(f"{profile.id!r} is a built-in profile; choose another id")
        elif not values["editing"] and profile.id in self._profiles()[0]:
            errors.append(f"a profile {profile.id!r} already exists")
        if errors:
            return self._profile_form(None, {}, errors, values)
        try:
            save_profile(self.config.profiles_dir, profile)
        except (ProfileError, OSError) as exc:
            return self._profile_form(None, {}, [str(exc)], values)
        return redirect("/profiles?msg=saved")

    def _profile_delete(self, profile_id: str) -> UiResponse:
        if not _PROFILE_ID.fullmatch(profile_id):
            raise _HttpError(404, "not_found")
        try:
            delete_profile(self.config.profiles_dir, profile_id)
        except ProfileError as exc:
            return self._render("error.html.j2", 400, title=t("error"), message=str(exc))
        return redirect("/profiles?msg=deleted")


def _report_group(engagement_id: str, stem: str) -> dict[str, str | None]:
    """Split a report file stem (see ``report_stem``) into its scan id and language."""
    prefix = engagement_id + "-"
    for report_lang in ("nb", "en"):
        middle = stem.removeprefix(prefix).removesuffix("-" + report_lang)
        if _SCAN_ID.fullmatch(middle) and report_stem(engagement_id, middle, report_lang) == stem:
            return {"stem": stem, "scan_id": middle, "lang": report_lang}
    return {"stem": stem, "scan_id": None, "lang": None}


def _report_groups(engagement_id: str, files: list[str]) -> list[dict[str, Any]]:
    """Group report files by stem: one entry per report with the formats written."""
    groups: dict[str, dict[str, Any]] = {}
    for name in files:
        stem, _, suffix = name.rpartition(".")
        if name.endswith(ACTIONS_SUFFIX):
            stem, suffix = name.removesuffix(ACTIONS_SUFFIX), "actions"
        entry = groups.setdefault(stem, {**_report_group(engagement_id, stem), "files": {}})
        entry["files"][suffix] = name
    return sorted(groups.values(), key=lambda g: g["stem"])


def _fingerprints(lines: list[str]) -> list[str]:
    """Fingerprints of the pasted keys that parse; the rest the model reports later."""
    found: list[str] = []
    for line in lines:
        try:
            found.append(parse_host_key(line).fingerprint)
        except ValueError:
            continue
    return found


def _key_rows(offered: list[OfferedKey], requests: list[KeyRequest]) -> list[dict[str, Any]]:
    """The fetch result with each key's form row, for the checkboxes."""
    row_of: dict[tuple[str, int], int] = {}
    for index, request in enumerate(requests):
        for host in request.hosts:
            row_of.setdefault((host, request.port), index)
    return [
        {
            "row": row_of.get((key.target, key.port), 0),
            "where": f"{key.ip or key.target}:{key.port}",
            "target": key.target,
            "key_line": key.key_line,
            "fingerprint": key.fingerprint,
            "pinned": key.pinned,
            "problem": key.problem,
        }
        for key in offered
    ]
