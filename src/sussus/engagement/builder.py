"""Build an engagement file from a few answers, for the wizard and the web UI.

The result is ordinary engagement YAML: it is parsed back with
:func:`parse_engagement`, so a generated file passes exactly the rules a
hand-written one does, and its bytes are what is hashed, stored with each
scan and named in the audit log. Nothing here sends traffic.
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml

from sussus.engagement.models import EngagementError, LoadedEngagement, parse_engagement
from sussus.engagement.web import _PATH
from sussus.scope.targets import parse_target

type Mode = Literal["own_system", "agreement"]
type Speed = Literal["gentle", "normal", "fast"]

DEFAULT_WINDOW = timedelta(hours=8)

# Rate limit presets. "normal" is the engagement file's defaults.
SPEEDS: dict[str, dict[str, float | int]] = {
    "gentle": {
        "global_rps": 10,
        "per_host_rps": 2,
        "per_host_concurrency": 1,
        "max_hosts_parallel": 4,
        "port_scan_pps": 100,
    },
    "normal": {
        "global_rps": 50,
        "per_host_rps": 5,
        "per_host_concurrency": 2,
        "max_hosts_parallel": 10,
        "port_scan_pps": 300,
    },
    "fast": {
        "global_rps": 200,
        "per_host_rps": 20,
        "per_host_concurrency": 4,
        "max_hosts_parallel": 16,
        "port_scan_pps": 1000,
    },
}

_OWN_CLIENT = {"nb": "Eget system / lab", "en": "Own system / lab"}
_OWN_ROLE = {"nb": "Operatør (eget system)", "en": "Operator (own system)"}
_OWN_AGREEMENT = {
    "nb": "Eget system: {who} bekreftet eierskap {when}",
    "en": "Own system: ownership confirmed by {who} on {when}",
}


@dataclass(slots=True)
class SshDraftTarget:
    """One login row of the form: an ``ssh.targets`` entry (docs/ssh-ui-new-scan.md)."""

    hosts: list[str] = field(default_factory=list)
    user: str = ""
    credential: str = ""  # a name in the operator's credentials file, never the secret
    port: int = 22
    host_keys: list[str] = field(default_factory=list)  # OpenSSH public-key lines
    allow_root_login: bool = False

    @property
    def empty(self) -> bool:
        return not (self.hosts or self.user.strip() or self.credential.strip() or self.host_keys)


def key_line(text: str) -> str:
    """A pasted public-key line without its comment: ``<type> <base64>``.
    Anything shorter is kept as typed, for the model to refuse with its own text."""
    parts = text.split()
    return " ".join(parts[:2]) if len(parts) >= 2 else text.strip()


class DraftError(Exception):
    """The answers do not make a valid engagement. ``problems`` lists each one."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(slots=True)
class EngagementDraft:
    """The answers of the wizard or the web form."""

    mode: Mode = "own_system"
    targets: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)
    allow_public: bool = False
    engagement_id: str = ""  # generated when empty
    operator_name: str = ""
    operator_contact: str = ""  # sent in the User-Agent: an e-mail address or URL
    # Only for mode "agreement":
    client: str = ""
    authorized_by_name: str = ""
    authorized_by_role: str = ""
    authorized_by_contact: str = ""
    agreement_ref: str = ""
    window_start: datetime | None = None  # default: now
    window_end: datetime | None = None  # default: start + 8 hours
    speed: Speed = "normal"
    language: Literal["nb", "en"] = "nb"
    # Web application testing (docs/web-app-testing.md). "off" writes no web section.
    web_level: Literal["off", "passive", "active", "full"] = "off"
    web_intrusive: bool = False
    web_targets: list[str] = field(default_factory=list)  # base URLs
    web_environment: Literal["production", "staging", "test"] = "test"
    web_forms_allow: list[str] = field(default_factory=list)  # level "full" only
    # Path prefixes never requested on any web target (``exclude``), e.g. /app/logout.
    web_exclude: list[str] = field(default_factory=list)
    # More prefixes for one web target only: base URL (one of ``web_targets``) -> paths.
    web_target_exclude: dict[str, list[str]] = field(default_factory=dict)
    # Web targets that get ``session: cookie`` (section 7.3): each one of ``web_targets``.
    # The cookie itself is never part of the draft; it comes from a file at scan time.
    web_session_targets: list[str] = field(default_factory=list)
    # Authenticated SSH (docs/ssh-ui-new-scan.md). "off" writes no ssh section.
    ssh_level: Literal["off", "inventory", "config"] = "off"
    ssh_sudo: bool = False
    ssh_known_hosts: str = ""  # a path; written absolute
    ssh_targets: list[SshDraftTarget] = field(default_factory=list)


def split_entries(text: str) -> list[str]:
    """Scope entries typed into one field: separated by commas, spaces or new lines."""
    return [part for part in re.split(r"[\s,;]+", text) if part]


def normalize_entry(raw: str) -> tuple[str, str | None]:
    """``(entry, note)``: a pasted URL becomes its host name or address.

    Ports and paths are not part of scope (the profile chooses the ports),
    so they are dropped, with a note saying so.
    """
    text = raw.strip()
    if "://" not in text:
        return text, None
    try:
        parts = urlsplit(text)
        host = parts.hostname
    except ValueError:
        return text, None
    if not host:
        return text, None
    return host, f"{raw}: using the host {host} (ports come from the scan profile)"


def check_entries(entries: list[str], *, what: str) -> list[str]:
    """One message per entry that is not a valid scope entry."""
    problems: list[str] = []
    for entry in entries:
        try:
            parse_target(entry)
        except ValueError as exc:
            problems.append(f"{what}: {exc}")
    return problems


_NORDIC = str.maketrans({"æ": "ae", "Æ": "AE", "ø": "o", "Ø": "O", "ß": "ss"})


def _slug(text: str) -> str:
    text = text.translate(_NORDIC)
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^A-Za-z0-9]+", "", ascii_text).upper()[:20]


def generate_id(draft: EngagementDraft, now: datetime) -> str:
    """E.g. ``LAB-20261203-1415`` or ``ACMEAS-20261203-1415``."""
    prefix = "LAB" if draft.mode == "own_system" else (_slug(draft.client) or "SCAN")
    return f"{prefix}-{now.strftime('%Y%m%d-%H%M')}"


def _local(now: datetime) -> datetime:
    return now.astimezone().replace(microsecond=0)


def draft_to_data(draft: EngagementDraft, now: datetime) -> dict[str, Any]:
    """The engagement file as a mapping. ``now`` fills the defaults."""
    start = _local(draft.window_start or now)
    end = _local(draft.window_end or (start + DEFAULT_WINDOW))
    lang = draft.language
    engagement_id = draft.engagement_id.strip() or generate_id(draft, _local(now))
    if draft.mode == "own_system":
        who = draft.operator_name.strip()
        authorized_by = {
            "name": who,
            "role": _OWN_ROLE[lang],
            "contact": draft.operator_contact.strip(),
        }
        client = _OWN_CLIENT[lang]
        agreement = _OWN_AGREEMENT[lang].format(
            who=who or "?", when=_local(now).strftime("%Y-%m-%d %H:%M")
        )
    else:
        authorized_by = {
            "name": draft.authorized_by_name.strip(),
            "role": draft.authorized_by_role.strip(),
            "contact": draft.authorized_by_contact.strip(),
        }
        client = draft.client.strip()
        agreement = draft.agreement_ref.strip()
    return {
        "engagement": {
            "id": engagement_id,
            "basis": draft.mode,
            "client": client,
            "authorized_by": authorized_by,
            "agreement_ref": agreement,
            "operator_contact": draft.operator_contact.strip(),
            "window": {"start": start.isoformat(), "end": end.isoformat()},
        },
        "scope": {
            "include": [normalize_entry(t)[0] for t in draft.targets],
            "exclude": [normalize_entry(t)[0] for t in draft.exclusions],
            "allow_public": draft.mode == "agreement" and draft.allow_public,
        },
        "limits": dict(SPEEDS[draft.speed]),
        "report": {"language": lang},
        **({} if draft.web_level == "off" else {"web": _web_data(draft)}),
        **({} if draft.ssh_level == "off" else {"ssh": _ssh_data(draft)}),
    }


def _ssh_data(draft: EngagementDraft) -> dict[str, Any]:
    data: dict[str, Any] = {"level": draft.ssh_level}
    if draft.ssh_sudo:
        data["sudo"] = True
    if draft.ssh_known_hosts.strip():
        # The engagement file lives in the data folder, and a relative path would
        # be read from there: write what the operator meant.
        data["known_hosts"] = str(Path(draft.ssh_known_hosts.strip()).expanduser().absolute())
    targets: list[dict[str, Any]] = []
    for row in draft.ssh_targets:
        if row.empty:
            continue
        target: dict[str, Any] = {
            "hosts": [normalize_entry(h)[0] for h in row.hosts],
            "user": row.user.strip(),
            "credential": row.credential.strip(),
        }
        if row.port != 22:
            target["port"] = row.port
        keys = [key_line(k) for k in row.host_keys if k.strip()]
        if keys:
            target["host_keys"] = keys
        if row.allow_root_login:
            target["allow_root_login"] = True
        targets.append(target)
    if targets:
        data["targets"] = targets
    return data


def _web_data(draft: EngagementDraft) -> dict[str, Any]:
    sessions = {url.strip() for url in draft.web_session_targets}
    targets: list[dict[str, Any]] = []
    for url in draft.web_targets:
        target: dict[str, Any] = {"url": url.strip(), "environment": draft.web_environment}
        if url.strip() in sessions:
            target["session"] = "cookie"
        exclude = _target_exclude(draft, url)
        if exclude:
            target["exclude"] = exclude
        if draft.web_level == "full" and draft.web_forms_allow:
            target["forms"] = {"allow": list(draft.web_forms_allow)}
        targets.append(target)
    data: dict[str, Any] = {"level": draft.web_level}
    if draft.web_intrusive and draft.web_level in ("active", "full"):
        data["intrusive"] = True
    if targets:
        data["targets"] = targets
    return data


MAX_EXCLUDE = 50  # the model's limit per target


def _target_exclude(draft: EngagementDraft, url: str) -> list[str]:
    """The shared prefixes, then the target's own, each once, in the order typed."""
    own = draft.web_target_exclude.get(url.strip(), [])
    return list(dict.fromkeys([*draft.web_exclude, *own]))


def _session_problems(draft: EngagementDraft) -> list[str]:
    """A session-cookie target must be one of the web targets, written the same way:
    the cookie goes to exactly the origins the operator listed, never to a guess."""
    if draft.web_level == "off":
        return []
    listed = {url.strip() for url in draft.web_targets}
    return [
        f"session cookie target {url.strip()} is not one of the web targets"
        for url in draft.web_session_targets
        if url.strip() not in listed
    ]


_EXCLUDE = re.compile(_PATH)  # the model's pattern for a path rule


def exclude_path_problems(paths: list[str]) -> list[str]:
    """One message per entry that is not a valid ``exclude`` path prefix."""
    return [
        f"excluded path {path}: write a path prefix that starts with / "
        "(no host, no spaces, no ? or #)"
        for path in dict.fromkeys(paths)
        if not _EXCLUDE.fullmatch(path)
    ]


def _exclude_problems(draft: EngagementDraft) -> list[str]:
    """The model's own rule for ``exclude``, said in words a form can show."""
    if draft.web_level == "off":
        return []
    listed = {url.strip() for url in draft.web_targets}
    paths = [*draft.web_exclude, *(p for ps in draft.web_target_exclude.values() for p in ps)]
    problems = exclude_path_problems(paths)
    for url in draft.web_target_exclude:
        if url.strip() not in listed:
            problems.append(f"excluded paths for {url.strip()}: not one of the web targets")
    for url in draft.web_targets:
        count = len(_target_exclude(draft, url))
        if count > MAX_EXCLUDE:
            problems.append(
                f"excluded paths for {url.strip()}: {count}, at most {MAX_EXCLUDE} per target"
            )
    return problems


def render_yaml(data: dict[str, Any], now: datetime) -> bytes:
    header = (
        "# Engagement file written by Sussus on "
        f"{_local(now).isoformat()}.\n"
        "# It is what the scope guard enforces; edit it only to change the engagement.\n"
    )
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)
    return (header + body).encode("utf-8")


def build(draft: EngagementDraft, now: datetime, path: Path) -> LoadedEngagement:
    """Validate the answers and return the engagement exactly as it would be loaded."""
    problems = check_entries([normalize_entry(t)[0] for t in draft.targets], what="target")
    problems += check_entries([normalize_entry(t)[0] for t in draft.exclusions], what="exclusion")
    if not draft.targets:
        problems.append("give at least one target")
    if not draft.operator_name.strip():
        problems.append("operator name is required")
    problems += _session_problems(draft)
    problems += _exclude_problems(draft)
    if problems:
        raise DraftError(problems)
    raw = render_yaml(draft_to_data(draft, now), now)
    try:
        return parse_engagement(raw, path)
    except EngagementError as exc:
        lines = [line.strip() for line in str(exc).splitlines()[1:] if line.strip()]
        raise DraftError(lines or [str(exc)]) from exc


def engagement_file(data_dir: Path, engagement_id: str) -> Path:
    return data_dir / engagement_id / "engagement.yaml"


def build_in(data_dir: Path, draft: EngagementDraft, now: datetime) -> LoadedEngagement:
    """:func:`build` with the file placed in ``data_dir``. A generated id that is
    already taken gets a suffix (``-2``, ``-3``, ...); a chosen one is kept."""
    chosen = draft.engagement_id.strip()
    base = chosen or generate_id(draft, _local(now))
    engagement_id = base
    number = 1
    while not chosen and engagement_file(data_dir, engagement_id).exists():
        number += 1
        engagement_id = f"{base}-{number}"
    final = replace(draft, engagement_id=engagement_id)
    # The id is checked by the model before the path is ever used.
    return build(final, now, engagement_file(data_dir, engagement_id))


def write_engagement(loaded: LoadedEngagement) -> Path:
    """Write the file owner-only, next to the engagement's scan data. Never overwrites
    a different file: an engagement id names one agreement."""
    path = loaded.path
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if path.read_bytes() == loaded.raw:
            return path
        raise DraftError(
            [f"{path} already exists with other content; choose another engagement id"]
        ) from None
    with os.fdopen(fd, "wb") as out:
        out.write(loaded.raw)
    return path


# -- remembered answers -----------------------------------------------------------


@dataclass(slots=True)
class OperatorSettings:
    """What the operator typed last time, offered as defaults. No secrets."""

    operator_name: str = ""
    operator_contact: str = ""
    client: str = ""
    authorized_by_name: str = ""
    authorized_by_role: str = ""
    authorized_by_contact: str = ""
    language: str = "nb"
    profile: str = "basic"
    speed: str = "normal"
    # The path of the SSH credentials file last used in the web UI: a path,
    # never a secret (docs/ssh-ui.md).
    ssh_credentials_path: str = ""

    @classmethod
    def load(cls, path: Path) -> OperatorSettings:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        if not isinstance(data, dict):
            return cls()
        known = {f.name for f in fields(cls)}
        return cls(**{k: str(v) for k, v in data.items() if k in known and isinstance(v, str)})

    def save(self, path: Path) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(asdict(self), out, indent=2, ensure_ascii=False)

    def remember(self, draft: EngagementDraft) -> None:
        self.operator_name = draft.operator_name.strip()
        self.operator_contact = draft.operator_contact.strip()
        self.language = draft.language
        self.speed = draft.speed
        if draft.mode == "agreement":
            self.client = draft.client.strip()
            self.authorized_by_name = draft.authorized_by_name.strip()
            self.authorized_by_role = draft.authorized_by_role.strip()
            self.authorized_by_contact = draft.authorized_by_contact.strip()


def default_settings_path() -> Path:
    return Path.home() / ".sussus" / "operator.json"
