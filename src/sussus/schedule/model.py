"""A schedule: one confirmed, recurring scan of an engagement (docs/scheduled-scans.md).

The human act is ``sussus schedule add``: the operator types the engagement id and
``schedule``. The file written then binds the confirmation to the engagement file's
hash and the profile's hash; every run (``sussus schedule run``) checks that nothing
changed, that the confirmation has not expired, and that the engagement window and
the schedule's own daily hours are open. Pure code: no I/O beyond the schedule's own
files.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from sussus.findings.models import Severity

# A confirmation holds at most this long (the owner's choice, 2026-12-08), and never
# past the engagement window's end.
MAX_CONFIRMATION = timedelta(days=90)
# Two runs of one schedule closer together than this: the second is refused.
MIN_INTERVAL = timedelta(hours=1)
# A notice warns this long before a schedule expires and when the database is older.
WARN_BEFORE_EXPIRY = timedelta(days=7)
DB_AGE_WARNING = timedelta(days=7)

NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_EVERY = re.compile(r"(daily|(?:mon|tue|wed|thu|fri|sat|sun)(?:,(?:mon|tue|wed|thu|fri|sat|sun))*)"
                    r" ([01][0-9]|2[0-3]):([0-5][0-9])")  # fmt: skip
_HOURS = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])")


class ScheduleError(ValueError):
    """A schedule file or setting that cannot be used."""


@dataclass(frozen=True, slots=True)
class Every:
    """When the operating system's scheduler starts a run: ``daily 02:30`` or
    ``mon,thu 02:30`` (local time)."""

    days: tuple[str, ...]  # empty: every day
    at: time

    @classmethod
    def parse(cls, text: str) -> Every:
        match = _EVERY.fullmatch(text.strip().lower())
        if match is None:
            raise ScheduleError(
                f"--every {text!r}: give 'daily HH:MM' or days such as 'mon,thu HH:MM'"
            )
        days = () if match[1] == "daily" else tuple(dict.fromkeys(match[1].split(",")))
        return cls(tuple(sorted(days, key=DAYS.index)), time(int(match[2]), int(match[3])))

    def __str__(self) -> str:
        return f"{'daily' if not self.days else ','.join(self.days)} {self.at:%H:%M}"


@dataclass(frozen=True, slots=True)
class Hours:
    """The local hours in which a run may be in progress: ``01:00-06:00``; an end
    before the start crosses midnight (``22:00-06:00``)."""

    start: time
    end: time

    @classmethod
    def parse(cls, text: str) -> Hours:
        match = _HOURS.fullmatch(text.strip())
        if match is None:
            raise ScheduleError(f"--hours {text!r}: give 'HH:MM-HH:MM' (local time)")
        start, end = time(int(match[1]), int(match[2])), time(int(match[3]), int(match[4]))
        if start == end:
            raise ScheduleError("--hours: the start and the end are the same")
        return cls(start, end)

    def __str__(self) -> str:
        return f"{self.start:%H:%M}-{self.end:%H:%M}"

    def remaining(self, local: datetime) -> timedelta | None:
        """Time left in the hours at ``local`` (an aware local time), None when outside."""
        now = local.time().replace(tzinfo=None)
        day = local.replace(hour=0, minute=0, second=0, microsecond=0)
        end = day.replace(hour=self.end.hour, minute=self.end.minute)
        if self.start < self.end:
            inside = self.start <= now < self.end
        else:  # across midnight
            inside = now >= self.start or now < self.end
            if now >= self.start:
                end += timedelta(days=1)
        return end - local if inside else None

    def covers(self, every: Every) -> bool:
        """Whether a run started at ``every`` begins inside these hours."""
        probe = datetime(2026, 1, 5, every.at.hour, every.at.minute, tzinfo=UTC)
        return self.remaining(probe) is not None


# The number of the list that `add` shows of what a login runs. It grows when a level that a
# schedule may already have starts to read more. 1: level config on Windows hosts. 2: the
# list of installed programs on Windows hosts, at every level. 3: the versions of SQL Server
# and Office there, which that list does not show.
LOGIN_LIST = 3


class Confirmation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    os_user: str
    operator: str
    at: datetime
    login_list: int = 0  # the LOGIN_LIST that was shown; 0: none, as before it was kept


class Notify(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    min_severity: Severity = Severity.MEDIUM
    toast: bool = True


class Schedule(BaseModel):
    """What ``schedule.yaml`` holds. Paths are absolute: Task Scheduler starts runs
    from its own working directory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    engagement_id: str
    engagement_file: str
    engagement_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    profile: str
    profile_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    ports: str | None = None
    engine: Literal["auto", "nmap", "connect"] = "auto"
    ssh_credentials: str | None = None
    data_dir: str
    audit_dir: str
    db: str
    profiles_dir: str
    every: str
    hours: str
    expires: datetime
    notify: Notify = Notify()
    confirmed: Confirmation

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not NAME.fullmatch(value):
            raise ValueError("a schedule name is 1-40 of a-z, 0-9, '-' and '_'")
        return value

    @field_validator("every")
    @classmethod
    def _every(cls, value: str) -> str:
        return str(Every.parse(value))

    @field_validator("hours")
    @classmethod
    def _hours(cls, value: str) -> str:
        return str(Hours.parse(value))

    @field_validator("expires")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("expires needs a time zone")
        return value

    @property
    def cadence(self) -> Every:
        return Every.parse(self.every)

    @property
    def window(self) -> Hours:
        return Hours.parse(self.hours)

    def record(self) -> dict[str, Any]:
        """For the audit log (JSON-native)."""
        data: dict[str, Any] = json.loads(self.model_dump_json())
        return data


def profile_sha256(record: dict[str, Any]) -> str:
    """The hash of a profile as ``ScanProfile.record()`` gives it."""
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def expiry(confirmed_at: datetime, window_end: datetime, wanted: datetime | None) -> datetime:
    """The earliest of 90 days, the engagement window's end and the operator's date."""
    limit = min(confirmed_at + MAX_CONFIRMATION, window_end)
    return limit if wanted is None else min(limit, wanted)


# -- files ----------------------------------------------------------------------------


def schedule_dir(data_dir: Path, engagement_id: str) -> Path:
    return data_dir / engagement_id / "schedules"


def schedule_path(data_dir: Path, engagement_id: str, name: str) -> Path:
    if not NAME.fullmatch(name):
        raise ScheduleError(f"schedule name {name!r}: 1-40 of a-z, 0-9, '-' and '_'")
    return schedule_dir(data_dir, engagement_id) / f"{name}.yaml"


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)
    temp.replace(path)


def save(path: Path, schedule: Schedule) -> None:
    text = yaml.safe_dump(schedule.record(), sort_keys=False, allow_unicode=True)
    _write_private(path, "# Written by `sussus schedule add`; edit nothing by hand.\n" + text)


def load(path: Path) -> Schedule:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScheduleError(f"cannot read {path}: {exc.strerror or exc}") from None
    except yaml.YAMLError as exc:
        raise ScheduleError(f"{path} is not valid YAML: {exc}") from None
    try:
        return Schedule.model_validate(data)
    except ValueError as exc:
        raise ScheduleError(f"{path}: {exc}") from None


def all_schedules(data_dir: Path, engagement_id: str) -> list[tuple[Path, Schedule | str]]:
    """Every schedule file of an engagement, or why it cannot be read."""
    folder = schedule_dir(data_dir, engagement_id)
    found: list[tuple[Path, Schedule | str]] = []
    for path in sorted(folder.glob("*.yaml")) if folder.is_dir() else ():
        try:
            found.append((path, load(path)))
        except ScheduleError as exc:
            found.append((path, str(exc)))
    return found


def state_path(path: Path) -> Path:
    return path.with_name(path.stem + ".state.json")


def last_run(path: Path) -> datetime | None:
    """When the schedule's last run started (its state file), or None."""
    try:
        data = json.loads(state_path(path).read_text(encoding="utf-8"))
        return datetime.fromisoformat(data["last_run"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def mark_run(path: Path, when: datetime, scan_id: str | None) -> None:
    _write_private(
        state_path(path), json.dumps({"last_run": when.isoformat(), "scan_id": scan_id}) + "\n"
    )


# -- the checks of every run --------------------------------------------------------


# `add` refuses a name that exists.
_AGAIN = "it again: sussus schedule remove, then sussus schedule add"


def _reads_more(schedule: Schedule, login_level: str) -> str:
    """What the login of a schedule has begun to read since its list was shown."""
    shown = schedule.confirmed.login_list
    more, notes = [], ["docs/ssh-windows-programs.md"]
    if login_level == "config" and shown < 1:
        more.append("settings")
        notes.insert(0, "docs/ssh-windows-config.md")
    if shown < 2:
        more.append("the list of installed programs")
    more.append("the versions of SQL Server and Office")
    what = f"{', '.join(more[:-1])} and {more[-1]}" if len(more) > 1 else more[0]
    return f"reads more on Windows hosts: {what} ({', '.join(notes)})"


def refusal(
    schedule: Schedule,
    *,
    now: datetime,
    engagement_sha256: str,
    profile_hash: str | None,
    window_state: str,
    previous_run: datetime | None,
    login_level: str | None = None,
) -> str | None:
    """Why ``schedule`` may not run now, or None. ``now`` is aware. ``login_level``: the level
    of its SSH logins, None when it logs in nowhere."""
    if now >= schedule.expires:
        return (
            f"the schedule expired on {schedule.expires.isoformat(timespec='minutes')}: confirm "
            + _AGAIN
        )
    if engagement_sha256 != schedule.engagement_sha256:
        return (
            "the engagement file changed since the schedule was confirmed: check it and confirm "
            + _AGAIN
        )
    if profile_hash is None:
        return f"profile {schedule.profile!r} no longer exists"
    if login_level is not None and schedule.confirmed.login_list < LOGIN_LIST:
        return (
            f"since the schedule was confirmed, its SSH login {_reads_more(schedule, login_level)}."
            " The engagement does not say which hosts are Windows, so this holds for every "
            "schedule that logs in. Nothing was scanned: read what the login runs and confirm "
            + _AGAIN
        )
    if profile_hash != schedule.profile_sha256:
        return (
            f"profile {schedule.profile!r} changed since the schedule was confirmed, in its file "
            "or with a new version of Sussus (sussus profiles show): check it and confirm " + _AGAIN
        )
    if window_state != "open":
        return f"the engagement's time window is '{window_state}'"
    if schedule.window.remaining(now.astimezone()) is None:
        return f"outside the schedule's hours ({schedule.hours}, local time)"
    if previous_run is not None and now - previous_run < MIN_INTERVAL:
        return "the last run started less than an hour ago"
    return None
