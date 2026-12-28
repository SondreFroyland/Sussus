"""The finding model shared by plugins, matching, storage and reports."""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    # No score or no product data. This is "we do not know", never "low risk".
    UNRATED = "unrated"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"  # vulnerable behaviour/configuration observed directly
    PROBABLE = "probable"  # more than one independent signal
    POSSIBLE = "possible"  # version match only; fixes may be back-ported


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CvssMetric(_Model):
    version: Literal["3.1", "4.0"]
    vector: str
    base_score: float = Field(ge=0, le=10)
    source: str  # who assigned it: "nvd", "cna:<name>", "adp:cisa", "plugin"


class Evidence(_Model):
    """An excerpt of what the target actually returned."""

    summary: str = Field(pattern=r"\S")  # every finding states what was seen
    excerpt: str = ""
    request: str = ""
    redacted: bool = False


class Reference(_Model):
    url: str
    title: str = ""


type CheckStatus = Literal["ran", "no_result", "error", "not_run"]


REST = "*"  # in ``CheckRun.moved_to``


class CheckRun(_Model):
    """One check against one service, and whether it gave an answer.

    ``ran`` is the only status under which a missing finding means "not
    present": ``diff`` calls a finding closed only then.
    """

    host: str
    port: int | None
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    plugin_id: str
    status: CheckStatus
    detail: str = ""
    # The name the service was asked by; empty: its address (``plugins/engine.py``).
    site: str = ""
    # Where answers sent the check instead, when the site itself is there: path asked for ->
    # "https://www.example.org:443", with ``REST`` for every path not named. The run for that
    # name and port, if there is one, tells what this one could not. ``status`` is this
    # service's own answer, so it stands for the paths that were not sent on.
    moved_to: dict[str, str] = Field(default_factory=dict)


def finding_id(host: str, proto: str, port: int | None, plugin_id: str, discriminator: str) -> str:
    """Stable id: the same issue on the same service gets the same id in every scan.

    That is what makes deduplication and scan-to-scan diffing possible.
    """
    key = "\x1f".join((host, proto, "" if port is None else str(port), plugin_id, discriminator))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


class Finding(_Model):
    id: str
    host: str
    hostname: str | None = None
    port: int | None = None
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    plugin_id: str
    title: str
    severity: Severity
    severity_source: str = Field(pattern=r"\S")  # who rated it: "plugin", "nvd", ...
    cvss: tuple[CvssMetric, ...] = ()
    cve: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    kev: bool = False
    epss: float | None = Field(default=None, ge=0, le=1)
    confidence: Confidence
    evidence: Evidence
    description: str = ""
    remediation: str = ""
    references: tuple[Reference, ...] = ()
    # The check whose observation this finding derives from, when that is not
    # ``plugin_id`` itself: a version match on a component (a JavaScript
    # library) that check ``via`` found. ``diff`` needs both to have run.
    via: str = ""
    # The product the finding is about: "npm:jquery", or vendor and product of a CPE
    # ("php:php"). On a check's own finding, on those derived from it and on those from a
    # service's version. Empty when there is none, and on findings from before 2026-12-27.
    component: str = ""
    # The names of the host by which the service showed this, "" among them when its
    # address did too. Empty: at the address only.
    sites: tuple[str, ...] = ()
    # Web findings only: the web target (origin and base path) and the page or
    # form the finding is about, query values masked. ``diff`` uses both.
    web_target: str = ""
    location: str = ""
    # Web probe findings only (level 2 and up): the query parameter probed.
    parameter: str = ""
    first_seen: AwareDatetime
    last_seen: AwareDatetime

    @property
    def shown_as(self) -> str:
        """``sites`` for a report, with the address itself for ""; empty: at the address."""
        return ", ".join(name or self.host for name in self.sites)

    @classmethod
    def new_id(
        cls, host: str, proto: str, port: int | None, plugin_id: str, discriminator: str = ""
    ) -> str:
        return finding_id(host, proto, port, plugin_id, discriminator)

    def seen_again(self, when: datetime) -> Finding:
        return self.model_copy(update={"last_seen": when})
