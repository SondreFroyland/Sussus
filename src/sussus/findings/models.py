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


type Condition = Literal["", "platform", "edition"]


class Matched(_Model):
    """What a version match compared: the same on every match of one product on a service,
    but for ``clean_version`` on those whose sources name no version."""

    name: str  # for people: "Grafana"
    version: str
    # The lowest later version that none of these matches is listed for, those whose sources
    # name no version left out: every release is listed for them, and theirs is "". So it is
    # when the data names none. A newer release can have vulnerabilities of its own.
    clean_version: str = ""


class ComponentSeen(_Model):
    """A product a check recognised on a service, in the version it read there."""

    host: str
    port: int | None
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    product: str  # "grafana:grafana" (CPE vendor:product), "npm:jquery"
    version: str  # "": recognised, version not read
    plugin_id: str
    # What matching used beside them, so that it can be done again (matching/stored.py).
    label: str = ""  # the product for people, "" when the check gave none
    edition: str = ""  # its CPE sw_edition, when the check knew it
    seen_at: str = ""  # where the version stood
    # The names by which the check saw it, as in ``Finding.sites``. Not kept for ``web-product``,
    # which asks by every name itself: ``ProgramSeen`` has them.
    sites: tuple[str, ...] = ()


def finding_id(host: str, proto: str, port: int | None, plugin_id: str, discriminator: str) -> str:
    """Stable id: the same issue on the same service gets the same id in every scan.

    That is what makes deduplication and scan-to-scan diffing possible.
    """
    key = "\x1f".join((host, proto, "" if port is None else str(port), plugin_id, discriminator))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


class ProgramSeen(_Model):
    """What a web service showed under one name, and what the checks of the program there
    answered (``plugins/programs.py``)."""

    host: str
    port: int
    proto: Literal["tcp", "udp"] = "tcp"
    site: str = ""  # the name asked; "": by address
    program: str = ""  # "": none was recognised
    product: str = ""  # as in ``ComponentSeen.product``; "" when it has no CPE name
    version: str = ""  # "": not read
    status: int  # of the start page
    checks: dict[str, str] = Field(default_factory=dict)  # check id: ``programs.Outcome``
    # Checks for which a later 401 on the start page means that a login was turned on. Where
    # no program was recognised: the checks whose program refuses with the 401 seen here.
    login_covers_all: tuple[str, ...] = ()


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
    # The product the finding is about, as in ``ComponentSeen.product`` ("npm:jquery", "php:php"):
    # one a check recognised, or the one a match on a version compared, also a service's own.
    # ``diff`` closes such a match only when a version of the product was read again, and the
    # report sums the matches up per product. Empty when there is none, and on findings from
    # before 2026-12-27.
    component: str = ""
    matched: Matched | None = None  # version matches only
    # Version matches only: no source says it without a condition that nobody saw met.
    # "platform": together with another component; "edition": for another edition only.
    condition: Condition = ""
    # Version matches only: the day a source last changed what it says of the CVE
    # ("2026-04-14"), "" when none says.
    changed: str = ""
    # A program whose version nobody read: its vulnerabilities in CISA's KEV.
    exploited_versions: tuple[str, ...] = ()
    # The names of the host by which the service showed this, "" among them when its address
    # did too: one port can show another site under each name. Empty: at the address only, but
    # a weakness of a recognised web program (``plugins/programs.py``) says "" then. Always
    # empty for ``web-product`` and the matches of a version it read: ``ProgramSeen`` has them.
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

    @property
    def only_at(self) -> str:
        """ " (a.test)" after the address, for what is there under a name only."""
        if not self.sites or "" in self.sites:
            return ""
        return f" ({', '.join(self.sites[:3])}{', ...' if len(self.sites) > 3 else ''})"

    def seen_again(self, when: datetime) -> Finding:
        return self.model_copy(update={"last_seen": when})
