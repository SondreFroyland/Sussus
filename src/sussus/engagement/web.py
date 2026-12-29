"""The engagement's ``web`` section: which web applications are tested, and how far.

Design and rules: ``docs/web-app-testing.md``. The section is part of the
engagement file, so the authoriser signs the level, the intrusive switch and
every listed target together with the scope. Whether a target's host is in
scope is checked by ``Engagement`` (it needs the scope); everything that can
be judged from the section alone is checked here.

Levels, each including the one before:

* ``off``      no web testing (the default: older engagement files are unchanged);
* ``passive``  a crawl inside each target's origin with GET, and page checks;
* ``active``   inert markers in GET parameters, and the headless browser;
* ``full``     submission of the forms listed under ``forms.allow``.

``intrusive: true`` adds the probes that make a target do something (sleep,
echo, fetch Sussus's callback URL, read a known file) at ``active`` and ``full``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal
from urllib.parse import SplitResult, urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from sussus.scope.targets import is_valid_hostname, normalize_hostname

type WebLevel = Literal["off", "passive", "active", "full"]
LEVELS: tuple[WebLevel, ...] = ("off", "passive", "active", "full")
MAX_URL = 300
MAX_PATH_RULE = 200

# A path rule: an absolute path prefix, plain ASCII, no query, fragment or space.
_PATH = r"/[\x21\x22\x24-\x3e\x40-\x7e]{0,199}"  # printable ASCII except "#" and "?"
PathRule = Annotated[str, StringConstraints(pattern=rf"^{_PATH}$", max_length=MAX_PATH_RULE)]


def level_rank(level: WebLevel) -> int:
    return LEVELS.index(level)


def lower_level(a: WebLevel, b: WebLevel) -> WebLevel:
    return a if level_rank(a) <= level_rank(b) else b


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


@dataclass(frozen=True, slots=True)
class Origin:
    """Scheme, host and port: what the crawler may request for one target."""

    scheme: Literal["http", "https"]
    host: str  # lower-case hostname, or an IP address in its compressed form
    port: int

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else f":{self.port}"
        return f"{self.scheme}://{host}{port}"


def _split_target_url(raw: str) -> tuple[SplitResult, Origin]:
    """Parse and check a target URL; raises ``ValueError`` with a reason."""
    if not raw.isascii() or any(c.isspace() for c in raw) or len(raw) > MAX_URL:
        raise ValueError(
            f"must be a plain ASCII URL of at most {MAX_URL} characters without spaces"
        )
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("must start with http:// or https://")
    if "@" in parts.netloc:
        raise ValueError("must not contain a user name or password")
    if parts.fragment or "#" in raw:
        raise ValueError("must not contain a fragment (#...)")
    if parts.query:
        raise ValueError("must not contain a query string: give the base path only")
    host = parts.hostname
    if not host:
        raise ValueError("has no host")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("has an invalid port") from None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = normalize_hostname(host)
        if not is_valid_hostname(name):
            raise ValueError(f"host {host!r} is not a valid hostname or IP address") from None
        host = name
    else:
        if parts.netloc.startswith("[") != (address.version == 6):
            raise ValueError("IPv6 addresses must be written in brackets")
        host = address.compressed
    if port == 0:
        raise ValueError("has an invalid port")
    default = 443 if scheme == "https" else 80
    return parts, Origin(scheme, host, port or default)  # type: ignore[arg-type]


class FormsConfig(_Model):
    # Path prefixes of form actions that level "full" may submit to. "*" means
    # every form found, and must be written out; it is listed at confirmation.
    allow: tuple[Annotated[str, StringConstraints(pattern=rf"^(\*|{_PATH})$")], ...] = ()


class WebTarget(_Model):
    url: str
    environment: Literal["production", "staging", "test"]
    max_pages: int = Field(default=100, ge=1, le=2000)
    max_depth: int = Field(default=3, ge=0, le=10)
    exclude: tuple[PathRule, ...] = Field(default=(), max_length=50)
    session: Literal["none", "cookie"] = "none"
    forms: FormsConfig = FormsConfig()

    @field_validator("url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        try:
            _split_target_url(value)
        except ValueError as exc:
            raise ValueError(f"web target url {value!r} {exc}") from None
        return value

    @property
    def origin(self) -> Origin:
        return _split_target_url(self.url)[1]

    @property
    def base_path(self) -> str:
        path = _split_target_url(self.url)[0].path or "/"
        return path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"

    @property
    def label(self) -> str:
        return f"{self.origin}{self.base_path}"


_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_BROADCAST = ipaddress.ip_address("255.255.255.255")


class WebCallback(_Model):
    # "auto": the scanner's own address on the route to each target.
    address: str = "auto"
    port: int = Field(default=0, ge=0, le=65535)

    @field_validator("address")
    @classmethod
    def _check_address(cls, value: str) -> str:
        if value == "auto":
            return value
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(
                "web.callback.address must be 'auto' or an IP address of this scanner"
            ) from None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            raise ValueError("web.callback.address: write an IPv4 address in its IPv4 form")
        if (
            address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address in _THIS_NETWORK
            or address == _BROADCAST
        ):
            raise ValueError(
                "web.callback.address must be an address the targets can reach "
                "(not loopback, link-local, multicast, reserved or unspecified)"
            )
        return address.compressed


class WebLimits(_Model):
    max_requests_per_target: int = Field(default=1000, ge=1, le=20000)
    active_requests_per_target: int = Field(default=400, ge=0, le=10000)
    form_submissions_per_target: int = Field(default=50, ge=0, le=500)
    # Total delay that timing probes may induce on one target, in seconds.
    time_probe_seconds: float = Field(default=120, ge=0, le=1800)
    # Pages crawled on each automatic target (level passive, HTTP services found).
    auto_target_pages: int = Field(default=50, ge=1, le=500)


@dataclass(frozen=True, slots=True)
class WebPlan:
    """What one scan does on the web: the engagement capped by the scan profile."""

    level: WebLevel
    intrusive: bool
    browser: bool
    auto_targets: bool
    targets: tuple[WebTarget, ...]

    @property
    def enabled(self) -> bool:
        return self.level != "off"

    @property
    def production_targets(self) -> tuple[WebTarget, ...]:
        """Production targets that get form submission or intrusive probes."""
        if self.level == "full" or self.intrusive:
            return tuple(t for t in self.targets if t.environment == "production")
        return ()

    def describe(self) -> str:
        if not self.enabled:
            return "web application testing: off"
        parts = [f"web application testing: level {self.level}"]
        if self.intrusive:
            parts.append("intrusive probes")
        if self.level in ("active", "full"):
            parts.append("headless browser" if self.browser else "no browser")
        listed = f"{len(self.targets)} listed target(s)"
        parts.append(f"{listed}, plus HTTP services found" if self.auto_targets else listed)
        return ", ".join(parts)

    def record(self) -> dict[str, object]:
        """JSON-native, for ``scan_info`` and the audit log."""
        return {
            "level": self.level,
            "intrusive": self.intrusive,
            "browser": self.browser,
            "auto_targets": self.auto_targets,
            "targets": [
                {"url": t.url, "environment": t.environment, "label": t.label} for t in self.targets
            ],
        }

    @classmethod
    def load(cls, data: Mapping[str, Any]) -> WebPlan:
        """The plan of a stored :meth:`record`, with its targets' default limits: enough
        to tell what a scan was to crawl, not to run it again."""
        return cls(
            level=data["level"],
            intrusive=bool(data.get("intrusive")),
            browser=bool(data.get("browser")),
            auto_targets=bool(data.get("auto_targets")),
            targets=tuple(
                WebTarget(url=t["url"], environment=t["environment"])
                for t in data.get("targets") or ()
            ),
        )


class WebConfig(_Model):
    level: WebLevel = "off"
    intrusive: bool = False
    browser: bool = True
    auto_targets: bool = True
    callback: WebCallback = WebCallback()
    targets: tuple[WebTarget, ...] = Field(default=(), max_length=50)
    limits: WebLimits = WebLimits()

    def excluded_at(self, hosts: Collection[str], port: int, site: str = "") -> tuple[str, ...]:
        """The paths never to be requested from the service on ``port`` of a host that is
        known as ``hosts`` (its address and its names). Asked by one name, ``site``, those of
        every application of that name count, and those of the host's applications on both
        80 and 443: one application often answers to all names, on http and https alike."""

        def same(at: int) -> bool:
            return at == port or (bool(site) and {at, port} == {80, 443})

        there = [
            t
            for t in self.targets
            if t.origin.host == site or (t.origin.host in hosts and same(t.origin.port))
        ]
        return tuple(dict.fromkeys(path for t in there for path in t.exclude))

    @model_validator(mode="after")
    def _consistent(self) -> WebConfig:
        if self.intrusive and self.level not in ("active", "full"):
            raise ValueError(
                "web.intrusive needs web.level 'active' or 'full'; intrusive probes are "
                "never sent at level 'passive'"
            )
        if self.level in ("active", "full") and not self.targets:
            raise ValueError(
                f"web.level {self.level!r} needs at least one entry in web.targets: "
                "markers are only sent to applications listed by name"
            )
        if self.level == "full" and not any(t.forms.allow for t in self.targets):
            raise ValueError(
                "web.level 'full' needs forms.allow on at least one target: "
                "only forms under a listed path are ever submitted"
            )
        labels = [t.label for t in self.targets]
        if len(set(labels)) != len(labels):
            raise ValueError("web.targets lists the same origin and base path twice")
        return self

    def plan(self, cap: WebLevel = "full", *, allow_intrusive: bool = True) -> WebPlan:
        """The web part of one scan: this section capped by a scan profile."""
        level = lower_level(self.level, cap)
        active = level in ("active", "full")
        return WebPlan(
            level=level,
            intrusive=self.intrusive and allow_intrusive and active,
            browser=self.browser and active,
            auto_targets=self.auto_targets and level != "off",
            targets=self.targets if level != "off" else (),
        )
