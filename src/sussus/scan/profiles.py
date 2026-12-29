"""Scan profiles: named choices of ports and checks ("what kind of test").

A profile decides *how much* is done to targets that the engagement file
already allows; it never widens scope. The built-in profiles cover the usual
kinds of test (discovery only, quick, basic, full, web, TLS, infrastructure).
Operators can add their own as YAML files in a profiles directory; those go
through the same strict YAML loader as engagement files.

The profile used is recorded with each scan and in the audit log, and a
stopped scan resumes only with the profile it started with.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from sussus.engagement.models import load_strict_yaml
from sussus.engagement.ssh import SshLevel
from sussus.engagement.web import WebLevel
from sussus.plugins.api import Category, Plugin
from sussus.plugins.programs import PRODUCT_CHECK
from sussus.scan.plan import PlanError, parse_ports

CATEGORIES: tuple[Category, ...] = ("web", "tls", "ssh", "service", "smb", "rdp", "dns", "other")
DEFAULT_PROFILE = "basic"

ProfileId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")]
PluginId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")]


class ProfileError(Exception):
    """A profile is invalid, unknown, or selects nothing."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ProfileText(_Model):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80)]
    description: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] = ""


class CheckSelection(_Model):
    """Which check plugins run. ``categories`` "all" or a list; ``include`` adds
    single checks, ``exclude`` removes them (exclude wins)."""

    enabled: bool = True
    categories: Literal["all"] | tuple[Category, ...] = "all"
    include: tuple[PluginId, ...] = ()
    exclude: tuple[PluginId, ...] = ()


class ScanProfile(_Model):
    id: ProfileId
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=80)]
    description: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] = ""
    translations: Mapping[Literal["nb"], ProfileText] = Field(default_factory=dict)
    ports: str = "top-1000+checks"  # as the default profile
    checks: CheckSelection = CheckSelection()
    skip_discovery: bool = False
    # Web application testing: the highest level this profile allows. The
    # engagement's web section decides what is authorised; a profile can only
    # lower it for one run ("full" leaves the engagement's level as it is).
    web: WebLevel = "full"
    # False turns the engagement's intrusive probes off for this run.
    web_intrusive: bool = True
    # Authenticated SSH: the highest level this profile allows, as for web
    # ("config" leaves the engagement's level as it is).
    ssh: SshLevel = "config"

    @field_validator("ports")
    @classmethod
    def _valid_ports(cls, value: str) -> str:
        try:
            return parse_ports(value).raw
        except PlanError as exc:
            raise ValueError(str(exc)) from exc

    def text(self, lang: str) -> ProfileText:
        """Name and description in ``lang`` ("nb" or "en"), English as the fallback."""
        if lang == "nb" and "nb" in self.translations:
            return self.translations["nb"]
        return ProfileText(name=self.name, description=self.description)

    def record(self) -> dict[str, Any]:
        """JSON-native form for the store and the audit log."""
        return self.model_dump(mode="json")


def _builtin(
    id_: str,
    name: str,
    description: str,
    nb_name: str,
    nb_description: str,
    *,
    ports: str,
    checks: CheckSelection,
    web: WebLevel = "full",
    ssh: SshLevel = "config",
) -> ScanProfile:
    return ScanProfile(
        id=id_,
        name=name,
        description=description,
        translations={"nb": ProfileText(name=nb_name, description=nb_description)},
        ports=ports,
        checks=checks,
        web=web,
        ssh=ssh,
    )


WEB_PORTS = "80,443,3000,5000,8000,8008,8080,8081,8443,8888,9000,9443"
TLS_PORTS = "443,465,636,853,990,993,995,3389,5986,8443,9443"

BUILTIN_PROFILES: tuple[ScanProfile, ...] = (
    _builtin(
        "discovery",
        "Host discovery",
        "Which hosts are up, which common ports are open and what runs there. "
        "Versions are matched against the local vulnerability database; no checks run.",
        "Vertsoppdagelse",
        "Hvilke verter er oppe, hvilke vanlige porter er åpne og hva som kjører der. "
        "Versjoner sjekkes mot den lokale sårbarhetsdatabasen; ingen sjekker kjøres.",
        ports="top-100",
        checks=CheckSelection(enabled=False),
        web="off",
        ssh="off",
    ),
    _builtin(
        "quick",
        "Quick scan",
        "The 100 most common ports and every check. A first look in a few minutes.",
        "Rask skann",
        "De 100 vanligste portene og alle sjekker. En første titt på noen få minutter.",
        ports="top-100",
        checks=CheckSelection(),
        web="passive",
        ssh="off",
    ),
    _builtin(
        "basic",
        "Basic network scan",
        "The 1000 most common ports, the ports the checks are for, and every check. The "
        "recommended default.",
        "Grunnleggende nettverksskann",
        "De 1000 vanligste portene, portene sjekkene er laget for, og alle sjekker. Anbefalt "
        "standard.",
        ports="top-1000+checks",
        checks=CheckSelection(),
    ),
    _builtin(
        "full",
        "Full scan",
        "Every TCP port (1-65535) and every check. Thorough, and slow on many hosts.",
        "Full skann",
        "Alle TCP-porter (1-65535) og alle sjekker. Grundig, men tar tid på mange verter.",
        ports="1-65535",
        checks=CheckSelection(),
    ),
    _builtin(
        "web",
        "Web applications",
        "Common web ports; web server, web application and TLS checks.",
        "Webapplikasjoner",
        "Vanlige webporter; sjekker for webserver, webapplikasjon og TLS.",
        ports=WEB_PORTS,
        checks=CheckSelection(categories=("web", "tls")),
        ssh="off",
    ),
    _builtin(
        "tls",
        "TLS/SSL",
        "Ports that usually speak TLS; certificate, protocol and cipher checks only.",
        "TLS/SSL",
        "Porter som vanligvis bruker TLS; bare sjekker av sertifikat, protokoll og chiffer.",
        ports=TLS_PORTS,
        checks=CheckSelection(categories=("tls",)),
        web="off",
        ssh="off",
    ),
    _builtin(
        "infrastructure",
        "Infrastructure and services",
        "The 1000 most common ports and those the checks are for; SSH, SMB, RDP, DNS and "
        "exposed service checks (databases, caches, file sharing, remote access).",
        "Infrastruktur og tjenester",
        "De 1000 vanligste portene og portene sjekkene er laget for; sjekker for SSH, SMB, "
        "RDP, DNS og eksponerte tjenester (databaser, cacher, fildeling, fjerntilgang).",
        ports="top-1000+checks",
        checks=CheckSelection(categories=("ssh", "smb", "rdp", "dns", "service")),
        web="off",
    ),
    _builtin(
        "inventory",
        "SSH inventory",
        "Host discovery and port 22, then the authenticated SSH stage only: OS, kernel and "
        "installed packages, and on Windows the version, the updates and the list of installed "
        "programs, of the hosts the engagement's ssh section names. Needs "
        "--ssh-credentials; give --ports for an SSH port other than 22.",
        "SSH-inventar",
        "Vertsoppdagelse og port 22, deretter bare det autentiserte SSH-steget: OS, kjerne og "
        "installerte pakker, og på Windows versjonen, oppdateringene og listen over installerte "
        "programmer, på vertene som engasjementets ssh-del nevner. Krever "
        "--ssh-credentials; bruk --ports for en annen SSH-port enn 22.",
        ports="22",
        checks=CheckSelection(enabled=False),
        web="off",
    ),
)
BUILTIN_IDS = frozenset(p.id for p in BUILTIN_PROFILES)


def _format_errors(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}" for err in exc.errors()
    )


def parse_profile(raw: bytes | str, source: str) -> ScanProfile:
    try:
        data = load_strict_yaml(raw)
    except yaml.YAMLError as exc:
        raise ProfileError(f"{source}: not valid YAML: {exc}") from exc
    except RecursionError as exc:
        raise ProfileError(f"{source}: nested too deeply") from exc
    if not isinstance(data, dict):
        raise ProfileError(f"{source}: expected a YAML mapping at the top level")
    try:
        return ScanProfile.model_validate(data)
    except ValidationError as exc:
        raise ProfileError(f"{source}: invalid profile: {_format_errors(exc)}") from exc


def load_profiles(directory: Path | None) -> dict[str, ScanProfile]:
    """Built-in profiles, then ``<directory>/<id>.yaml`` files (a missing directory is empty)."""
    profiles = {p.id: p for p in BUILTIN_PROFILES}
    if directory is None or not directory.is_dir():
        return profiles
    for path in sorted(directory.glob("*.yaml")):
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ProfileError(f"cannot read {path}: {exc.strerror or exc}") from exc
        profile = parse_profile(raw, str(path))
        if profile.id in BUILTIN_IDS:
            raise ProfileError(f"{path}: id {profile.id!r} is a built-in profile; choose another")
        if profile.id != path.stem:
            raise ProfileError(f"{path}: the file must be named after its id ({profile.id}.yaml)")
        profiles[profile.id] = profile
    return profiles


def get_profile(profiles: Mapping[str, ScanProfile], profile_id: str) -> ScanProfile:
    try:
        return profiles[profile_id]
    except KeyError:
        raise ProfileError(
            f"unknown profile {profile_id!r}; choose from: {', '.join(profiles)}"
        ) from None


def profile_to_yaml(profile: ScanProfile) -> str:
    header = "# Sussus scan profile. Edit with care: `sussus profiles show <id>` validates it.\n"
    data = profile.model_dump(mode="json", exclude_defaults=False)
    if not data["translations"]:
        del data["translations"]
    return header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def save_profile(directory: Path, profile: ScanProfile) -> Path:
    """Write a custom profile to ``<directory>/<id>.yaml`` (replacing an older version)."""
    if profile.id in BUILTIN_IDS:
        raise ProfileError(f"{profile.id!r} is a built-in profile and cannot be changed")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / f"{profile.id}.yaml"
    tmp = path.with_suffix(".yaml.tmp")
    tmp.write_text(profile_to_yaml(profile), encoding="utf-8")
    tmp.replace(path)
    return path


def delete_profile(directory: Path, profile_id: str) -> None:
    if profile_id in BUILTIN_IDS:
        raise ProfileError(f"{profile_id!r} is a built-in profile and cannot be deleted")
    path = directory / f"{profile_id}.yaml"
    if not path.is_file():
        raise ProfileError(f"no custom profile {profile_id!r}")
    path.unlink()


def select_plugins(plugins: Sequence[Plugin], profile: ScanProfile) -> list[Plugin] | None:
    """The plugins ``profile`` runs, or None when it runs no checks.

    Unknown ids in ``include``/``exclude`` are an error (a typo would otherwise
    silently change what is tested), and so is a selection that is empty. The checks of
    recognised web programs come with ``web-product``, which finds the programs: excluding
    it leaves them out, but one that ``include`` names by id is then an error.
    """
    selection = profile.checks
    if not selection.enabled:
        return None
    known = {p.meta.id for p in plugins}
    unknown = sorted((set(selection.include) | set(selection.exclude)) - known)
    if unknown:
        raise ProfileError(f"profile {profile.id!r} names unknown check(s): {', '.join(unknown)}")
    chosen = [
        p
        for p in plugins
        if (selection.categories == "all" or p.meta.category in selection.categories)
        or p.meta.id in selection.include
    ]
    excluded = set(selection.exclude)
    chosen = [p for p in chosen if p.meta.id not in excluded]
    of_programs = {p.meta.id for p in chosen if p.meta.program}
    if of_programs and PRODUCT_CHECK not in {p.meta.id for p in chosen}:
        if PRODUCT_CHECK not in excluded:
            wanted = {p.meta.id for p in chosen} | {PRODUCT_CHECK}
            chosen = [p for p in plugins if p.meta.id in wanted]
        elif named := sorted(of_programs & set(selection.include)):
            raise ProfileError(
                f"profile {profile.id!r} excludes {PRODUCT_CHECK}, which these checks need to "
                f"find their program: {', '.join(named)}"
            )
        else:
            chosen = [p for p in chosen if not p.meta.program]
    if not chosen:
        raise ProfileError(f"profile {profile.id!r} selects no checks")
    return chosen


def count_by_category(plugins: Iterable[Plugin]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for plugin in plugins:
        counts[plugin.meta.category] = counts.get(plugin.meta.category, 0) + 1
    return counts
