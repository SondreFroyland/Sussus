"""What a scan could not tell about a Windows host's updates and settings, from the stored
records.

``findings/verdict.py`` never calls a host with a gap "most likely not vulnerable", and the
report names the gaps. The network's guesses about a host with a login are gone, so nothing
else would show that a question is open (docs/ssh-windows.md 6.6).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Literal

from sussus.discovery.models import Host
from sussus.findings.models import Finding
from sussus.matching.distro import HostMatch
from sussus.matching.windows import EOL_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import FIRST_UPDATED, server_version
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.ssh.inventory import LOGGED_IN
from sussus.ssh.windows_settings import judge, settings_of

# The CVEs these leave open are open on this host only. The other reasons hold for every
# host of its kind, whatever Sussus reads.
_NOT_READ = frozenset({"kind_unknown", "no_build"})


def _dict(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def whole_login(record: Mapping[str, Any]) -> bool:
    """Whether the login could answer everything. On Windows it can break off, a command can
    give no answer, or the package list can leave open which updates the host takes."""
    if record.get("status") != LOGGED_IN:
        return False
    if record.get("platform") != "windows":
        return True
    matching = _dict(record.get("matching"))
    updates = _dict(matching.get("updates"))
    if record.get("inventory_complete") is False or _dotnet_unread(matching):
        return False
    if _kind_unknown(updates):
        return False
    return bool(updates.get("checked")) or updates.get("reason") == "release_not_covered"


def _kind_unknown(updates: Mapping[str, Any]) -> bool:
    return any(_dict(u).get("why") == "kind_unknown" for u in updates.get("undecided") or [])


def _dotnet_unread(matching: Mapping[str, Any]) -> bool:
    return _dict(matching.get("dotnet")).get("reason") == "not_read"


def read_another(finding: Finding, record: Mapping[str, Any], before: Mapping[str, Any]) -> bool:
    """Whether the login of ``before`` read another build, or another .NET Framework update,
    than the login of ``record`` that ``finding`` is from: the host did not have it then,
    whatever else that login left open."""
    if before.get("status") != LOGGED_IN:
        return False
    if finding.plugin_id == UPDATE_PLUGIN_ID:
        now, then = _dict(record.get("windows")), _dict(before.get("windows"))
        seen = (then.get("build"), then.get("revision"))
        return None not in seen and seen != (now.get("build"), now.get("revision"))
    if finding.plugin_id == DOTNET_PLUGIN_ID:
        was, judged = (_dict(_dict(r.get("matching")).get("dotnet")) for r in (before, record))
        # With an older update beside it, either of the two can be the one that ran.
        updates = (was.get("revision"), was.get("older_revision"))
        return bool(was.get("checked")) and judged.get("revision") not in updates
    return False


def _kev_known(record: Mapping[str, Any], part: str) -> bool:
    return _dict(_dict(record.get("matching")).get(part)).get("exploited") is not None


def says_no_more(
    finding: Finding, record: Mapping[str, Any], known: Finding, before: Mapping[str, Any]
) -> bool:
    """Whether ``finding``, of a login that did not read everything or of a scan without CISA's
    catalogue or with older data from Microsoft, says nothing that ``known`` of an earlier scan
    did not: the same kind of finding for the same build, or for the same update of .NET
    Framework. Its id names the exploited CVEs, and such a scan leaves some of them open."""
    part = {UPDATE_PLUGIN_ID: "updates", DOTNET_PLUGIN_ID: "dotnet"}.get(finding.plugin_id)
    if (
        part is None
        or (finding.host, finding.plugin_id) != (known.host, known.plugin_id)
        or (
            whole_login(record)
            and _kev_known(record, part)
            and not older_data(*(_dict(r.get("matching")) for r in (before, record)))
        )
    ):
        return False
    builds, exploited = [], []
    for f, r in ((finding, record), (known, before)):
        windows, judged = _dict(r.get("windows")), _dict(_dict(r.get("matching")).get(part))
        # .NET Framework is the same one also when Windows itself was updated.
        seen, name = (windows, "build") if part == "updates" else (judged, "version")
        builds.append((seen.get(name), seen.get("revision")))
        exploited.append(set(f.cve[: judged.get("exploited") or 0]))  # they come first
    known_build = builds[0][0] is not None
    return known_build and builds[0] == builds[1] and exploited[0] <= exploited[1]


def esu_not_read(f: Finding, record: Mapping[str, Any], before: Mapping[str, Any]) -> bool:
    """Whether an end-of-life finding is there only because its login did not read enough to
    see the Extended Security Updates that the login of ``before`` saw."""
    if f.plugin_id != EOL_PLUGIN_ID or not f.via.startswith("ssh:"):
        return False
    then, now = (_dict(r.get("matching")) for r in (before, record))
    return then.get("esu") is True and now.get("esu") is None


def left_open_unread(record: Mapping[str, Any], cves: Iterable[str]) -> bool:
    """Whether the login said nothing of these CVEs only because it did not read enough:
    they are open for no reason of the host's or of the data's."""
    matching = _dict(record.get("matching"))
    updates = _dict(matching.get("updates"))
    if record.get("status") != LOGGED_IN or not updates.get("checked"):
        return True
    whole, no_dotnet = record.get("inventory_complete") is not False, _dotnet_unread(matching)
    if whole and not no_dotnet:
        return False
    answered = _dict(matching.get("answered"))
    why = {u.get("cve"): u.get("why") for u in map(_dict, updates.get("undecided") or [])}
    return all(
        (why[cve] == "kind_unknown" and not whole) if cve in why else no_dotnet
        for cve in cves
        if cve not in answered
    )


def older_data(before: Mapping[str, Any], now: Mapping[str, Any]) -> bool:
    """Whether the ``matching`` record ``now`` rests on older data from Microsoft than
    ``before``."""
    months = [str(_dict(m.get("updates")).get("source_month") or "") for m in (before, now)]
    return months[1] < months[0]


def judged_more(earlier: Mapping[str, Any], match: HostMatch) -> bool:
    """Whether an earlier round of the scan judged something of a Windows host that this
    one could not, with a database that has lost a source or has older data. Without CISA's
    catalogue a finding would lose its exploited CVEs, and its id."""
    if earlier.get("eol_checked") and not match.eol_checked:
        return True
    if older_data(earlier, match.record()):
        return True
    now = {"updates": match.updates or {}, "dotnet": match.dotnet or {}}
    return any(
        (earlier.get(part) or {}).get("checked")
        and (
            not judged.get("checked")
            or (judged.get("exploited") is None and earlier[part].get("exploited") is not None)
        )
        for part, judged in now.items()
    )


def openssh_untold(
    host: Host, record: Mapping[str, Any] | None, findings: Iterable[Finding]
) -> dict[int, Literal["no_login", "not_windows_own", "not_matched"]]:
    """Ports of the host's OpenSSH servers for Windows whose updates the scan does not know.

    A server that says less than 9.5 lacks its updates, which is a finding of its own. Only a
    scan without a vulnerability database, or from before phase W2, has not made it. Every
    server since October 2024 says 9.5 or higher, whatever later updates it has."""
    told = {f.port for f in findings if (f.host, f.plugin_id) == (host.address, OPENSSH_PLUGIN_ID)}
    record = record or {}
    judged = _dict(_dict(record.get("matching")).get("updates")).get("checked")
    logged_in = record.get("status") == LOGGED_IN and judged
    # Windows' own server gets its updates with Windows, and has said 9.5 since then.
    own = bool(_dict(record.get("windows")).get("openssh_packages"))
    untold: dict[int, Literal["no_login", "not_windows_own", "not_matched"]] = {}
    for s in host.services:
        version = server_version(s) if s.proto == "tcp" and s.state == "open" else None
        if version is None:
            continue
        if version < FIRST_UPDATED:
            if s.port not in told:
                untold[s.port] = "not_matched"
        elif not logged_in:
            untold[s.port] = "no_login"
        elif not own or version != FIRST_UPDATED:
            untold[s.port] = "not_windows_own"
    return untold


def windows_gaps(
    host: Host,
    record: Mapping[str, Any] | None,
    findings: Iterable[Finding],
    dismissed: Iterable[Finding] = (),
) -> tuple[str, ...]:
    """The checks that could not tell, as ``findings/verdict.py`` names them. ``findings``:
    all that the scan made, also those the operator set aside, and what was found after it
    (``report/since.py``). ``dismissed``: later ones that are false positives. Such a one
    answers for the OpenSSH server, which is right or wrong as a whole. Of a host's updates
    it does not say what else could not be told."""
    findings = list(findings)
    answered = [*findings, *dismissed]
    gaps = [f"{OPENSSH_PLUGIN_ID} ({port})" for port in openssh_untold(host, record, answered)]
    if record is None or record.get("platform") != "windows" or record.get("status") != LOGGED_IN:
        return tuple(gaps)
    matching = _dict(record.get("matching"))
    updates, dotnet = _dict(matching.get("updates")), _dict(matching.get("dotnet"))
    undecided = [_dict(u) for u in updates.get("undecided") or []]
    # Matched later only: the record is that of a scan without a vulnerability database.
    told = {f.plugin_id for f in findings if f.host == host.address}
    if (
        (not updates.get("checked") and UPDATE_PLUGIN_ID not in told)
        or updates.get("undecided_exploited")
        or updates.get("data_ends")
        or any(u.get("why") in _NOT_READ for u in undecided)
    ):
        gaps.append(UPDATE_PLUGIN_ID)
    checked = dotnet.get("checked") or DOTNET_PLUGIN_ID in told
    if (dotnet.get("undecided") or not checked) and dotnet.get("reason") != "in_windows":
        gaps.append(DOTNET_PLUGIN_ID)
    return (*gaps, *settings_gaps(record))


def settings_gaps(record: Mapping[str, Any]) -> tuple[str, ...]:
    """The checks of a Windows host's settings that could not tell. Not of a scan that was not
    to read them, one from before Sussus did included."""
    settings = settings_of(record)
    judged = {} if settings is None else judge(settings)
    return tuple(plugin_id for plugin_id, one in judged.items() if one.gap)
