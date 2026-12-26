"""What a scan could not tell about the updates of a Windows host, from the stored records.

``findings/verdict.py`` never calls a host with a gap "most likely not vulnerable", and the
report names the gaps. The network's guesses about a host with a login are gone, so nothing
else would show that a question is open (docs/ssh-windows.md 6.6).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Literal

from sussus.discovery.models import Host
from sussus.findings.models import Finding
from sussus.matching.windows import EOL_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID, with_dotnet
from sussus.matching.windows_openssh import FIRST_UPDATED, server_version
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.ssh.inventory import LOGGED_IN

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


def could_tell(record: Mapping[str, Any], finding: Finding) -> bool:
    """Whether the login could tell if the host has ``finding``, one that comes from a login:
    then its absence says something."""
    if record.get("status") != LOGGED_IN:
        return False
    matching = _dict(record.get("matching"))
    if finding.plugin_id == UPDATE_PLUGIN_ID:
        updates = _dict(matching.get("updates"))
        # On some releases .NET Framework's fixes are among them.
        unread = _dotnet_unread(matching) and with_dotnet(str(matching.get("release") or ""))
        return bool(updates.get("checked")) and not unread and not _kind_unknown(updates)
    if finding.plugin_id == DOTNET_PLUGIN_ID:
        return bool(_dict(matching.get("dotnet")).get("checked"))
    if finding.plugin_id == EOL_PLUGIN_ID:
        return bool(matching.get("eol_checked"))
    return whole_login(record)


def says_no_more(
    finding: Finding, record: Mapping[str, Any], known: Finding, before: Mapping[str, Any]
) -> bool:
    """Whether ``finding``, of a login that did not read everything, says nothing that
    ``known`` of an earlier scan did not: the same kind of finding for the same build. Its id
    names the exploited CVEs, and such a login leaves some of them open."""
    part = {UPDATE_PLUGIN_ID: "updates", DOTNET_PLUGIN_ID: "dotnet"}.get(finding.plugin_id)
    if (
        part is None
        or (finding.host, finding.plugin_id) != (known.host, known.plugin_id)
        or whole_login(record)
    ):
        return False
    builds, exploited = [], []
    for f, r in ((finding, record), (known, before)):
        windows, judged = _dict(r.get("windows")), _dict(_dict(r.get("matching")).get(part))
        builds.append((windows.get("build"), windows.get("revision"), judged.get("revision")))
        exploited.append(set(f.cve[: judged.get("exploited") or 0]))  # they come first
    return builds[0] == builds[1] and exploited[0] <= exploited[1]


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


def openssh_untold(
    host: Host, record: Mapping[str, Any] | None
) -> dict[int, Literal["no_login", "not_windows_own"]]:
    """Ports of the host's OpenSSH servers for Windows that say 9.5 or higher, as every one
    since October 2024 does, and whose later updates the scan does not know."""
    servers = {
        s.port: version
        for s in host.services
        if s.proto == "tcp"
        and s.state == "open"
        and (version := server_version(s)) is not None
        and version >= FIRST_UPDATED
    }
    record = record or {}
    judged = _dict(_dict(record.get("matching")).get("updates")).get("checked")
    if record.get("status") != LOGGED_IN or not judged:
        return dict.fromkeys(servers, "no_login")
    # Windows' own server gets its updates with Windows, and has said 9.5 since then.
    own = bool(_dict(record.get("windows")).get("openssh_packages"))
    return {
        port: "not_windows_own"
        for port, version in servers.items()
        if not own or version != FIRST_UPDATED
    }


def windows_gaps(host: Host, record: Mapping[str, Any] | None) -> tuple[str, ...]:
    """The checks that could not tell, as ``findings/verdict.py`` names them."""
    gaps = [f"{OPENSSH_PLUGIN_ID} ({port})" for port in openssh_untold(host, record)]
    if record is None or record.get("platform") != "windows" or record.get("status") != LOGGED_IN:
        return tuple(gaps)
    matching = _dict(record.get("matching"))
    updates, dotnet = _dict(matching.get("updates")), _dict(matching.get("dotnet"))
    undecided = [_dict(u) for u in updates.get("undecided") or []]
    if (
        not updates.get("checked")
        or updates.get("undecided_exploited")
        or updates.get("data_ends")
        or any(u.get("why") in _NOT_READ for u in undecided)
    ):
        gaps.append(UPDATE_PLUGIN_ID)
    checked = dotnet.get("checked") and not dotnet.get("undecided")
    if not checked and dotnet.get("reason") != "in_windows":
        gaps.append(DOTNET_PLUGIN_ID)
    return tuple(gaps)
