"""What a scan could not tell about the updates of a Windows host, from the stored records.

``findings/verdict.py`` never calls a host with a gap "most likely not vulnerable", and the
report names the gaps. The network's guesses about a host with a login are gone, so nothing
else would show that a question is open (docs/ssh-windows.md 6.6).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from sussus.discovery.models import Host
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import FIRST_UPDATED, server_version
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.ssh.inventory import LOGGED_IN

# The CVEs these leave open are open on this host only. The other reasons hold for every
# host of its kind, whatever Sussus reads.
_NOT_READ = frozenset({"kind_unknown", "no_build"})


def _dict(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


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
