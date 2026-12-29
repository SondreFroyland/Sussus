"""What a scan could not tell about a Windows host's updates and settings, from the stored
records.

``findings/verdict.py`` never calls a host with a gap "most likely not vulnerable", and the
report names the gaps. The network's guesses about a host with a login are gone, so nothing
else would show that a question is open (docs/ssh-windows.md 6.6).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from sussus.discovery.models import Host
from sussus.findings.models import Finding
from sussus.matching.distro import HostMatch
from sussus.matching.program_findings import EOL_PLUGIN_ID as PROGRAM_EOL_PLUGIN_ID
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE_PLUGIN_ID
from sussus.matching.program_findings import OUTDATED_PLUGIN_ID as PROGRAMS_GAP
from sussus.matching.program_findings import PLUGIN_IDS as PROGRAM_PLUGIN_IDS
from sussus.matching.program_findings import component_of, program_of
from sussus.matching.versions import compare
from sussus.matching.windows import EOL_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import FIRST_UPDATED, server_version
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_programs import PROGRAMS, Installed, is_about, program_named
from sussus.ssh.inventory import LOGGED_IN
from sussus.ssh.windows_programs import OWN_COMMAND, VIEWS, ProgramList, list_of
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
    if older_data(earlier, match.record()) or _lost_microsoft(earlier, match):
        return True
    now = {
        "updates": match.updates or {},
        "dotnet": match.dotnet or {},
        "programs": match.programs or {},
    }
    return any(
        (earlier.get(part) or {}).get("checked")
        and (
            not judged.get("checked")
            or (judged.get("exploited") is None and earlier[part].get("exploited") is not None)
        )
        for part, judged in now.items()
    )


def _lost_microsoft(earlier: Mapping[str, Any], match: HostMatch) -> bool:
    """Whether a program of Microsoft's that was judged is not now, for want of its data. The
    month of the updates does not say so on a Windows release that Microsoft does not name."""
    left_out = _dict(_dict(match.programs).get("not_compared"))
    lost = [name for name, why in left_out.items() if why == "no_msrc"]
    judged = map(_dict, _items(_dict(earlier.get("programs")).get("judged")))
    had = {(str(one.get("program")), str(one.get("line"))) for one in judged}
    return any(
        is_about(name, program, line)
        for name in lost
        for program in PROGRAMS
        for key, line in had
        if key == program.key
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
    told = said_of(findings, host.address)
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
    return (*gaps, *program_gaps(record, told), *settings_gaps(record))


def program_gaps(record: Mapping[str, Any], told: Collection[str] = ()) -> tuple[str, ...]:
    """What the login did not tell of a Windows host's installed programs: a list that was not
    read whole, programs that were compared with nothing, or an exploited flaw that the data
    leaves open. Not of a scan that was not to read the list. ``told``: the kinds of findings
    there are and what they are about (``said_of``), also those that were found later."""
    lists = list_of(record)
    if lists is None:
        return ()
    judged = _dict(_dict(record.get("matching")).get("programs"))
    open_ones = any(_dict(one).get("not_settled_exploited") for one in judged.get("judged") or [])
    not_matched = not judged.get("checked") and not set(told).intersection(PROGRAM_PLUGIN_IDS)
    left_out = without_build(record, lists) or nothing_judged(record, told)
    return (PROGRAMS_GAP,) if lists.unread or not_matched or open_ones or left_out else ()


def said_of(findings: Iterable[Finding], host: str) -> frozenset[str]:
    """The kinds of findings that a host has, and the components they are about."""
    mine = [f for f in findings if f.host == host]
    return frozenset(name for f in mine for name in (f.plugin_id, f.component or "") if name)


def nothing_judged(
    record: Mapping[str, Any], told: Collection[str] = ()
) -> list[Mapping[str, Any]]:
    """What the record has of the programs whose flaws Sussus does not compare, when the data
    does not say either whether they have support (SQL Server 2014, without endoflife.date).
    Not of one that a later comparison made a finding of (``told``)."""
    return [
        one
        for one in map(_dict, _items(_judged(record).get("judged")))
        if one.get("only_support") and one.get("support") == "unknown"
        if component_of(str(one.get("program")), str(one.get("line"))) not in told
    ]


_WITHOUT_BUILD = frozenset({"elsewhere", "no_msrc"})


# Their version has a command of its own, so one that cannot be read is no odd entry of the list.
_READ_ELSEWHERE = tuple(program_named(key).name for key in OWN_COMMAND)


def without_build(record: Mapping[str, Any], lists: ProgramList) -> dict[str, str]:
    """The programs that Sussus compares, and could not on this host: named in the list without
    their version, or without anything of Microsoft's to compare with. By name, with the code of
    ``not_compared``. The list says so too when the scan had no database to compare with."""
    said = _dict(_judged(record).get("not_compared"))
    every = {**lists.whole().not_compared, **said}
    return {
        name: str(why)
        for name, why in every.items()
        if why in _WITHOUT_BUILD or (why == "not_read" and name.startswith(_READ_ELSEWHERE))
    }


def _items(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _texts(value: object) -> list[str]:
    return [one for one in _items(value) if isinstance(one, str)]


def _judged(record: Mapping[str, Any]) -> Mapping[str, Any]:
    return _dict(_dict(record.get("matching")).get("programs"))


def judged_program(finding: Finding, record: Mapping[str, Any]) -> Mapping[str, Any]:
    """What a scan wrote down of the program and version line that a finding is about
    (``matching.programs``, ``judged``). Empty when it did not judge them, or does not say."""
    about = program_of(finding)
    found = map(_dict, _items(_judged(record).get("judged")))
    return next((one for one in found if (one.get("program"), one.get("line")) == about), {})


def versions_judged(finding: Finding, record: Mapping[str, Any]) -> list[str]:
    """The versions in the line, the lowest first: that one is what was compared."""
    return _texts(judged_program(finding, record).get("versions"))


def parts_judged(finding: Finding, record: Mapping[str, Any]) -> dict[str, str]:
    """The version of each part of a .NET in the line, by the part's name; {} for others. The
    lowest of them is what ``versions_judged`` gives."""
    parts = _dict(judged_program(finding, record).get("parts"))
    return {name: version for name, version in parts.items() if isinstance(version, str)}


def exploited_in_program(finding: Finding, record: Mapping[str, Any]) -> frozenset[str] | None:
    """The exploited flaws that the id of a program's finding names. ``record``: of the login
    that the finding is from. None when it does not say."""
    if finding.plugin_id == PROGRAM_NO_UPDATE_PLUGIN_ID:
        return frozenset(finding.cve)  # it names no others, sure or only possible
    if not finding.kev:
        return frozenset()
    count = judged_program(finding, record).get("exploited")
    return frozenset(finding.cve[:count]) if isinstance(count, int) else None  # they come first


def _lists(record: Mapping[str, Any]) -> ProgramList | None:
    try:
        return list_of(record)
    except (AttributeError, KeyError, TypeError, ValueError):  # another Sussus wrote it
        return None


@dataclass(frozen=True, slots=True)
class ProgramNow:
    """What a login's list says of the program and version line that a finding of an earlier
    login is about."""

    unsure: str = ""  # why it cannot tell: a code of ``report.diff.PROGRAM_DETAILS``
    here: tuple[Installed, ...] = ()  # the entries of that line
    elsewhere: tuple[Installed, ...] = ()  # those of the program's other lines


def program_now(
    finding: Finding, record: Mapping[str, Any], before: Mapping[str, Any]
) -> ProgramNow:
    """``before``: the record of the login that the finding is from. When the line is gone,
    both lists must have been read: an update can move a program from one to the other. A
    program with a command of its own is gone when that found another one, or when the list
    named it then and does not now: that nothing came can be a failure."""
    key, line = program_of(finding) or ("", "")
    program = next((p for p in PROGRAMS if p.key == key), None)
    lists, then = _lists(record), _lists(before)
    if lists is None or program is None:
        return ProgramNow("no_list" if lists is None else "not_judged")
    known, versions = lists.whole(), versions_judged(finding, before)
    entries = [one for one in known.installed if one.program.key == key]
    # Another Sussus can have named the line in another way.
    here = tuple(one for one in entries if one.line == line or one.version in versions)
    answers = lists.answers
    needed = _behind(finding, before) if here else []
    if any(name not in answers or answers[name].reason for name in needed or VIEWS):
        return ProgramNow("not_read")
    unread = any(is_about(name, program, line) for name in known.not_compared)
    if here:
        # One that could not be read before either is not the one that was judged.
        unread = unread and (
            then is None
            or not any(is_about(name, program, line) for name in then.whole().not_compared)
        )
    elif too_high(finding, record):
        return ProgramNow("too_high")
    if unread or program.name in known.resembling:
        return ProgramNow("not_compared")
    if not here and (own := OWN_COMMAND.get(key)) is not None:
        listed = then is not None and any(
            is_about(name, program, line)
            for view in then.views.values()
            for name in view.known.not_compared
        )
        if not listed and (own not in answers or answers[own].reason):
            return ProgramNow("not_read")
    return ProgramNow("", here, tuple(one for one in entries if one not in here))


def _behind(finding: Finding, record: Mapping[str, Any]) -> list[str]:
    """The lists that showed the version that a finding is about."""
    judged = judged_program(finding, record)
    return _texts(judged.get("behind")) or _texts(judged.get("views"))  # an older record


def not_read_since(
    finding: Finding, before: Mapping[str, Any], record: Mapping[str, Any], owed: Iterable[str] = ()
) -> tuple[str, ...]:
    """The lists that showed the version that ``finding`` of the login ``before`` is about,
    and that the newer login of ``record`` did not read: the version can still be there.
    ``owed``: those of logins before that one."""
    lists = _lists(record)
    answers = {} if lists is None else lists.answers
    needed = dict.fromkeys([*_behind(finding, before), *owed])
    return tuple(name for name in needed if name not in answers or answers[name].reason)


def with_lists(
    record: Mapping[str, Any], finding: Finding, names: Iterable[str]
) -> Mapping[str, Any]:
    """The record, with more lists that have to be read before ``finding`` can close."""
    judged = judged_program(finding, record)
    if not judged or not (names := tuple(names)):
        return record
    more = {**judged, "behind": list(dict.fromkeys([*_behind(finding, record), *names]))}
    ones = [more if one == judged else one for one in _items(_judged(record).get("judged"))]
    matching = _dict(record.get("matching"))
    return {**record, "matching": {**matching, "programs": {**_judged(record), "judged": ones}}}


def too_high(finding: Finding, record: Mapping[str, Any]) -> bool:
    """Whether a version of the program was far above all that the data knows. That is no
    proof of an update: the number can have been misread."""
    return _left_out(finding, record) == "too_high"


def _left_out(finding: Finding, record: Mapping[str, Any]) -> str:
    """Why the scan did not compare the program of a finding, a code of ``not_compared``."""
    key, line = program_of(finding) or ("", "")
    about = [program for program in PROGRAMS if program.key == key]
    others = _dict(_judged(record).get("not_compared"))
    return next(
        (str(why) for name, why in others.items() if any(is_about(name, p, line) for p in about)),
        "",
    )


def program_unjudged(finding: Finding, record: Mapping[str, Any], before: Mapping[str, Any]) -> str:
    """Why the comparison of ``record`` does not tell of the program and version line of a
    finding, as a code of ``report.diff.PROGRAM_DETAILS``; "" when it does. ``before``: the
    record of the login that the finding is from."""
    judged = _judged(record)
    if not isinstance(record.get("matching"), dict):
        return "no_database"
    if not judged.get("checked"):
        return str(judged.get("reason") or "not_judged")
    one = judged_program(finding, record)
    if not one:
        why = _left_out(finding, record)
        return why if why in ("too_high", "no_msrc") else "not_judged"
    if finding.plugin_id == PROGRAM_EOL_PLUGIN_ID:
        return {"supported": "", "ended": "", "paid": ""}.get(str(one.get("support")), "no_eol")
    # The catalogue decides which finding there is, and its id.
    if judged.get("exploited") is None and _judged(before).get("exploited") is not None:
        return "no_kev"
    return ""


def version_change(
    finding: Finding, now: ProgramNow, before: Mapping[str, Any]
) -> Literal["same", "later", "older", "part_gone", ""]:
    """How the entries of the line stand to the version that was judged: "same" when one of
    them has it still, "later" when all of them are. "" when that cannot be told. Of a .NET
    every part counts: "later" when one is and none is older, "part_gone" when one is gone and
    the others are the same. Which part a flaw is in is not kept."""
    if (parts := parts_judged(finding, before)) and len(now.here) == 1:
        there = dict(now.here[0].parts)
        changes = {compare(there[part], had) for part, had in parts.items() if part in there}
        if None in changes:
            return ""
        if changes - {0}:
            return "older" if -1 in changes else "later"
        return "same" if parts.keys() <= there.keys() else "part_gone"
    versions = versions_judged(finding, before)
    found = {compare(one.version, versions[0]) for one in now.here} if versions else {None}
    if 0 in found:
        return "same"
    if None in found or not found:
        return ""
    return "older" if -1 in found else "later"


def same_program(finding: Finding, other: Finding) -> bool:
    """Whether two findings are of the same kind, about the same program and version line of a
    host. The id also names the exploited flaws, so one more of them makes another finding."""
    about = program_of(finding)
    return (
        about is not None
        and about == program_of(other)
        and (finding.host, finding.plugin_id) == (other.host, other.plugin_id)
    )


def program_says_no_more(
    finding: Finding, record: Mapping[str, Any], known: Finding, before: Mapping[str, Any]
) -> bool:
    """Whether ``finding`` names no version and no exploited flaw that ``known`` of an earlier
    scan did not: the same kind of finding, about the same program and version line."""
    if not same_program(finding, known):
        return False
    versions = versions_judged(finding, record)
    parts, had = parts_judged(finding, record), parts_judged(known, before)
    if any(part not in had or compare(v, had[part]) not in (0, 1) for part, v in parts.items()):
        return False  # the flaws can be those of a part that was not there
    exploited, named = exploited_in_program(finding, record), exploited_in_program(known, before)
    return (
        bool(versions)
        and set(versions) <= set(versions_judged(known, before))
        and exploited is not None
        and named is not None
        and exploited <= named
    )


def program_read_less(
    finding: Finding, record: Mapping[str, Any], before: Mapping[str, Any]
) -> bool:
    """Whether the login of ``record`` did not read a list that showed the program of
    ``finding`` to the login of ``before``, or its scan had no catalogue from CISA."""
    lists = _lists(record)
    showed = _texts(judged_program(finding, before).get("views"))
    answers = {} if lists is None else lists.answers
    unread = lists is None or any(name not in answers or answers[name].reason for name in showed)
    lost = _judged(record).get("exploited") is None
    return unread or (lost and _judged(before).get("exploited") is not None)


def settings_gaps(record: Mapping[str, Any]) -> tuple[str, ...]:
    """The checks of a Windows host's settings that could not tell. Not of a scan that was not
    to read them, one from before Sussus did included."""
    settings = settings_of(record)
    judged = {} if settings is None else judge(settings)
    return tuple(plugin_id for plugin_id, one in judged.items() if one.gap)
