"""The findings of level ``config`` on Windows, and the network checks that test the same.

``ssh/windows_settings.py`` reads the settings of a host and says which are weak. Here a
weak one becomes a finding, unless a network check has answered the same question about the
same machine (docs/ssh-windows-config.md 2.2): what a server answers counts more than a
setting, and one weakness is listed once.

Made in the last step of a scan (``service.scan.finalize_findings``), when the checks have
run, with or without a vulnerability database, and again when the scan is resumed. The
confidence is ``probable``: Sussus reads the setting, not what it does on the host.
Severities are Sussus policy, stated in ``severity_source``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Reference, Severity
from sussus.matching.windows import RDP_CHECK, SMBV1_CHECK, with_note
from sussus.matching.windows_host import another_machine
from sussus.plugins.api import LocalizedText
from sussus.ssh.inventory import LOGGED_IN
from sussus.ssh.windows_settings import (
    LSA_PLUGIN_ID,
    NLA_PLUGIN_ID,
    SETTINGS,
    SETTINGS_PLUGIN_IDS,
    SMB1_PLUGIN_ID,
    judge,
    settings_of,
)

# The check that asks the server itself, by the finding that a login makes of the setting.
NETWORK_CHECKS = {SMB1_PLUGIN_ID: SMBV1_CHECK, NLA_PLUGIN_ID: RDP_CHECK}
# Not ``ssh:win-...``: those rest on the vulnerability database, and every comparison with
# it makes them anew (``matching.stored.derive``, ``sussus watch``).
VIA = "ssh:settings"
_ABOUT_IT = {check: plugin_id for plugin_id, check in NETWORK_CHECKS.items()}
_USUAL_PORT = {SMBV1_CHECK: 445, RDP_CHECK: 3389}


@dataclass(frozen=True, slots=True)
class _Text:
    severity: Severity
    policy: str
    title: str
    description: str
    remediation: str
    references: tuple[Reference, ...]
    nb: LocalizedText


_SMB1_PAGE = Reference(
    url="https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/"
    "detect-enable-and-disable-smbv1-v2-v3",
    title="Detect, enable, and disable SMBv1, SMBv2, and SMBv3 in Windows",
)
_NLA_PAGE = Reference(
    url="https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/"
    "remotepc/remote-desktop-allow-access",
    title="Remote Desktop: allow access to your PC",
)
_LSA_PAGE = Reference(
    url="https://learn.microsoft.com/en-us/windows-server/security/"
    "credentials-protection-and-management/configuring-additional-lsa-protection",
    title="Configure added LSA protection",
)

_TEXTS: dict[str, _Text] = {
    SMB1_PLUGIN_ID: _Text(
        severity=Severity.MEDIUM,
        policy="the SMBv1 server is installed and not switched off",
        title="Windows file sharing has SMBv1 turned on",
        description=(
            "SMBv1 is the oldest version of Windows' file sharing. It lacks the integrity check"
            " before the login and the encryption of SMB 3, signs with MD5, and has been the way"
            " in for flaws that spread by themselves, such as MS17-010. Newer versions of Windows"
            " do not install it, and Microsoft advises against using it. Sussus read the setting"
            " with a login: the SMBv1 server is installed and nothing switches it off. No network"
            " check settled whether that machine takes SMBv1 connections."
        ),
        remediation=(
            "Switch SMBv1 off with Set-SmbServerConfiguration -EnableSMB1Protocol $false, or remove"
            " the feature 'SMB 1.0/CIFS File Sharing Support'. A change made straight in the"
            " registry needs a restart. Update or replace clients that still need SMBv1."
        ),
        references=(_SMB1_PAGE,),
        nb=LocalizedText(
            name="Windows' fildeling har SMBv1 slått på",
            description=(
                "SMBv1 er den eldste utgaven av fildelingen i Windows. Den mangler"
                " integritetskontrollen før innlogging og krypteringen i SMB 3, signerer med MD5"
                " og har vært inngangsporten for sårbarheter som sprer seg selv, for eksempel"
                " MS17-010. Nyere Windows-versjoner installerer den ikke, og Microsoft fraråder å"
                " bruke den. Sussus leste innstillingen med en innlogging: SMBv1-serveren er"
                " installert, og ingenting slår den av. Ingen nettverkssjekk avgjorde om den"
                " maskinen tar imot SMBv1-tilkoblinger."
            ),
            remediation=(
                "Slå av SMBv1 med Set-SmbServerConfiguration -EnableSMB1Protocol $false, eller"
                " fjern funksjonen 'SMB 1.0/CIFS File Sharing Support'. En endring rett i"
                " registeret krever omstart. Oppdater eller erstatt klienter som fortsatt trenger"
                " SMBv1."
            ),
        ),
    ),
    NLA_PLUGIN_ID: _Text(
        severity=Severity.MEDIUM,
        policy="Remote Desktop is on and does not ask for a login first",
        title="Remote Desktop does not require Network Level Authentication",
        description=(
            "With Network Level Authentication (NLA) Remote Desktop asks for the login before it"
            " opens a session. Without it, anyone who can reach the port gets a logon screen and"
            " uses the server's resources before logging in, and flaws that need no login, such as"
            " BlueKeep on old versions, are open to them. Sussus read the settings with a login:"
            " Remote Desktop is on, and NLA is off. No network check settled whether that machine"
            " asks for the login first."
        ),
        remediation=(
            "Turn on Network Level Authentication in the Remote Desktop settings of the host, or"
            " enable the policy 'Require user authentication for remote connections by using"
            " Network Level Authentication'. Turn Remote Desktop off where nobody uses it."
        ),
        references=(_NLA_PAGE,),
        nb=LocalizedText(
            name="Eksternt skrivebord krever ikke Network Level Authentication",
            description=(
                "Med Network Level Authentication (NLA) ber Eksternt skrivebord om innlogging før"
                " det åpner en sesjon. Uten NLA får alle som når porten, et påloggingsbilde og"
                " bruker av serverens ressurser før de har logget inn, og sårbarheter som ikke"
                " krever innlogging, som BlueKeep på gamle versjoner, er åpne for dem. Sussus leste"
                " innstillingene med en innlogging: Eksternt skrivebord er på, og NLA er av. Ingen"
                " nettverkssjekk avgjorde om den maskinen ber om innlogging først."
            ),
            remediation=(
                "Slå på Network Level Authentication i vertens innstillinger for Eksternt"
                " skrivebord, eller aktiver policyen 'Require user authentication for remote"
                " connections by using Network Level Authentication'. Slå av Eksternt skrivebord"
                " der ingen bruker det."
            ),
        ),
    ),
    LSA_PLUGIN_ID: _Text(
        severity=Severity.LOW,
        policy="somebody switched the protection of LSA off",
        title="The protection of Windows' login process (LSA) is switched off",
        description=(
            "LSA is the process that checks logins, and it holds passwords and keys of logged-on"
            " users in memory. With LSA protection Windows keeps other programs, also those with"
            " administrator rights, from reading that memory. The protection is off by default on"
            " servers, which Sussus does not report. Here somebody has set the value that switches"
            " it off (RunAsPPL is 0). Sussus reads the setting: a value in the machine's firmware"
            " can keep the protection on, and a change takes effect after a restart."
        ),
        remediation=(
            "Set the value RunAsPPL under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa to 1,"
            " and restart. The policy 'Configures LSASS to run as a protected process' does the"
            " same on newer versions, but Windows Server 2019 and 2022 do not read it. Where a"
            " policy sets the value to 0, change that too. With the value 1 Windows also keeps the"
            " protection in the machine's firmware, and then only a tool from Microsoft takes it"
            " away. The value 2 does not do that, but Microsoft writes that only Windows 11 22H2"
            " and later enforce it. Try it on a few machines first: smart card drivers and"
            " password filters that Microsoft has not signed no longer load."
        ),
        references=(_LSA_PAGE,),
        nb=LocalizedText(
            name="Beskyttelsen av innloggingsprosessen i Windows (LSA) er slått av",
            description=(
                "LSA er prosessen som kontrollerer innlogginger, og den har passord og nøkler for"
                " innloggede brukere i minnet. Med LSA-beskyttelse hindrer Windows andre"
                " programmer, også dem med administratorrettigheter, i å lese dette minnet."
                " Beskyttelsen er av som standard på servere, og det melder ikke Sussus. Her har"
                " noen satt verdien som slår den av (RunAsPPL er 0). Sussus leser innstillingen: en"
                " verdi i maskinens fastvare kan holde beskyttelsen på, og en endring virker først"
                " etter omstart."
            ),
            remediation=(
                "Sett verdien RunAsPPL under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa til"
                " 1, og start på nytt. Policyen 'Configures LSASS to run as a protected process'"
                " gjør det samme på nyere versjoner, men Windows Server 2019 og 2022 leser den"
                " ikke. Setter en policy verdien til 0, må den også endres. Med verdien 1 lagrer"
                " Windows beskyttelsen også i maskinens fastvare, og da kan bare et verktøy fra"
                " Microsoft fjerne den. Verdien 2 gjør ikke det, men Microsoft skriver at bare"
                " Windows 11 22H2 og nyere håndhever den. Prøv det på noen få maskiner først:"
                " smartkortdrivere og passordfiltre som Microsoft ikke har signert, lastes ikke"
                " lenger."
            ),
        ),
    ),
}
# For the report (``report/model.py``): these findings have no ``PluginMeta``.
TRANSLATIONS: dict[str, dict[str, LocalizedText]] = {
    plugin_id: {"nb": text.nb} for plugin_id, text in _TEXTS.items()
}


def _said(settings: Mapping[str, Any], command: str, absent: str = "not set") -> str:
    entry = settings.get(command) or {}
    name = SETTINGS[command][1]
    if entry.get("state") == "set":
        return f"{name} is {entry.get('value')}"
    return f"{name} is {'not read' if entry.get('state') == 'not_read' else absent}"


def _decides(settings: Mapping[str, Any], policy: str, command: str) -> str:
    """The value that counts, and where it is set."""
    if (settings.get(policy) or {}).get("state") == "set":
        return f"{_said(settings, policy)}, set by policy"
    return _said(settings, command)


def _smb1_evidence(settings: Mapping[str, Any]) -> str:
    return (
        "The host's registry has the driver of the SMBv1 server (Services\\srv,"
        f" {_said(settings, 'win-smb1-driver')}), LanmanServer\\Parameters says that"
        f" {_said(settings, 'win-smb1', 'not set, which means on')}, and the file-sharing service"
        f" is not disabled (LanmanServer, {_said(settings, 'win-smb-service')})."
    )


def _nla_evidence(settings: Mapping[str, Any]) -> str:
    return (
        "The host's registry says that Remote Desktop is on"
        f" ({_decides(settings, 'win-rdp-policy', 'win-rdp')}; TermService,"
        f" {_said(settings, 'win-rdp-service')}) and does not ask for the login first"
        f" ({_decides(settings, 'win-nla-policy', 'win-nla')})."
    )


def _lsa_evidence(settings: Mapping[str, Any]) -> str:
    return (
        "The host's registry has LSA protection switched off: under Control\\Lsa"
        f" {_said(settings, 'win-lsa-protection')}, and in the policy"
        f" {_said(settings, 'win-lsa-policy')}."
    )


_EVIDENCE: dict[str, Callable[[Mapping[str, Any]], str]] = {
    SMB1_PLUGIN_ID: _smb1_evidence,
    NLA_PLUGIN_ID: _nla_evidence,
    LSA_PLUGIN_ID: _lsa_evidence,
}

type NetworkAnswer = Literal["found", "refused", ""]


def network_answer(
    plugin_id: str,
    record: Mapping[str, Any],
    findings: Iterable[Finding],
    runs: Iterable[CheckRun],
) -> NetworkAnswer:
    """What the network said of the weakness that ``plugin_id`` reads as a setting on the
    host of ``record``. Empty: no answer (a closed port, a silent server, no Nmap, the checks
    turned off), or an answer of what must be another machine."""
    check, host = NETWORK_CHECKS.get(plugin_id), record.get("host")
    if check is None:
        return ""
    mine = [f for f in findings if f.host == host]
    if another_machine(mine, record):
        return ""
    if any(f.plugin_id == check for f in mine):
        return "found"
    states = {r.status for r in runs if (r.host, r.plugin_id) == (host, check)}
    # One port that gave no answer can be the one that takes the weak connection.
    return "refused" if states == {"ran"} else ""


def same_setting(f: Finding, other: Finding) -> bool:
    """Whether one of the two is what a login read of the weakness, and the other what a
    network check saw of it, on one address."""
    pair = {f.plugin_id, other.plugin_id}
    return f.host == other.host and pair in ({p, c} for p, c in NETWORK_CHECKS.items())


def told_by_login(f: Finding, findings: Iterable[Finding], runs: Iterable[CheckRun]) -> bool:
    """Whether ``f`` of a network check is the one that a login's finding is the same as: a
    setting is the host's, and the check can have a finding on each of several ports. The one
    on the port that Windows uses itself, else on the lowest. ``findings``: all of its scan.
    ``runs``: those of the login's scan. A port that answered there is not the one: the login
    has a finding only because another port did not answer."""
    about = (f.host, f.plugin_id)
    answered = {r.port for r in runs if (r.host, r.plugin_id) == about and r.status == "ran"}
    ports = {g.port or 0 for g in findings if (g.host, g.plugin_id) == about} - answered
    usual = _USUAL_PORT.get(f.plugin_id)
    return bool(ports) and f.port == (usual if usual in ports else min(ports))


def subject(plugin_id: str) -> str:
    """One name for a setting's finding and for the network check of the same weakness."""
    return _ABOUT_IT.get(plugin_id, plugin_id)


@dataclass(slots=True)
class Settled:
    dropped: list[str] = field(default_factory=list)
    changed: list[Finding] = field(default_factory=list)


def settings_findings(
    records: Iterable[Mapping[str, Any]],
    findings: Sequence[Finding],
    runs: Sequence[CheckRun],
    now: datetime,
) -> Settled:
    """The findings of every login that read settings. ``records`` are the scan's SSH host
    records; ``findings`` all that the scan has so far, also those made here in an earlier
    round, which are dropped when they are not made again."""
    result = Settled()
    for record in records:
        settings = settings_of(record)
        if settings is None or record.get("status") != LOGGED_IN:
            continue
        for plugin_id, judged in judge(settings).items():
            if judged.verdict != "weak":
                continue
            evidence = _EVIDENCE[plugin_id](settings)
            answer = network_answer(plugin_id, record, findings, runs)
            if answer == "found":
                place = (record.get("host"), NETWORK_CHECKS[plugin_id])
                noted = (with_note(f, evidence) for f in findings if (f.host, f.plugin_id) == place)
                result.changed += [f for f in noted if f is not None]
            elif not answer:
                result.changed.append(_finding(str(record.get("host")), plugin_id, evidence, now))
    made = {f.id for f in result.changed}
    result.dropped = [
        f.id for f in findings if f.plugin_id in SETTINGS_PLUGIN_IDS and f.id not in made
    ]
    return result


def _finding(host: str, plugin_id: str, evidence: str, now: datetime) -> Finding:
    text = _TEXTS[plugin_id]
    return Finding(
        id=Finding.new_id(host, "tcp", None, plugin_id),
        host=host,
        port=None,
        plugin_id=plugin_id,
        via=VIA,
        title=text.title,
        severity=text.severity,
        severity_source=f"sussus policy: {text.policy}",
        confidence=Confidence.PROBABLE,
        evidence=Evidence(summary=evidence),
        description=text.description,
        remediation=text.remediation,
        references=text.references,
        first_seen=now,
        last_seen=now,
    )
