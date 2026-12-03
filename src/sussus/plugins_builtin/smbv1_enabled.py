"""SMB server accepts SMBv1 (the NT LM 0.12 dialect).

Runs Nmap's ``smb-protocols`` script (safe, discovery), which negotiates each
dialect in turn and lists the ones the server accepted. It returns an output
table with one key, ``dialects``. Nmap 7.93 against the lab's Samba printed

    dialects:
      NT LM 0.12 (SMBv1) [dangerous, but default]
      202
      210
      ...

(the script's own documentation shows "2.0.2"; both spellings are accepted)
and the scanner collapses whitespace, so the text a plugin sees is
``dialects: NT LM 0.12 (SMBv1) [dangerous, but default] 202 210 ...``. The
script lists only dialects the server accepted in a negotiate response, so a
listed NT LM 0.12 is direct evidence.
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

SCRIPT = "smb-protocols"
MAX_TEXT = 4096
SMB1 = "NT LM 0.12"
# Dialect names as the script prints them: "NT LM 0.12", and SMB2/3 dialects
# as "202" ... "311" (seen with 7.93) or "2.0.2" ... "3.1.1" (documented).
_DIALECT = re.compile(r"NT LM 0\.12|\b[23]\.?[0-9]{1,2}(?:\.?[0-9]{1,2})?\b")
# The hex dialect codes (MS-SMB2 2.2.3) as the usual version names.
DIALECT_NAMES = {"202": "2.0.2", "210": "2.1", "300": "3.0", "302": "3.0.2", "311": "3.1.1"}


class Smbv1Enabled(Plugin):
    meta = PluginMeta(
        id="smbv1-enabled",
        name="SMB server accepts SMBv1",
        category="smb",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe=("CWE-327",),
        description=(
            "The SMB server accepts the SMBv1 protocol (dialect NT LM 0.12). SMBv1 dates from "
            "the 1990s: it lacks the pre-authentication integrity and encryption of SMB 3, signs "
            "with MD5 and has been the entry point of wormable flaws such as MS17-010. Microsoft "
            "no longer installs it and strongly recommends not using it."
        ),
        remediation=(
            "Disable SMBv1 on the server. Windows: Set-SmbServerConfiguration "
            "-EnableSMB1Protocol $false, or remove the 'SMB 1.0/CIFS File Sharing Support' "
            "feature. Samba: remove 'server min protocol = NT1' (the default is SMB2_02). "
            "Update or replace clients that still need SMBv1."
        ),
        references=(
            "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
            "https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html",
        ),
        applies_to=AppliesTo(services=("microsoft-ds", "netbios-ssn"), ports=(445, 139)),
        requires=("nmap",),
        per_host=True,  # one SMB server answers on 139 and 445
        translations={
            "nb": LocalizedText(
                name="SMB-server godtar SMBv1",
                description=(
                    "SMB-serveren godtar protokollen SMBv1 (dialekt NT LM 0.12). SMBv1 stammer fra "
                    "1990-tallet: den mangler integritetsbeskyttelsen før autentisering "
                    "(pre-authentication integrity) og krypteringen i SMB 3, signerer med MD5 og "
                    "har vært inngangsporten for sårbarheter som kan spre seg som ormer, for "
                    "eksempel MS17-010. Microsoft installerer den ikke lenger og fraråder sterkt å "
                    "bruke den."
                ),
                remediation=(
                    "Slå av SMBv1 på serveren. Windows: Set-SmbServerConfiguration "
                    "-EnableSMB1Protocol $false, eller fjern funksjonen 'SMB 1.0/CIFS File Sharing "
                    "Support'. Samba: fjern 'server min protocol = NT1' (standard er SMB2_02). "
                    "Oppdater eller erstatt klienter som fortsatt trenger SMBv1."
                ),
            )
        },
    )

    @staticmethod
    def parse(text: str) -> list[str] | None:
        """The accepted dialects, or None when the text is not the script's dialect list."""
        body = " ".join(text[:MAX_TEXT].split())
        if not body.startswith("dialects:"):
            return None
        found: list[str] = []
        for match in _DIALECT.finditer(body[len("dialects:") :]):
            if match.group(0) not in found:
                found.append(match.group(0))
        return found or None

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        outputs = await ctx.nse((SCRIPT,))
        dialects = self.parse(outputs.get(SCRIPT, ""))
        if dialects is None or SMB1 not in dialects:
            return []
        listed = ", ".join(DIALECT_NAMES.get(d, d) for d in dialects)
        return [
            Observation(
                summary=(
                    f"The SMB server accepted the SMBv1 dialect {SMB1} in a negotiation "
                    f"(accepted dialects: {listed})."
                ),
                excerpt=f"{SCRIPT}: {outputs[SCRIPT][:500]}",
                request=f"Nmap NSE {SCRIPT} (dialect negotiation only, no login)",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = Smbv1Enabled()
