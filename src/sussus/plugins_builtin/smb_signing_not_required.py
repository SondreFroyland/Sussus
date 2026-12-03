"""SMB 2/3 server does not require message signing.

Runs Nmap's ``smb2-security-mode`` script (safe, discovery, default). It sends
one SMB2 NEGOTIATE and reads the SecurityMode field of the response (bit 0x01
signing enabled, 0x02 signing required). The output is a table keyed by the
negotiated dialect with one line. Nmap 7.93 against the lab's Samba printed

    311:
      Message signing enabled but not required

(the script's documentation shows the key as "3.1.1"; both are accepted) and
the scanner collapses whitespace: ``311: Message signing enabled but not
required``. The four possible lines are fixed strings in the script.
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

SCRIPT = "smb2-security-mode"
MAX_TEXT = 4096
# Script line -> signing is required by the server.
STATES = {
    "Message signing enabled and required": True,
    "Message signing enabled but not required": False,
    "Message signing is disabled and not required!": False,
    "Message signing is disabled!": True,  # required bit set without enabled: not weak
}
# The hex dialect codes (MS-SMB2 2.2.3) as the usual version names.
DIALECT_NAMES = {"202": "2.0.2", "210": "2.1", "300": "3.0", "302": "3.0.2", "311": "3.1.1"}
_RESULT = re.compile(
    r"^([23]\.?[0-9]{1,2}(?:\.?[0-9]{1,2})?): (Message signing [A-Za-z ]{1,40}!?)$"
)


class SmbSigningNotRequired(Plugin):
    meta = PluginMeta(
        id="smb-signing-not-required",
        name="SMB server does not require message signing",
        category="smb",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe=("CWE-924",),
        description=(
            "The SMB server accepts sessions without message signing. Unsigned SMB traffic can "
            "be altered in transit, and an attacker who can intercept or coerce an NTLM "
            "authentication can relay it to this server and act as the victim (NTLM relay). "
            "Signing binds every message to the session key and prevents both."
        ),
        remediation=(
            "Require SMB signing on the server. Windows: enable the policy 'Microsoft network "
            "server: Digitally sign communications (always)' (RequireSecuritySignature=1), "
            "or Set-SmbServerConfiguration -RequireSecuritySignature $true. Samba: set "
            "'server signing = mandatory'."
        ),
        references=(
            "https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing",
            "https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html",
        ),
        applies_to=AppliesTo(services=("microsoft-ds", "netbios-ssn"), ports=(445, 139)),
        requires=("nmap",),
        per_host=True,  # one SMB server answers on 139 and 445
        translations={
            "nb": LocalizedText(
                name="SMB-server krever ikke meldingssignering",
                description=(
                    "SMB-serveren godtar sesjoner uten meldingssignering. Usignert SMB-trafikk kan "
                    "endres underveis, og en angriper som kan avskjære eller fremtvinge en "
                    "NTLM-autentisering, kan videresende den til denne serveren og opptre som "
                    "offeret (NTLM relay). Signering knytter hver melding til sesjonsnøkkelen og "
                    "hindrer begge deler."
                ),
                remediation=(
                    "Krev SMB-signering på serveren. Windows: aktiver policyen 'Microsoft network "
                    "server: Digitally sign communications (always)' (RequireSecuritySignature=1), "
                    "eller kjør Set-SmbServerConfiguration -RequireSecuritySignature $true. Samba: "
                    "sett 'server signing = mandatory'."
                ),
            )
        },
    )

    @staticmethod
    def parse(text: str) -> tuple[str, str] | None:
        """(dialect, signing line) from the script output, or None if it is not one."""
        match = _RESULT.match(" ".join(text[:MAX_TEXT].split()))
        if match is None or match.group(2) not in STATES:
            return None
        return match.group(1), match.group(2)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        outputs = await ctx.nse((SCRIPT,))
        parsed = self.parse(outputs.get(SCRIPT, ""))
        if parsed is None or STATES[parsed[1]]:
            return []
        dialect, line = parsed
        dialect = DIALECT_NAMES.get(dialect, dialect)
        return [
            Observation(
                summary=(
                    f"The SMB server does not require message signing: negotiating SMB "
                    f"{dialect}, it answered '{line}'."
                ),
                excerpt=f"{SCRIPT}: {outputs[SCRIPT][:300]}",
                request=f"Nmap NSE {SCRIPT} (one SMB2 NEGOTIATE, no login)",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = SmbSigningNotRequired()
