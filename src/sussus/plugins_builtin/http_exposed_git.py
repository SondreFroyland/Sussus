"""A Git repository's metadata is served from the web root.

``GET /.git/HEAD`` and ``GET /.git/config``, each reported on its own when it
answers 200 with a body that starts like the file (a symbolic ref, a detached
commit id, or the ``[core]`` section) and holds no HTML.

This was a YAML plugin. It is Python because its evidence goes through
``redact_pairs``, whose work grows with the square of a line's length: the
lines are cut short here first, so a hostile answer cannot stall the scan.
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    fingerprint,
    redact_pairs,
)

PATHS = ("/.git/HEAD", "/.git/config")
# HEAD holds a symbolic ref or a detached commit id; config starts with a
# section header. A soft-404 page starts with markup, not with these.
_START = re.compile(r"(?:ref: refs/|[0-9a-f]{40}|\[core\])")
NOT_GIT = ("<html", "<HTML", "<!DOCTYPE", "<!doctype")
MAX_LINES = 40
MAX_LINE = 300  # characters of a line passed to the redaction (bounds its work)


class ExposedGit(Plugin):
    meta = PluginMeta(
        id="http-exposed-git",
        name="Git repository exposed by the web server",
        category="web",
        # Anyone can download the repository: source code, history and often
        # credentials (remote URLs in .git/config, secrets in old commits).
        severity=Severity.HIGH,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-527", "CWE-538"),
        description=(
            "The web server serves files from a .git directory in its document root. "
            ".git/HEAD and .git/config are enough to download the whole repository object by "
            "object: the application's source code, its history, and any secret ever committed "
            "or stored in a remote URL."
        ),
        remediation=(
            "Remove the .git directory from the document root (deploy a build or an export "
            "instead of a working copy) and deny every path that starts with /.git in the web "
            "server configuration. Rotate any credential that was in the repository or in its "
            "configuration."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://git-scm.com/docs/gitrepository-layout",
            "https://cwe.mitre.org/data/definitions/527.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Git-repo eksponert av webserveren",
                description=(
                    "Webserveren leverer filer fra en .git-katalog i dokumentroten. .git/HEAD og "
                    ".git/config er nok til å laste ned hele repoet objekt for objekt: "
                    "applikasjonens kildekode, historikken og alle hemmeligheter som noen gang er "
                    "committet eller lagret i en remote-URL."
                ),
                remediation=(
                    "Fjern .git-katalogen fra dokumentroten (rull ut et bygg eller en eksport i "
                    "stedet for en arbeidskopi), og avvis alle stier som begynner med /.git i "
                    "webserverkonfigurasjonen. Bytt ut all påloggingsinformasjon som lå i repoet "
                    "eller i konfigurasjonen."
                ),
            )
        },
    )

    @staticmethod
    def is_git(response: HttpResponse) -> bool:
        if response.status != 200:
            return False
        text = response.text
        return _START.match(text) is not None and not any(s in text for s in NOT_GIT)

    @staticmethod
    def evidence(body: bytes) -> str:
        lines = body.decode("utf-8", "replace").splitlines()[:MAX_LINES]
        bounded = "\n".join(line[:MAX_LINE] for line in lines)
        return f"{redact_pairs(bounded)}\n(sha256 {fingerprint(body)}, {len(body)} bytes)"

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        found: list[Observation] = []
        for path in PATHS:
            try:
                response = await ctx.http("GET", path)
            except OSError as exc:
                if not found:
                    raise
                # What the earlier paths showed stands.
                raise NoResult(f"no answer to GET {path} ({type(exc).__name__})", found) from exc
            if not self.is_git(response):
                continue
            request = f"GET {path}"
            found.append(
                Observation(
                    summary=f"{request} answered {response.status} with Git repository metadata.",
                    excerpt=self.evidence(response.body),
                    request=request,
                    confidence=Confidence.CONFIRMED,
                    discriminator=path,
                    redacted=True,
                )
            )
        return found


PLUGIN = ExposedGit()
