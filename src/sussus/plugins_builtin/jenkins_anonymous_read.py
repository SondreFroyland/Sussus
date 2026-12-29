"""Jenkins lets anonymous users read the controller (Overall/Read).

``GET /api/json`` is the remote access API; at the root it lists the jobs.
The ``X-Jenkins`` response header carries the version and, as the Jenkins
documentation says, "is also a good way to check if an URL is a Jenkins
URL". A controller without Overall/Read for anonymous refuses the request
(403 with a login redirect page, recorded in the lab). With anonymous read,
job configurations, build history and console logs (where credentials often
leak) are open to anyone. The root document's ``useSecurity`` field (seen in
the lab recording of 2.580.3) is false when security is switched off, which
makes anonymous an administrator with the script console. A job takes about 180
bytes, and ``useSecurity`` comes after the jobs, so the check reads up to
``MAX_ROOT``; a longer answer is ``NoResult``.
Sources: jenkins.io/doc/book/using/remote-access-api/ and
jenkins.io/doc/book/security/access-control/ (read 2026-12-03).
"""

from __future__ import annotations

import json

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    fingerprint,
)

MAX_ROOT = 4 * 1024 * 1024
UNSECURED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def root_info(body: bytes) -> tuple[dict[str, object], list[object]] | None:
    """The root API document and its job list, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    jobs = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(jobs, list):
        return None
    return data, jobs


class JenkinsAnonymousRead(Plugin):
    meta = PluginMeta(
        id="jenkins-anonymous-read",
        name="Jenkins readable without logging in",
        category="web",
        severity=Severity.HIGH,
        # Read access: job configurations and console logs, which often hold
        # credentials. Security switched off entirely carries UNSECURED (9.8).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-306", "CWE-200"),
        description=(
            "The Jenkins controller answers its remote access API without a login and lists "
            "its jobs. Anonymous users can read job configurations, build history and console "
            "logs, which often contain credentials, internal hostnames and source paths. If "
            "security is switched off altogether, anonymous users are administrators and can "
            "run code through the script console."
        ),
        remediation=(
            "Remove Overall/Read from the anonymous user (in 'Logged-in users can do anything', "
            "clear 'Allow anonymous read access'; in matrix authorization, clear the Anonymous "
            "row), keep a security realm enabled, and do not expose Jenkins outside the build "
            "network."
        ),
        references=(
            "https://www.jenkins.io/doc/book/security/access-control/",
            "https://www.jenkins.io/doc/book/security/access-control/permissions/",
            "https://www.jenkins.io/doc/book/using/remote-access-api/",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(8080, 8443),
        ),
        translations={
            "nb": LocalizedText(
                name="Jenkins kan leses uten pålogging",
                description=(
                    "Jenkins-kontrolleren svarer på API-et for fjerntilgang uten pålogging og "
                    "lister jobbene sine. Anonyme brukere kan lese jobbkonfigurasjon, "
                    "byggehistorikk og konsollogger, som ofte inneholder passord og nøkler, "
                    "interne vertsnavn og kildestier. Hvis sikkerheten er slått helt av, er "
                    "anonyme brukere administratorer og kan kjøre kode gjennom skriptkonsollen."
                ),
                remediation=(
                    "Fjern Overall/Read fra den anonyme brukeren (i 'Logged-in users can do "
                    "anything': fjern krysset for 'Allow anonymous read access'; i "
                    "matrisetilgangsstyring: tøm Anonymous-raden), behold en security realm, og "
                    "ikke eksponer Jenkins utenfor byggenettet."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/api/json", max_body=MAX_ROOT)
        version = response.header("x-jenkins")
        found = root_info(response.body) if response.status == 200 and version else None
        if found is None and version and response.status == 200 and response.truncated:
            raise NoResult("Jenkins listed its jobs without a login, too many to read to the end")
        if found is None or version is None:
            return []  # 403 without anonymous read, or not Jenkins
        info, jobs = found
        version = "".join(c for c in version if c.isprintable())[:30]
        names = sorted(str(j.get("name", "")) for j in jobs if isinstance(j, dict))
        unsecured = info.get("useSecurity") is False
        state = "security is switched off (useSecurity: false)" if unsecured else "read access"
        plural = "" if len(names) == 1 else "s"
        return [
            Observation(
                summary=(
                    f"Jenkins {version} answered GET /api/json without a login and listed "
                    f"{len(names)} job{plural}: anonymous users have {state}."
                ),
                excerpt=(
                    f"X-Jenkins: {version}\nuseSecurity: {info.get('useSecurity')}\n"
                    f"jobs: {len(names)} (names withheld, sha256 "
                    f"{fingerprint(chr(10).join(names).encode())})"
                ),
                request="GET /api/json",
                confidence=Confidence.CONFIRMED,
                redacted=True,
                title="Jenkins with security switched off" if unsecured else "",
                cvss_v31=UNSECURED if unsecured else "",
            )
        ]


PLUGIN = JenkinsAnonymousRead()
