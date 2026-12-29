"""Set up the scan account on this Windows machine as the guide says (the real-world check).

usage: windows_account.py WORK

Runs steps 0 to 9 of docs/ssh-scan-account-windows.md: its own PowerShell blocks, in the
guide's order, in one Windows PowerShell, with the three values of step 0 filled in (the
scanner is 127.0.0.1). Then windows_account_check.ps1 reads what the guide says to look at.
So the check fails when the guide stops working. Writes WORK/key, WORK/credentials.yaml and
WORK/host_key.pub.

For a machine that is thrown away afterwards, such as a GitHub runner: it adds an OpenSSH
server, a firewall rule and an account.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "ssh-scan-account-windows.md"
CHECK = Path(__file__).with_name("windows_account_check.ps1")
SCANNER = "127.0.0.1"
LAST_STEP = 9  # 10 is a login by hand, 11 the operator's part, 12 the removal
VALUES = {  # what step 0 says -> what this machine needs
    "$scanner    = '192.0.2.50'": f"$scanner    = '{SCANNER}'",
    "$netProfile = 'Domain'": "$netProfile = '{category}'",
    "'ssh-ed25519 AAAA... sussus-scan'": "'{public_key}'",
}
# A script goes on after a program that failed and after a warning of its own, and then ends
# with status 0. So both write a line that powershell() looks for.
FAILED = "## failed: "
WARNINGS = f'function Write-Warning($Message) {{ Write-Host "{FAILED}$Message" }}'
EXIT_STATUS = f'if ($LASTEXITCODE) {{ Write-Host "{FAILED}exit status $LASTEXITCODE" }}'
_PROGRAM = re.compile(r"(\s*)(?:[A-Z]:\\[\w\\]*)?[\w-]+\.exe ")
# GitHub's Windows Server 2025 runs the server already. Windows ships it stopped, and the
# guide is for a machine where SSH is not in use.
AS_SHIPPED = (
    "if ((Get-Service sshd -ErrorAction SilentlyContinue).Status -eq 'Running') {"
    " 'sshd ran already on this machine: stopped, as Windows ships it';"
    " Stop-Service sshd -Force; Set-Service sshd -StartupType Manual }"
)


def guide_script(text: str, public_key: str, category: str) -> str:
    """The guide's PowerShell blocks up to LAST_STEP as one script."""
    blocks: list[str] = []
    step, body = -1, None
    for line in text.splitlines():
        if body is not None:
            if line.strip() == "```":
                if step <= LAST_STEP:
                    blocks.append(f"Write-Host '## step {step}'\n" + "\n".join(body))
                body = None
            else:
                body.append(line)
                if program := _PROGRAM.match(line):
                    body.append(program[1] + EXIT_STATUS)
        elif found := re.match(r"## (\d+)\.", line):
            step = int(found[1])
        elif line.strip() == "```powershell":
            body = []
    script = "\n".join([WARNINGS, *blocks])
    for old, new in VALUES.items():
        if script.count(old) != 1:
            raise SystemExit(f"{GUIDE.name}: step 0 has no line with {old}")
        script = script.replace(old, new.format(category=category, public_key=public_key))
    return script + "\n"


def powershell(*args: str) -> str:
    # PowerShell 7's module path keeps Windows PowerShell from loading its own modules.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    command = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", *args]
    done = subprocess.run(  # noqa: S603
        command, capture_output=True, text=True, errors="replace", env=env, check=False
    )
    print(done.stdout, done.stderr, sep="\n", flush=True)  # noqa: T201
    # An error in the middle does not end a script: Windows PowerShell only prints it.
    output = done.stdout + done.stderr
    if done.returncode or "FullyQualifiedErrorId" in output or FAILED in output:
        raise SystemExit(f"the guide's steps failed (exit status {done.returncode}, see above)")
    return done.stdout


def main() -> None:
    import asyncssh

    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(str(work / "key"))
    public = " ".join(key.export_public_key().decode("ascii").split()[:2]) + " sussus-scan"
    category = powershell(
        "-Command", "@(Get-NetConnectionProfile)[0].NetworkCategory.ToString()"
    ).strip()
    category = {"DomainAuthenticated": "Domain"}.get(category, category)
    script = work / "guide.ps1"
    # Windows PowerShell reads a file without the mark in the machine's own code page.
    script.write_text(guide_script(GUIDE.read_text("utf-8"), public, category), "utf-8-sig")
    powershell("-Command", AS_SHIPPED)
    powershell("-File", str(script))
    powershell("-File", str(CHECK), "-Scanner", SCANNER)
    host_key = Path(os.environ["PROGRAMDATA"], "ssh", "ssh_host_ed25519_key.pub")
    (work / "host_key.pub").write_bytes(host_key.read_bytes())
    (work / "credentials.yaml").write_text(
        f"scan-key:\n  key_file: {(work / 'key').as_posix()}\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
