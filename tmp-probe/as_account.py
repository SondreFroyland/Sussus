"""Temporary: the same questions asked by the scan account (an ordinary user) over SSH."""
import asyncio, json, sys, time
from pathlib import Path
import asyncssh

REG = r"C:\Windows\System32\reg.exe query "
UN = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
CMDS = {f"programs-{v.lower()[7:]}-{b}": rf"{REG}{UN} /s /v {v} /reg:{b}" for v in ("DisplayName", "DisplayVersion", "Publisher") for b in (64, 32)}
CMDS |= {
    "f-display-64": rf"{REG}{UN} /s /v /f Display /reg:64",
    "webview2-pv": REG + r"HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5} /v pv /reg:64",
    "edgeupdate-pv": REG + r"HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients /s /v pv /reg:32",
    "sql-names": REG + r'"HKLM\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names" /s /reg:64',
    "sql-patchlevel": REG + r'"HKLM\SOFTWARE\Microsoft\Microsoft SQL Server" /s /v PatchLevel /reg:64',
    "sql-edition": REG + r'"HKLM\SOFTWARE\Microsoft\Microsoft SQL Server" /s /v Edition /reg:64',
    "office-inventory": REG + r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0 /reg:64",
    "office-package": REG + r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Inventory /s /v OfficePackageVersion /reg:64",
    "office-version": REG + r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration /v VersionToReport /reg:64",
    "office-channel": REG + r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration /v UpdateChannel /reg:64",
    "office-cdn": REG + r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration /v CDNBaseUrl /reg:64",
    "office-products": REG + r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration /v ProductReleaseIds /reg:64",
    "appx-all": REG + r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications /reg:64",
    "hku": REG + r"HKU /reg:64",
    "hku-admin": REG + r"HKU\{SID}\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayName /reg:64",
    "lang": REG + r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language /v InstallLanguage /reg:64",
}

async def main() -> None:
    work, out, sid = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    user = sys.argv[4]
    result = {}
    async with asyncssh.connect("127.0.0.1", username=user, client_keys=[str(work / "key")], known_hosts=None) as c:
        for name, cmd in CMDS.items():
            cmd = cmd.replace("{SID}", sid)
            t = time.monotonic()
            r = await c.run(cmd, check=False, encoding=None, timeout=60)
            result[name] = {"command": cmd, "exit": r.exit_status, "seconds": round(time.monotonic() - t, 2),
                            "out": r.stdout.decode("utf-8", "backslashreplace"), "err": r.stderr.decode("utf-8", "backslashreplace")}
            print(name, r.exit_status, len(r.stdout), result[name]["seconds"], r.stderr[:120])
    out.write_text(json.dumps(result, indent=1), "utf-8")

asyncio.run(main())
