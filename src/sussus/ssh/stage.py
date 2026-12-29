"""The SSH stage: one login per host, then the table's commands for the level.

Runs after the port scan, on hosts that an ``ssh.targets`` entry names (by
address or by a listed name the host was resolved from). The login itself,
the host-key check and every command go through ``sussus.net.ssh`` (seen
here as the :class:`Login` and :class:`Session` protocols); this module
decides what to run and reads the answers. Design:
``docs/ssh-auth-scanning.md`` sections 5 and 6.

What runs, in order, on one connection to a server that is not Windows':

1. ``os-release`` (``usr-os-release`` when /etc/os-release gives no ``ID``);
2. ``uname``; nothing more when the answers show Windows behind an SSH server
   that is not Microsoft's, or no Unix system at all (docs/ssh-windows.md 3.1);
3. the one package command that the OS id (then ``ID_LIKE``) names; nothing
   is probed on an OS Sussus does not know;
4. at level ``config`` (section 6.3): ``sshd-config``; ``sshd-config-d`` only
   when that file includes the stock drop-in directory; ``world-writable``;
5. with ``ssh.sudo`` (docs/ssh-sudo.md): ``sshd-effective`` and ``sudoers``,
   each tried once; a refusal by sudo is recorded, not retried.

On Microsoft's own server (its name says so, ``session.platform``): ``win-build``,
then the seven other commands of docs/ssh-windows.md 3.2 and the four that read the list of
installed programs (docs/ssh-windows-programs.md 3), at every level. At level ``config`` then
one command per setting (docs/ssh-windows-config.md 3.1).
"""

from __future__ import annotations

import re
from contextlib import AbstractAsyncContextManager, suppress
from typing import Protocol

import structlog

from sussus.discovery.models import Host
from sussus.engagement.ssh import SshPlan, SshPlatform, SshTarget, level_rank
from sussus.matching.windows_host import host_name
from sussus.net.ssh import CommandOutput, SshFailure
from sussus.scope.addresses import normalize_ip
from sussus.ssh.config import sshd_record, world_writable_record
from sussus.ssh.inventory import CommandRun, SshHostResult, package_format
from sussus.ssh.parse import (
    PARSERS,
    OsRelease,
    is_module_build,
    parse_os_release,
    parse_rpm_modules,
    parse_uname,
)
from sussus.ssh.sshd_config import includes_stock_dropins
from sussus.ssh.sudo import sshd_effective_record, sudoers_record
from sussus.ssh.windows import (
    NEEDED,
    WindowsInfo,
    parse_build,
    parse_dotnet_release,
    parse_edition,
    parse_installation_type,
    parse_packages,
    parse_revision,
)
from sussus.ssh.windows_programs import PROGRAM_COMMANDS, ListAnswer, read_lists
from sussus.ssh.windows_programs import not_run as programs_not_run
from sussus.ssh.windows_settings import SETTINGS, Answer, not_run, settings_record

log = structlog.get_logger(__name__)

# uname of Cygwin (CYGWIN_NT-10.0-20348), MSYS2 and Git for Windows (MSYS_NT-,
# MINGW64_NT-), at the start of a line: a shell may print something first.
_WINDOWS_UNAME = re.compile(r"^[A-Za-z0-9]{1,16}_NT\b[-.0-9A-Za-z]{0,40}", re.MULTILINE)


class Session(Protocol):
    host_key: str
    platform: SshPlatform

    async def run(self, command_id: str) -> CommandOutput: ...


class Login(Protocol):
    @property
    def plan(self) -> SshPlan: ...

    def identity(self, credential: str) -> str: ...

    def login(
        self, ip: str, target: SshTarget, *, hostname: str | None = None
    ) -> AbstractAsyncContextManager[Session]: ...


class _Stop(Exception):
    """Nothing more runs on the host (the reason is recorded)."""


class SshStage:
    def __init__(self, login: Login, listed_names: frozenset[str]) -> None:
        self._login = login
        self._listed = listed_names

    @property
    def plan(self) -> SshPlan:
        return self._login.plan

    def entries_for(self, host: Host) -> list[SshTarget]:
        """Every ``ssh.targets`` entry naming the host by address or listed name."""
        names = self._listed.intersection(host.hostnames)
        return self.plan.entries_for(normalize_ip(host.address), names)

    def wants(self, host: Host) -> bool:
        return self.plan.enabled and bool(self.entries_for(host))

    def _hostname(self, host: Host, target: SshTarget) -> str | None:
        """The listed name to authorise with: one the entry names, else any listed one."""
        listed = [n for n in host.hostnames if n in self._listed]
        return next((n for n in listed if n in target.hostnames), listed[0] if listed else None)

    async def run(self, host: Host) -> SshHostResult:
        entries = self.entries_for(host)
        if len(entries) != 1:
            # Two entries would mean two credentials for one host: choosing one
            # would be guessing by configuration (docs 2.2). None cannot happen
            # for a host the runner queued, but is not silently skipped either.
            labels = "; ".join(t.label for t in entries) or "none"
            result = SshHostResult(host.address, "ambiguous_target")
            result.notes.append(
                f"{len(entries)} ssh target entries name this host ({labels}): no login"
            )
            return result
        target = entries[0]
        result = SshHostResult(
            host.address,
            "ssh_port_closed",
            port=target.port,
            user=target.user,
            credential=target.credential,
            identity=self._login.identity(target.credential),
        )
        if not any(
            s.port == target.port and s.proto == "tcp" and s.state == "open" for s in host.services
        ):
            return result
        try:
            async with self._login.login(
                host.address, target, hostname=self._hostname(host, target)
            ) as session:
                result.status = "ok"
                result.host_key = session.host_key
                result.platform = session.platform
                config = level_rank(self.plan.level) >= level_rank("config")
                with suppress(_Stop):
                    if session.platform == "windows":
                        if config:
                            result.config = {"settings": not_run()}
                        shown = await self._windows(session, result)
                        if config:
                            await self._windows_settings(session, result, shown)
                        await self._windows_programs(session, result)
                    else:
                        await self._inventory(session, result)
                        if config:
                            await self._config(session, result)
                if result.config is None and config:
                    # Stopped before the config commands: say why, for the report and the diff.
                    result.config = self._not_checked(result.notes[-1])
        except SshFailure as exc:
            if result.status == "ok":
                raise  # not raised by the login: _inventory records its own failures
            result.status = exc.code
            result.platform = exc.platform
            if exc.code == "host_key_mismatch":
                result.host_key = exc.detail
        return result

    async def _run(self, session: Session, result: SshHostResult, command_id: str) -> bytes:
        return (await self._output(session, result, command_id)).stdout

    async def _output(
        self, session: Session, result: SshHostResult, command_id: str
    ) -> CommandOutput:
        try:
            output = await session.run(command_id)
        except SshFailure as exc:
            result.commands.append(CommandRun(command_id, error=exc.code))
            result.notes.append(f"command {command_id}: {exc.code}; remaining commands skipped")
            raise _Stop from None
        result.commands.append(
            CommandRun(
                command_id,
                output.exit_status,
                len(output.stdout),
                output.truncated,
                seconds=round(output.seconds, 3),
                sudo_refused=output.sudo_refused,
            )
        )
        return output

    def _not_checked(self, reason: str) -> dict[str, object]:
        part = {"checked": False, "reason": reason}
        config: dict[str, object] = {"sshd": dict(part), "world_writable": dict(part)}
        if self.plan.sudo:
            config["sudo"] = {"sshd": dict(part), "sudoers": dict(part)}
        return config

    async def _config(self, session: Session, result: SshHostResult) -> None:
        config: dict[str, object] = {}
        result.config = config
        try:
            main = await self._run(session, result, "sshd-config")
            main_run = result.commands[-1]
            dropins_run, dropins = None, b""
            if main_run.succeeded and includes_stock_dropins(main.decode("utf-8", "replace")):
                dropins = await self._run(session, result, "sshd-config-d")
                dropins_run = result.commands[-1]
            config["sshd"] = sshd_record(main_run, main, dropins_run, dropins)
            found = await self._run(session, result, "world-writable")
            config["world_writable"] = world_writable_record(result.commands[-1], found)
            if self.plan.sudo:
                sudo: dict[str, object] = {}
                config["sudo"] = sudo
                out = await self._run(session, result, "sshd-effective")
                sudo["sshd"] = sshd_effective_record(result.commands[-1], out)
                out = await self._run(session, result, "sudoers")
                sudo["sudoers"] = sudoers_record(result.commands[-1], out)
        except _Stop:
            stopped = result.commands[-1]
            reason = f"command {stopped.id} did not finish ({stopped.error})"
            for part in ("sshd", "world_writable"):
                config.setdefault(part, {"checked": False, "reason": reason})
            if self.plan.sudo:
                sudo_parts: dict[str, object] = {"sshd": None, "sudoers": None}
                sudo_parts.update(config.get("sudo") or {})  # type: ignore[call-overload]
                for part, value in sudo_parts.items():
                    if value is None:
                        sudo_parts[part] = {"checked": False, "reason": reason}
                config["sudo"] = sudo_parts
            raise

    async def _windows(self, session: Session, result: SshHostResult) -> str:
        """The inventory. Returns what ``reg.exe`` printed for the build number."""

        async def answer(command_id: str) -> str:
            data = await self._run(session, result, command_id)
            return data.decode("utf-8", "replace") if result.commands[-1].succeeded else ""

        shown = await answer("win-build")
        build = parse_build(shown)
        if build is None:
            run = result.commands[-1]
            result.notes.append(
                "win-build gave no build number"
                + (
                    " (the output was cut)"
                    if run.truncated
                    else f" (exit status {run.exit_status}): Sussus reads Windows when the SSH"
                    " server's shell is cmd or PowerShell"
                )
                + "; remaining commands skipped"
            )
            raise _Stop
        info = result.windows = WindowsInfo(build)
        result.programs = programs_not_run()
        try:
            info.revision = parse_revision(await answer("win-ubr"))
            info.installation_type = parse_installation_type(await answer("win-type"))
            info.edition = parse_edition(await answer("win-edition"))
            packages = await answer("win-packages")
            if result.commands[-1].succeeded:
                info.packages = parse_packages(packages)
            info.dotnet_release = parse_dotnet_release(await answer("win-dotnet"))
            openssh = await answer("win-openssh")
            # Exit 1 is "none found" only where the same key could be read above.
            if result.commands[-1].succeeded or (
                result.commands[-1].exit_status == 1 and info.packages is not None
            ):
                info.openssh_packages = parse_packages(openssh)
            await answer("win-restart")
            info.restart_pending = True if result.commands[-1].succeeded else None
        finally:
            result.os = OsRelease("windows", info.version, "", (), host_name(info), "Windows")
        unread = [command for command, name in NEEDED.items() if getattr(info, name) is None]
        if unread:
            result.notes.append(f"no answer from {', '.join(unread)}")
        return shown

    async def _windows_settings(self, session: Session, result: SshHostResult, shown: str) -> None:
        answers: dict[str, Answer] = {}
        try:
            for command_id in SETTINGS:
                try:
                    output = await self._output(session, result, command_id)
                except _Stop:
                    answers[command_id] = Answer(result.commands[-1])
                    raise
                text = output.stdout.decode("utf-8", "replace")
                answers[command_id] = Answer(result.commands[-1], text, output.error_text)
        finally:
            result.config = {"settings": settings_record(answers, shown)}

    async def _windows_programs(self, session: Session, result: SshHostResult) -> None:
        """The list of installed programs. Only what the table knows of it is kept."""
        answers: dict[str, ListAnswer] = {}
        try:
            for command_id in PROGRAM_COMMANDS:
                try:
                    output = await self._output(session, result, command_id)
                except _Stop:
                    answers[command_id] = ListAnswer(error=result.commands[-1].error)
                    raise
                answers[command_id] = ListAnswer(
                    output.stdout.decode("utf-8", "replace"),
                    output.exit_status,
                    output.truncated,
                    error_text=output.error_text,
                )
        finally:
            result.programs = read_lists(answers)

    async def _inventory(self, session: Session, result: SshHostResult) -> None:
        run = await self._run(session, result, "os-release")
        release = parse_os_release(run.decode("utf-8", "replace"))
        if release is None:
            run = await self._run(session, result, "usr-os-release")
            release = parse_os_release(run.decode("utf-8", "replace"))
        result.os = release
        uname = (await self._run(session, result, "uname")).decode("utf-8", "replace")
        windows = _WINDOWS_UNAME.search(uname)
        if windows is not None:
            result.notes.append(
                f"a Windows host (uname: {windows[0]}): Sussus cannot read it,"
                " remaining commands skipped"
            )
            raise _Stop
        if result.commands[-1].succeeded:
            # The last line that reads as uname's answer: a shell may print something first.
            answers = [k for k in map(parse_uname, uname.splitlines()) if k is not None]
            result.kernel = answers[-1] if answers else None
        if release is None and result.kernel is None:
            result.notes.append(
                "neither os-release nor uname gave an answer: not a system Sussus can read"
                " (Windows?), remaining commands skipped"
            )
            raise _Stop
        if release is None:
            result.notes.append("no os-release: operating system not known, packages not read")
            return
        fmt = package_format(release)
        if fmt is None:
            result.notes.append(
                f"operating system {release.id!r} has no known package database: packages not read"
            )
            return
        result.package_format = fmt
        listing = await self._run(session, result, fmt)
        result.packages = PARSERS[fmt](listing.decode("utf-8", "replace"))
        if not result.inventory_complete:
            ran = result.command(fmt)
            status = None if ran is None else ran.exit_status
            why = "cut at max_output" if ran and ran.truncated else f"exit status {status}"
            result.notes.append(f"package list incomplete ({why})")
            return
        if fmt == "rpm" and any(is_module_build(p.version) for p in result.packages):
            labels = await self._run(session, result, "rpm-modules")
            if result.modules_known:
                result.modules = parse_rpm_modules(labels.decode("utf-8", "replace"))
            else:
                result.notes.append("module streams not read: module packages not matched")
