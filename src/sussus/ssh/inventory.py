"""What the SSH stage learned about one host, as plain data (docs section 8.1).

``SshHostResult.record()`` is what the store keeps (``ssh_hosts.data``) and
``SshHostResult.load`` reads it back for the report, diff and matching. Raw
command output is never kept: only the parsed OS, kernel and package list,
and per command its exit status, size and whether it was cut.

Status values (also the report's coverage-gap reasons and the diff's):

* ``ok``: logged in; see ``inventory_complete`` for the package list;
* a login failure from ``sussus.net.ssh.REASONS`` (``auth_failed``,
  ``host_key_mismatch``, ``host_key_unknown``, ``connect_failed``, ``timeout``,
  ``protocol_error``, ``credential_unavailable``, ``refused``,
  ``account_refused``), or ``windows_not_supported`` in a record from before
  Sussus logged in to Windows (2026-12-26);
* ``ssh_port_closed``: the port scan did not find the target's SSH port open;
* ``ambiguous_target``: more than one ``ssh.targets`` entry names the host
  (through its address and its names), so no credential was chosen.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

from sussus.engagement.ssh import SshPlatform
from sussus.ssh.parse import Kernel, OsRelease, Package, PackageFormat
from sussus.ssh.windows import INVENTORY, WindowsInfo
from sussus.ssh.windows_programs import PROGRAM_COMMANDS, ProgramList, list_of

LOGGED_IN = "ok"
NOT_LOGGED_IN = frozenset(
    {
        "auth_failed",
        "host_key_mismatch",
        "host_key_unknown",
        "connect_failed",
        "timeout",
        "protocol_error",
        "credential_unavailable",
        "refused",
        "account_refused",
        "windows_not_supported",
        "ssh_port_closed",
        "ambiguous_target",
    }
)
# Distribution ids (os-release ID, then ID_LIKE) and their package database.
PACKAGE_FORMATS: dict[str, PackageFormat] = {
    "debian": "dpkg",
    "ubuntu": "dpkg",
    "alpine": "apk",
    "rhel": "rpm",
    "centos": "rpm",
    "fedora": "rpm",
    "rocky": "rpm",
    "almalinux": "rpm",
    "ol": "rpm",
    "amzn": "rpm",
    "suse": "rpm",
    "sles": "rpm",
    "opensuse": "rpm",
    "opensuse-leap": "rpm",
}


def package_format(release: OsRelease) -> PackageFormat | None:
    for os_id in (release.id, *release.id_like):
        found = PACKAGE_FORMATS.get(os_id)
        if found is not None:
            return found
    return None


@dataclass(frozen=True, slots=True)
class CommandRun:
    id: str
    exit_status: int | None = None
    bytes: int = 0
    truncated: bool = False
    error: str | None = None  # a REASONS code when the command did not complete
    seconds: float | None = None  # wall time as the client saw it (absent before S3)
    # A sudo command that sudo itself refused (docs/ssh-sudo.md); kept only when true.
    sudo_refused: bool = False

    @property
    def succeeded(self) -> bool:
        return self.error is None and self.exit_status == 0 and not self.truncated

    def record(self) -> dict[str, object]:
        record: dict[str, object] = {
            "id": self.id,
            "exit_status": self.exit_status,
            "bytes": self.bytes,
            "truncated": self.truncated,
            "error": self.error,
            "seconds": self.seconds,
        }
        if self.sudo_refused:
            record["sudo_refused"] = True
        return record


@dataclass(slots=True)
class SshHostResult:
    host: str
    status: str
    port: int = 22
    user: str = ""
    credential: str = ""
    identity: str = ""  # "ssh-ed25519 SHA256:..." or "password"
    host_key: str = ""  # the fingerprint the server proved, or offered on a mismatch
    os: OsRelease | None = None
    kernel: Kernel | None = None
    package_format: PackageFormat | None = None
    packages: list[Package] = field(default_factory=list)
    commands: list[CommandRun] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Level config (docs section 6.3): what the config commands showed, as
    # plain data (ssh/config.py builds it, ssh/checks.py reads it); None when
    # the level did not include them.
    config: dict[str, Any] | None = None
    # RPM module packages and their stream (``nodejs`` -> ``nodejs:20``), read by
    # ``rpm-modules`` when the list holds a module build (docs/ssh-rpm.md section 3).
    modules: dict[str, str] = field(default_factory=dict)
    # What the server's name said it is (None: no login began, or an older record),
    # and what a Windows host's registry said (docs/ssh-windows.md); ``windows`` is
    # None when the first command gave no answer.
    platform: SshPlatform | None = None
    windows: WindowsInfo | None = None
    # Windows: the installed programs that Sussus knows, and the number of the others
    # (docs/ssh-windows-programs.md). None in a record from before Sussus read the list.
    programs: ProgramList | None = None

    @property
    def modules_known(self) -> bool:
        """The module streams were read: ``rpm-modules`` ran to the end, exit 0, uncut."""
        run = self.command("rpm-modules")
        return run is not None and run.succeeded

    @property
    def logged_in(self) -> bool:
        return self.status == LOGGED_IN

    def command(self, command_id: str) -> CommandRun | None:
        return next((c for c in self.commands if c.id == command_id), None)

    @property
    def inventory_complete(self) -> bool:
        """The package list is whole: its command ran to the end, exit 0, uncut. On
        Windows: the build, the revision, the installation type, the edition and the
        update packages are known, and none of the commands that read them broke off
        (timeout, lost connection)."""
        if self.platform == "windows":
            info = self.windows
            return (
                info is not None
                and None not in (info.revision, info.installation_type, info.edition)
                and info.packages is not None
                and not any(c.error for c in self.commands if c.id in INVENTORY)
            )
        if self.package_format is None:
            return False
        run = self.command(self.package_format)
        return run is not None and run.succeeded

    def record(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "status": self.status,
            "port": self.port,
            "user": self.user,
            "credential": self.credential,
            "identity": self.identity,
            "host_key": self.host_key,
            "os": None if self.os is None else self.os.record(),
            "kernel": None
            if self.kernel is None
            else {
                "name": self.kernel.name,
                "release": self.kernel.release,
                "machine": self.kernel.machine,
            },
            "package_format": self.package_format,
            "inventory_complete": self.inventory_complete,
            "packages": [
                [p.name, p.version, p.arch, p.source, p.source_version] for p in self.packages
            ],
            "commands": [c.record() for c in self.commands],
            "notes": list(self.notes),
            "config": self.config,
            "modules": dict(self.modules),
            "platform": self.platform,
            "windows": None if self.windows is None else self.windows.record(),
            **({} if self.programs is None else {"programs": self.programs.record()}),
        }

    @classmethod
    def load(cls, data: dict[str, Any]) -> SshHostResult:
        os_data = data.get("os")
        kernel = data.get("kernel")
        windows = data.get("windows")
        return cls(
            host=data["host"],
            status=data["status"],
            port=data.get("port", 22),
            user=data.get("user", ""),
            credential=data.get("credential", ""),
            identity=data.get("identity", ""),
            host_key=data.get("host_key", ""),
            os=None
            if os_data is None
            else OsRelease(
                id=os_data["id"],
                version_id=os_data["version_id"],
                codename=os_data["codename"],
                id_like=tuple(os_data["id_like"]),
                pretty_name=os_data["pretty_name"],
                name=os_data.get("name", ""),  # recorded since 2026-12-08
            ),
            kernel=None if kernel is None else Kernel(**kernel),
            package_format=data.get("package_format"),
            packages=[Package(*row) for row in data.get("packages", [])],
            commands=[CommandRun(**c) for c in data.get("commands", [])],
            notes=list(data.get("notes", [])),
            config=data.get("config"),
            modules=dict(data.get("modules") or {}),
            platform=data.get("platform"),
            windows=None if windows is None else WindowsInfo.load(windows),
            programs=list_of(data),
        )


@dataclass(frozen=True, slots=True)
class SshGap:
    """Why a host the ``ssh`` section names was not read to the end, or not judged.

    ``reason`` is, for ``ssh_no_login``, the login result (a status above) or
    ``not_in_scan`` for a listed host the scan has no result for; for
    ``ssh_incomplete``, what is missing: ``"<command>: <error>"`` for the command
    the run stopped at, ``package_list`` or ``module_streams`` when that list was not
    read or not to its end, ``windows_inventory`` when a Windows host did not say which
    Windows it is or which updates it has, or ``no_result`` when the host has no record
    at all; for ``ssh_not_matched``, why the packages of a Linux host that was read to the
    end were compared with nothing (``not_matched``). What a whole login on Windows left
    open is in ``matching/windows_gaps.py``."""

    host: str  # the address; for ``not_in_scan`` also a name, with or without an address
    key: Literal["ssh_no_login", "ssh_incomplete", "ssh_not_matched"]
    reason: str


def not_matched(record: dict[str, Any], *, no_database: bool) -> str | None:
    """Why the packages of a logged-in Linux host were compared with nothing; None when
    they were compared with the distribution's advisories.

    ``record`` is the store's SSH host record. Its ``matching`` is what
    ``service.scan.finalize_findings`` added after the scan, from the vulnerability
    database; ``no_database`` says that the scan had none. The reasons:

    * ``no_database``;
    * ``matching_not_run``: the scan was killed before the matching, the matching
      failed, or the scan is older than it;
    * ``no_advisory_source``: no source covers this distribution or version;
    * ``package_list``: the list was not read whole, so it was not compared;
    * ``no_advisory_data``: a source covers the release, but the database has nothing
      for it (an empty database, or that source was never synced)."""
    matching = record.get("matching")
    if not isinstance(matching, dict):
        return "no_database" if no_database else "matching_not_run"
    if matching.get("data") is True:
        return None
    if matching.get("release") is None:
        return "no_advisory_source"
    return "no_advisory_data" if record.get("inventory_complete") else "package_list"


def ssh_gaps(
    records: Iterable[dict[str, Any]],
    listed: Iterable[str],
    missing: Iterable[str] = (),
    *,
    no_database: bool = False,
) -> list[SshGap]:
    """The hosts whose authenticated checks were not done, or whose packages were
    compared with nothing, one gap each, by address.

    ``records`` are the store's SSH host records, ``listed`` the addresses the scan
    was to log in to. A listed host has no record when the scan ended before its turn,
    the time window closed or the host stopped answering during its run. ``missing``
    are the addresses and names listed for SSH that none of the scan's hosts has.
    ``no_database``: the scan had no vulnerability database.

    A config command that ran but could not read its file (an ``sshd_config`` only
    root can read, a sudo refusal) is not a gap here: the run was done, and the
    report's SSH section says "not checked" with the reason."""
    gaps = {entry: SshGap(entry, "ssh_no_login", "not_in_scan") for entry in missing}
    recorded: set[str] = set()
    for record in records:
        host = str(record.get("host") or "")
        recorded.add(host)
        gap = _gap(host, record, no_database)
        if gap is not None:
            gaps[host] = gap
    for host in listed:
        if host not in recorded:
            gaps[host] = SshGap(host, "ssh_incomplete", "no_result")
    return [gaps[host] for host in sorted(gaps)]


def _gap(host: str, record: dict[str, Any], no_database: bool) -> SshGap | None:
    status = str(record.get("status") or "")
    if status != LOGGED_IN:
        return SshGap(host, "ssh_no_login", status)
    last = None  # the list of programs broke off: it comes last, and hides nothing before it
    for run in record.get("commands") or []:
        if not isinstance(run, dict):
            continue
        if run.get("error"):
            last = SshGap(host, "ssh_incomplete", f"{run.get('id')}: {run['error']}")
            if run.get("id") not in PROGRAM_COMMANDS:
                return last
        if run.get("id") == "rpm-modules" and (run.get("exit_status") != 0 or run.get("truncated")):
            # Without the streams no module package is matched (``modules_known`` above).
            return SshGap(host, "ssh_incomplete", "module_streams")
    windows = record.get("platform") == "windows"
    if not record.get("inventory_complete"):
        return SshGap(host, "ssh_incomplete", "windows_inventory" if windows else "package_list")
    if last is not None:
        return last
    reason = None if windows else not_matched(record, no_database=no_database)
    return None if reason is None else SshGap(host, "ssh_not_matched", reason)
