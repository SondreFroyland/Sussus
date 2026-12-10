"""Level ``config``: what the config commands showed, as the host record keeps it.

The raw output never leaves the stage (docs section 8.1). What is kept, under
``SshHostResult.config``:

* ``sshd``: ``checked`` and, when not, ``reason``; the general value of each
  checked keyword with the file and line it came from (or the default); the
  Match blocks that set it for some connections only; Include paths that were
  not read; drop-ins the scan account could not read;
* ``world_writable``: ``checked``, ``reason``, the paths (capped), their
  count, and ``partial`` when the list may be incomplete.

``ssh/checks.py`` makes findings from this record, and the diff reads it to
tell "closed" from "not re-tested".
"""

from __future__ import annotations

from typing import Any

from sussus.ssh.inventory import CommandRun
from sussus.ssh.parse import MAX_PATHS, parse_find0
from sussus.ssh.sshd_config import evaluate, parse_dropins

MAX_KEPT_PATHS = 200


def _failed(run: CommandRun) -> str | None:
    """Why a command's output cannot be used whole, or None."""
    if run.error is not None:
        return f"the command did not finish ({run.error})"
    if run.truncated:
        return f"the output was cut at {run.bytes} bytes"
    if run.exit_status != 0:
        return f"exit status {run.exit_status}"
    return None


def sshd_record(
    main_run: CommandRun,
    main: bytes,
    dropins_run: CommandRun | None = None,
    dropins: bytes = b"",
) -> dict[str, Any]:
    failed = _failed(main_run)
    if failed is not None:
        if main_run.error is None and not main_run.truncated:
            failed = f"/etc/ssh/sshd_config is not readable as the scan account ({failed})"
        return {"checked": False, "reason": failed}
    notes: list[str] = []
    parsed = None
    if dropins_run is not None:
        dropins_failed = _failed(dropins_run)
        if dropins_failed is None:
            parsed = parse_dropins(dropins.decode("utf-8", "replace"))
        else:
            notes.append(f"/etc/ssh/sshd_config.d not read: {dropins_failed}")
    config = evaluate(main.decode("utf-8", "replace"), parsed)
    return {"checked": True, "reason": "", "notes": notes} | config.record()


def world_writable_record(run: CommandRun, output: bytes) -> dict[str, Any]:
    if run.error is not None:
        return {"checked": False, "reason": f"find did not finish ({run.error})"}
    if run.exit_status == 127:
        return {"checked": False, "reason": "find is not installed (exit status 127)"}
    partial = ""
    if run.truncated:
        partial = f"the list was cut at {run.bytes} bytes"
    elif run.exit_status == 1:
        # find's exit status for "some directories could not be read" (and for
        # other errors it reports as it goes): what it printed is still true.
        partial = "find reported errors (exit status 1): unreadable directories were not searched"
    elif run.exit_status != 0:
        return {"checked": False, "reason": f"find failed (exit status {run.exit_status})"}
    paths = parse_find0(output)
    if not partial and len(paths) >= MAX_PATHS:
        partial = f"only the first {MAX_PATHS} paths were read"
    return {
        "checked": True,
        "reason": "",
        "paths": paths[:MAX_KEPT_PATHS],
        "count": len(paths),
        # The count is a lower bound: the output was cut, or the parser's cap was hit.
        "count_at_least": run.truncated or len(paths) >= MAX_PATHS,
        "partial": partial,
    }
