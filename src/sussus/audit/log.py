"""Append-only, hash-chained audit log (JSON Lines).

Chain and its limit
    Each record stores the SHA-256 of the previous line, so editing, removing or
    reordering any record *before the last one* breaks the chain and
    ``verify_audit_log`` reports it. The chain cannot protect its own head: from the
    file alone nobody can tell that the tail was cut off, that the file was emptied,
    that the last record was edited, or that the whole chain was recomputed (the hash
    is not keyed). The log is therefore tamper-evident only against an anchor kept
    somewhere else. ``AuditLog.head`` is that anchor (record count and hash of the
    last line): store it off the scan host and check it later with
    ``verify_audit_log(path, expect_records=..., expect_hash=...)``. Without an
    anchor, "chain intact" does not mean "nothing was removed".

Single writer
    An ``AuditLog`` holds an exclusive, non-blocking OS lock on the file from before
    the chain is read until ``close()`` (``msvcrt.locking`` on Windows, ``flock`` on
    POSIX). A second writer, in this or another process, is refused with
    ``AuditError`` instead of forking the chain. Readers are not blocked.
    Inside one process an ``AuditLog`` may be shared between threads: ``write`` and
    ``close`` are serialised by a mutex. A ``write`` that arrives on the same thread
    while a record is being written (from a signal handler, a finaliser or a
    ``__repr__``) is refused with ``AuditError``: it can neither wait for that record
    nor share its sequence number. A ``close`` that arrives that way does close the
    log, and the record under way fails with ``AuditError`` without another byte
    being written: the descriptor number may already belong to a different file. If
    part of the line was in the file by then, it stays and is reported as damage.

Writes
    The file is opened with ``O_APPEND``. A record counts (``seq`` and the chain
    advance) only once its whole line has been handed to the OS; short writes are
    completed. If a write fails, the fragment of that one record is cut off again
    when that is possible (the only time this module shortens the file), the instance
    refuses all further writes, and ``AuditError`` is raised. An interrupt (Ctrl+C)
    that lands inside a write is handled the same way, except that the interrupt
    itself is passed on in place of ``AuditError``. ``AuditError`` is deliberately not
    an ``OSError``, which scan engines read as "no answer". A last line without its
    line ending (crash in the middle of a write) is reported as damage, and a damaged
    log is never appended to.

Serialisation
    Record data must be plain JSON (str, int, finite float, bool, None, list, dict
    with string keys). Nothing is stringified behind the caller's back: that includes
    dict keys that are not strings, at any depth, which ``json`` would otherwise turn
    into text. The one conversion is a tuple, which is written as a JSON list. If the
    data is not plain JSON, a placeholder record with the same event name, the reason
    and an ASCII ``repr`` of the data is written durably, and then ``AuditError`` is
    raised: the event leaves a trace and the failure is loud. Text that is not valid
    UTF-8 (lone surrogates from a non-UTF-8 argv or file name) is stored as JSON
    ``\\uXXXX`` escapes, which is lossless.

Durability
    A record written with ``durable=True`` is fsynced before ``write`` returns. Any
    other record is fsynced by the first ``write`` that happens at least
    ``SYNC_INTERVAL_SECONDS`` (one second) after the previous fsync, and ``close()``
    always fsyncs. There is no timer: an idle log keeps its unsynced tail until the
    next write or ``close()``. A crash of the scan process loses nothing that
    ``write`` returned for; a crash of the host can lose the non-durable records
    written since the last fsync. Only use ``head`` as an anchor after a durable
    write or after ``close()``. The directory entry of a newly created log is not
    fsynced.

Permissions
    On POSIX a new log is created with mode 0600 (the umask can only remove bits; an
    existing file keeps its mode). On Windows the mode is ignored apart from the
    read-only flag: the file inherits the ACL of its directory, so keep the audit
    directory where only the operator can write.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

GENESIS = "0" * 64

# Longest time a non-durable record waits for an fsync while records keep arriving.
SYNC_INTERVAL_SECONDS = 1.0

# The lock is one byte far beyond any record. Windows byte-range locks are mandatory,
# so a lock on real content would block `audit verify` and our own chain check.
_LOCK_OFFSET = 1 << 40

# Cap for the repr stored in a placeholder record, so one bad value cannot bloat the log.
_REPR_LIMIT = 2000

_HEX_DIGITS = frozenset("0123456789abcdef")


class AuditError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class AuditVerification:
    ok: bool
    records: int
    last_hash: str
    message: str


def _digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _lock_exclusive(fd: int) -> None:
    """Take the single-writer lock without waiting. Raises ``OSError`` if it is held."""
    if sys.platform == "win32":
        # The lock applies at the file position; O_APPEND still writes at the end.
        os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        # flock, not lockf: POSIX record locks belong to the process, so they would
        # let a second AuditLog in the same process through.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(fd: int) -> None:
    """Release the lock explicitly: Windows may otherwise release it some time after close."""
    with contextlib.suppress(OSError):
        if sys.platform == "win32":
            os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)


def _require_string_keys(data: object) -> None:
    """Raise ``TypeError`` for a dict key that is not a string, at any depth."""
    # json.dumps writes int, float, bool and None keys as text without complaint, so
    # {80: "open"} and {"80": "open"} would be the same record. Iterative, with a set
    # of visited containers: a cycle must end here and be reported by json.dumps.
    pending: list[object] = [data]
    seen: set[int] = set()
    while pending:
        value = pending.pop()
        if not isinstance(value, dict | list | tuple) or id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, dict):
            for key in value:
                if not isinstance(key, str):
                    raise TypeError(
                        f"keys must be str, not {type(key).__name__} ({_safe_repr(key)})"
                    )
            pending.extend(value.values())
        else:
            pending.extend(value)


def _encode(seq: int, timestamp: str, event: str, data: dict[Any, Any], prev: str) -> bytes:
    _require_string_keys(data)
    record = {"seq": seq, "ts": timestamp, "event": event, "data": data, "prev": prev}
    # No default= hook and no NaN: a value that is not plain JSON must fail here, not
    # end up in the log as an object address or as text other tools cannot parse.
    text = json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    # A lone surrogate cannot be encoded as UTF-8; as a JSON \uXXXX escape it survives.
    return text.encode("utf-8", "backslashreplace")


def _safe_repr(value: object) -> str:
    try:
        text = ascii(value)
    except Exception:
        # A broken __repr__ must not cost us the placeholder record.
        return "<repr failed>"
    return text if len(text) <= _REPR_LIMIT else text[:_REPR_LIMIT] + "...(truncated)"


class AuditLog:
    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._path = path
        self._clock = clock
        self._monotonic = monotonic
        self._fd: int | None = None
        self._failed = False
        # Re-entrant on purpose: with a plain Lock, a write that starts inside another
        # write on the same thread would hang. It is refused through _writing instead.
        self._mutex = threading.RLock()
        self._writing = False
        path.parent.mkdir(parents=True, exist_ok=True)
        # Read access is needed to verify the chain through the descriptor that holds
        # the lock, so the chain we continue is the chain of the file we write to.
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            # Lock first, read second: seq/prev read before the lock could be stale.
            try:
                _lock_exclusive(fd)
            except OSError as exc:
                raise AuditError(
                    f"audit log {path} is in use by another writer, or cannot be locked "
                    f"({exc.strerror or exc})"
                ) from exc
            os.lseek(fd, 0, os.SEEK_SET)
            with os.fdopen(fd, "rb", closefd=False) as handle:
                result, size = _verify_lines(handle, None, None)
            if not result.ok:
                raise AuditError(f"refusing to append to a damaged audit log: {result.message}")
        except BaseException:
            os.close(fd)
            raise
        self._seq = result.records
        self._prev = result.last_hash
        self._size = size
        self._last_sync = self._monotonic()
        self._fd = fd

    @property
    def path(self) -> Path:
        return self._path

    @property
    def head(self) -> tuple[int, str]:
        """Number of records and hash of the last line (``GENESIS`` when empty).

        Kept outside the log, this is the anchor ``verify_audit_log`` needs to detect
        a removed tail or an edited last record. Read it after a durable write or
        after ``close()``; it stays readable on a closed log.
        """
        with self._mutex:
            return self._seq, self._prev

    def ensure_writable(self) -> None:
        """Raise ``AuditError`` if the next ``write`` is certain to be refused.

        Lets a caller refuse to send traffic that could no longer be recorded.
        """
        self._writable_fd()

    def _writable_fd(self) -> int:
        if self._fd is None:
            raise AuditError("audit log is closed")
        if self._failed:
            raise AuditError("audit log is unusable after a failed write")
        return self._fd

    def write(
        self, event: str, data: Mapping[str, Any] | None = None, *, durable: bool = False
    ) -> None:
        """Append one record. ``durable`` forces an fsync before returning.

        Raises ``AuditError`` when the record could not be stored, and also after
        storing a placeholder for data that is not plain JSON (see module docstring).
        """
        with self._mutex:
            if self._writing:
                # Only the thread that is writing gets here (others wait on the mutex):
                # the record under way already owns the next seq and the current prev.
                raise AuditError("audit log write refused: a record is being written")
            try:
                # Set inside the try: an interrupt must never leave the flag stuck,
                # which would refuse every later write.
                self._writing = True
                self._write(event, data, durable)
            finally:
                self._writing = False

    def _write(self, event: str, data: Mapping[str, Any] | None, durable: bool) -> None:
        fd = self._writable_fd()
        # Nothing is committed here: seq and prev only advance in _append, once the
        # whole line is in the file. A record that fails earlier uses up no number.
        seq = self._seq + 1
        timestamp = self._clock().isoformat()
        problem: str | None = None
        try:
            line = _encode(seq, timestamp, event, dict(data or {}), self._prev)
        except (TypeError, ValueError, RecursionError) as exc:
            problem = f"{type(exc).__name__}: {exc}"
            placeholder = {"unserialisable": problem, "repr": _safe_repr(data)}
            try:
                line = _encode(seq, timestamp, event, placeholder, self._prev)
            except (TypeError, ValueError, RecursionError) as second:
                raise AuditError(
                    f"audit record {event!r} cannot be serialised: {problem}"
                ) from second
        self._append(fd, line, durable=durable or problem is not None)
        if problem is not None:
            raise AuditError(
                f"audit record {event!r} is not plain JSON ({problem}); "
                "a placeholder record was written instead"
            )

    def _append(self, fd: int, line: bytes, *, durable: bool) -> None:
        payload = memoryview(line + b"\n")
        # Hashed before the write, so that nothing but plain assignments stands
        # between the last byte reaching the file and the commit below.
        digest = _digest(line)
        sent = 0
        try:
            while sent < len(payload):
                if self._fd != fd:
                    # close() ran on this thread since the write began (signal
                    # handler): the number may by now name a file that is not ours.
                    raise OSError(errno.EBADF, "audit log was closed during the write")
                written = os.write(fd, payload[sent:])
                if written <= 0:
                    raise OSError(errno.EIO, "write made no progress")
                sent += written
            # Inside the try: an interrupt between the write and this commit would
            # otherwise leave seq and prev behind the file and fork the chain.
            self._seq, self._prev, self._size = self._seq + 1, digest, self._size + sent
        except BaseException as exc:
            # Also on KeyboardInterrupt: nothing may be appended after a torn line.
            self._failed = True
            self._discard_fragment(fd, sent)
            if isinstance(exc, OSError):
                raise AuditError(f"cannot write audit log: {exc}") from exc
            raise
        try:
            now = self._monotonic()
            # A close() in between (see above) has already flushed the record.
            if self._fd == fd and (durable or now - self._last_sync >= SYNC_INTERVAL_SECONDS):
                os.fsync(fd)
                self._last_sync = now
        except OSError as exc:
            # The record is in the file but may not survive a host crash; stop here.
            self._failed = True
            raise AuditError(f"cannot flush audit log to disk: {exc}") from exc

    def _discard_fragment(self, fd: int, sent: int) -> None:
        """Cut off the part of a record that a failed write left behind (best effort)."""
        if sent == 0 or self._fd != fd:
            # Nothing of ours in the file, or the log was closed under the write and
            # the descriptor is no longer ours to inspect or shorten.
            return
        # If this fails (for example on an append-only file) the torn line stays and
        # verification reports it as an incomplete record.
        with contextlib.suppress(OSError):
            # Only when the file is exactly "verified chain + our fragment", so that
            # nothing but our own unfinished bytes can ever be removed.
            if os.fstat(fd).st_size == self._size + sent:
                os.ftruncate(fd, self._size)

    def close(self) -> None:
        with self._mutex:
            fd = self._fd
            if fd is None:
                return
            self._fd = None
            try:
                os.fsync(fd)
            except OSError as exc:
                raise AuditError(f"cannot flush audit log to disk: {exc}") from exc
            finally:
                _unlock(fd)
                os.close(fd)

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def verify_audit_log(
    path: Path, *, expect_records: int | None = None, expect_hash: str | None = None
) -> AuditVerification:
    """Check the hash chain, and the anchor when one is given.

    Without an anchor only records before the last one are protected. With
    ``expect_records`` and ``expect_hash`` (an ``AuditLog.head`` kept outside the
    file) verification fails unless record number ``expect_records`` exists and its
    line has that hash; a cut-off tail, an emptied file and a rewritten chain are
    then detected. Records after the anchor are allowed: the log may have grown.
    With only ``expect_records`` the log must have at least that many records; with
    only ``expect_hash`` some record must have that hash.
    """
    with path.open("rb") as handle:
        return _verify_lines(handle, expect_records, expect_hash)[0]


def _verify_lines(
    lines: Iterable[bytes], expect_records: int | None, expect_hash: str | None
) -> tuple[AuditVerification, int]:
    """Verify raw lines. Also returns the number of bytes covered by verified records."""
    want = None if expect_hash is None else expect_hash.strip().lower()
    if expect_records is not None and expect_records < 0:
        return AuditVerification(False, 0, GENESIS, "invalid anchor: record count below 0"), 0
    if want is not None and (len(want) != len(GENESIS) or not _HEX_DIGITS.issuperset(want)):
        return AuditVerification(
            False, 0, GENESIS, "invalid anchor: expected hash is not 64 hex digits"
        ), 0

    prev = GENESIS
    count = 0
    size = 0
    # Position 0 is the empty log, whose head is GENESIS.
    anchor_found = want == prev and expect_records in (None, 0)
    for number, raw in enumerate(lines, start=1):
        if not raw.endswith(b"\n"):
            # A torn last line. Accepting it would glue the next record onto it.
            return AuditVerification(
                False, count, prev, f"line {number}: incomplete record (no line ending)"
            ), size
        line = raw[:-1]
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            return AuditVerification(False, count, prev, f"line {number}: not valid JSON"), size
        if not isinstance(record, dict) or record.get("prev") != prev:
            return AuditVerification(
                False, count, prev, f"line {number}: hash chain broken (record altered/removed)"
            ), size
        if record.get("seq") != number:
            return AuditVerification(False, count, prev, f"line {number}: sequence gap"), size
        prev = _digest(line)
        count += 1
        size += len(raw)
        if want == prev and expect_records in (None, count):
            anchor_found = True

    if expect_records is not None and count < expect_records:
        return AuditVerification(
            False,
            count,
            prev,
            f"{count} records, expected at least {expect_records} (tail removed)",
        ), size
    if want is not None and not anchor_found:
        if expect_records is None:
            subject = "no record has"
        else:
            subject = f"record {expect_records} does not have"
        return AuditVerification(
            False,
            count,
            prev,
            f"{subject} the expected hash (record altered, tail removed or log rewritten)",
        ), size
    message = f"{count} records, chain intact"
    if expect_records is not None or want is not None:
        message += ", anchor matched"
    return AuditVerification(True, count, prev, message), size
