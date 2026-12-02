"""Audit log: hash chain, anchor, single writer, failed writes, fsync policy."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import stat
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

from sussus.audit.log import GENESIS, AuditError, AuditLog, verify_audit_log
from sussus.discovery.base import ScanTarget
from sussus.discovery.connect_scanner import MAX_PORT_WORKERS, ConnectScanner
from sussus.net.guarded import GuardedNet
from sussus.scan.plan import parse_ports
from sussus.scope.addresses import normalize_ip
from tests.helpers import FakeBackend, fast_limiter, load, make_guard


def write_log(path: Path, count: int = 5) -> tuple[int, str]:
    with AuditLog(path) as log:
        for index in range(count):
            log.write("scope_decision", {"ip": f"10.0.0.{index}", "allowed": True})
    return log.head


def rechain(lines: list[bytes]) -> bytes:
    """What someone with write access can do: recompute seq and prev for every record."""
    prev = GENESIS
    out: list[bytes] = []
    for number, raw in enumerate(lines, start=1):
        record = json.loads(raw)
        record["seq"] = number
        record["prev"] = prev
        line = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        out.append(line + b"\n")
        prev = hashlib.sha256(line).hexdigest()
    return b"".join(out)


def disk_full(fd: int, data: bytes) -> int:
    raise OSError(errno.ENOSPC, "No space left on device")


AUDIT_SOURCE = sys.modules[AuditLog.__module__].__file__


def write_interrupted_at(log: AuditLog, target: int) -> bool:
    """Write one record with a Ctrl+C at line event ``target`` of the audit module.

    Returns False when the write finished before that many lines had run.
    """
    seen = 0

    def on_line(frame: FrameType, event: str, arg: object) -> Any:
        nonlocal seen
        if event == "line":
            seen += 1
            if seen == target:
                raise KeyboardInterrupt
        return on_line

    def on_call(frame: FrameType, event: str, arg: object) -> Any:
        return on_line if frame.f_code.co_filename == AUDIT_SOURCE else None

    previous = sys.gettrace()
    sys.settrace(on_call)
    try:
        log.write("tcp_connect", {"ip": "10.0.0.1", "port": 22})
    except KeyboardInterrupt:
        return True
    finally:
        sys.settrace(previous)
    return False


class TestAuditLog:
    def test_chain_is_valid_and_continues_after_reopen(self, tmp_path: Path) -> None:
        path = tmp_path / "audit" / "a.jsonl"
        with AuditLog(path) as log:
            log.write("scan_start", {"operator": "ola"}, durable=True)
            log.write("scope_decision", {"ip": "10.0.0.1", "allowed": True})
        with AuditLog(path) as log:
            log.write("scan_stop")
        result = verify_audit_log(path)
        assert result.ok
        assert result.records == 3
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert [r["seq"] for r in records] == [1, 2, 3]
        assert records[0]["data"] == {"operator": "ola"}

    def test_edit_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            for index in range(4):
                log.write("event", {"n": index})
        lines = path.read_text(encoding="utf-8").splitlines()
        lines[1] = lines[1].replace('"n":1', '"n":9')
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        result = verify_audit_log(path)
        assert not result.ok
        assert "line 3" in result.message  # the record after the edited one no longer links

    def test_removed_record_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            for index in range(4):
                log.write("event", {"n": index})
        lines = path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        assert not verify_audit_log(path).ok

    def test_refuses_to_append_to_damaged_log(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        path.write_text("not json\n", encoding="utf-8")
        with pytest.raises(AuditError):
            AuditLog(path)
        # The refused open must not keep the file open or locked.
        path.unlink()
        with AuditLog(path) as log:
            log.write("fresh")
        assert verify_audit_log(path).records == 1

    def test_write_after_close(self, tmp_path: Path) -> None:
        log = AuditLog(tmp_path / "a.jsonl")
        log.close()
        with pytest.raises(AuditError):
            log.write("late")
        with pytest.raises(AuditError):
            log.ensure_writable()
        log.close()  # closing twice is harmless


class TestSingleWriter:
    def test_second_writer_is_refused_while_log_is_open(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as first:
            first.write("scan_start", {"operator": "ola"}, durable=True)
            # A second writer would reuse the same seq/prev and fork the chain.
            with pytest.raises(AuditError, match="in use"):
                AuditLog(path)
            # Readers must not be blocked by the writer's lock.
            assert verify_audit_log(path).ok
            first.write("scan_end", durable=True)
        # The lock is released on close, so the next run can continue the chain.
        with AuditLog(path) as again:
            again.write("dry_run", durable=True)
        result = verify_audit_log(path)
        assert result.ok, result.message
        assert result.records == 3

    def test_writer_in_another_process_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        attempt = (
            "import sys\n"
            "from pathlib import Path\n"
            "from sussus.audit.log import AuditError, AuditLog\n"
            "try:\n"
            "    log = AuditLog(Path(sys.argv[1]))\n"
            "except AuditError:\n"
            "    sys.exit(3)\n"
            "log.write('other_process', durable=True)\n"
            "log.close()\n"
        )
        command = [sys.executable, "-c", attempt, str(path)]
        with AuditLog(path) as log:
            log.write("scan_start", durable=True)
            refused = subprocess.run(command, check=False, timeout=60)
            log.write("scan_end", durable=True)
        assert refused.returncode == 3
        assert verify_audit_log(path).records == 2
        # Once the lock is gone the other process continues the same chain.
        assert subprocess.run(command, check=False, timeout=60).returncode == 0
        result = verify_audit_log(path)
        assert result.ok, result.message
        assert result.records == 3

    def test_threads_sharing_one_log_do_not_fork_the_chain(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        errors: list[BaseException] = []
        with AuditLog(path) as log:

            def work(number: int) -> None:
                try:
                    for index in range(300):
                        log.write("event", {"thread": number, "n": index})
                except BaseException as exc:
                    errors.append(exc)

            # Without a mutex two threads read the same seq/prev and both append.
            threads = [threading.Thread(target=work, args=(number,)) for number in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            records, last_hash = log.head
        assert not errors
        result = verify_audit_log(path, expect_records=records, expect_hash=last_hash)
        assert result.ok, result.message
        assert result.records == 2400

    def test_write_from_inside_a_write_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        refused: list[AuditError] = []

        def clock() -> datetime:
            # Stands in for a signal handler or finaliser that audits while a record is
            # being written. It must get an error: not a hang, not the same seq.
            try:
                log.write("inner")
            except AuditError as exc:
                refused.append(exc)
            return datetime.now(UTC)

        log = AuditLog(path, clock=clock)
        log.write("outer")
        log.close()
        assert len(refused) == 1
        assert "being written" in str(refused[0])
        events = [json.loads(line)["event"] for line in path.read_bytes().splitlines()]
        assert events == ["outer"]
        assert verify_audit_log(path).ok

    @pytest.mark.parametrize("bytes_before_close", [0, 10], ids=["before-first-byte", "mid-record"])
    def test_close_from_inside_a_write_stops_the_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bytes_before_close: int
    ) -> None:
        path = tmp_path / "a.jsonl"
        other = tmp_path / "other.txt"
        real_write = os.write
        opened: list[int] = []

        def handler() -> None:
            # Stands in for a signal handler that closes the log while a record is
            # being written and opens a file, which gets the log's descriptor number.
            log.close()
            opened.append(os.open(other, os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)))

        def clock() -> datetime:
            if bytes_before_close == 0:
                handler()
            return datetime.now(UTC)

        def short_write(fd: int, data: bytes) -> int:
            if bytes_before_close == 0 or opened:
                return real_write(fd, data)
            written = real_write(fd, bytes(data)[:bytes_before_close])
            handler()
            return written

        log = AuditLog(path, clock=clock)
        with monkeypatch.context() as patch:
            patch.setattr(os, "write", short_write)
            try:
                with pytest.raises(AuditError, match="closed during the write"):
                    log.write("tcp_connect", {"ip": "10.0.0.1", "port": 22})
            finally:
                for fd in opened:
                    os.close(fd)
        # Not one byte of the record went to the file that inherited the number, and
        # the record was not counted.
        assert other.read_bytes() == b""
        assert log.head == (0, GENESIS)
        assert len(path.read_bytes()) == bytes_before_close
        result = verify_audit_log(path)
        if bytes_before_close:
            assert "line 1: incomplete record" in result.message
        else:
            assert result.ok, result.message
        log.close()  # already closed by the handler


class TestAuditHead:
    def test_head_of_an_empty_log_is_genesis(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            assert log.head == (0, GENESIS)
        assert verify_audit_log(path, expect_records=0, expect_hash=GENESIS).ok

    def test_head_matches_verification(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        result = verify_audit_log(path, expect_records=records, expect_hash=last_hash)
        assert result.ok, result.message
        assert (result.records, result.last_hash) == (5, last_hash)
        assert verify_audit_log(path, expect_records=records, expect_hash=last_hash.upper()).ok
        with AuditLog(path) as reopened:
            assert reopened.head == (records, last_hash)

    def test_tail_truncation_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        lines = path.read_bytes().splitlines(keepends=True)
        path.write_bytes(b"".join(lines[:2]))
        assert verify_audit_log(path).ok  # the chain alone cannot see this
        result = verify_audit_log(path, expect_records=records, expect_hash=last_hash)
        assert not result.ok
        assert "expected at least 5" in result.message
        assert not verify_audit_log(path, expect_records=records).ok
        assert not verify_audit_log(path, expect_hash=last_hash).ok

    def test_emptied_log_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        path.write_bytes(b"")
        assert verify_audit_log(path).ok  # the chain alone cannot see this
        assert not verify_audit_log(path, expect_records=records, expect_hash=last_hash).ok

    def test_edit_of_last_record_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        path.write_bytes(path.read_bytes().replace(b'"ip":"10.0.0.4"', b'"ip":"10.9.9.9"'))
        assert verify_audit_log(path).ok  # the chain alone cannot see this
        result = verify_audit_log(path, expect_records=records, expect_hash=last_hash)
        assert not result.ok
        assert "record 5" in result.message

    def test_trailing_whitespace_on_last_record_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        path.write_bytes(path.read_bytes()[:-1] + b"  \r\n")
        assert not verify_audit_log(path, expect_records=records, expect_hash=last_hash).ok

    def test_log_may_grow_after_the_anchor(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        with AuditLog(path) as log:
            log.write("scan_stop")
        result = verify_audit_log(path, expect_records=records, expect_hash=last_hash)
        assert result.ok, result.message
        assert result.records == 6

    def test_forged_tail_is_not_legitimised_by_a_later_append(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        path.write_bytes(path.read_bytes().replace(b'"ip":"10.0.0.4"', b'"ip":"10.9.9.9"'))
        with AuditLog(path) as log:
            log.write("scan_stop")
        assert verify_audit_log(path).ok  # the chain alone cannot see this
        assert not verify_audit_log(path, expect_records=records, expect_hash=last_hash).ok

    def test_recomputed_chain_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        lines = path.read_bytes().splitlines()
        # Edit a middle record and recompute everything after it: no secret is needed.
        edited = [line.replace(b'"ip":"10.0.0.1"', b'"ip":"10.9.9.9"') for line in lines]
        path.write_bytes(rechain(edited))
        assert verify_audit_log(path).ok  # the chain alone cannot see this
        assert not verify_audit_log(path, expect_records=records, expect_hash=last_hash).ok
        # Same with a record removed.
        path.write_bytes(rechain(lines[:2] + lines[3:]))
        assert verify_audit_log(path).ok
        assert not verify_audit_log(path, expect_records=records, expect_hash=last_hash).ok

    def test_hash_must_belong_to_the_stated_record(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        records, last_hash = write_log(path)
        assert verify_audit_log(path, expect_hash=last_hash).ok
        assert verify_audit_log(path, expect_records=records).ok
        assert not verify_audit_log(path, expect_records=records - 1, expect_hash=last_hash).ok
        assert not verify_audit_log(path, expect_records=records, expect_hash=GENESIS).ok
        assert not verify_audit_log(path, expect_records=records + 1).ok

    @pytest.mark.parametrize(
        ("expect_records", "expect_hash"),
        [(-1, None), (5, "abc"), (5, "z" * 64), (None, "")],
    )
    def test_malformed_anchor_never_verifies(
        self, tmp_path: Path, expect_records: int | None, expect_hash: str | None
    ) -> None:
        path = tmp_path / "a.jsonl"
        write_log(path)
        result = verify_audit_log(path, expect_records=expect_records, expect_hash=expect_hash)
        assert not result.ok
        assert "invalid anchor" in result.message


class TestFailedWrites:
    def test_awkward_data_does_not_leave_a_sequence_gap(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            log.write("first")
            # A lone surrogate (non-UTF-8 argv or file name) must still be recorded.
            log.write("odd", {"url": "http://x/\udcff"})
            # Data that is not plain JSON is refused loudly, and no sequence number is
            # used up without a line in the file.
            mixed_keys: dict[Any, Any] = {1: "a", "b": 2}
            with pytest.raises(AuditError, match="not plain JSON"):
                log.write("bad", mixed_keys)
            log.write("after")
        result = verify_audit_log(path)
        assert result.ok, result.message
        records = [json.loads(line) for line in path.read_bytes().splitlines()]
        assert [r["seq"] for r in records] == [1, 2, 3, 4]
        assert [r["event"] for r in records] == ["first", "odd", "bad", "after"]
        assert records[1]["data"] == {"url": "http://x/\udcff"}  # lossless
        path.read_bytes().decode("utf-8")  # and the file itself is valid UTF-8
        with AuditLog(path) as log:
            log.write("reopened")
        assert verify_audit_log(path).records == 5

    @pytest.mark.parametrize(
        "value",
        [object(), b"\xff\x00", {1, 2}, float("nan"), Path("x")],
        ids=["object", "bytes", "set", "nan", "path"],
    )
    def test_unserialisable_data_is_not_stringified_silently(
        self, tmp_path: Path, value: object
    ) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            with pytest.raises(AuditError, match="placeholder"):
                log.write("tcp_connect", {"ip": "10.0.0.1", "value": value})
            head = log.head
        # The event still leaves a trace, marked as a placeholder, and the chain holds.
        (record,) = [json.loads(line) for line in path.read_bytes().splitlines()]
        assert record["event"] == "tcp_connect"
        assert set(record["data"]) == {"unserialisable", "repr"}
        assert "10.0.0.1" in record["data"]["repr"]
        assert verify_audit_log(path, expect_records=head[0], expect_hash=head[1]).ok

    @pytest.mark.parametrize(
        "data",
        [
            {80: "open"},
            {"ports": {80: "open", 443: "closed"}},
            {"hosts": [{None: 1}]},
            {"pair": ({True: 1}, "x")},
            {1.5: "half"},
        ],
        ids=["top-level", "nested", "in-list", "in-tuple", "float"],
    )
    def test_non_string_keys_are_not_turned_into_text(
        self, tmp_path: Path, data: dict[Any, Any]
    ) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            # json.dumps on its own stores {80: ...} as {"80": ...} without a word.
            with pytest.raises(AuditError, match="placeholder"):
                log.write("tcp_connect", data)
            log.write("after", {"ports": ["80", 443], "pair": ("a", 1)})
        first, second = [json.loads(line) for line in path.read_bytes().splitlines()]
        assert first["event"] == "tcp_connect"
        assert set(first["data"]) == {"unserialisable", "repr"}
        assert "keys must be str" in first["data"]["unserialisable"]
        # String keys and tuples are still plain data (a tuple is a JSON list).
        assert second["data"] == {"ports": ["80", 443], "pair": ["a", 1]}
        assert verify_audit_log(path).ok

    def test_cyclic_data_gets_a_placeholder_and_shared_data_is_written(
        self, tmp_path: Path
    ) -> None:
        cyclic: dict[str, Any] = {"ip": "10.0.0.1"}
        cyclic["self"] = cyclic
        shared = ["a", {"b": 1}]
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            with pytest.raises(AuditError, match="placeholder"):
                log.write("event", cyclic)
            log.write("event", {"x": shared, "y": shared})
        first, second = [json.loads(line) for line in path.read_bytes().splitlines()]
        assert set(first["data"]) == {"unserialisable", "repr"}
        assert second["data"] == {"x": shared, "y": shared}
        assert verify_audit_log(path).ok

    def test_placeholder_survives_a_broken_repr(self, tmp_path: Path) -> None:
        class Hostile:
            def __repr__(self) -> str:
                raise RuntimeError("no repr")

        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log, pytest.raises(AuditError):
            log.write("event", {"value": Hostile()})
        (record,) = [json.loads(line) for line in path.read_bytes().splitlines()]
        assert record["data"]["repr"] == "<repr failed>"

    def test_short_writes_are_completed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_write = os.write
        path = tmp_path / "a.jsonl"
        with monkeypatch.context() as patch:
            patch.setattr(os, "write", lambda fd, data: real_write(fd, bytes(data)[:25]))
            with AuditLog(path) as log:
                log.write("one", {"ip": "10.0.0.1"})
                log.write("two", {"ip": "10.0.0.2"})
        result = verify_audit_log(path)
        assert result.ok, result.message
        assert result.records == 2

    def test_failed_write_raises_audit_error_and_keeps_the_file_verifiable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        log.write("first")
        log.ensure_writable()
        with monkeypatch.context() as patch:
            patch.setattr(os, "write", disk_full)
            # Not an OSError: the scan engines treat OSError as "port did not answer".
            with pytest.raises(AuditError) as caught:
                log.write("lost")
            assert not isinstance(caught.value, OSError)
        # The writer is unusable from here on: nothing may run unrecorded.
        with pytest.raises(AuditError, match="unusable"):
            log.write("after")
        with pytest.raises(AuditError, match="unusable"):
            log.ensure_writable()
        assert log.head[0] == 1  # the lost record was never counted
        log.close()
        result = verify_audit_log(path)
        assert result.ok, result.message
        assert result.records == 1
        with AuditLog(path) as reopened:
            reopened.write("resumed")
        assert verify_audit_log(path).records == 2

    def test_partly_written_record_is_removed_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        log.write("first")
        intact = path.read_bytes()
        real_write = os.write
        calls = 0

        def torn(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, bytes(data)[:10])
            raise OSError(errno.ENOSPC, "No space left on device")

        with monkeypatch.context() as patch:
            patch.setattr(os, "write", torn)
            with pytest.raises(AuditError):
                log.write("lost", {"ip": "10.0.0.1"})
        with pytest.raises(AuditError):
            log.write("after")
        log.close()
        # Only the fragment of the failed record is gone; the chain can be continued.
        assert path.read_bytes() == intact
        with AuditLog(path) as reopened:
            reopened.write("resumed")
        result = verify_audit_log(path)
        assert result.ok, result.message
        assert result.records == 2

    def test_torn_record_that_cannot_be_removed_is_reported_as_damage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        log.write("first")
        real_write = os.write
        calls = 0

        def torn(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, bytes(data)[:10])
            raise OSError(errno.ENOSPC, "No space left on device")

        def append_only(fd: int, length: int) -> None:
            raise OSError(errno.EPERM, "Operation not permitted")

        with monkeypatch.context() as patch:
            patch.setattr(os, "write", torn)
            patch.setattr(os, "ftruncate", append_only)
            with pytest.raises(AuditError):
                log.write("lost", {"ip": "10.0.0.1"})
        log.close()
        result = verify_audit_log(path)
        assert not result.ok
        assert "line 2: incomplete record" in result.message
        with pytest.raises(AuditError):
            AuditLog(path)

    def test_missing_final_newline_is_damage(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            log.write("one")
            log.write("two")
        path.write_bytes(path.read_bytes()[:-1])
        result = verify_audit_log(path)
        assert not result.ok
        assert "line 2" in result.message
        with pytest.raises(AuditError):
            AuditLog(path)  # appending would glue the next record onto this one

    def test_failed_fsync_is_an_audit_error_and_stops_the_writer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_sync(fd: int) -> None:
            raise OSError(errno.EIO, "Input/output error")

        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", no_sync)
            with pytest.raises(AuditError, match="flush"):
                log.write("scan_start", durable=True)
            with pytest.raises(AuditError):
                log.write("after")
            with pytest.raises(AuditError, match="flush"):
                log.close()
        # close() released the file even though its fsync failed.
        with AuditLog(path) as reopened:
            assert reopened.head[0] == 1
            reopened.write("resumed")
        assert verify_audit_log(path).records == 2

    def test_interrupt_at_any_line_of_a_write_leaves_a_consistent_log(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # fsync is not what is tested here, and it would make these rounds slow.
        monkeypatch.setattr(os, "fsync", lambda fd: None)
        kept = dropped = 0
        for target in range(1, 500):
            path = tmp_path / f"{target}.jsonl"
            log = AuditLog(path)
            log.write("scan_start")
            if not write_interrupted_at(log, target):
                log.close()
                break
            # What a CLI does after Ctrl+C. Being refused is fine; a record that
            # reuses the seq/prev of the interrupted one is not.
            with contextlib.suppress(AuditError):
                log.write("scan_end")
            log.close()
            records, last_hash = log.head
            result = verify_audit_log(path, expect_records=records, expect_hash=last_hash)
            assert result.ok, f"interrupt at line event {target}: {result.message}"
            events = [json.loads(line)["event"] for line in path.read_bytes().splitlines()]
            if "tcp_connect" in events:
                kept += 1
            else:
                dropped += 1
            with AuditLog(path) as reopened:
                reopened.write("resumed")
            assert verify_audit_log(path).ok
        # The sweep must have covered both sides of the moment the record is committed.
        assert kept > 0
        assert dropped > 0
        assert kept + dropped > 20

    async def test_scan_does_not_carry_on_when_the_audit_log_cannot_be_written(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        loaded = load(["10.0.0.0/30"])
        backend = FakeBackend()
        path = tmp_path / "a.jsonl"
        audit = AuditLog(path)
        net = GuardedNet(make_guard(["10.0.0.0/30"]), fast_limiter(), backend, audit)
        scanner = ConnectScanner(net, loaded.engagement.limits, "Sussus/test")
        real_write = os.write
        calls = 0

        def fail_second(fd: int, data: bytes) -> int:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_write(fd, data)

        with monkeypatch.context() as patch:
            patch.setattr(os, "write", fail_second)
            with pytest.raises(AuditError):
                await scanner.scan_host(ScanTarget(normalize_ip("10.0.0.1")), parse_ports("1-40"))
        audit.close()
        assert verify_audit_log(path).ok
        # The sweep must stop, not merely raise once everything has been sent: one
        # probe was recorded, and each worker dies on the first one it cannot record.
        assert len(backend.tcp_connects) <= 1 + MAX_PORT_WORKERS


class TestDurability:
    def test_fsync_policy(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        synced: list[int] = []
        real_fsync = os.fsync

        def counting(fd: int) -> None:
            synced.append(fd)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", counting)
        now = 100.0
        log = AuditLog(tmp_path / "a.jsonl", monotonic=lambda: now)
        log.write("a")
        log.write("b")
        assert len(synced) == 0  # less than a second since the log was opened
        log.write("scan_start", durable=True)
        assert len(synced) == 1  # durable: at once
        now += 0.9
        log.write("c")
        assert len(synced) == 1
        now += 0.2
        log.write("d")
        assert len(synced) == 2  # more than a second since the last fsync
        log.write("e")
        assert len(synced) == 2  # at most once per second
        log.close()
        assert len(synced) == 3  # always on close

    @pytest.mark.skipif(
        sys.platform == "win32", reason="no POSIX mode bits: the file inherits the directory ACL"
    )
    def test_new_log_is_private_on_posix(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        old_umask = os.umask(0)
        try:
            AuditLog(path).close()
        finally:
            os.umask(old_umask)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
