"""Windows' list of installed programs over SSH (docs/ssh-windows-programs.md, sections 3, 6
and 8): reading the answers, the login's place for it, and what of it is kept."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from sussus.net.ssh import COMMANDS, SshFailure
from sussus.ssh.inventory import SshHostResult, ssh_gaps
from sussus.ssh.windows import INVENTORY
from sussus.ssh.windows_programs import (
    PROGRAM_COMMANDS,
    ListAnswer,
    ProgramList,
    list_of,
    not_run,
    read_lists,
    read_values,
)
from sussus.ssh.windows_settings import SETTINGS
from tests.installed import KEY, program_answers, program_list, reg_answer
from tests.unit.test_ssh_stage import host
from tests.unit.test_ssh_windows import recorded, recorded_settings, windows_stage

WIDE = [
    ("7-Zip 24.08 (x64)", "24.08"),
    ("Mozilla Firefox ESR (x64 en-US)", "140.3.0"),
    ("Payroll of ACME", "3.1"),
    ("PaperCut NG", "22.0.4"),
    ("KB5031358", ""),
]
NARROW = [("WinRAR 7.12 (32-bit)", "7.12.0"), ("Something else", "1.0")]


def outputs(wide: Any = WIDE, narrow: Any = NARROW) -> dict[str, tuple[int, bytes]]:
    return {
        command: (answer.exit_status or 0, answer.text.encode())
        for command, answer in program_answers(wide, narrow).items()
    }


# -- reading an answer ------------------------------------------------------------------


def test_the_values_of_a_recorded_answer() -> None:
    # The start and the end of what a Windows Server 2022 machine answered (2026-12-28), with
    # the number of the entries between them left out.
    text = (
        f"\r\n{KEY}\\7-Zip\r\n    DisplayName    REG_SZ    7-Zip 26.06 (x64)\r\n"
        f"\r\n{KEY}\\AutoHotkey\r\n    DisplayName    REG_SZ    AutoHotkey\r\n"
        "\r\nEnd of search: 2 match(es) found.\r\n"
    )
    assert read_values(text, "DisplayName") == {
        "7-Zip": "7-Zip 26.06 (x64)",
        "AutoHotkey": "AutoHotkey",
    }


@pytest.mark.parametrize(
    "last", ["End of search: 1 match(es) found.", "Søket er fullført: 1 treff.", "検索の完了: 1"]
)
def test_only_the_number_of_the_last_line_is_read(last: str) -> None:
    text = f"\r\n{KEY}\\a\r\n    DisplayName    REG_SZ    WinRAR\r\n\r\n{last}\r\n"
    assert read_values(text, "DisplayName") == {"a": "WinRAR"}


def test_a_value_that_is_no_text_or_empty_counts_and_is_not_used() -> None:
    text = (
        f"\r\n{KEY}\\a\r\n    DisplayVersion    REG_DWORD    0x10\r\n"
        f"\r\n{KEY}\\b\r\n    DisplayVersion    REG_SZ    \r\n"
        f"\r\n{KEY}\\c\r\n    DisplayVersion    REG_SZ\r\n"
        f"\r\n{KEY}\\d\r\n    DisplayVersion    REG_EXPAND_SZ    1.2\r\n"
        "\r\nEnd of search: 4 match(es) found.\r\n"
    )
    assert read_values(text, "DisplayVersion") == {"d": "1.2"}


@pytest.mark.parametrize(
    "text",
    [
        "",
        # Broken off before the last line, and after a part of it.
        reg_answer(WIDE, "DisplayName").rpartition("End of search")[0],
        reg_answer(WIDE, "DisplayName").rpartition("5 match")[0],
        # A line is gone, or one too many: a name with a line break can hold one.
        reg_answer(WIDE, "DisplayName").replace("5 match", "6 match"),
        reg_answer(
            [("Tool\r\n    DisplayName    REG_SZ    WinRAR 5.00 (64-bit)", "1")], "DisplayName"
        ),
    ],
)
def test_an_answer_that_is_not_whole_is_not_read(text: str) -> None:
    assert read_values(text, "DisplayName") is None


# -- the two lists ------------------------------------------------------------------------


def test_the_lists_give_the_programs_of_the_table_and_the_number_of_the_rest() -> None:
    lists = program_list(WIDE, NARROW)
    assert lists.read and lists.entries == 7
    wide, narrow = lists.views["64"].known, lists.views["32"].known
    assert [(i.name, i.shown) for i in wide.installed] == [
        ("7-Zip", "24.08"),
        ("Mozilla Firefox ESR", "140.3.0"),
    ]
    assert wide.resembling == ["PaperCut"] and wide.unknown == 2
    assert [i.shown for i in narrow.installed] == ["7.12"] and narrow.unknown == 1
    assert len(lists.whole().installed) == 3


def test_a_list_without_entries_was_read() -> None:
    # reg.exe ends with 1 when it found nothing, the same as when it failed.
    lists = program_list(WIDE)
    assert lists.views["32"].reason == "" and lists.views["32"].entries == 0
    answers = program_answers(WIDE) | {"win-programs-32": ListAnswer("", 1)}
    assert read_lists(answers).views["32"].reason == "no_answer"


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (ListAnswer(error="timeout"), "timeout"),
        (ListAnswer(reg_answer(WIDE, "DisplayVersion"), 0, truncated=True), "cut"),
        (ListAnswer("", 127), "no_answer"),
        (ListAnswer(reg_answer(WIDE[:2], "DisplayVersion").replace("2 m", "5 m"), 0), "count"),
    ],
)
def test_a_list_with_one_answer_missing_is_not_read(answer: ListAnswer, reason: str) -> None:
    lists = read_lists(program_answers(WIDE, NARROW) | {"win-versions-64": answer})
    assert not lists.read and lists.views["64"].reason == reason
    assert lists.views["64"].entries == 0 and not lists.views["64"].known.installed
    assert lists.views["32"].reason == "" and len(lists.whole().installed) == 1


def test_a_refusal_behind_a_line_that_the_shell_prints_is_not_an_empty_list() -> None:
    refused = ListAnswer("You have 0 new messages.\r\n", 1, error_text=7)
    names = ("win-programs-32", "win-versions-32")
    lists = read_lists(program_answers(WIDE) | dict.fromkeys(names, refused))
    assert lists.views["32"].reason == "no_answer" and lists.views["64"].reason == ""
    # What the shell prints before every answer says nothing of this one.
    everywhere = {
        command: replace(answer, error_text=7) for command, answer in program_answers(WIDE).items()
    }
    lists = read_lists(everywhere)
    assert lists.read and lists.views["32"].entries == 0


def test_a_number_that_no_list_has_is_no_count() -> None:
    answers = program_answers(WIDE, NARROW)
    text = answers["win-programs-32"].text.replace("2 m", "2" * 5000 + " m")
    lists = read_lists(answers | {"win-programs-32": ListAnswer(text, 0)})
    assert lists.views["32"].reason == "count" and lists.views["64"].reason == ""


def test_a_list_whose_commands_never_ran_is_not_read() -> None:
    assert {view.reason for view in read_lists({}).views.values()} == {"not_run"}
    assert not_run().record() == read_lists({}).record()


def test_nothing_the_host_wrote_is_kept() -> None:
    hostile = "<script>alert(1)</script>\x1b[31m"
    wide = [
        *WIDE,
        (hostile, hostile),
        ("7-Zip 24.08 (x64) " + hostile, "1"),
        ("PuTTY " + hostile, ""),
    ]
    record = program_list(wide, NARROW).record()
    assert list_of({"programs": record}) == ProgramList.load(json.loads(json.dumps(record)))
    text = json.dumps(record)
    for word in ("ACME", "Payroll", "Something", "script", "\\u001b", "KB5031358", "x64"):
        assert word not in text


def test_a_record_of_a_later_table_is_read_as_far_as_it_goes() -> None:
    record = program_list(WIDE).record()
    record["64"]["installed"].append(["a-program-of-a-later-table", "1.0"])
    lists = list_of({"programs": record})
    assert lists is not None and len(lists.views["64"].known.installed) == 2


def test_a_scan_from_before_has_no_list() -> None:
    assert list_of({}) is None and list_of({"programs": None}) is None
    old = SshHostResult("10.0.0.5", "ok", platform="windows").record()
    assert "programs" not in old and SshHostResult.load(old).programs is None


# -- the login ----------------------------------------------------------------------------


async def test_the_list_is_read_last_and_at_every_level() -> None:
    everything = recorded("server2025") | recorded_settings("server2025") | outputs()
    for level, before in (("inventory", INVENTORY), ("config", (*INVENTORY, *SETTINGS))):
        stage, conn = windows_stage(everything, level=level)
        result = await stage.run(host())
        assert conn.ran == [*before, *PROGRAM_COMMANDS] and conn.closed
        assert result.inventory_complete and result.programs == program_list(WIDE, NARROW)
        record = result.record()
        assert json.loads(json.dumps(record)) == record
        assert SshHostResult.load(record).record() == record


async def test_a_list_that_breaks_off_leaves_the_rest_of_the_login() -> None:
    everything = recorded("server2025") | outputs() | {"win-versions-64": SshFailure("timeout")}
    stage, conn = windows_stage(everything)
    result = await stage.run(host())
    assert conn.ran[-1] == "win-versions-64" and conn.closed
    assert result.windows is not None and result.inventory_complete
    assert result.programs is not None
    reasons = {name: view.reason for name, view in result.programs.views.items()}
    assert reasons == {"64": "timeout", "32": "not_run"}
    (gap,) = ssh_gaps([result.record()], [result.host])
    assert (gap.key, gap.reason) == ("ssh_incomplete", "win-versions-64: timeout")
    # The list comes last: what is missing before it says more.
    (gap,) = ssh_gaps([result.record() | {"inventory_complete": False}], [result.host])
    assert (gap.key, gap.reason) != ("ssh_incomplete", "win-versions-64: timeout")


async def test_a_login_that_ends_before_the_list_says_that_it_did_not_run() -> None:
    stage, conn = windows_stage(recorded("server2025") | {"win-ubr": SshFailure("timeout")})
    result = await stage.run(host())
    assert not set(PROGRAM_COMMANDS) & set(conn.ran)
    assert result.programs == not_run()


async def test_an_answer_over_the_limit_is_cut_and_not_read() -> None:
    limit = COMMANDS["win-programs-64"].max_output
    assert limit is not None
    many = [(f"Program number {n} with a long name", "1") for n in range(limit // 100)]
    stage, _ = windows_stage(recorded("server2025") | outputs(many))
    programs = (await stage.run(host())).programs
    assert programs is not None and programs.views["64"].reason == "cut"
    assert programs.views["32"].reason == ""
