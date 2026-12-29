"""sshd_config evaluation. Every expected value below is what ``sshd -T -f <file>
-C user=alice,host=h,addr=10.0.0.1`` printed for the same text in the lab's
Debian 12 image (OpenSSH 9.2p1), 2026-12-06: alice is a connection that no
specific Match block selects (docs/data-sources.md, "sshd_config and find")."""

from __future__ import annotations

import pytest

from sussus.ssh.sshd_config import (
    DropIns,
    evaluate,
    includes_stock_dropins,
    parse_dropins,
)

D = "/etc/ssh/sshd_config.d"


@pytest.mark.parametrize(
    ("text", "dropins", "root", "password", "empty"),
    [
        # global no, a Match block allows one user: narrowed, not general
        ("PasswordAuthentication no\nMatch User sussus-scan\n PasswordAuthentication yes\n",
         None, "prohibit-password", "no", "no"),
        # Match all overrides the global value
        ("PasswordAuthentication yes\nMatch all\n PasswordAuthentication no\n",
         None, "prohibit-password", "no", "no"),
        ("PasswordAuthentication yes\nPasswordAuthentication no\n",
         None, "prohibit-password", "yes", "no"),
        ("passwordauthentication NO\nPERMITROOTLOGIN Yes\n", None, "yes", "no", "no"),
        ('PasswordAuthentication=no\nPermitRootLogin  "yes"\n', None, "yes", "no", "no"),
        ("PermitEmptyPasswords yes # comment\n", None, "prohibit-password", "yes", "yes"),
        ("Match User root\n PermitRootLogin yes\nMatch User alice2\n PasswordAuthentication no\n",
         None, "prohibit-password", "yes", "no"),
        # a later Match all still applies to connections no earlier block selected
        ("PasswordAuthentication yes\nMatch User x\n PasswordAuthentication no\n"
         "Match all\nPermitRootLogin yes\n", None, "yes", "yes", "no"),
        # a Match inside a drop-in ends with the drop-in; the main file's later
        # global lines are global again
        ("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication yes\n",
         DropIns([(f"{D}/10.conf", "Match User root\nPermitRootLogin yes\n"),
                  (f"{D}/20.conf", "PasswordAuthentication no\n")]),
         "no", "no", "no"),
        # a relative Include is under /etc/ssh
        ("Include sshd_config.d/*.conf\nPermitRootLogin yes\n",
         DropIns([(f"{D}/10.conf", "PermitRootLogin prohibit-password\n")]),
         "prohibit-password", "yes", "no"),
        ("PermitRootLogin yes\nInclude /etc/ssh/sshd_config.d/*.conf\n",
         DropIns([(f"{D}/10.conf", "PermitRootLogin prohibit-password\n")]),
         "yes", "yes", "no"),
        # an Include inside a Match block takes that block's context
        ("Match Address 172.28.0.0/24\nInclude /etc/ssh/sshd_config.d/*.conf\n"
         "Match all\nPermitRootLogin yes\n",
         DropIns([(f"{D}/10.conf", "PermitRootLogin prohibit-password\n")]),
         "yes", "yes", "no"),
    ],
)  # fmt: skip
def test_general_values_agree_with_sshd(
    text: str, dropins: DropIns | None, root: str, password: str, empty: str
) -> None:
    config = evaluate(text, dropins)
    assert config.value("permitrootlogin") == root
    assert config.value("passwordauthentication") == password
    assert config.value("permitemptypasswords") == empty


def test_where_a_value_came_from() -> None:
    config = evaluate(
        "# x\nInclude /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n"
        "Match User ops\n  PasswordAuthentication yes\n",
        DropIns([(f"{D}/50-cloud.conf", "\nPermitRootLogin yes\n")]),
    )
    root = config.general("permitrootlogin")
    assert root is not None and (root.file, root.line, root.match) == (f"{D}/50-cloud.conf", 2, "")
    assert config.general("permitemptypasswords") is None  # the default
    (narrow,) = config.narrowed("passwordauthentication")
    assert (narrow.line, narrow.match, narrow.value) == (5, "User ops", "yes")
    record = config.record()
    assert record["values"]["permitemptypasswords"] == {
        "value": "no", "file": "", "line": 0, "match": "", "default": True, "unread_before": "",
    }  # fmt: skip
    assert record["narrowed"]["passwordauthentication"][0]["match"] == "User ops"


def test_includes_sussus_cannot_read_are_named() -> None:
    config = evaluate(
        "Include /etc/ssh/sshd_config.d/*.conf\nInclude /etc/crypto-policies/x.config\n", None
    )
    assert config.unread_includes == [
        "/etc/ssh/sshd_config.d/*.conf",  # not read: the drop-in command did not run
        "/etc/crypto-policies/x.config",
    ]
    nested = evaluate(
        "Include /etc/ssh/sshd_config.d/*.conf\n",
        DropIns([(f"{D}/50-redhat.conf", "Include /etc/crypto-policies/back-ends/o.config\n")]),
    )
    assert nested.unread_includes == ["/etc/crypto-policies/back-ends/o.config"]


def test_a_file_that_was_not_read_before_the_value_is_named() -> None:
    """sshd uses the first value it reads: what an unread file before it says is unknown."""

    def unread(main: str, dropins: DropIns | None) -> dict[str, str]:
        values = evaluate(main, dropins).record()["values"]
        return {k: v["unread_before"] for k, v in values.items() if v["unread_before"]}

    include = "Include /etc/ssh/sshd_config.d/*.conf\n"
    set_here = include + "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\n"
    # The cloud images' 50-cloud-init.conf is mode 0600: it decides every keyword.
    closed = f"{D}/50-cloud-init.conf"
    assert set(unread(set_here, DropIns([], [closed])).values()) == {closed}
    # A file that sorts before it and sets a keyword wins, whatever the closed one says.
    first = DropIns([(f"{D}/10-hardening.conf", "PermitRootLogin no\n")], [closed])
    assert unread(set_here, first).keys() == {"passwordauthentication", "permitemptypasswords"}
    after = DropIns([(f"{D}/60-late.conf", "PermitRootLogin no\n")], [closed])
    assert unread(set_here, after)["permitrootlogin"] == closed
    # The directory itself, the drop-in command that did not run, and another Include.
    assert unread(set_here, DropIns([], [D]))["permitrootlogin"] == D
    assert unread(set_here, None)["permitrootlogin"] == f"{D}/*.conf"
    other = "PermitRootLogin no\nInclude /etc/ssh/x.config\n"
    assert unread(other, DropIns()).keys() == {"passwordauthentication", "permitemptypasswords"}
    # Red Hat's stock drop-in includes algorithm lists only, before the main file's values.
    crypto = "Include /etc/crypto-policies/back-ends/opensshserver.config\n"
    stock = DropIns([(f"{D}/50-redhat.conf", crypto)])
    assert unread(set_here, stock) == {}
    assert unread("Include /etc/crypto-policies/../ssh/x.config\n", DropIns()) != {}
    # An Include inside a Match block for some users does not decide the general value.
    assert unread("Match User x\nInclude /etc/ssh/other.conf\n", DropIns()) == {}
    assert unread(set_here, DropIns()) == {}


def test_dropins_are_not_expanded_twice() -> None:
    loop = DropIns(
        [(f"{D}/a.conf", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")]
    )
    config = evaluate("Include /etc/ssh/sshd_config.d/*.conf\n", loop)
    assert [s.value for s in config.settings] == ["yes"]


def test_parse_dropins() -> None:
    text = (
        "noise before any marker\n"
        f"#sussus-file {D}/10-a.conf\nPermitRootLogin yes\n"
        f"#sussus-file {D}/20-b.conf\nMatch User x\nPasswordAuthentication no\n\n"
        f"#sussus-unreadable {D}/30-c.conf\n"
        "#sussus-file /etc/shadow\nroot:x\n"  # not a drop-in path: ignored
        f"#sussus-unreadable {D}\n"
    )
    found = parse_dropins(text)
    assert [p for p, _ in found.files] == [f"{D}/10-a.conf", f"{D}/20-b.conf"]
    assert found.files[0][1] == "PermitRootLogin yes"
    assert found.unreadable == [f"{D}/30-c.conf", D]


def test_includes_stock_dropins() -> None:
    assert includes_stock_dropins("Include /etc/ssh/sshd_config.d/*.conf\n")
    assert includes_stock_dropins("include sshd_config.d/*.conf other.conf\n")
    assert not includes_stock_dropins("#Include /etc/ssh/sshd_config.d/*.conf\n")
    assert not includes_stock_dropins("Include /etc/ssh/other/*.conf\n")


def test_hostile_text_is_capped() -> None:
    config = evaluate(
        "PermitRootLogin " + "y" * 10_000 + "\n" + "Match " + "x" * 10_000 + "\n", None
    )
    assert len(config.settings[0].value) <= 64
    assert (
        evaluate("\x00\x1b[31m\nPermitRootLogin\tyes\r\n", None).value("permitrootlogin") == "yes"
    )
