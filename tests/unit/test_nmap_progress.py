"""The port count read from Nmap's streamed XML (``--stats-every``).

The XML lines are Nmap 7.94's own (2026-12-07, run against 127.0.0.1 with a
controlling terminal, the only way Nmap writes them)."""

from __future__ import annotations

from sussus.discovery.nmap_scanner import _PortCount

SYN_RUN = (
    b'<nmaprun scanner="nmap" args="nmap -n -oX - -T3 -sS -p 1-3000 --stats-every 1s 127.0.0.1"'
    b' version="7.94SVN" xmloutputversion="1.05">\n'
    b'<scaninfo type="syn" protocol="tcp" numservices="3000" services="1-3000"/>\n'
    b'<verbose level="0"/>\n<debugging level="0"/>\n'
    b'<taskprogress task="SYN Stealth Scan" time="1796656481" percent="12.97" remaining="7"'
    b' etc="1796656488"/>\n'
    b'<taskprogress task="SYN Stealth Scan" time="1796656486" percent="79.63" remaining="2"'
    b' etc="1796656488"/>\n'
    b'<taskprogress task="Service scan" time="1796656490" percent="50.00" remaining="2"'
    b' etc="1796656492"/>\n'
    b'<host starttime="1796656481" endtime="1796656492"></host>\n'
)
UDP_RUN = (
    b'<scaninfo type="udp" protocol="udp" numservices="5" services="53,111,123,2049,11211"/>\n'
    b'<taskprogress task="UDP Scan" time="1796656489" percent="48.00" remaining="3"'
    b' etc="1796656491"/>\n'
)


def _run(chunks: list[bytes]) -> list[tuple[int, int]]:
    seen: list[tuple[int, int]] = []
    count = _PortCount(lambda done, total: seen.append((done, total)), [1000, 5])
    feed = count.listener()
    for chunk in chunks:
        feed(chunk)
    count.run_ended()
    count.listener()(UDP_RUN)
    count.run_ended()
    return seen


def test_counts_follow_the_port_scan_task() -> None:
    # Nmap's own port count replaces the expected one; the service scan after
    # the port scan counts the run in full.
    assert _run(SYN_RUN.splitlines(keepends=True)) == [
        (0, 1005),
        (389, 3005),
        (2389, 3005),
        (3000, 3005),
        (3000, 3005),
        (3002, 3005),
        (3005, 3005),
    ]


def test_elements_split_across_chunks_are_read_once() -> None:
    by_line = _run(SYN_RUN.splitlines(keepends=True))
    for size in (1, 7, 64, len(SYN_RUN)):
        seen = _run([SYN_RUN[i : i + size] for i in range(0, len(SYN_RUN), size)])
        assert seen[-1] == (3005, 3005)
        assert set(seen) <= set(by_line), size
        assert [d for d, _ in seen] == sorted(d for d, _ in seen), size


def test_a_run_without_progress_lines_counts_when_it_ends() -> None:
    seen: list[tuple[int, int]] = []
    count = _PortCount(lambda done, total: seen.append((done, total)), [100])
    count.listener()(b"<nmaprun><host></host></nmaprun>")
    count.run_ended()
    assert seen == [(0, 100), (100, 100)]


def test_odd_output_never_counts_backwards_or_past_the_run() -> None:
    seen: list[tuple[int, int]] = []
    count = _PortCount(lambda done, total: seen.append((done, total)), [100])
    feed = count.listener()
    feed(b'<taskprogress task="Connect Scan" percent="60"/>')
    feed(b'<taskprogress task="Connect Scan" percent="30"/>')
    feed(b'<taskprogress task="Connect Scan" percent="250"/>')
    feed(b'<taskprogress task="Connect Scan" percent="x"/>' + b"<" * 10_000)
    assert seen == [(0, 100), (60, 100), (100, 100)]
