# ruff: noqa: S603, T201
"""Throwaway smoke test (branch claude/verify-windows-*): `sussus new` in a real console
process, with a shared and a per-target excluded path and a session cookie on one of two
local web targets, started at once with the session file. Not merged."""

from __future__ import annotations

import http.server
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

VALUE = "smoke-v4lue-never-logged"


def serve() -> tuple[int, list[tuple[str, str | None]]]:
    seen: list[tuple[str, str | None]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self, body: bool) -> None:
            seen.append((self.path, self.headers.get("Cookie")))
            page = (
                b"<html><head><title>t</title></head><body>"
                b'<a href="/private/x">p</a> <a href="/ok">ok</a> <a href="/shared/y">s</a>'
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            if body:
                self.wfile.write(page)

        def do_GET(self) -> None:
            self._answer(True)

        def do_HEAD(self) -> None:
            self._answer(False)

        def log_message(self, *_: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1], seen


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="sussus-smoke-"))
    port_a, seen_a = serve()
    port_b, seen_b = serve()
    a, b = f"http://127.0.0.1:{port_a}/", f"http://127.0.0.1:{port_b}/"
    (work / "profiles").mkdir()
    (work / "profiles" / "smoke.yaml").write_text(
        f"id: smoke\nname: Smoke\nports: '{port_a},{port_b}'\nskip_discovery: true\n"
        "checks:\n  categories: [web]\n",
        encoding="utf-8",
    )
    session = work / "session.txt"
    session.write_text(f"sid={VALUE}\n", encoding="utf-8")
    session.chmod(0o600)  # only POSIX modes are checked
    answers = [
        "1", "127.0.0.1", "", "Smoke Tester", "smoke@example.org", "", "", "",
        "2",  # web: passive
        f"{a} {b}",
        "",  # environment: test
        "/shared/",  # shared excluded path
        "/private/",  # more for the first target
        "",  # nothing more for the second
        "y",  # session cookie for the first
        "n",  # not for the second
        "y",  # start now
        str(session),
    ]  # fmt: skip
    command = [
        str(Path(sys.executable).parent / ("sussus.exe" if os.name == "nt" else "sussus")),
        "new", "--engine", "connect", "--profile", "smoke",
        "--data-dir", str(work / "eng"), "--audit-dir", str(work / "audit"),
        "--profiles-dir", str(work / "profiles"), "--settings", str(work / "operator.json"),
        "--db", str(work / "none.sqlite"),
    ]  # fmt: skip
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=os.environ | {"PYTHONIOENCODING": "utf-8"},
    )
    assert proc.stdin and proc.stdout
    out: list[str] = []
    threading.Thread(
        target=lambda: out.extend(iter(lambda: proc.stdout.read(1), "")), daemon=True
    ).start()  # type: ignore[union-attr]
    proc.stdin.write("\n".join(answers) + "\n")
    proc.stdin.flush()
    deadline = time.monotonic() + 120
    engagement_id = ""
    while time.monotonic() < deadline and not engagement_id:
        m = re.search(r"Type the engagement id", "".join(out))
        ids = re.findall(r"Engagement\s*:\s*(\S+)", "".join(out))
        if m and ids:
            engagement_id = ids[-1]
        time.sleep(0.2)
    assert engagement_id, "".join(out)
    proc.stdin.write(engagement_id + "\n")
    proc.stdin.flush()
    proc.wait(timeout=600)
    time.sleep(0.5)
    text = "".join(out)
    print(text)
    assert proc.returncode == 0, proc.returncode
    assert "Result     : completed" in text
    assert VALUE not in text
    with_cookie = [p for p, c in seen_a if c and VALUE in c]
    assert with_cookie, seen_a  # positive control
    assert all(not c for _, c in seen_b), seen_b
    assert ("/ok", None) in seen_b or any(p == "/ok" for p, _ in seen_b), seen_b
    for seen in (seen_a, seen_b):
        assert not [p for p, _ in seen if p.startswith("/shared/")], seen
    assert not [p for p, _ in seen_a if p.startswith("/private/")], seen_a
    assert any(p.startswith("/private/") for p, _ in seen_b), seen_b  # not excluded there
    yaml_text = (work / "eng" / engagement_id / "engagement.yaml").read_text(encoding="utf-8")
    print(yaml_text)
    for file in work.rglob("*"):
        if file.is_file() and file != session:
            assert VALUE.encode() not in file.read_bytes(), file
    print(
        f"SMOKE OK: {len(seen_a)} requests to A ({len(with_cookie)} with the cookie), "
        f"{len(seen_b)} to B (none with it)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
