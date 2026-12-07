"""Runs INSIDE the lab scanner container (copied to /work by test_lab.py).

Sets up and runs an SSH scan the way an operator does in ``sussus ui``
(docs/ssh-ui-new-scan.md): the New-scan form with one login row, Fetch host
keys, the offered key ticked only when its fingerprint is the expected one
(the operator's comparison), the preview, then Start with the credentials
file. ``UiApp`` is driven in-process, as the unit tests drive it; no browser.
Prints one JSON line for the test to check.

    python /work/lab_ui_ssh.py ADDRESS EXPECTED_FINGERPRINT CREDENTIALS_FILE [PORT [NAME]]
"""

from __future__ import annotations

import json
import re
import sys
import time
import warnings
from pathlib import Path
from urllib.parse import urlencode

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from sussus.ui.app import UiApp, UiConfig
    from sussus.ui.http import UiRequest, UiResponse
    from sussus.ui.security import COOKIE, Gate

PORT = 8765


def errors(page: str) -> list[str]:
    """What the page says is wrong: the error box and warnings, for the CI log."""
    found = re.findall(r'<div class="error-box">(.*?)</div>', page, re.S)
    found += re.findall(r'<p class="warn-box">(.*?)</p>', page, re.S)
    return [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", f)).strip() for f in found]


HOME = Path.home() / "ui-lab"  # the scanner account's home


def main(
    address: str, expected: str, credentials: str, port: str = "22", name: str = "lab-key"
) -> dict[str, object]:
    config = UiConfig(
        data_dir=HOME / "engagements",
        audit_dir=HOME / "audit",
        profiles_dir=HOME / "profiles",
        reports_dir=HOME / "reports",
        vulndb_path=HOME / "no-vulndb.sqlite",
        settings_path=HOME / "operator.json",
        engine="connect",
        os_user="sussus",
    )
    ui = UiApp(config, Gate(port=PORT))

    def send(method: str, target: str, fields: list[tuple[str, str]] | None = None) -> UiResponse:
        headers = {"host": f"127.0.0.1:{PORT}", "cookie": f"{COOKIE}={ui.gate.session}"}
        data = b""
        if fields is not None:
            headers["content-type"] = "application/x-www-form-urlencoded"
            headers["origin"] = f"http://127.0.0.1:{PORT}"
            data = urlencode([*fields, ("csrf", ui.gate.csrf)]).encode()
        return ui.handle(UiRequest(method, target, headers, data))

    def page(fields: dict[str, str], *extra: tuple[str, str]) -> str:
        response = send("POST", "/new", [*fields.items(), *extra])
        assert response.status == 200, errors(response.body.decode("utf-8"))
        return response.body.decode("utf-8")

    form = {
        "profile": "inventory",
        "mode": "own_system",
        "targets": address,
        "operator_name": "Lab",
        "operator_contact": "lab@example.org",
        "window": "now",
        "window_hours": "2",
        "speed": "normal",
        "ports": port,
        "skip_discovery": "on",
        "ssh_level": "inventory",
        "ssh_rows": "1",
        "ssh_hosts.0": address,
        "ssh_user.0": "sussus-scan",
        "ssh_credential.0": name,
        "ssh_port.0": port,
    }
    # Without a pinned key the form is refused: nothing can log in unpinned.
    assert "host_keys or ssh.known_hosts" in page(form)

    found = re.search(r'data-expect="([^"]+)"', page(form | {"action": "fetch_keys"}))
    assert found, "no confirmation page"
    engagement_id = found.group(1)
    form["engagement_id"] = engagement_id
    result = page(form | {"action": "fetch_confirm", "confirm": engagement_id})
    picks = re.findall(r'name="pick" value="([^"]+)"', result)
    offered = re.findall(r"SHA256:[A-Za-z0-9+/]+", result)
    assert len(picks) == 1 and offered == [expected], (picks, offered)  # the comparison
    page(form | {"action": "use_keys"}, ("pick", picks[0]))
    form["ssh_keys.0"] = picks[0].split("|", 1)[1]

    preview = page(form | {"action": "preview"})
    pending = re.search(r'name="pending" value="([^"]+)"', preview)
    assert pending, errors(preview)
    response = send(
        "POST",
        "/start",
        [
            ("pending", pending.group(1)),
            ("confirm", engagement_id),
            ("ssh_credentials", str(Path(credentials).absolute())),
        ],
    )
    assert response.status == 303, errors(response.body.decode("utf-8"))
    location = response.header("Location") or ""
    scan_id = location.rsplit("/", 1)[1]
    deadline = time.monotonic() + 600
    data: dict[str, object] = {}
    while time.monotonic() < deadline:
        data = json.loads(send("GET", f"/api/scans/{engagement_id}/{scan_id}").body)
        if not data.get("running") and data.get("status") not in (None, "running"):
            break
        time.sleep(1)
    audit = HOME / "audit" / f"{engagement_id}.jsonl"
    events = [json.loads(line)["event"] for line in audit.read_text("utf-8").splitlines()]
    return {
        "engagement_id": engagement_id,
        "scan_id": scan_id,
        "status": data.get("status"),
        "error": data.get("error"),
        "engagement_file": str(HOME / "engagements" / engagement_id / "engagement.yaml"),
        "events": events,
    }


if __name__ == "__main__":
    print(json.dumps(main(*sys.argv[1:6])))
