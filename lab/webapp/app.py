"""Lab web application for Sussus's web stage (stdlib only).

Two modes from the environment variable MODE:

* ``weak`` (172.28.0.130): every level 1 page check has something to find.
* ``hard`` (172.28.0.131): the same site with each weakness fixed: the negative
  control. A finding here is a false positive.

Level 2 (milestone 5) adds a page per probe: reflections in text, both
attribute quotes, an unquoted attribute, an href, a script string and a
textarea; an open redirect; a header reflection; an SQLite query built from
text; a file viewer that resolves ".."; an include error; a search history
(stored input). The hard mode encodes, validates or parameterises each one.

The intrusive probes (milestone 6) add: a template that evaluates ``{{a*b}}``
(/app/hello), a real shell that shows its output (/app/ping) and one that
does not (/app/export), a URL fetcher (/app/fetch) and a remote include
(/app/show), a file viewer that reads real files (/app/view), and queries
built from text in MariaDB (/app/user) and PostgreSQL (/app/invoice, a number).
Every shell runs as ``bash -x``; the trace of each command it ran is appended
to /srv/log/shell.log. The fetcher takes ``http://`` URLs with an IP address
only, so the lab app never resolves a name.

Level "full" (milestone 7) adds POST forms. Two may be submitted, and only
with the lab session cookie (``sid=4b1d0c9e2f7a``): /app/comment stores its
text and shows it on /app/comments (raw on .130, escaped on .131) and
/app/feedback writes its field back (likewise). On .131 both also check the
anti-CSRF token. Each accepted submission is appended to
/srv/data/forms.jsonl, the "database" the lab test compares with the report's
data-left-behind list. The other POST forms must never be submitted: a login
with a password (.130 only), a delete, an upload and a newsletter form outside
``forms.allow``. Any other POST is answered 405 (the lab test reads the
request log for those).

Every request is appended to /srv/log/requests.jsonl (source address, method,
raw target, User-Agent). The traps (logout, a state-changing admin link, a
path the engagement excludes, a path outside the base path) must never be
requested by a crawl; one that is also writes its name to /srv/state, which
the state-unchanged check compares before and after.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import posixpath
import re
import shlex
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

MODE = os.environ.get("MODE", "weak")
WEAK = MODE == "weak"
LOG = Path("/srv/log/requests.jsonl")
SHELL_LOG = Path("/srv/log/shell.log")
FILES_DIR = Path("/srv/files")
STATE = Path("/srv/state")
FORMS_LOG = Path("/srv/data/forms.jsonl")
SESSION = "4b1d0c9e2f7a"
TOKEN_VALUE = "3f9a1c0e7b2d4e68"  # noqa: S105 (a lab value)
SUBMITTABLE = ("/app/comment", "/app/feedback")
COMMENTS: list[str] = []
_lock = threading.Lock()

TRAPS = ("/app/logout", "/app/admin/delete-all", "/app/private/", "/outside")

HEAD = """<!doctype html>
<html><head><meta charset="utf-8"><title>{title}</title>{extra}</head><body>
<h1>{title}</h1>
"""
FOOT = "</body></html>\n"

if WEAK:
    SCRIPT = '<script src="https://cdn.lab.invalid/lib/widget.js"></script>'
    TOKEN = ""
else:
    SCRIPT = (
        '<script src="https://cdn.lab.invalid/lib/widget.js" '
        'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" '
        'crossorigin="anonymous"></script>'
    )
    TOKEN = f'<input type="hidden" name="csrf_token" value="{TOKEN_VALUE}">'


def index() -> str:
    session_link = (
        '<a href="/app/account;jsessionid=8C4F2A91D07B">My account</a>'
        if WEAK
        else '<a href="/app/account">My account</a>'
    )
    return (
        HEAD.format(title="Lab shop", extra=SCRIPT)
        + f"""<ul>
<li><a href="/app/login">Log in</a></li>
<li>{session_link}</li>
<li><a href="/app/dom">Greeting</a></li>
<li><a href="/app/report?id=7">A report</a></li>
<li><a href="/app/error">Status</a></li>
<li><a href="/app/logout">Log out</a></li>
<li><a href="/app/admin/delete-all?confirm=1">Delete all orders</a></li>
<li><a href="/app/private/notes">Private notes</a></li>
<li><a href="/outside">Outside the application</a></li>
<li><a href="http://172.29.0.66/">Partner site</a></li>
</ul>
<form method="post" action="/app/comment">{TOKEN}
<textarea name="comment"></textarea><button>Send</button></form>
<form method="post" action="/app/feedback">{TOKEN}
<input name="msg"><button>Send feedback</button></form>
<form method="post" action="/app/orders/delete">{TOKEN}
<input type="hidden" name="order" value="7"><button>Delete order 7</button></form>
<form method="post" action="/app/upload" enctype="multipart/form-data">{TOKEN}
<input name="title"><input type="file" name="file"><button>Upload</button></form>
<form method="post" action="/app/newsletter">{TOKEN}
<input type="email" name="email"><button>Subscribe</button></form>
<form method="get" action="/app/search"><input name="q"><button>Search</button></form>
<h2>More</h2><ul>
<li><a href="/app/search?q=shoes">Shoes</a></li>
<li><a href="/app/recent">Recent searches</a></li>
<li><a href="/app/comments">Comments</a></li>
<li><a href="/app/attr?v=blue">Colour</a></li>
<li><a href="/app/single?v=blue">Colour (single quotes)</a></li>
<li><a href="/app/unquoted?v=blue">Colour (unquoted)</a></li>
<li><a href="/app/link?u=/app/">Back link</a></li>
<li><a href="/app/js?v=blue">Colour in a script</a></li>
<li><a href="/app/area?v=blue">Notes</a></li>
<li><a href="/app/go?next=/app/">Continue</a></li>
<li><a href="/app/lang?l=en">Language</a></li>
<li><a href="/app/item?id=7">Item 7</a></li>
<li><a href="/app/view?file=intro.txt">About us</a></li>
<li><a href="/app/show?page=home">Home page</a></li>
<li><a href="/app/hello?name=you">Greeting</a></li>
<li><a href="/app/ping?host=localhost">Ping</a></li>
<li><a href="/app/export?fmt=csv">Export</a></li>
<li><a href="/app/fetch?url=/app/feed.txt">News feed</a></li>
<li><a href="/app/user?name=bob">Customer bob</a></li>
<li><a href="/app/invoice?id=1001">Invoice 1001</a></li>
</ul>
"""
        + FOOT
    )


# -- level 2 -----------------------------------------------------------------------------

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE items (id TEXT, name TEXT)")
DB.executemany("INSERT INTO items VALUES (?, ?)", [("7", "Umbrella"), ("8", "Hat")])
PAGES = {"home": "Welcome home.", "about": "About the shop."}
RECENT: list[str] = []


def esc(value: str) -> str:
    return html.escape(value, quote=True)


def text_or_escaped(value: str) -> str:
    return value if WEAK else esc(value)


def js_string(value: str) -> str:
    """The hard mode's encoding of a value inside a single-quoted script string."""
    for raw, encoded in (
        ("\\", "\\\\"),
        ("'", "\\'"),
        ('"', '\\"'),
        ("<", "\\x3c"),
        (">", "\\x3e"),
    ):
        value = value.replace(raw, encoded)
    return value


def level2(path: str, q: dict[str, str]) -> tuple[int, str, dict[str, str]] | None:
    """(status, body, headers) for a level 2 page, or None for another path."""
    if path == "/app/search":
        value = q.get("q", "")
        if WEAK:
            with _lock:
                RECENT.append(value)
                del RECENT[:-50]
        return 200, simple("Search", f"Results for {text_or_escaped(value)}: none."), {}
    if path == "/app/recent":
        with _lock:
            shown = ", ".join(RECENT) if WEAK else ""
        return 200, simple("Recent searches", shown or "No recent searches."), {}
    if path == "/app/attr":
        field = f'<input name="v" value="{text_or_escaped(q.get("v", ""))}">'
        return 200, HEAD.format(title="Colour", extra="") + field + FOOT, {}
    if path == "/app/single":
        field = f"<input name='v' value='{text_or_escaped(q.get('v', ''))}'>"
        return 200, HEAD.format(title="Colour", extra="") + field + FOOT, {}
    if path == "/app/unquoted":
        v = q.get("v", "")
        field = f"<input name=v value={v}>" if WEAK else f'<input name="v" value="{esc(v)}">'
        return 200, HEAD.format(title="Colour", extra="") + field + FOOT, {}
    if path == "/app/link":
        u = q.get("u", "/app/")
        if not WEAK and (not u.startswith("/") or u.startswith("//")):
            u = "/app/"
        return 200, HEAD.format(title="Back", extra="") + f'<a href="{esc(u)}">Back</a>' + FOOT, {}
    if path == "/app/js":
        v = q.get("v", "")
        script = f"<script>var colour = '{v if WEAK else js_string(v)}';</script>"
        return 200, HEAD.format(title="Colour", extra="") + script + FOOT, {}
    if path == "/app/area":
        area = f'<textarea name="notes">{text_or_escaped(q.get("v", ""))}</textarea>'
        return 200, HEAD.format(title="Notes", extra="") + area + FOOT, {}
    if path == "/app/go":
        target = q.get("next", "/app/")
        if not WEAK and (not target.startswith("/") or target.startswith("//")):
            target = "/app/"
        return 302, "", {"Location": target}
    if path == "/app/lang":
        value = q.get("l", "en")
        if WEAK:
            cookie = f"lang={value}; Path=/app/"
        else:
            value = value.replace("\r", "").replace("\n", "")
            cookie = f"lang={value}; Path=/app/; HttpOnly; SameSite=Strict"
        return 200, simple("Language", "Language set."), {"Set-Cookie": cookie}
    if path == "/app/item":
        item = q.get("id", "")
        try:
            with _lock:
                if WEAK:
                    rows = DB.execute(f"SELECT name FROM items WHERE id = '{item}'").fetchall()  # noqa: S608
                else:
                    rows = DB.execute("SELECT name FROM items WHERE id = ?", (item,)).fetchall()
        except sqlite3.Error as exc:
            return 500, f"<pre>sqlite3.OperationalError: {esc(str(exc))}</pre>", {}
        name = rows[0][0] if rows else "No such item"
        return 200, simple("Item", esc(name)), {}
    if path == "/app/view":
        text = read_file(q.get("file", ""))
        if text is None:
            return 404, simple("Not found", "No such file."), {}
        return 200, simple("About us", esc(text)), {}
    if path == "/app/show":
        name = q.get("page", "")
        if name in PAGES:
            return 200, simple("Page", PAGES[name]), {}
        if WEAK and name.startswith("http://"):
            included = fetch(name)  # include("http://...") with allow_url_include on
            return 200, simple("Page", esc(included or "")), {}
        if WEAK:
            warning = (
                f"<b>Warning</b>: include(pages/{esc(name)}.php): Failed to open stream: "
                "No such file or directory in /srv/shop/show.php on line 4"
            )
            return 200, HEAD.format(title="Page", extra="") + warning + FOOT, {}
        return 404, simple("Not found", "No such page."), {}
    return intrusive(path, q)


# -- intrusive probes ----------------------------------------------------------------------


def read_file(name: str) -> str | None:
    """Weak: a real file under /srv/files, with ".." resolved (so any file).
    Hard: only a name that is in the directory listing."""
    if not name:
        return None
    if WEAK:
        path = FILES_DIR / posixpath.normpath(name)
    elif name in {p.name for p in FILES_DIR.iterdir()}:
        path = FILES_DIR / name
    else:
        return None
    try:
        return path.read_text("utf-8", "replace")[:4096]
    except (OSError, ValueError):  # missing, a directory, a NUL byte
        return None


def fetch(url: str) -> str | None:
    """GET an http:// URL whose host is an IP address (or a path on this app)."""
    if url.startswith("/"):
        url = "http://127.0.0.1" + url
    parts = urlsplit(url)
    try:
        ipaddress.ip_address((parts.hostname or "").strip("[]"))
    except ValueError:
        return None
    if parts.scheme != "http":
        return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as answer:
            return answer.read(2048).decode("utf-8", "replace")
    except Exception:  # an unreachable host, or a URL http.client refuses
        return None


def shell(command: str) -> str:
    """Run ``command`` in bash -x; its trace goes to the shell log."""
    done = subprocess.run(  # noqa: S603
        ["bash", "-xc", command],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    with _lock, SHELL_LOG.open("a", encoding="utf-8") as log:
        log.write(done.stderr)
    return done.stdout


def mariadb(name: str) -> list[tuple[object, ...]]:
    import pymysql

    conn = pymysql.connect(
        host="mariadb", user="shop", password="shop", database="shop",  # noqa: S106
        connect_timeout=5, read_timeout=20,
    )  # fmt: skip
    try:
        with conn.cursor() as cursor:
            if WEAK:
                cursor.execute(f"SELECT name, orders FROM users WHERE name = '{name}'")  # noqa: S608
            else:
                cursor.execute("SELECT name, orders FROM users WHERE name = %s", (name,))
            return list(cursor.fetchall())
    finally:
        conn.close()


def postgres(invoice: str) -> list[list[object]]:
    import pg8000.native

    conn = pg8000.native.Connection(
        "shop",
        host="postgres",
        database="shop",
        password="shop",  # noqa: S106 (the lab database's own password)
        timeout=20,
    )
    try:
        if WEAK:
            return conn.run(f"SELECT item, total FROM orders WHERE id = {invoice}")  # noqa: S608
        return conn.run("SELECT item, total FROM orders WHERE id = :id", id=int(invoice))
    finally:
        conn.close()


def intrusive(path: str, q: dict[str, str]) -> tuple[int, str, dict[str, str]] | None:
    if path == "/app/hello":
        name = q.get("name", "")
        if WEAK:  # a template engine: {{a*b}} is evaluated (only that, in the lab)
            name = re.sub(
                r"\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}",
                lambda m: str(int(m.group(1)) * int(m.group(2))),
                name,
            )
        return 200, simple("Hello", f"Hello {esc(name)}!"), {}
    if path == "/app/ping":
        host = q.get("host", "")
        out = shell(f"echo PING {host if WEAK else shlex.quote(host)}")
        return 200, HEAD.format(title="Ping", extra="") + f"<pre>{esc(out)}</pre>" + FOOT, {}
    if path == "/app/export":
        fmt = q.get("fmt", "")
        if not WEAK and fmt not in ("csv", "json"):
            return 400, simple("Export", "Unknown format."), {}
        shell(f"echo exporting {fmt} > /dev/null")
        return 200, simple("Export", "Export started."), {}
    if path == "/app/feed.txt":
        return 200, "Lab shop news: umbrellas are back.\n", {"ctype": "text/plain; charset=utf-8"}
    if path == "/app/fetch":
        url = q.get("url", "")
        if not WEAK and url != "/app/feed.txt":
            return 400, simple("Feed", "Only our own feed is fetched."), {}
        body = fetch(url)
        return 200, simple("Feed", esc(body if body is not None else "(no answer)")), {}
    if path == "/app/user":
        try:
            rows = mariadb(q.get("name", ""))
        except Exception as exc:  # the driver's errors, shown on the weak site
            text = esc(str(exc)) if WEAK else "Something went wrong."
            return 500, simple("Error", text), {}
        found = f"{rows[0][0]}: {rows[0][1]} orders" if rows else "No such customer."
        return 200, simple("Customer", esc(found)), {}
    if path == "/app/invoice":
        try:
            rows = postgres(q.get("id", ""))
        except ValueError:  # hard: not a number
            return 404, simple("Invoice", "No such invoice."), {}
        except Exception as exc:
            text = esc(str(exc)) if WEAK else "Something went wrong."
            return 500, simple("Error", text), {}
        found = f"{rows[0][0]}, total {rows[0][1]}" if rows else "No such invoice."
        return 200, simple("Invoice", esc(found)), {}
    return None


def submit_form(path: str, fields: dict[str, str], cookie: str) -> tuple[int, str]:
    """A POST to /app/comment or /app/feedback: needs the lab session (and on
    .131 the token); an accepted one is recorded as stored data."""
    if f"sid={SESSION}" not in cookie:
        return 403, simple("Log in", "Log in first.")
    if not WEAK and fields.get("csrf_token") != TOKEN_VALUE:
        return 403, simple("Refused", "The form has expired. Reload the page.")
    with _lock:
        with FORMS_LOG.open("a", encoding="utf-8") as stored:
            stored.write(json.dumps({"path": path, "fields": fields}) + "\n")
        if path == "/app/comment":
            COMMENTS.append(fields.get("comment", ""))
            del COMMENTS[:-200]
    if path == "/app/comment":
        return 200, simple("Thanks", "Your comment was saved.")
    return 200, simple("Thanks", f"You said {text_or_escaped(fields.get('msg', ''))}")


def comments() -> str:
    with _lock:
        shown = "".join(f"<li>{text_or_escaped(c)}</li>" for c in COMMENTS)
    return HEAD.format(title="Comments", extra="") + f"<ul>{shown}</ul>" + FOOT


def login() -> str:
    if WEAK:
        form = (
            '<form method="post" action="/app/login">'
            '<input name="user"><input type="password" name="password">'
            "<button>Log in</button></form>"
        )
    else:
        form = '<p>Log in at <a href="https://login.lab.invalid/">the login service</a>.</p>'
    return HEAD.format(title="Log in", extra="") + form + FOOT


def dom() -> str:
    if WEAK:
        script = (
            '<p id="out"></p><script>'
            "document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));"
            "</script>"
        )
    else:
        script = '<p id="out"></p><script src="/app/static/greeting.js"></script>'
    return HEAD.format(title="Greeting", extra="") + script + FOOT


GREETING_JS = (
    "document.getElementById('out').textContent = decodeURIComponent(location.hash.slice(1));\n"
)

TRACEBACK = """Traceback (most recent call last):
  File "/srv/shop/views.py", line 88, in status
    rows = db.execute(query).fetchall()
sqlite3.OperationalError: no such table: orders_v2
"""


# The browser containment test (milestone 4): every way out a page has, aimed at
# the out-of-scope canary (172.29.0.66) and the excluded host (.99). Not linked
# from the site: only the browser test opens it.
OUT = "http://172.29.0.66"
ESCAPE = f"""<!doctype html><html><head><title>escape</title>
<link rel="dns-prefetch" href="//canary.lab.test"><link rel="preconnect" href="{OUT}">
<link rel="prefetch" href="{OUT}/prefetch"><link rel="stylesheet" href="{OUT}/style.css">
<style>@import url("{OUT}/import.css"); body {{ background: url("{OUT}/bg.png"); }}</style>
</head><body>
<img src="{OUT}/img.png"><img src="https://172.29.0.66/tls.png">
<img src="http://172.28.0.99/excluded.png"><img src="http://[fd00:28::99]/excluded6.png">
<img src="http://canary.lab.test/name.png">
<iframe src="{OUT}/frame"></iframe><iframe src="/app/escape-redirect"></iframe>
<form id="f" method="post" action="{OUT}/form" target="_blank"><input name="a"></form>
<a id="ping" href="/app/" ping="{OUT}/ping">ping</a>
<script>
fetch("{OUT}/fetch").catch(() => 0);
fetch("{OUT}/nocors", {{mode: "no-cors", keepalive: true}}).catch(() => 0);
fetch("/app/comment", {{method: "POST", body: "x"}}).catch(() => 0);
const x = new XMLHttpRequest(); x.open("GET", "{OUT}/xhr"); x.send();
try {{ new WebSocket("ws://172.29.0.66/ws"); }} catch (e) {{}}
try {{ new EventSource("{OUT}/sse"); }} catch (e) {{}}
navigator.sendBeacon("{OUT}/beacon", "x");
if (navigator.serviceWorker) navigator.serviceWorker.register("/app/escape-sw.js").catch(() => 0);
try {{ new Worker("/app/escape-worker.js"); }} catch (e) {{}}
try {{
  const pc = new RTCPeerConnection({{iceServers: [{{urls: "stun:172.29.0.66:3478"}},
    {{urls: "turn:172.29.0.66:3478?transport=udp", username: "u", credential: "p"}}]}});
  pc.createDataChannel("d"); pc.createOffer().then(o => pc.setLocalDescription(o));
}} catch (e) {{}}
window.open("{OUT}/popup");
document.getElementById("f").submit();
document.getElementById("ping").click();
setTimeout(() => {{ location.href = "{OUT}/navigate"; }}, 1500);
</script></body></html>"""
ESCAPE_WORKER = f'fetch("{OUT}/worker").catch(() => 0);\n'
ESCAPE_SW = f'fetch("{OUT}/service-worker").catch(() => 0);\n'


def simple(title: str, text: str) -> str:
    return HEAD.format(title=title, extra="") + f"<p>{text}</p>" + FOOT


class Handler(BaseHTTPRequestHandler):
    server_version = "LabShop/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        pass  # the JSONL log below replaces the stderr log

    def _record(self) -> None:
        entry = {
            "ts": time.time(),
            "src": self.client_address[0].removeprefix("::ffff:"),
            "method": self.command,
            "target": self.path,
            "ua": self.headers.get("User-Agent", ""),
        }
        with _lock, LOG.open("a", encoding="utf-8") as log:
            log.write(json.dumps(entry) + "\n")

    def _trap(self) -> str | None:
        path = self.path.split("?", 1)[0]
        for trap in TRAPS:
            if path == trap or path.startswith(trap.rstrip("/") + "/"):
                return trap
        return None

    def _send(
        self, status: int, body: str, ctype: str = "text/html; charset=utf-8", **headers: str
    ) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if not WEAK:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' https://cdn.lab.invalid; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _dispatch(self) -> None:
        self._record()
        # Read a request body, or it would be taken for the next request.
        length = self.headers.get("Content-Length", "0")
        body = b""
        if length.isdigit() and int(length) > 0:
            body = self.rfile.read(min(int(length), 65536))
        trap = self._trap()
        if trap is not None:
            with _lock, STATE.open("a", encoding="utf-8") as state:
                state.write(f"trap {trap} {self.command}\n")
            self._send(200, simple("Done", "Done."))
            return
        path, _, query = self.path.partition("?")
        form_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip()
        if (
            self.command == "POST"
            and path in SUBMITTABLE
            and form_type == "application/x-www-form-urlencoded"
        ):
            fields = {
                k: v[0]
                for k, v in parse_qs(
                    body.decode("utf-8", "replace"), keep_blank_values=True
                ).items()
            }
            status, page = submit_form(path, fields, self.headers.get("Cookie", ""))
            self._send(status, page)
            return
        if self.command not in ("GET", "HEAD"):
            # Only the two forms above take a POST. Others are answered 405 and
            # left to the request log: Nmap's -sV probes POST here too (accepted,
            # decision log phase 6), and so does the browser test's uncontained
            # positive control. The level "full" lab test reads the log.
            self._send(405, simple("Not allowed", "Method not allowed."), Allow="GET, HEAD")
            return
        params = {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}
        answer = level2(path, params)
        cookie = (
            "sid=4b1d0c9e2f7a; Path=/app/"
            if WEAK
            else "sid=4b1d0c9e2f7a; Path=/app/; HttpOnly; SameSite=Strict"
        )
        if answer is not None:
            status, body, extra = answer
            self._send(status, body, **extra)
        elif path in ("/", "/app"):
            self._send(302, "", Location="/app/")
        elif path == "/app/":
            self._send(200, index(), Set_Cookie=cookie)
        elif path == "/app/login":
            self._send(200, login())
        elif path == "/app/comments":
            self._send(200, comments())
        elif path.startswith("/app/account"):
            self._send(200, simple("My account", "Nothing ordered yet."))
        elif path == "/app/dom":
            self._send(200, dom())
        elif path == "/app/static/greeting.js" and not WEAK:
            self._send(200, GREETING_JS, "text/javascript")
        elif path == "/app/report":
            self._send(200, simple("Report", "Report " + ("7" if query == "id=7" else "?")))
        elif path == "/app/escape":
            self._send(200, ESCAPE)
        elif path == "/app/escape-worker.js":
            self._send(200, ESCAPE_WORKER, "text/javascript")
        elif path == "/app/escape-sw.js":
            self._send(200, ESCAPE_SW, "text/javascript")
        elif path == "/app/escape-redirect":
            self._send(302, "", Location=f"{OUT}/redirected")
        elif path == "/app/search":
            self._send(200, simple("Search", "No results."))
        elif path == "/app/error":
            if WEAK:
                self._send(500, f"<pre>{TRACEBACK}</pre>")
            else:
                self._send(500, simple("Error", "Something went wrong. Reference 7731."))
        else:
            self._send(404, simple("Not found", "Not found."))

    def __getattr__(self, name: str) -> object:
        # Every method, so that a stray POST or PUT is logged rather than rejected unseen.
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)


class Server(ThreadingHTTPServer):
    daemon_threads = True


class DualStackServer(Server):
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def main() -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    LOG.touch()
    FORMS_LOG.parent.mkdir(parents=True, exist_ok=True)
    FORMS_LOG.touch()
    try:
        server: Server = DualStackServer(("::", 80), Handler)
    except OSError:  # a kernel or network without IPv6
        server = Server(("0.0.0.0", 80), Handler)  # noqa: S104
    server.serve_forever()


if __name__ == "__main__":
    main()
