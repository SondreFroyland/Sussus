# Sussus

Vulnerability scanner for authorised security testing (detection only). Python 3.12+, asyncio.
Design and rationale: `ARCHITECTURE.md` (section 17 is the running decision log).

## Status (2026-12-01)

- Phase 0 approved. Phase 1 done: engagement model, ScopeGuard, guarded net layer, audit log,
  rate limiter, data model, store (scans/tasks), CLI (`scope validate`, `scan --dry-run`,
  `audit verify`; `db sync`, `plugins list`, `report`, `diff` are stubs that exit 3).
- Next: phase 2 (Docker lab + canary, NmapScanner, ConnectScanner, CPE normalisation).
  Blocked on the owner installing WSL2 (Debian/Kali), Docker and Nmap.
- Open questions to the owner: NVD API key? GitHub repo for CI (workflow exists, never run)?

## Commands

uv is installed as a Python module on the Windows dev machine, so prefix with `python -m`:

```sh
python -m uv sync
python -m uv run pytest
python -m uv run ruff check . && python -m uv run ruff format --check .
python -m uv run mypy
python -m uv run sussus scan examples/engagement.example.yaml --dry-run
```

## Conventions

- Code, comments, commits, README in English. Talk to the owner in Norwegian.
- The rules in ARCHITECTURE.md section 2 override everything else.
- Only `sussus.net` may open sockets, resolve names or spawn processes
  (`tests/scope/test_architecture.py` enforces it). Everything else goes through
  `GuardedNet` / `GuardedHttpClient`, which call `ScopeGuard.authorize` first.
- `ScopeGuard.authorize` takes IP addresses only. Hostnames are resolved by us and each
  address is authorised separately. Never let a library follow redirects or resolve DNS.
- HTTP methods are limited to GET/HEAD/OPTIONS. No state-changing requests, no credential
  guessing, no evasion techniques.
- Tests never touch the network, except `tests/unit/test_live_loopback.py` (127.0.0.1 only).
  New network code gets a `FakeBackend` test in `tests/scope/`.
- Never implement data-source endpoints/fields from memory: verify the docs first and record
  the check in `docs/data-sources.md` (phase 3 gate; NVD docs pages need a real browser).
- Do not claim something works without running it; state what was not verified.
- Small commits. Phases end with green tests and (from phase 2) a lab demo.

## Gotchas

- Dev machine is Windows 11, repo at `D:\Sårbarhetsscanner`; target runtime is Linux.
  Files opened with `os.open` need `O_BINARY` on Windows (see `audit/log.py`).
- Bash heredocs containing Python escapes (`\x00`) get mangled here; write files with the
  Write tool instead.
- `.gitattributes` forces LF line endings.
