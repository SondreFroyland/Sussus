# Sussus

Vulnerability scanner for authorised security testing (detection only). Python 3.12+, asyncio.
Design and rationale: `ARCHITECTURE.md` (section 17 is the running decision log).

## Status (2026-12-02)

- Phases 0-2 done. Phase 1 was reviewed adversarially and hardened (see decision log).
- Phase 2: `sussus scan` runs live (Nmap engine, connect-scanner fallback), with operator
  confirmation, resume and clean stop. Docker lab in `lab/` with canaries; integration tests
  in `tests/integration` pass on WSL2.
- Phase 3 done: `sussus db sync` / `db status`, adapters in `vulndb/sources/`, matching in
  `matching/`, findings and priority after `scan`. Source facts: `docs/data-sources.md`.
  A synced database for the lab lives at `lab/work/vulndb/vulndb.sqlite` (git-ignored,
  1.5 GB); `tests/integration/test_vulndb_real.py` runs only when it exists.
- Phase 4 in progress (2026-12-03). Done and committed: TCP sessions and TLS handshakes in
  `sussus.net`, plugin framework (`sussus/plugins/`: api, context, replay, yaml_plugin,
  loader, safety, engine, cvss), checks stage in the runner, `plugins list`, NSE allow-list,
  guide `docs/plugins.md`, lab state-unchanged test, OSV source + `web-js-libraries` and
  `web-app-versions` (components matched locally via `matching.matcher.component_findings`).
- Phase 4 still open: 35 plugins from five check families are being built by background
  workflow `build-phase4-check-families` (run wf_c9151ac2-1a1; resume with the same script
  and run id). They live in `plugins_dev/<family>/`, lab services in `lab/compose.d/<family>.yml`,
  fixtures in `tests/fixtures/plugins/`, uncommitted. When it finishes: move them to
  `src/sussus/plugins_builtin/`, rebuild the lab scanner image, record `web-js-libraries` and
  `web-app-versions` (lab .13/.14, negative .12), add the families' state snapshots to
  `tests/integration/test_lab.py::lab_state`, full lab run, decision log, push, CI.
- Lab compose: always pass `-f docker-compose.yml` plus every `compose.d/*.yml`.
- `plugins list`, `report`, `diff` are stubs that exit 3.
- Remote: private repo github.com/SondreFroyland/Sussus (`origin`). CI is green there: job `quality` (ruff, mypy, pytest) and job `lab` (integration tests, about 10 minutes).
- The owner has an NVD API key (`SUSSUS_NVD_API_KEY`), but the NVD adapter reads the bulk
  feeds and does not use it.
- Carry into phase 4: `ProbeContext` should hold the per-host slot for the life of a
  connection; state-unchanged check of lab services after a scan.

## Commands

Windows (uv is a Python module here):

```sh
python -m uv sync
python -m uv run pytest
python -m uv run ruff check . && python -m uv run ruff format --check .
python -m uv run mypy
python -m uv run sussus scan examples/engagement.example.yaml --dry-run
```

Linux (WSL2 Debian 13: Python 3.13, Nmap 7.95, Docker 26). Keep the venv off `/mnt/d`:

```sh
wsl -d Debian -e bash -lc 'export PATH="$HOME/.local/bin:$PATH" \
  UV_PROJECT_ENVIRONMENT="$HOME/.venvs/sussus" UV_LINK_MODE=copy; \
  cd "/mnt/d/Sårbarhetsscanner" && uv run --locked pytest -p no:cacheprovider'
# lab + integration tests (about 10 minutes); SUSSUS_LAB_KEEP=1 leaves the lab running
... && SUSSUS_LAB=1 uv run --locked pytest tests/integration -p no:cacheprovider
```

## Conventions

- Code, comments, commits, README in English. Talk to the owner in Norwegian.
- The rules in ARCHITECTURE.md section 2 override everything else.
- Only `sussus.net` may open sockets, resolve names or spawn processes. The architecture
  test (`tests/scope/test_architecture.py`) is an import allow-list: a new import outside
  `sussus.net` needs a deliberate line there. Only `sussus.cli.main` may name a backend.
- Everything else goes through `GuardedNet` / `GuardedHttpClient`. `ScopeGuard.authorize`
  takes IP addresses only; only hostnames listed in scope are resolved
  (`authorize_lookup`). Never let a library follow redirects or resolve DNS.
- HTTP methods are limited to GET/HEAD/OPTIONS. No state-changing requests, no credential
  guessing (this is why UDP/161 is not scanned), no evasion techniques.
- Audit records take JSON-native values only (str/int/float/bool/None/list/dict).
- Unit tests never touch the network except 127.0.0.1. New network code gets a
  `FakeBackend` test in `tests/scope/`. Lab tests assert canary silence only after a
  positive control.
- Never implement data-source endpoints/fields from memory: verify the docs first.
- Do not claim something works without running it; state what was not verified.
- Small commits. Phases end with green tests and a lab demo.

## Gotchas

- Scratch scripts: never leave a file named like a standard-library module (`inspect.py`)
  in the scratchpad; it shadows the real one for every script run from there.
- Background workflows stop when the session hits a usage limit. Resume them with the
  same script and run id; finished agents come from cache, files on disk are kept.
- Dev machine is Windows 11, repo at `D:\Sårbarhetsscanner`; target runtime is Linux.
- Bash heredocs with quotes or Python escapes get mangled by the tool wrapper: write a
  script file (scratchpad) and run it, or use the Write/Edit tools.
- vsftpd segfaults when the container open-file limit is huge (GitHub runners); the lab caps it.
- WSL shuts the distro down when idle, which stops the lab containers. Start the lab and use
  it in the same `wsl` invocation, or run `docker compose up -d` again first.
- Refused connections on Windows loopback take about 2 s; on Linux they are instant.
- `.gitattributes` forces LF line endings.
