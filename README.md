# Sussus

A network and web vulnerability scanner for **authorised** security testing.
Sussus detects and reports; it never exploits.

> ## Authorised use only
>
> Scanning systems without permission is illegal in most jurisdictions,
> including under the Norwegian Penal Code (§ 204).
> Only use Sussus against systems you own, or where the system owner has given
> **written** permission that covers the targets, the time window and the
> type of testing. Sussus will not start without an engagement file that
> records who authorised the test and a reference to the agreement, and it
> writes an audit log of everything it does. You are responsible for staying
> within that agreement.

## Status

Phase 1 of 6 (see [ARCHITECTURE.md](ARCHITECTURE.md)): engagement files, scope
enforcement, audit log, rate limiting and `--dry-run`. Live scanning arrives
in phase 2.

## Install (development)

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
uv sync            # creates .venv from uv.lock
uv run sussus --help
```

## Use

Write an engagement file (see [examples/engagement.example.yaml](examples/engagement.example.yaml)):

```sh
uv run sussus scope validate engagement.yaml   # how the scope is interpreted
uv run sussus scan engagement.yaml --dry-run   # exactly what would be scanned; sends nothing
uv run sussus audit verify audit/<engagement-id>.jsonl
```

## Safety properties

| Property | How |
|---|---|
| Nothing outside scope is contacted | Every address needs a permit from `ScopeGuard`; only the `sussus.net` package can open sockets, and a test enforces that |
| DNS and redirects cannot widen scope | Hostnames are resolved by Sussus and each address is checked; redirects are checked hop by hop and never followed blindly |
| Private addresses by default | Public ranges need `allow_public: true` and operator confirmation |
| Detection only | The HTTP client only has `GET`, `HEAD` and `OPTIONS` |
| Traceable | Identifying User-Agent, hash-chained append-only audit log |

## Development

```sh
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```
