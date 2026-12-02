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

Phase 3 of 6 (see [ARCHITECTURE.md](ARCHITECTURE.md)): engagement files, scope
enforcement, audit log, rate limiting, `--dry-run`, discovery of hosts, ports
and services, and a local vulnerability database with version-based CVE and
end-of-life findings. Active checks and reports arrive in phases 4 and 5.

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
uv run sussus scan engagement.yaml             # asks you to type the engagement id first
uv run sussus scan engagement.yaml --resume <scan-id>   # continue a stopped scan
uv run sussus audit verify audit/<engagement-id>.jsonl --expect-records N --expect-hash HEX
```

### Vulnerability data

```sh
uv run sussus db sync     # first run downloads about 1 GB and builds a 1.5 GB database
uv run sussus db status   # what is loaded, how old it is, and the source notices
```

The database holds public data only (CVE List, NVD, CISA KEV, EPSS,
endoflife.date) and is synced as whole datasets. A scan looks products up
locally, so nothing about a target is ever sent to a third party. After a
scan, findings are listed by priority. A finding based only on a version
number is marked `possible`: distributions back-port fixes without changing
the version.

This product uses the NVD API but is not endorsed or certified by the NVD.

A scan prints the audit log *head* (record count and last hash) when it ends.
Keep it somewhere other than the scan host: `audit verify` needs it to detect
a log whose end was removed or rewritten.

Ctrl+C stops a scan cleanly and leaves it resumable; a second Ctrl+C aborts.
Scan data is kept per engagement under `engagements/<id>/`.

## Lab

`lab/` holds a Docker Compose lab with deliberately weak services on an
isolated network, plus two canary hosts that log every packet they receive.
See [lab/README.md](lab/README.md).

```sh
SUSSUS_LAB=1 uv run pytest tests/integration   # needs Docker; takes about ten minutes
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
