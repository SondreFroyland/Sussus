# Sussus

Vulnerability scanner for authorised security testing (detection only). Python 3.12+, asyncio.

## Status
Phase 0: `ARCHITECTURE.md` written, awaiting owner approval. No code yet.

## Conventions
- Code, comments, commits, README in English. Talk to the owner in Norwegian.
- The rules in ARCHITECTURE.md section 2 override everything else.
- Only `sussus.net` may open sockets or spawn Nmap; everything goes through `ScopeGuard`.
- Never implement data-source endpoints/fields from memory: verify docs first and record the
  check in `docs/data-sources.md`.
- Do not claim something works without running it; state what was not verified.
- Small commits. Phases end with green tests and (from phase 2) a lab demo.

## Environment
- Dev machine: Windows 11, repo at `D:\Sårbarhetsscanner`. Target runtime: Linux (WSL2 Debian/Kali).
- As of 2026-12-01: WSL distro, Docker, Nmap and uv are NOT installed yet.

## Commands
(to be filled in from phase 1: uv sync, ruff, mypy, pytest, lab up/down)
