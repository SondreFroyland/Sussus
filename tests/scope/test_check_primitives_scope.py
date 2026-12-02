"""Check primitives (TCP sessions, TLS handshakes) obey scope, audit and dry run."""

from __future__ import annotations

from pathlib import Path

import pytest

from sussus.audit.log import AuditError, AuditLog
from sussus.net.backend import DryRunBackend, DryRunViolationError
from sussus.net.guarded import GuardedNet
from sussus.scope.guard import OutOfScopeError
from tests.helpers import FakeBackend, fast_limiter, make_guard


def net(backend: FakeBackend | DryRunBackend, audit: AuditLog | None = None) -> GuardedNet:
    guard = make_guard(["10.20.0.0/24", "www.lab.test"], ["10.20.0.66"])
    return GuardedNet(guard, fast_limiter(), backend, audit)


@pytest.mark.parametrize("target", ["10.21.0.5", "10.20.0.66", "8.8.8.8", "169.254.169.254"])
async def test_out_of_scope_targets_never_reach_the_backend(target: str) -> None:
    backend = FakeBackend()
    with pytest.raises(OutOfScopeError):
        async with net(backend).tcp_session(target, 6379):
            pass
    with pytest.raises(OutOfScopeError):
        await net(backend).tls_handshake(target, 443)
    assert backend.contacted_hosts == set()


async def test_in_scope_targets_reach_the_backend_with_sni_from_scope() -> None:
    backend = FakeBackend()
    with pytest.raises(ConnectionRefusedError):
        await net(backend).tls_handshake("10.20.0.5", 443, hostname="www.lab.test")
    with pytest.raises(ConnectionRefusedError):
        await net(backend).tls_handshake("10.20.0.5", 8443)
    assert backend.tls_handshakes == [
        ("10.20.0.5", 443, "www.lab.test"),
        ("10.20.0.5", 8443, None),
    ]


async def test_dry_run_backend_refuses() -> None:
    with pytest.raises(DryRunViolationError):
        await net(DryRunBackend()).tls_handshake("10.20.0.5", 443)
    with pytest.raises(DryRunViolationError):
        async with net(DryRunBackend()).tcp_session("10.20.0.5", 6379):
            pass


async def test_nothing_is_sent_without_a_writable_audit_log(tmp_path: Path) -> None:
    backend = FakeBackend()
    audit = AuditLog(tmp_path / "audit.jsonl")
    guarded = net(backend, audit)
    audit.close()
    with pytest.raises(AuditError):
        async with guarded.tcp_session("10.20.0.5", 6379):
            pass
    with pytest.raises(AuditError):
        await guarded.tls_handshake("10.20.0.5", 443)
    assert backend.contacted_hosts == set()
