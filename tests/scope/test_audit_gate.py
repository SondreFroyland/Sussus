"""Traffic that cannot be recorded is not sent."""

from __future__ import annotations

from pathlib import Path

import pytest

from sussus.audit.log import AuditError, AuditLog
from sussus.net.backend import NmapCommand
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from tests.helpers import FakeBackend, fast_limiter, make_guard


async def test_nothing_is_sent_once_the_audit_log_is_unusable(tmp_path: Path) -> None:
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    audit.close()

    with pytest.raises(AuditError):
        await net.connect_tcp("10.20.0.5", 22)
    with pytest.raises(AuditError):
        await net.run_nmap(NmapCommand("nmap", ("-n",)), ["10.20.0.5"], run_timeout=5)
    with pytest.raises(AuditError):
        await net.authorize_hostname("www.lab.test", 80)
    client = GuardedHttpClient(net, "Sussus/test (contact a@b.test)")
    with pytest.raises(AuditError):
        await client.get("http://10.20.0.5/")
    await client.aclose()

    assert backend.contacted_hosts == set()
    assert backend.lookups == []
