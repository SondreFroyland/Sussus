"""HTTP client for ``sussus db sync``: public data sources only.

This is the counterpart of the scan client. The scan client can reach only
in-scope targets; this one can reach only the data-source hosts below, with
GET only. Neither can do the other's job, so vulnerability lookups can never
send target data anywhere, and a sync can never touch a target.

INTERFACE ONLY: the implementation is being written (see the method
docstrings for the contract).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import httpx

# Hosts a sync may contact, each with the hosts it may be redirected to.
# A redirect anywhere else is an error, never followed.
ALLOWED_HOSTS: Mapping[str, frozenset[str]] = {
    "api.github.com": frozenset(),
    "github.com": frozenset({"release-assets.githubusercontent.com"}),
    "release-assets.githubusercontent.com": frozenset(),
    "raw.githubusercontent.com": frozenset(),
    "nvd.nist.gov": frozenset(),
    "services.nvd.nist.gov": frozenset(),
    "www.cisa.gov": frozenset(),
    "epss.empiricalsecurity.com": frozenset({"epss.empiricalsecurity.com"}),
    "endoflife.date": frozenset(),
}


class SyncHttpError(Exception):
    """Transport failure, disallowed host or redirect, or a body over the size cap."""


@dataclass(frozen=True, slots=True)
class SyncResponse:
    url: str  # final URL after allowed redirects
    status: int
    headers: Mapping[str, str]  # lower-case names
    body: bytes


@dataclass(frozen=True, slots=True)
class Download:
    url: str  # final URL after allowed redirects
    path: Path
    size: int
    sha256: str  # hex digest of the complete file
    headers: Mapping[str, str]


class SyncClient:
    def __init__(
        self,
        user_agent: str,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 60.0,
    ) -> None:
        raise NotImplementedError

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> SyncResponse:
        """GET a small resource into memory.

        Returns the response whatever its status (200, 304, 404, 429, ...); the
        caller decides. Raises :class:`SyncHttpError` for a host outside
        ``ALLOWED_HOSTS``, a redirect to a host not allowed for the origin, a
        non-https URL, a transport error, or a body larger than ``max_bytes``
        (measured after content decoding).
        """
        raise NotImplementedError

    def download(
        self,
        url: str,
        dest: Path,
        *,
        max_bytes: int,
        headers: Mapping[str, str] | None = None,
    ) -> Download:
        """Stream a large file to ``dest`` (no content decoding), resuming a partial file.

        A partial download is kept as ``dest`` + ".part" and continued with a
        Range request when the server supports it; ``dest`` appears only when
        the file is complete. Raises :class:`SyncHttpError` on any status other
        than 200/206, and for the same reasons as :meth:`get`.
        """
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError
