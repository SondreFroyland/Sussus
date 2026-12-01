"""Network backends: the only code that actually opens sockets.

``LiveBackend`` talks to the network. ``DryRunBackend`` raises on every call,
which is how ``--dry-run`` guarantees that not a single packet is sent: the
planning code runs against a backend that cannot do I/O.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Protocol

import httpx

from sussus.scope.addresses import InvalidAddressError, IPAddress, normalize_ip
from sussus.scope.guard import Permit

type TcpStream = tuple[asyncio.StreamReader, asyncio.StreamWriter]


class DryRunViolationError(RuntimeError):
    """Something tried to do network I/O during a dry run. Always a bug."""


class NetBackend(Protocol):
    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream: ...

    async def resolve(self, hostname: str) -> list[IPAddress]: ...

    def http_transport(self) -> httpx.AsyncBaseTransport: ...


class LiveBackend:
    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        if permit.proto != "tcp" or permit.port is None:
            raise ValueError("permit is not for a TCP port")
        async with asyncio.timeout(connect_timeout):
            # Connect to the authorised IP literal: no second DNS lookup can
            # send us somewhere else.
            return await asyncio.open_connection(str(permit.ip), permit.port)

    async def resolve(self, hostname: str) -> list[IPAddress]:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return []
        addresses: list[IPAddress] = []
        for info in infos:
            try:
                ip = normalize_ip(str(info[4][0]))
            except InvalidAddressError:
                continue  # e.g. link-local with a zone id
            if ip not in addresses:
                addresses.append(ip)
        return addresses

    def http_transport(self) -> httpx.AsyncBaseTransport:
        # Certificate verification is off on purpose: targets routinely have
        # expired or self-signed certificates, and those are reported as
        # findings by the TLS checks rather than aborting the scan.
        return httpx.AsyncHTTPTransport(verify=False, trust_env=False, retries=0)


class _RefusingTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise DryRunViolationError(f"HTTP request to {request.url} attempted during dry run")


class DryRunBackend:
    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        raise DryRunViolationError(f"TCP connect to {permit.ip}:{permit.port} during dry run")

    async def resolve(self, hostname: str) -> list[IPAddress]:
        raise DryRunViolationError(f"DNS lookup of {hostname} during dry run")

    def http_transport(self) -> httpx.AsyncBaseTransport:
        return _RefusingTransport()
