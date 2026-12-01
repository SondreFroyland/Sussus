"""Hosts and services as produced by discovery (filled in from phase 2)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Service(_Model):
    port: int
    proto: Literal["tcp", "udp"] = "tcp"
    state: Literal["open", "open|filtered"] = "open"
    name: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""
    banner: str = ""
    tls: bool = False
    cpe23: tuple[str, ...] = ()


class Host(_Model):
    address: str
    hostnames: tuple[str, ...] = ()
    services: tuple[Service, ...] = ()
    engine: Literal["nmap", "connect"] = "nmap"
