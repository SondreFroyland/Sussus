"""Hosts and services as produced by discovery."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# Longest banner excerpt kept. Banners are attacker-controlled text.
MAX_BANNER_CHARS = 512


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Service(_Model):
    port: int = Field(ge=1, le=65535)
    proto: Literal["tcp", "udp"] = "tcp"
    state: Literal["open", "open|filtered"] = "open"
    name: str = ""  # protocol name such as "ssh" or "http"
    product: str = ""
    version: str = ""
    extra_info: str = ""
    os_hint: str = ""  # e.g. "Debian"; a hint that fixes may be back-ported
    banner: str = Field(default="", max_length=MAX_BANNER_CHARS)
    tls: bool = False
    cpe23: tuple[str, ...] = ()
    # How name/product were determined: an active version probe, a passive
    # banner, or only the well-known port number (weakest).
    detection: Literal["probed", "banner", "table"] = "table"
    confidence: int = Field(default=0, ge=0, le=10)


class Host(_Model):
    address: str
    hostnames: tuple[str, ...] = ()
    services: tuple[Service, ...] = ()
    engine: Literal["nmap", "connect"] = "nmap"
    up_reason: str = ""
    # False when the scan of this host stopped early (timeout, backoff, window).
    complete: bool = True
    note: str = ""
    # The UDP ports the scan covered; empty when it sent no UDP (no root, WSL, the
    # connect engine). The engagement's port list names TCP ports only.
    udp_ports: tuple[int, ...] = ()
