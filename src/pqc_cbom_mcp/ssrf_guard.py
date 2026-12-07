"""Strict SSRF guard and DNS-pinned public target resolver."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
FORBIDDEN_SUFFIXES = (".local", ".internal", ".localhost", ".arpa")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class SsrfError(ValueError):
    """Raised when a target domain fails SSRF or syntax validation."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class Target:
    fqdn: str
    ip: str
    family: int


def _is_public_ip(raw_ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw_ip.split("%", 1)[0])
    except ValueError:
        return False
    if not addr.is_global:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return False
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET:
        return False
    return True


def _extract_fqdn(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        raise SsrfError("TARGET_REJECTED", "Domain cannot be empty.")
    lower = text.lower()
    if lower.startswith("http://"):
        raise SsrfError("TARGET_REJECTED", "Only https:// or bare domain targets are allowed.")
    if "://" in text:
        if not lower.startswith("https://"):
            raise SsrfError("TARGET_REJECTED", "Unsupported URL scheme; use https://.")
        parsed = urlsplit(text)
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise SsrfError("TARGET_REJECTED", "Credentials in URL are rejected.")
        host_port = parsed.netloc
        if ":" in host_port and not host_port.startswith("["):
            host, port_str = host_port.rsplit(":", 1)
            if port_str != "443":
                raise SsrfError("TARGET_REJECTED", "Only port 443 is permitted.")
            host_port = host
        elif host_port.startswith("["):
            raise SsrfError("TARGET_REJECTED", "IP literals are rejected.")
        host = host_port
    else:
        if any(ch in text for ch in ("@", "/", "\\", "?", "#", " ")):
            raise SsrfError("TARGET_REJECTED", "Invalid domain syntax.")
        if ":" in text:
            host, port_str = text.rsplit(":", 1)
            if port_str != "443":
                raise SsrfError("TARGET_REJECTED", "Only port 443 is permitted.")
        else:
            host = text

    fqdn = host.rstrip(".").lower()
    if not fqdn or len(fqdn) > 253:
        raise SsrfError("TARGET_REJECTED", "Domain length out of range.")
    if fqdn == "localhost" or any(fqdn.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
        raise SsrfError("TARGET_REJECTED", "Local or internal hostnames are forbidden.")
    try:
        ipaddress.ip_address(fqdn.strip("[]"))
        raise SsrfError("TARGET_REJECTED", "Direct IP literals are forbidden.")
    except ValueError:
        pass

    labels = fqdn.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        raise SsrfError("TARGET_REJECTED", "A public multi-label FQDN is required.")
    if not all(LABEL_RE.match(lbl) for lbl in labels):
        raise SsrfError("TARGET_REJECTED", "Invalid hostname label.")
    return fqdn


def validate_target(raw: str) -> Target:
    fqdn = _extract_fqdn(raw)
    try:
        infos = socket.getaddrinfo(fqdn, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SsrfError("DNS_RESOLUTION_FAILED", f"DNS lookup failed for {fqdn}: {exc}") from exc

    resolved: list[tuple[str, int]] = []
    for fam, _, _, _, sockaddr in infos:
        ip = str(sockaddr[0]).split("%", 1)[0]
        if not _is_public_ip(ip):
            raise SsrfError("TARGET_REJECTED", f"Resolved non-public address rejected for {fqdn}.")
        resolved.append((ip, fam))

    if not resolved:
        raise SsrfError("DNS_RESOLUTION_FAILED", f"No public addresses found for {fqdn}.")
    ipv4 = [item for item in resolved if item[1] == socket.AF_INET]
    ip, fam = ipv4[0] if ipv4 else resolved[0]
    return Target(fqdn=fqdn, ip=ip, family=fam)
