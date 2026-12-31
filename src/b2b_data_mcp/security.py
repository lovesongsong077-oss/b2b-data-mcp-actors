"""SSRF and network-boundary safeguards for public web intelligence tools."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from urllib.parse import urlparse

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
}

BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
)

FORBIDDEN_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Explicitly treat anything non-global (loopback, private, link-local,
    # multicast, unspecified, reserved, CGNAT 100.64.0.0/10) as non-public.
    if not ip_obj.is_global:
        return True
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def extract_public_hostname(raw_input: str) -> str:
    """Validate scheme and extract normalized hostname, rejecting private/local targets.

    Raises ValueError with an actionable message if input is empty, uses a
    non-HTTP(S) scheme, or targets a loopback/private/metadata address.
    """
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("Target URL or domain cannot be empty.")

    # Reject explicit non-http(s) schemes (file://, ftp://, gopher://, data:, etc.)
    scheme_match = FORBIDDEN_SCHEME_RE.match(text)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme not in ("http", "https"):
            raise ValueError(
                f"Unsupported URL scheme '{scheme}://'. Only public http:// and https:// targets are permitted."
            )
        candidate = text
    else:
        # Handle email input for domain auditor (user@domain.com)
        if "@" in text and "/" not in text and " " not in text:
            text = text.rsplit("@", 1)[1].strip()
        candidate = f"https://{text}"

    parsed = urlparse(candidate)
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials (user:pass@host) are not allowed.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"Could not extract a valid hostname from '{raw_input}'.")

    # Reject direct IP literals (including IPv4/IPv6 loopback, cloud IMDS 169.254.169.254, RFC1918)
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_non_public_ip(str(ip_obj)):
            raise ValueError(
                f"SSRF_BLOCKED: Refusing to access private, loopback, or metadata IP '{host}'."
            )
        raise ValueError(
            f"Direct IP literal '{host}' is not supported; provide a public DNS domain name."
        )
    except ValueError as exc:
        if "SSRF_BLOCKED" in str(exc) or "Direct IP literal" in str(exc):
            raise

    if host in BLOCKED_HOSTNAMES or any(host.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        raise ValueError(
            f"SSRF_BLOCKED: Refusing to access local or internal hostname '{host}'."
        )

    if "." not in host:
        raise ValueError(f"Invalid public domain '{host}': must contain a valid TLD.")

    return host


async def assert_public_network_target(raw_input: str) -> str:
    """Validate hostname syntax and confirm DNS does not resolve to private/metadata IPs.

    Returns the validated public hostname. If DNS does not resolve (NXDOMAIN),
    this check passes so downstream engines can return structured NXDOMAIN /
    UNREACHABLE diagnostics cleanly.
    """
    host = extract_public_hostname(raw_input)
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=3.0,
        )
    except (socket.gaierror, asyncio.TimeoutError, OSError):
        return host

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if _is_non_public_ip(ip_str):
            raise ValueError(
                f"SSRF_BLOCKED: Host '{host}' resolves to non-public IP '{ip_str}'."
            )

    return host
