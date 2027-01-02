"""Shared URL formatting, sanitization, hop validation, and HTTP error helpers."""

import socket
import ssl
from urllib.parse import urlsplit, urlunsplit

import httpx


def format_url_host(hostname: str) -> str:
    """Format a hostname or IP literal for use in a URL (bracketing IPv6)."""
    if ":" in hostname and not (hostname.startswith("[") and hostname.endswith("]")):
        return f"[{hostname}]"
    return hostname


def sanitize_url_for_log(url: str) -> str:
    """Return a URL with any embedded username/password removed."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url

    if parsed.username is None and parsed.password is None:
        return url

    hostname = parsed.hostname
    if not hostname:
        return url

    netloc = format_url_host(hostname)
    try:
        port = parsed.port
    except ValueError:
        port = None

    if port is not None:
        netloc = f"{netloc}:{port}"

    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def validate_hop_url(url: str) -> str:
    """Single validation hook every redirect hop passes through.

    Currently a pass-through (no SSRF protection yet). Phase 3 SSRF
    protection (blocked IP ranges, DNS resolution pinning, credential
    rejection) will be enforced here and must also cover the certificate socket.
    """
    return url


def _classify_httpx_error(error: Exception) -> str:
    """Map an HTTPX request exception to a short, safe error string."""
    if isinstance(error, httpx.TimeoutException):
        return "Request timed out."
    if isinstance(error, httpx.ConnectError):
        cause = error.__cause__ or error.__context__
        if isinstance(cause, ssl.SSLCertVerificationError):
            return "Certificate verification failed."
        if isinstance(cause, ssl.SSLError):
            return "TLS error occurred."
        if isinstance(cause, socket.gaierror):
            return "DNS lookup failed."
        if isinstance(cause, ConnectionRefusedError):
            return "Connection was refused."
        return "Could not connect to server."
    if isinstance(error, httpx.HTTPError):
        return "HTTP request failed."
    return "Request could not be completed."
