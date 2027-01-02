import socket
import ssl
import certifi
import httpx

from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit
from datetime import datetime, timezone
from app.security.header_checker import analyze_security_headers
from app.security.scoring_engine import calculate_security_score

MAX_REDIRECT_HOPS = 10
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
DEFAULT_PORTS = {"http": 80, "https": 443}

# OpenSSL X509_V_ERR_* codes exposed by ssl.SSLCertVerificationError.verify_code
CERT_VERIFY_STATUS_MAP = {
    9: ("Not Yet Valid", "Certificate is not yet valid."),
    10: ("Expired", "Certificate has expired."),
    18: ("Self-Signed", "Certificate is self-signed."),
    19: ("Self-Signed", "Certificate chain contains a self-signed certificate."),
    20: ("Untrusted Issuer", "Certificate issuer is not trusted."),
    21: ("Untrusted Issuer", "Certificate chain could not be verified."),
    62: ("Hostname Mismatch", "Certificate hostname does not match the target host."),
    64: ("Hostname Mismatch", "Certificate IP address does not match the target host."),
}


def format_certificate_name(certificate_field):
    """Convert certificate information into a dictionary."""

    if not certificate_field:
        return {}

    result = {}

    for item in certificate_field:
        for key, value in item:
            result[key] = value

    return result


def format_url_host(hostname: str) -> str:
    """Format a hostname or IP literal for use in a URL (bracketing IPv6)."""
    if ":" in hostname and not (hostname.startswith("[") and hostname.endswith("]")):
        return f"[{hostname}]"
    return hostname


def build_origin_url(scheme: str, hostname: str, port: int | None = None) -> str:
    """Build an origin URL, omitting default ports for HTTP and HTTPS."""
    host_part = format_url_host(hostname)
    default_port = DEFAULT_PORTS.get(scheme)
    if port is None or port == default_port:
        return f"{scheme}://{host_part}"
    return f"{scheme}://{host_part}:{port}"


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

    Phase 3 SSRF protection (blocked IP ranges, DNS resolution pinning,
    credential rejection) will be enforced here.
    """
    return url


def _resolve_scheme_ports(parsed_url) -> tuple[int | None, int | None]:
    """Return (http_port, https_port); custom port applies only to input scheme."""
    scheme = parsed_url.scheme.lower()
    explicit_port = parsed_url.port
    if scheme == "https":
        return DEFAULT_PORTS["http"], explicit_port or DEFAULT_PORTS["https"]
    if scheme == "http":
        return explicit_port or DEFAULT_PORTS["http"], DEFAULT_PORTS["https"]
    return DEFAULT_PORTS["http"], DEFAULT_PORTS["https"]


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


def classify_cert_verification_error(verify_code):
    """Map an OpenSSL verify code to a safe (status, message) pair."""
    return CERT_VERIFY_STATUS_MAP.get(
        verify_code,
        ("Invalid Certificate", "Certificate verification failed."),
    )


def calculate_days_until_expiry(not_after: str, now: datetime | None = None) -> int:
    """Return whole days until a certificate notAfter timestamp (UTC)."""
    expiry_timestamp = ssl.cert_time_to_seconds(not_after)
    expiry_date = datetime.fromtimestamp(expiry_timestamp, tz=timezone.utc)
    current_date = now if now is not None else datetime.now(timezone.utc)
    return (expiry_date - current_date).days


def check_https_redirect(hostname: str, port: int | None = None, max_hops: int = MAX_REDIRECT_HOPS) -> dict:
    """Check whether HTTP redirects to HTTPS, recording each hop safely."""
    if not hostname:
        return {
            "http_url": "",
            "final_url": None,
            "redirects_to_https": None,
            "status_code": None,
            "hops": [],
            "different_host_redirect": False,
            "redirect_loop": False,
            "too_many_redirects": False,
            "downgraded_to_http": False,
            "error": "Invalid hostname.",
        }

    http_port = port if port is not None else DEFAULT_PORTS["http"]
    http_url = build_origin_url("http", hostname, http_port)
    initial_host = hostname.lower()

    hops = []
    visited = set()
    current_url = http_url
    final_url = sanitize_url_for_log(http_url)
    last_status_code = None
    saw_https = False
    downgraded_to_http = False
    different_host_redirect = False
    redirect_loop = False
    too_many_redirects = False
    stopped_reason = None
    error_message = None

    with httpx.Client(follow_redirects=False, timeout=10.0) as client:
        for hop_index in range(max_hops + 1):
            current_url = validate_hop_url(current_url)
            safe_current_url = sanitize_url_for_log(current_url)

            if safe_current_url in visited:
                redirect_loop = True
                stopped_reason = "redirect_loop"
                final_url = safe_current_url
                break

            visited.add(safe_current_url)

            parsed_current = urlsplit(current_url)
            current_scheme = parsed_current.scheme.lower()
            if current_scheme == "https":
                saw_https = True
            elif saw_https and current_scheme == "http":
                downgraded_to_http = True

            final_url = safe_current_url

            try:
                with client.stream("GET", current_url) as response:
                    status_code = response.status_code
                    last_status_code = status_code
                    location = response.headers.get("location")
            except Exception as error:
                error_message = _classify_httpx_error(error)
                stopped_reason = "request_failed"
                break

            if status_code in REDIRECT_STATUS_CODES and location:
                try:
                    next_url = urljoin(current_url, location.strip())
                    parsed_next = urlsplit(next_url)
                    next_host = parsed_next.hostname.lower() if parsed_next.hostname else None
                except ValueError:
                    hops.append({
                        "url": safe_current_url,
                        "status_code": status_code,
                        "location": None,
                        "different_host": False,
                    })
                    stopped_reason = "invalid_location"
                    break

                safe_next_url = sanitize_url_for_log(next_url)
                next_scheme = parsed_next.scheme.lower()

                is_different_host = (
                    next_scheme in {"http", "https"}
                    and next_host is not None
                    and next_host != initial_host
                )
                if is_different_host:
                    different_host_redirect = True

                hops.append({
                    "url": safe_current_url,
                    "status_code": status_code,
                    "location": safe_next_url,
                    "different_host": is_different_host,
                })

                if next_scheme not in {"http", "https"}:
                    final_url = safe_next_url
                    stopped_reason = "non_http_scheme"
                    break

                if next_scheme == "https":
                    saw_https = True
                elif saw_https and next_scheme == "http":
                    downgraded_to_http = True

                if hop_index >= max_hops:
                    too_many_redirects = True
                    stopped_reason = "max_hops_exceeded"
                    final_url = safe_next_url
                    break

                current_url = next_url
                continue

            hops.append({
                "url": safe_current_url,
                "status_code": status_code,
                "location": None,
                "different_host": False,
            })
            break

    if saw_https and not downgraded_to_http and stopped_reason != "non_http_scheme":
        redirects_to_https = True
    elif downgraded_to_http:
        redirects_to_https = False
    elif stopped_reason == "request_failed" and not saw_https:
        redirects_to_https = None
    else:
        redirects_to_https = False

    result = {
        "http_url": http_url,
        "final_url": final_url,
        "redirects_to_https": redirects_to_https,
        "status_code": last_status_code,
        "hops": hops,
        "different_host_redirect": different_host_redirect,
        "redirect_loop": redirect_loop,
        "too_many_redirects": too_many_redirects,
        "downgraded_to_http": downgraded_to_http,
    }
    if stopped_reason is not None:
        result["stopped_reason"] = stopped_reason
    if error_message is not None:
        result["error"] = error_message

    return result


def check_ssl_certificate(hostname: str, port: int = DEFAULT_PORTS["https"]) -> dict:
    """Probe TLS on (hostname, port) and inspect the certificate using certifi."""
    if not hostname:
        return {
            "https_enabled": None,
            "ssl_valid": None,
            "ssl_status": "Connection Failed",
            "certificate": {},
            "ssl_error": "Invalid hostname.",
        }

    try:
        context = ssl.create_default_context(cafile=certifi.where())

        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure_socket:
                certificate = secure_socket.getpeercert()

        not_after = certificate.get("notAfter") if certificate else None
        if not not_after:
            return {
                "https_enabled": True,
                "ssl_valid": None,
                "ssl_status": "TLS Error",
                "certificate": {},
                "ssl_error": "Server did not provide certificate expiry details.",
            }

        days_remaining = calculate_days_until_expiry(not_after)

        if days_remaining < 0:
            ssl_valid = False
            ssl_status = "Expired"
        elif days_remaining <= 30:
            ssl_valid = True
            ssl_status = "Expiring Soon"
        else:
            ssl_valid = True
            ssl_status = "Valid"

        return {
            "https_enabled": True,
            "ssl_valid": ssl_valid,
            "ssl_status": ssl_status,
            "certificate": {
                "subject": format_certificate_name(certificate.get("subject")),
                "issuer": format_certificate_name(certificate.get("issuer")),
                "not_before": certificate.get("notBefore"),
                "not_after": not_after,
                "days_until_expiry": days_remaining,
            },
        }

    except ssl.SSLCertVerificationError as error:
        ssl_status, ssl_error = classify_cert_verification_error(error.verify_code)
        return {
            "https_enabled": True,
            "ssl_valid": False,
            "ssl_status": ssl_status,
            "certificate": {},
            "ssl_error": ssl_error,
        }

    except ssl.SSLError:
        return {
            "https_enabled": False,
            "ssl_valid": None,
            "ssl_status": "TLS Error",
            "certificate": {},
            "ssl_error": "TLS handshake or protocol error occurred.",
        }

    except socket.gaierror:
        return {
            "https_enabled": None,
            "ssl_valid": None,
            "ssl_status": "Connection Failed",
            "certificate": {},
            "ssl_error": "DNS lookup failed.",
        }

    except TimeoutError:
        return {
            "https_enabled": None,
            "ssl_valid": None,
            "ssl_status": "Connection Failed",
            "certificate": {},
            "ssl_error": "Connection timed out.",
        }

    except ConnectionRefusedError:
        return {
            "https_enabled": False,
            "ssl_valid": None,
            "ssl_status": "Connection Failed",
            "certificate": {},
            "ssl_error": "Connection was refused.",
        }

    except OSError:
        return {
            "https_enabled": None,
            "ssl_valid": None,
            "ssl_status": "Connection Failed",
            "certificate": {},
            "ssl_error": "Could not establish a network connection.",
        }


def analyze_website(url: str):

    parsed_url = urlparse(str(url))
    hostname = parsed_url.hostname

    try:
        http_port, https_port = _resolve_scheme_ports(parsed_url)
        port_error = None
    except ValueError:
        http_port, https_port = DEFAULT_PORTS["http"], DEFAULT_PORTS["https"]
        port_error = "Invalid port."

    result = {
        "url": url,
        "hostname": hostname,
        "https_enabled": None,
        "ssl_valid": None,
        "ssl_status": "Not Checked",
        "certificate": {},
        "http_redirect": {}
    }

    if port_error:
        result["ssl_status"] = "Connection Failed"
        result["ssl_error"] = port_error
        result["http_redirect"] = {
            "http_url": "",
            "final_url": None,
            "redirects_to_https": None,
            "status_code": None,
            "hops": [],
            "different_host_redirect": False,
            "redirect_loop": False,
            "too_many_redirects": False,
            "downgraded_to_http": False,
            "error": port_error,
        }
        result["security_headers"] = analyze_security_headers(str(url))
        result["security_score"] = calculate_security_score(result)
        return result

    # Check HTTP → HTTPS redirect on the HTTP port (default 80 for https:// inputs)
    result["http_redirect"] = check_https_redirect(hostname, port=http_port)
    result["security_headers"] = analyze_security_headers(str(url))

    # Real HTTPS probe and SSL certificate check on the same HTTPS port
    ssl_result = check_ssl_certificate(hostname, port=https_port)
    result["https_enabled"] = ssl_result["https_enabled"]
    result["ssl_valid"] = ssl_result["ssl_valid"]
    result["ssl_status"] = ssl_result["ssl_status"]
    result["certificate"] = ssl_result["certificate"]
    if "ssl_error" in ssl_result:
        result["ssl_error"] = ssl_result["ssl_error"]

    result["security_score"] = calculate_security_score(result)

    return result