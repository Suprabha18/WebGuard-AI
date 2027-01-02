"""Offline unit tests for SSL verification, HTTPS probing, and redirects."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import socket
import ssl
from unittest.mock import MagicMock, patch

import httpx
import pytest

from app.security import ssl_checker


def _format_asn1_gmt(dt: datetime) -> str:
    """Format a UTC datetime in the OpenSSL getpeercert() string format."""
    utc_dt = dt.astimezone(timezone.utc)
    months = (
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    )
    return (
        f"{months[utc_dt.month - 1]} {utc_dt.day:2d} "
        f"{utc_dt.hour:02d}:{utc_dt.minute:02d}:{utc_dt.second:02d} "
        f"{utc_dt.year} GMT"
    )


def _mock_tls_connection(certificate: dict):
    """Build mocked create_default_context and create_connection helpers."""
    tls_socket = MagicMock()
    tls_socket.getpeercert.return_value = certificate
    tls_socket.__enter__.return_value = tls_socket
    tls_socket.__exit__.return_value = False

    raw_socket = MagicMock()
    raw_socket.__enter__.return_value = raw_socket
    raw_socket.__exit__.return_value = False

    context = MagicMock()
    context.wrap_socket.return_value = tls_socket
    return context, raw_socket


def _make_verify_error(verify_code: int, message: str = "verify failed") -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(1, message)
    error.verify_code = verify_code
    error.verify_message = message
    return error


def test_uses_certifi_bundle_for_ssl_context():
    now = datetime.now(timezone.utc)
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notBefore": _format_asn1_gmt(now - timedelta(days=10)),
        "notAfter": _format_asn1_gmt(now + timedelta(days=90)),
    }
    context, raw_socket = _mock_tls_connection(cert)

    with (
        patch.object(ssl_checker.certifi, "where", return_value="/fake/cacert.pem") as mock_where,
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context) as mock_ctx,
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.check_ssl_certificate("example.com")

    mock_where.assert_called_once_with()
    mock_ctx.assert_called_once_with(cafile="/fake/cacert.pem")
    context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="example.com")
    assert result["ssl_valid"] is True
    assert result["ssl_status"] == "Valid"


def test_calculate_days_until_expiry_uses_cert_time_to_seconds():
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    not_after = "Feb 15 12:00:00 2027 GMT"

    assert ssl_checker.calculate_days_until_expiry(not_after, now=now) == 45


def test_calculate_days_until_expiry_one_second_past_is_negative():
    now = datetime(2027, 1, 1, 12, 0, 1, tzinfo=timezone.utc)
    not_after = "Jan  1 12:00:00 2027 GMT"

    assert ssl_checker.calculate_days_until_expiry(not_after, now=now) < 0


@pytest.mark.parametrize(
    "days_offset,expected_valid,expected_status",
    [
        (90, True, "Valid"),
        (31, True, "Valid"),
        (30, True, "Expiring Soon"),
        (1, True, "Expiring Soon"),
        (-1, False, "Expired"),
    ],
)
def test_certificate_expiry_statuses(days_offset, expected_valid, expected_status):
    now = datetime.now(timezone.utc)
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notBefore": _format_asn1_gmt(now - timedelta(days=30)),
        "notAfter": _format_asn1_gmt(now + timedelta(days=days_offset, hours=1)),
    }
    context, raw_socket = _mock_tls_connection(cert)

    with (
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.check_ssl_certificate("example.com")

    assert result["ssl_valid"] is expected_valid
    assert result["ssl_status"] == expected_status
    assert result["certificate"]["subject"] == {"commonName": "example.com"}
    assert result["certificate"]["issuer"] == {"organizationName": "Test CA"}
    assert isinstance(result["certificate"]["days_until_expiry"], int)
    assert "ssl_error" not in result


@pytest.mark.parametrize(
    "verify_code,expected_status",
    [
        (9, "Not Yet Valid"),
        (10, "Expired"),
        (18, "Self-Signed"),
        (19, "Self-Signed"),
        (20, "Untrusted Issuer"),
        (21, "Untrusted Issuer"),
        (62, "Hostname Mismatch"),
        (64, "Hostname Mismatch"),
        (23, "Invalid Certificate"),
        (None, "Invalid Certificate"),
    ],
)
def test_cert_verification_error_codes(verify_code, expected_status):
    raw_socket = MagicMock()
    raw_socket.__enter__.return_value = raw_socket
    raw_socket.__exit__.return_value = False

    context = MagicMock()
    context.wrap_socket.side_effect = _make_verify_error(
        verify_code,
        message="raw internal openssl path /secret/details",
    )

    with (
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.check_ssl_certificate("example.com")

    assert result["https_enabled"] is True
    assert result["ssl_valid"] is False
    assert result["ssl_status"] == expected_status
    assert result["certificate"] == {}
    assert "ssl_error" in result
    assert "/secret/details" not in result["ssl_error"]


def test_tls_error_returns_none_valid():
    raw_socket = MagicMock()
    raw_socket.__enter__.return_value = raw_socket
    raw_socket.__exit__.return_value = False

    context = MagicMock()
    context.wrap_socket.side_effect = ssl.SSLError("WRONG_VERSION_NUMBER")

    with (
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.check_ssl_certificate("example.com")

    assert result["https_enabled"] is False
    assert result["ssl_valid"] is None
    assert result["ssl_status"] == "TLS Error"
    assert "WRONG_VERSION_NUMBER" not in result["ssl_error"]


@pytest.mark.parametrize(
    "exception,expected_https,expected_error",
    [
        (socket.gaierror(11001, "getaddrinfo failed"), None, "DNS lookup failed."),
        (ConnectionRefusedError(10061, "Connection refused"), False, "Connection was refused."),
        (TimeoutError("timed out"), None, "Connection timed out."),
        (OSError("network unreachable"), None, "Could not establish a network connection."),
    ],
)
def test_connection_failures_return_none_valid(exception, expected_https, expected_error):
    with patch.object(ssl_checker.socket, "create_connection", side_effect=exception):
        result = ssl_checker.check_ssl_certificate("example.com")

    assert result["https_enabled"] is expected_https
    assert result["ssl_valid"] is None
    assert result["ssl_status"] == "Connection Failed"
    assert result["ssl_error"] == expected_error


def test_empty_hostname_returns_connection_failed():
    result = ssl_checker.check_ssl_certificate("")

    assert result["https_enabled"] is None
    assert result["ssl_valid"] is None
    assert result["ssl_status"] == "Connection Failed"


def test_missing_not_after_returns_tls_error():
    context, raw_socket = _mock_tls_connection({"subject": ((("commonName", "example.com"),),)})

    with (
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.check_ssl_certificate("example.com")

    assert result["ssl_valid"] is None
    assert result["ssl_status"] == "TLS Error"


def test_analyze_website_keeps_existing_fields_and_scores():
    now = datetime.now(timezone.utc)
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notBefore": _format_asn1_gmt(now - timedelta(days=5)),
        "notAfter": _format_asn1_gmt(now + timedelta(days=60)),
    }
    context, raw_socket = _mock_tls_connection(cert)

    with (
        patch.object(
            ssl_checker,
            "check_https_redirect",
            return_value={
                "http_url": "http://example.com",
                "final_url": "https://example.com/",
                "redirects_to_https": True,
                "status_code": 200,
            },
        ),
        patch.object(
            ssl_checker,
            "analyze_security_headers",
            return_value={"status": "success", "final_url": "https://example.com/", "headers": {}},
        ),
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.analyze_website("https://example.com")

    assert result["url"] == "https://example.com"
    assert result["hostname"] == "example.com"
    assert result["https_enabled"] is True
    assert result["ssl_valid"] is True
    assert result["ssl_status"] == "Valid"
    assert "ssl_error" not in result
    assert set(result["certificate"].keys()) == {
        "subject",
        "issuer",
        "not_before",
        "not_after",
        "days_until_expiry",
    }
    assert result["security_score"]["security_score"] == 60


class _FakeStreamResponse:
    def __init__(self, status_code: int, location: str | None = None):
        self.status_code = status_code
        self.headers = {"location": location} if location is not None else {}

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_fake_httpx_client(route_map: dict, calls: list | None = None):
    """Create a fake httpx.Client class that streams scripted responses."""
    class FakeClient:
        def __init__(self, *args, **kwargs):
            assert kwargs.get("follow_redirects") is False
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        @contextmanager
        def stream(self, method: str, url: str):
            assert method == "GET"
            if calls is not None:
                calls.append(url)
            action = route_map[url]
            if isinstance(action, Exception):
                raise action
            if callable(action):
                result = action(url)
                if isinstance(result, Exception):
                    raise result
                yield result
            else:
                yield action

    return FakeClient


def test_redirect_relative_location_to_https():
    calls = []
    routes = {
        "http://example.com": _FakeStreamResponse(301, "/step1"),
        "http://example.com/step1": _FakeStreamResponse(302, "step2?a=1"),
        "http://example.com/step2?a=1": _FakeStreamResponse(301, "https://example.com/final"),
        "https://example.com/final": _FakeStreamResponse(200),
    }

    with (
        patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes, calls)),
        patch.object(ssl_checker, "validate_hop_url", wraps=ssl_checker.validate_hop_url) as mock_validate,
    ):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is True
    assert result["final_url"] == "https://example.com/final"
    assert result["status_code"] == 200
    assert result["downgraded_to_http"] is False
    assert result["redirect_loop"] is False
    assert result["too_many_redirects"] is False
    assert result["different_host_redirect"] is False
    assert len(result["hops"]) == 4
    assert result["hops"][0]["location"] == "http://example.com/step1"
    assert result["hops"][1]["location"] == "http://example.com/step2?a=1"
    assert mock_validate.call_count == 4
    assert calls == list(routes.keys())


def test_redirect_https_to_http_downgrade_returns_false():
    routes = {
        "http://example.com": _FakeStreamResponse(301, "https://example.com/"),
        "https://example.com/": _FakeStreamResponse(302, "http://example.com/plain"),
        "http://example.com/plain": _FakeStreamResponse(200),
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is False
    assert result["downgraded_to_http"] is True
    assert result["final_url"] == "http://example.com/plain"
    assert result["status_code"] == 200


def test_redirect_to_https_with_bad_certificate_still_counts_as_true():
    bad_cert = ssl.SSLCertVerificationError(1, "self-signed")
    bad_cert.verify_code = 18
    connect_error = httpx.ConnectError("SSL error")
    connect_error.__cause__ = bad_cert

    routes = {
        "http://example.com": _FakeStreamResponse(301, "https://example.com/"),
        "https://example.com/": connect_error,
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is True
    assert result["final_url"] == "https://example.com/"
    assert result["error"] == "Certificate verification failed."


def test_redirect_loop_detected_and_cross_host_flagged():
    routes = {
        "http://example.com": _FakeStreamResponse(301, "http://www.example.com/"),
        "http://www.example.com/": _FakeStreamResponse(302, "http://example.com"),
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is False
    assert result["redirect_loop"] is True
    assert result["different_host_redirect"] is True
    assert result["stopped_reason"] == "redirect_loop"
    assert result["hops"][0]["different_host"] is True


def test_redirect_stops_at_max_10_hops():
    routes = {
        "http://example.com": _FakeStreamResponse(301, "/hop1"),
    }
    for i in range(1, 12):
        routes[f"http://example.com/hop{i}"] = _FakeStreamResponse(301, f"/hop{i + 1}")

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is False
    assert result["too_many_redirects"] is True
    assert result["stopped_reason"] == "max_hops_exceeded"
    assert len(result["hops"]) == 11


def test_redirect_stops_on_non_http_scheme():
    routes = {
        "http://example.com": _FakeStreamResponse(302, "ftp://example.com/file"),
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is False
    assert result["stopped_reason"] == "non_http_scheme"
    assert result["final_url"] == "ftp://example.com/file"


def test_redirect_strips_credentials_from_hops_and_final_url():
    routes = {
        "http://example.com": _FakeStreamResponse(301, "https://alice:s3cr3t@example.com/private"),
        "https://alice:s3cr3t@example.com/private": _FakeStreamResponse(200),
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is True
    assert result["final_url"] == "https://example.com/private"
    assert "s3cr3t" not in str(result)
    assert "alice" not in str(result)


def test_redirect_timeout_and_refused_return_none():
    timeout_routes = {
        "http://example.com": httpx.ReadTimeout("timed out"),
    }
    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(timeout_routes)):
        timeout_result = ssl_checker.check_https_redirect("example.com")

    assert timeout_result["redirects_to_https"] is None
    assert timeout_result["error"] == "Request timed out."

    refused_error = httpx.ConnectError("refused")
    refused_error.__cause__ = ConnectionRefusedError(10061, "Connection refused")
    refused_routes = {
        "http://example.com": refused_error,
    }
    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(refused_routes)):
        refused_result = ssl_checker.check_https_redirect("example.com")

    assert refused_result["redirects_to_https"] is None
    assert refused_result["error"] == "Connection was refused."


def test_redirect_http_only_serves_content_returns_false():
    routes = {
        "http://example.com": _FakeStreamResponse(200),
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is False
    assert result["final_url"] == "http://example.com"
    assert result["status_code"] == 200
    assert len(result["hops"]) == 1


def test_custom_port_applies_only_to_input_scheme_and_matches_cert_check():
    now = datetime.now(timezone.utc)
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notBefore": _format_asn1_gmt(now - timedelta(days=5)),
        "notAfter": _format_asn1_gmt(now + timedelta(days=60)),
    }
    context, raw_socket = _mock_tls_connection(cert)

    with (
        patch.object(ssl_checker, "check_https_redirect", return_value={"http_url": "http://example.com", "redirects_to_https": False}) as mock_redirect,
        patch.object(ssl_checker, "analyze_security_headers", return_value={"status": "success", "headers": {}}),
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket) as mock_connect,
    ):
        ssl_checker.analyze_website("https://example.com:8443")

    mock_redirect.assert_called_once_with("example.com", port=80)
    mock_connect.assert_called_once_with(("example.com", 8443), timeout=5)

    with (
        patch.object(ssl_checker, "check_https_redirect", return_value={"http_url": "http://example.com:8080", "redirects_to_https": False}) as mock_redirect_http,
        patch.object(ssl_checker, "analyze_security_headers", return_value={"status": "success", "headers": {}}),
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket) as mock_connect_http,
    ):
        ssl_checker.analyze_website("http://example.com:8080")

    mock_redirect_http.assert_called_once_with("example.com", port=8080)
    mock_connect_http.assert_called_once_with(("example.com", 443), timeout=5)


def test_http_input_with_working_https_probes_real_https():
    now = datetime.now(timezone.utc)
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notBefore": _format_asn1_gmt(now - timedelta(days=5)),
        "notAfter": _format_asn1_gmt(now + timedelta(days=60)),
    }
    context, raw_socket = _mock_tls_connection(cert)

    with (
        patch.object(ssl_checker, "check_https_redirect", return_value={"http_url": "http://example.com", "redirects_to_https": False}),
        patch.object(ssl_checker, "analyze_security_headers", return_value={"status": "success", "headers": {}}),
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket),
    ):
        result = ssl_checker.analyze_website("http://example.com")

    assert result["https_enabled"] is True
    assert result["ssl_valid"] is True
    assert result["security_score"]["security_score"] == 45


def test_ipv6_url_brackets_and_unbracketed_socket():
    now = datetime.now(timezone.utc)
    cert = {
        "subject": ((("commonName", "2001:db8::1"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notBefore": _format_asn1_gmt(now - timedelta(days=5)),
        "notAfter": _format_asn1_gmt(now + timedelta(days=60)),
    }
    context, raw_socket = _mock_tls_connection(cert)

    routes = {"http://[2001:db8::1]": _FakeStreamResponse(301, "https://[2001:db8::1]:8443/"), "https://[2001:db8::1]:8443/": _FakeStreamResponse(200)}

    with (
        patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)),
        patch.object(ssl_checker, "analyze_security_headers", return_value={"status": "success", "headers": {}}),
        patch.object(ssl_checker.ssl, "create_default_context", return_value=context),
        patch.object(ssl_checker.socket, "create_connection", return_value=raw_socket) as mock_connect,
    ):
        result = ssl_checker.analyze_website("https://[2001:db8::1]:8443/")

    mock_connect.assert_called_once_with(("2001:db8::1", 8443), timeout=5)
    assert result["http_redirect"]["http_url"] == "http://[2001:db8::1]"
    assert result["http_redirect"]["redirects_to_https"] is True
    assert result["https_enabled"] is True


def test_redirect_http_to_https_then_https_loop():
    routes = {
        "http://example.com": _FakeStreamResponse(301, "https://example.com/a"),
        "https://example.com/a": _FakeStreamResponse(302, "https://example.com/b"),
        "https://example.com/b": _FakeStreamResponse(302, "https://example.com/a"),
    }

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is True
    assert result["redirect_loop"] is True
    assert result["too_many_redirects"] is False
    assert result["downgraded_to_http"] is False
    assert result["stopped_reason"] == "redirect_loop"
    assert result["final_url"] == "https://example.com/a"


def test_redirect_http_to_https_then_exceeds_10_hops():
    routes = {
        "http://example.com": _FakeStreamResponse(301, "https://example.com/hop1"),
    }
    for i in range(1, 12):
        routes[f"https://example.com/hop{i}"] = _FakeStreamResponse(302, f"/hop{i + 1}")

    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is True
    assert result["too_many_redirects"] is True
    assert result["redirect_loop"] is False
    assert result["downgraded_to_http"] is False
    assert result["stopped_reason"] == "max_hops_exceeded"
    assert len(result["hops"]) == 11


def test_redirect_invalid_location_stops_safely():
    http_routes = {
        "http://example.com": _FakeStreamResponse(301, "https://[broken"),
    }
    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(http_routes)):
        result = ssl_checker.check_https_redirect("example.com")

    assert result["redirects_to_https"] is False
    assert result["stopped_reason"] == "invalid_location"
    assert result["final_url"] == "http://example.com"
    assert result["status_code"] == 301
    assert result["hops"] == [
        {
            "url": "http://example.com",
            "status_code": 301,
            "location": None,
            "different_host": False,
        }
    ]

    https_routes = {
        "http://example.com": _FakeStreamResponse(301, "https://example.com/"),
        "https://example.com/": _FakeStreamResponse(302, "https://[broken"),
    }
    with patch.object(ssl_checker.httpx, "Client", _make_fake_httpx_client(https_routes)):
        https_result = ssl_checker.check_https_redirect("example.com")

    assert https_result["redirects_to_https"] is True
    assert https_result["stopped_reason"] == "invalid_location"
    assert https_result["final_url"] == "https://example.com/"
    assert https_result["status_code"] == 302
