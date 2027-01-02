"""Offline unit tests for HTTPS security-header checks and Option B scoring."""

from contextlib import contextmanager
import socket
import ssl
from unittest.mock import MagicMock, patch

import httpx
import pytest

from app.security import header_checker
from app.security.scoring_engine import calculate_security_score

ALL_SIX_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
}


class _FakeHeadersResponse:
    def __init__(self, status_code: int, headers: list[tuple[str, str]] | dict | None = None):
        self.status_code = status_code
        if isinstance(headers, dict):
            self.headers = httpx.Headers(list(headers.items()))
        else:
            self.headers = httpx.Headers(headers or [])

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_fake_client(routes: dict, calls: list | None = None, verify_sink: list | None = None):
    class FakeClient:
        def __init__(self, *args, **kwargs):
            assert kwargs.get("follow_redirects") is False
            verify = kwargs.get("verify")
            assert isinstance(verify, ssl.SSLContext)
            if verify_sink is not None:
                verify_sink.append(verify)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        @contextmanager
        def stream(self, method: str, url: str):
            assert method == "GET"
            if calls is not None:
                calls.append(url)
            action = routes[url]
            if isinstance(action, Exception):
                raise action
            yield action

    return FakeClient


def _assert_all_six_schema(result: dict, expected_status: str | None = None):
    assert set(result["headers"].keys()) == ALL_SIX_HEADERS
    for entry in result["headers"].values():
        assert set(entry.keys()) == {"name", "description", "value", "present", "status", "reason"}
        assert entry["status"] in {"pass", "weak", "missing", "unknown"}
        if expected_status is not None:
            assert entry["status"] == expected_status


def _assert_all_unknown(result: dict):
    assert result["status"] == "failed"
    _assert_all_six_schema(result, expected_status="unknown")
    for entry in result["headers"].values():
        assert entry["present"] is None
        assert entry["value"] is None


# --- Fetching, HTTPS upgrade, ports, redirects, certifi ---


def test_http_input_upgrades_to_https_keeping_path_query_and_dropping_http_port():
    calls = []
    routes = {
        "https://example.com/app/page?a=1&b=2": _FakeHeadersResponse(200, []),
    }
    with (
        patch.object(header_checker.certifi, "where", return_value="/fake/ca.pem") as mock_where,
        patch.object(header_checker.ssl, "create_default_context", return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)) as mock_ctx,
        patch.object(header_checker.httpx, "Client", _make_fake_client(routes, calls)),
    ):
        result = header_checker.analyze_security_headers("http://example.com:8080/app/page?a=1&b=2")

    mock_where.assert_called_once_with()
    mock_ctx.assert_called_once_with(cafile="/fake/ca.pem")
    assert calls == ["https://example.com/app/page?a=1&b=2"]
    assert result["status"] == "success"
    assert result["final_url"] == "https://example.com/app/page?a=1&b=2"
    assert result["status_code"] == 200
    assert result["different_host_redirect"] is False
    _assert_all_six_schema(result, expected_status="missing")


def test_https_custom_port_is_preserved_and_ipv6_bracketed():
    calls = []
    routes = {
        "https://[2001:db8::1]:8443/status?full=1": _FakeHeadersResponse(404, [("X-Content-Type-Options", "nosniff")]),
    }
    with patch.object(header_checker.httpx, "Client", _make_fake_client(routes, calls)):
        result = header_checker.analyze_security_headers("https://[2001:db8::1]:8443/status?full=1")

    assert calls == ["https://[2001:db8::1]:8443/status?full=1"]
    assert result["status"] == "success"
    assert result["status_code"] == 404
    assert result["headers"]["x-content-type-options"]["status"] == "pass"


def test_header_redirects_use_validate_hop_url_and_track_cross_host_and_strip_creds():
    calls = []
    routes = {
        "https://example.com/": _FakeHeadersResponse(301, [("Location", "/next")]),
        "https://example.com/next": _FakeHeadersResponse(
            302,
            [("Location", "https://alice:s3cr3t@cdn.example.com/final")],
        ),
        "https://alice:s3cr3t@cdn.example.com/final": _FakeHeadersResponse(
            200,
            [("X-Content-Type-Options", "nosniff")],
        ),
    }
    with (
        patch.object(header_checker.httpx, "Client", _make_fake_client(routes, calls)),
        patch.object(header_checker, "validate_hop_url", wraps=header_checker.validate_hop_url) as mock_validate,
    ):
        result = header_checker.analyze_security_headers("https://example.com/")

    assert mock_validate.call_count == 3
    assert result["status"] == "success"
    assert result["final_url"] == "https://cdn.example.com/final"
    assert result["different_host_redirect"] is True
    assert "s3cr3t" not in str(result)
    assert "alice" not in str(result)


@pytest.mark.parametrize("status_code", [200, 204, 299, 404])
def test_evaluates_headers_on_2xx_and_404(status_code):
    routes = {"https://example.com": _FakeHeadersResponse(status_code, [("X-Content-Type-Options", "nosniff")])}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(routes)):
        result = header_checker.analyze_security_headers("https://example.com")

    assert result["status"] == "success"
    assert result["status_code"] == status_code
    assert result["headers"]["x-content-type-options"]["status"] == "pass"


@pytest.mark.parametrize("status_code", [400, 401, 403, 429, 500, 503])
def test_unexpected_status_returns_unknown_for_all_headers(status_code):
    routes = {"https://example.com": _FakeHeadersResponse(status_code, [("X-Content-Type-Options", "nosniff")])}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(routes)):
        result = header_checker.analyze_security_headers("https://example.com")

    _assert_all_unknown(result)
    assert result["stopped_reason"] == "unexpected_status"
    assert result["status_code"] == status_code


def _connect_error_with(cause: Exception) -> httpx.ConnectError:
    err = httpx.ConnectError("raw internal detail /secret")
    err.__cause__ = cause
    return err


@pytest.mark.parametrize(
    "exc,expected_error",
    [
        (_connect_error_with(ssl.SSLCertVerificationError(1, "bad cert")), "Certificate verification failed."),
        (_connect_error_with(ssl.SSLError("tls fail")), "TLS error occurred."),
        (_connect_error_with(socket.gaierror(11001, "dns")), "DNS lookup failed."),
        (_connect_error_with(ConnectionRefusedError(10061, "refused")), "Connection was refused."),
        (httpx.ReadTimeout("timeout detail"), "Request timed out."),
    ],
)
def test_network_and_tls_failures_return_unknown_with_safe_error(exc, expected_error):
    routes = {"https://example.com": exc}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(routes)):
        result = header_checker.analyze_security_headers("https://example.com")

    _assert_all_unknown(result)
    assert result["error"] == expected_error
    assert "/secret" not in str(result)
    assert "timeout detail" not in str(result)


def test_redirect_unknown_causes():
    # Loop
    loop_routes = {
        "https://example.com": _FakeHeadersResponse(301, [("Location", "https://example.com/a")]),
        "https://example.com/a": _FakeHeadersResponse(302, [("Location", "https://example.com")]),
    }
    with patch.object(header_checker.httpx, "Client", _make_fake_client(loop_routes)):
        r = header_checker.analyze_security_headers("https://example.com")
    _assert_all_unknown(r)
    assert r["stopped_reason"] == "redirect_loop"

    # Too many hops
    many_routes = {"https://example.com": _FakeHeadersResponse(301, [("Location", "/h1")])}
    for i in range(1, 12):
        many_routes[f"https://example.com/h{i}"] = _FakeHeadersResponse(302, [("Location", f"/h{i + 1}")])
    with patch.object(header_checker.httpx, "Client", _make_fake_client(many_routes)):
        r = header_checker.analyze_security_headers("https://example.com")
    _assert_all_unknown(r)
    assert r["stopped_reason"] == "max_hops_exceeded"

    # Invalid location
    invalid_routes = {"https://example.com": _FakeHeadersResponse(301, [("Location", "https://[broken")])}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(invalid_routes)):
        r = header_checker.analyze_security_headers("https://example.com")
    _assert_all_unknown(r)
    assert r["stopped_reason"] == "invalid_location"

    # Non-HTTP scheme
    ftp_routes = {"https://example.com": _FakeHeadersResponse(302, [("Location", "ftp://example.com/f")])}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(ftp_routes)):
        r = header_checker.analyze_security_headers("https://example.com")
    _assert_all_unknown(r)
    assert r["stopped_reason"] == "non_http_scheme"

    # HTTP downgrade (never fall back to HTTP)
    downgrade_routes = {"https://example.com": _FakeHeadersResponse(301, [("Location", "http://example.com/")])}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(downgrade_routes)):
        r = header_checker.analyze_security_headers("https://example.com")
    _assert_all_unknown(r)
    assert r["stopped_reason"] == "http_downgrade"

    # Missing Location header on redirect status
    missing_loc = {"https://example.com": _FakeHeadersResponse(302, [])}
    with patch.object(header_checker.httpx, "Client", _make_fake_client(missing_loc)):
        r = header_checker.analyze_security_headers("https://example.com")
    _assert_all_unknown(r)
    assert r["stopped_reason"] == "missing_location"


def test_invalid_url_returns_unknown():
    result = header_checker.analyze_security_headers("ftp://example.com")
    _assert_all_unknown(result)
    assert result["stopped_reason"] == "invalid_url"
    assert result["final_url"] is None


# --- CSP value rules ---


def test_csp_report_only_does_not_count():
    headers = httpx.Headers([("Content-Security-Policy-Report-Only", "default-src 'none'")])
    result = header_checker._evaluate_headers(headers)
    assert result["content-security-policy"]["present"] is False
    assert result["content-security-policy"]["status"] == "missing"


@pytest.mark.parametrize(
    "csp_values,expected_status",
    [
        (["default-src 'none'"], "pass"),
        (["default-src 'self'"], "pass"),
        (["default-src 'self'; script-src https://cdn.example.com"], "pass"),
        # First copy of directive wins within a policy
        (["script-src 'self'; script-src *"], "pass"),
        (["script-src *; script-src 'self'"], "weak"),
        # Comma-separated & repeated headers: pass if at least one policy passes
        (["default-src *, default-src 'self'"], "pass"),
        (["default-src *", "default-src 'none'"], "pass"),
        (["default-src *", "img-src 'self'"], "weak"),
        # No applicable restriction
        (["img-src 'self'"], "weak"),
        # Broad / scheme / wildcard-host sources
        (["default-src *"], "weak"),
        (["script-src https://*"], "weak"),
        (["script-src https://*:*"], "weak"),
        (["script-src http://*:8080"], "weak"),
        (["script-src *:*"], "weak"),
        (["script-src http:"], "weak"),
        (["script-src https:"], "weak"),
        (["script-src data:"], "weak"),
        # unsafe-inline with/without nonce or hash
        (["script-src 'self' 'unsafe-inline'"], "weak"),
        (["script-src 'self' 'unsafe-inline' 'nonce-abc123'"], "pass"),
        (["script-src 'self' 'unsafe-inline' 'sha256-xyz='"], "pass"),
        # unsafe-eval in script-src or default-src fallback
        (["script-src 'self' 'unsafe-eval'"], "weak"),
        (["default-src 'self' 'unsafe-eval'"], "weak"),
        (["default-src 'self' 'unsafe-eval'; script-src 'self'"], "pass"),
        # strict-dynamic ignores host sources, scheme sources, and unsafe-inline
        (["script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https: http: data: * https://*"], "pass"),
        # strict-dynamic does not excuse unsafe-eval
        (["script-src 'nonce-abc' 'strict-dynamic' 'unsafe-eval'"], "weak"),
        # script-src-elem and script-src-attr both checked
        (["default-src 'self'; script-src 'self'; script-src-attr 'unsafe-inline'"], "weak"),
        (["default-src 'self'; script-src-elem 'unsafe-inline'"], "weak"),
        (["default-src 'self'; script-src-elem 'none'; script-src-attr 'none'"], "pass"),
        (["default-src *; script-src-elem 'self'; script-src-attr 'none'"], "pass"),
    ],
)
def test_csp_rules(csp_values, expected_status):
    headers = httpx.Headers([("Content-Security-Policy", v) for v in csp_values])
    result = header_checker._evaluate_headers(headers)
    assert result["content-security-policy"]["status"] == expected_status


# --- HSTS value rules ---


@pytest.mark.parametrize(
    "hsts_values,expected_status",
    [
        (["max-age=15552000"], "pass"),
        (["max-age=31536000; includeSubDomains; preload"], "pass"),
        (['MAX-AGE="31536000"'], "pass"),
        # First header only
        (["max-age=31536000", "max-age=0"], "pass"),
        (["max-age=100", "max-age=31536000"], "weak"),
        # Weak cases
        (["max-age=15551999"], "weak"),
        (["max-age=0"], "weak"),
        (["includeSubDomains"], "weak"),
        (["max-age=abc"], "weak"),
        (["max-age=-31536000"], "weak"),
        (["max-age=31536000; max-age=31536000"], "weak"),
    ],
)
def test_hsts_rules(hsts_values, expected_status):
    headers = httpx.Headers([("Strict-Transport-Security", v) for v in hsts_values])
    result = header_checker._evaluate_headers(headers)
    assert result["strict-transport-security"]["status"] == expected_status


# --- X-Frame-Options & CSP frame-ancestors ---


@pytest.mark.parametrize(
    "raw_headers,expected_present,expected_status",
    [
        # CSP frame-ancestors takes precedence even when XFO absent
        ([("Content-Security-Policy", "frame-ancestors 'none'")], False, "pass"),
        ([("Content-Security-Policy", "frame-ancestors 'self'")], False, "pass"),
        ([("Content-Security-Policy", "frame-ancestors https://parent.example.com")], False, "pass"),
        # Empty frame-ancestors list means 'none'
        ([("Content-Security-Policy", "frame-ancestors;")], False, "pass"),
        # Multiple policies: pass if at least one frame-ancestors is restrictive
        ([("Content-Security-Policy", "frame-ancestors *, frame-ancestors 'none'")], False, "pass"),
        ([("Content-Security-Policy", "frame-ancestors https://*:*"), ("Content-Security-Policy", "frame-ancestors 'self'")], False, "pass"),
        ([("Content-Security-Policy", "frame-ancestors *, frame-ancestors https://*:*")], False, "weak"),
        # Weak frame-ancestors (including wildcard host with scheme/port) beats XFO: DENY
        ([("Content-Security-Policy", "frame-ancestors *"), ("X-Frame-Options", "DENY")], True, "weak"),
        ([("Content-Security-Policy", "frame-ancestors https://*:*"), ("X-Frame-Options", "DENY")], True, "weak"),
        ([("Content-Security-Policy", "frame-ancestors http:"), ("X-Frame-Options", "DENY")], True, "weak"),
        ([("Content-Security-Policy", "frame-ancestors https:"), ("X-Frame-Options", "DENY")], True, "weak"),
        # frame-ancestors does NOT fall back to default-src
        ([("Content-Security-Policy", "default-src 'none'")], False, "missing"),
        # Report-Only frame-ancestors ignored
        ([("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")], False, "missing"),
        # X-Frame-Options alone
        ([("X-Frame-Options", "DENY")], True, "pass"),
        ([("X-Frame-Options", "sameorigin")], True, "pass"),
        ([("X-Frame-Options", "DENY"), ("X-Frame-Options", "DENY")], True, "pass"),
        ([("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN")], True, "weak"),
        ([("X-Frame-Options", "ALLOW-FROM https://example.com")], True, "weak"),
        ([("X-Frame-Options", "INVALID")], True, "weak"),
    ],
)
def test_x_frame_options_and_frame_ancestors(raw_headers, expected_present, expected_status):
    headers = httpx.Headers(raw_headers)
    result = header_checker._evaluate_headers(headers)
    entry = result["x-frame-options"]
    assert entry["present"] is expected_present
    assert entry["status"] == expected_status


# --- X-Content-Type-Options ---


@pytest.mark.parametrize(
    "values,expected_status",
    [
        (["nosniff"], "pass"),
        (["NOSNIFF"], "pass"),
        (["nosniff", "other"], "pass"),
        (["nosniff, other"], "pass"),
        (["sniff"], "weak"),
        (["other", "nosniff"], "weak"),
        ([""], "weak"),
    ],
)
def test_x_content_type_options_rules(values, expected_status):
    headers = httpx.Headers([("X-Content-Type-Options", v) for v in values])
    result = header_checker._evaluate_headers(headers)
    assert result["x-content-type-options"]["status"] == expected_status


# --- Referrer-Policy ---


@pytest.mark.parametrize(
    "values,expected_status",
    [
        (["no-referrer"], "pass"),
        (["same-origin"], "pass"),
        (["strict-origin"], "pass"),
        (["strict-origin-when-cross-origin"], "pass"),
        # Last recognised token wins
        (["unsafe-url, strict-origin-when-cross-origin"], "pass"),
        (["strict-origin, unsafe-url"], "weak"),
        (["strict-origin", "unknown-token"], "pass"),
        (["no-referrer-when-downgrade"], "weak"),
        (["origin"], "weak"),
        (["origin-when-cross-origin"], "weak"),
        (["unsafe-url"], "weak"),
        (["not-a-real-policy"], "weak"),
    ],
)
def test_referrer_policy_rules(values, expected_status):
    headers = httpx.Headers([("Referrer-Policy", v) for v in values])
    result = header_checker._evaluate_headers(headers)
    assert result["referrer-policy"]["status"] == expected_status


# --- Permissions-Policy ---


@pytest.mark.parametrize(
    "values,expected_status",
    [
        (["camera=(), microphone=(self), geolocation=()"], "pass"),
        (['camera=("https://example.com" "https://other.com"), usb=*'], "pass"),
        # Valid parameters after value
        (["camera=();report-to=default, geolocation=(self);report-to=\"rp\""], "pass"),
        (["camera=(self *);report-to=default"], "weak"),
        (["camera=();"], "weak"),
        # Later repeat wins
        (["camera=*, camera=()"], "pass"),
        (["camera=(), camera=*"], "weak"),
        # Any '*' in sensitive feature value is weak
        (["camera=(*)"], "weak"),
        (["microphone=(self *)"], "weak"),
        (["geolocation=(self \"https://*.example.com\")"], "weak"),
        (["microphone=*"], "weak"),
        (["geolocation=*"], "weak"),
        # Empty / unparseable / legacy Feature-Policy
        ([""], "weak"),
        (["geolocation 'self'"], "weak"),
        (["camera=(), invalid"], "weak"),
        (["camera=(self"], "weak"),
    ],
)
def test_permissions_policy_rules(values, expected_status):
    headers = httpx.Headers([("Permissions-Policy", v) for v in values])
    result = header_checker._evaluate_headers(headers)
    assert result["permissions-policy"]["status"] == expected_status


# --- Option B scoring ---


def test_scoring_engine_option_b_header_statuses():
    scan = {
        "https_enabled": True,
        "ssl_valid": True,
        "certificate": {"days_until_expiry": 60},
        "http_redirect": {"redirects_to_https": True},
        "security_headers": {
            "status": "success",
            "headers": {
                "content-security-policy": {"name": "Content-Security-Policy", "status": "pass"},      # +10
                "strict-transport-security": {"name": "Strict-Transport-Security", "status": "weak"},  # 0 (warning)
                "x-frame-options": {"name": "X-Frame-Options", "status": "pass"},                      # +6
                "x-content-type-options": {"name": "X-Content-Type-Options", "status": "missing"},     # 0 (failed)
                "referrer-policy": {"name": "Referrer-Policy", "status": "unknown"},                   # 0 (failed)
                "permissions-policy": {"name": "Permissions-Policy", "status": "pass"},                # +5
            },
        },
    }
    scored = calculate_security_score(scan)
    assert scored["security_score"] == 15 + 20 + 10 + 15 + 10 + 6 + 5  # 81
    assert scored["max_score"] == 100

    by_name = {c["check"]: c for c in scored["checks"]}
    assert by_name["Content-Security-Policy"] == {"check": "Content-Security-Policy", "status": "passed", "points": 10}
    assert by_name["Strict-Transport-Security"] == {"check": "Strict-Transport-Security", "status": "warning", "points": 0}
    assert by_name["X-Content-Type-Options"] == {"check": "X-Content-Type-Options", "status": "failed", "points": 0}
    assert by_name["Referrer-Policy"] == {"check": "Referrer-Policy", "status": "failed", "points": 0}
