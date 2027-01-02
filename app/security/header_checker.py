"""HTTPS security-header inspection with value-level defensive checks."""

import re
import ssl
from urllib.parse import urljoin, urlsplit, urlunsplit

import certifi
import httpx

from app.security.url_utils import (
    _classify_httpx_error,
    format_url_host,
    sanitize_url_for_log,
    validate_hop_url,
)

MAX_REDIRECT_HOPS = 10
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
HSTS_MIN_MAX_AGE = 15552000

SCHEME_ONLY_SOURCES = {"http:", "https:", "data:"}
WILDCARD_HOST_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://|//)?\*(?::(?:\*|[0-9]+))?(?:/.*)?$",
    re.IGNORECASE,
)
PASS_REFERRER_TOKENS = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
WEAK_REFERRER_TOKENS = {
    "unsafe-url",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
}
SENSITIVE_PERMISSIONS_FEATURES = ("camera", "microphone", "geolocation")
PERMISSIONS_ENTRY_RE = re.compile(r"^([a-z][a-z0-9-]*)=(\([^)]*\)|\*)$", re.IGNORECASE)
PERMISSIONS_PARAM_RE = re.compile(
    r"^[a-z*][a-z0-9_.*-]*(?:=(?:[a-zA-Z0-9_./:+*-]+|\"[^\"]*\"))?$",
    re.IGNORECASE,
)


def _is_broad_csp_source(token: str) -> bool:
    """Return True for scheme-only sources or wildcard hosts (any scheme/port)."""
    return token in SCHEME_ONLY_SOURCES or bool(WILDCARD_HOST_RE.match(token))

SECURITY_HEADERS = {
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "description": "Helps protect against Cross-Site Scripting (XSS)",
    },
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "description": "Forces browsers to use HTTPS",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "description": "Helps protect against clickjacking",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME-type sniffing",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "description": "Controls referrer information shared with other websites",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "description": "Controls browser feature permissions",
    },
}


def _header_entry(
    key: str,
    *,
    present: bool | None,
    value: str | None,
    status: str,
    reason: str,
) -> dict:
    info = SECURITY_HEADERS[key]
    return {
        "name": info["name"],
        "description": info["description"],
        "value": value,
        "present": present,
        "status": status,
        "reason": reason,
    }


def _unknown_headers(reason: str) -> dict:
    return {
        key: _header_entry(
            key,
            present=None,
            value=None,
            status="unknown",
            reason=reason,
        )
        for key in SECURITY_HEADERS
    }


def _build_https_target_url(url: str) -> tuple[str, str]:
    """Return (https_url, initial_hostname), preserving path/query.

    A custom port applies only to the scheme entered: if the input scheme is
    http://, the custom port is dropped so HTTPS uses port 443.
    """
    parsed = urlsplit(str(url))
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Unsupported scheme.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Missing hostname.")

    explicit_port = parsed.port  # raises ValueError if invalid
    host_part = format_url_host(hostname)
    if scheme == "https" and explicit_port is not None and explicit_port != 443:
        netloc = f"{host_part}:{explicit_port}"
    else:
        netloc = host_part

    https_url = urlunsplit(("https", netloc, parsed.path, parsed.query, ""))
    return https_url, hostname.lower()


def _parse_csp_policies(header_values: list[str]) -> list[dict[str, list[str]]]:
    """Parse CSP header values into individual policy directive maps.

    Each header value and each comma-separated part is treated as a separate
    policy. Within a policy, the first copy of a directive wins.
    """
    policies = []
    for raw_header in header_values:
        for policy_text in raw_header.split(","):
            policy_text = policy_text.strip()
            if not policy_text:
                continue
            directives: dict[str, list[str]] = {}
            for raw_directive in policy_text.split(";"):
                raw_directive = raw_directive.strip()
                if not raw_directive:
                    continue
                parts = raw_directive.split()
                name = parts[0].lower()
                if name not in directives:
                    directives[name] = [token.lower() for token in parts[1:]]
            policies.append(directives)
    return policies


def _has_nonce_or_hash(tokens: list[str]) -> bool:
    return any(
        token.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        for token in tokens
    )


def _check_script_directive(tokens: list[str] | None, label: str) -> str | None:
    """Return an issue string if the script directive is unsafe, else None."""
    if tokens is None:
        return f"No applicable restriction for {label}."

    if not tokens or tokens == ["'none'"]:
        return None

    if "'strict-dynamic'" in tokens:
        return None

    for token in tokens:
        if _is_broad_csp_source(token):
            return f"{label} allows overly broad source '{token}'."

    if "'unsafe-inline'" in tokens and not _has_nonce_or_hash(tokens):
        return f"{label} allows 'unsafe-inline' without a nonce or hash."

    return None


def _evaluate_single_csp_policy(directives: dict[str, list[str]]) -> list[str]:
    """Return a list of issues for a single CSP policy (empty means pass)."""
    issues = []

    if "script-src-elem" in directives:
        elem_tokens = directives["script-src-elem"]
    elif "script-src" in directives:
        elem_tokens = directives["script-src"]
    elif "default-src" in directives:
        elem_tokens = directives["default-src"]
    else:
        elem_tokens = None

    if "script-src-attr" in directives:
        attr_tokens = directives["script-src-attr"]
    elif "script-src" in directives:
        attr_tokens = directives["script-src"]
    elif "default-src" in directives:
        attr_tokens = directives["default-src"]
    else:
        attr_tokens = None

    elem_issue = _check_script_directive(elem_tokens, "script-src-elem")
    if elem_issue:
        issues.append(elem_issue)

    attr_issue = _check_script_directive(attr_tokens, "script-src-attr")
    if attr_issue and attr_issue != elem_issue:
        issues.append(attr_issue)

    eval_tokens = (
        directives["script-src"]
        if "script-src" in directives
        else directives.get("default-src")
    )
    if eval_tokens is not None and "'unsafe-eval'" in eval_tokens:
        issues.append("Policy allows 'unsafe-eval' in script execution.")

    return issues


def _evaluate_csp(csp_values: list[str]) -> tuple[dict, list[dict[str, list[str]]]]:
    policies = _parse_csp_policies(csp_values)
    if not csp_values:
        return (
            _header_entry(
                "content-security-policy",
                present=False,
                value=None,
                status="missing",
                reason="Content-Security-Policy header is missing.",
            ),
            [],
        )

    joined_value = ", ".join(csp_values)
    if not policies:
        return (
            _header_entry(
                "content-security-policy",
                present=True,
                value=joined_value,
                status="weak",
                reason="Content-Security-Policy header is empty.",
            ),
            [],
        )

    first_issues: list[str] = []
    for policy in policies:
        issues = _evaluate_single_csp_policy(policy)
        if not issues:
            return (
                _header_entry(
                    "content-security-policy",
                    present=True,
                    value=joined_value,
                    status="pass",
                    reason="At least one enforced CSP policy restricts script execution.",
                ),
                policies,
            )
        if not first_issues:
            first_issues = issues

    return (
        _header_entry(
            "content-security-policy",
            present=True,
            value=joined_value,
            status="weak",
            reason=" ".join(first_issues),
        ),
        policies,
    )


def _evaluate_hsts(hsts_values: list[str]) -> dict:
    if not hsts_values:
        return _header_entry(
            "strict-transport-security",
            present=False,
            value=None,
            status="missing",
            reason="Strict-Transport-Security header is missing.",
        )

    first_value = hsts_values[0]
    max_age_values = []
    for part in first_value.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            if key.strip().lower() == "max-age":
                max_age_values.append(val.strip())
        elif part.lower() == "max-age":
            max_age_values.append("")

    if not max_age_values:
        return _header_entry(
            "strict-transport-security",
            present=True,
            value=first_value,
            status="weak",
            reason="HSTS header is missing a max-age directive.",
        )

    if len(max_age_values) > 1:
        return _header_entry(
            "strict-transport-security",
            present=True,
            value=first_value,
            status="weak",
            reason="HSTS header contains repeated max-age directives.",
        )

    raw_age = max_age_values[0]
    if len(raw_age) >= 2 and raw_age[0] == '"' and raw_age[-1] == '"':
        raw_age = raw_age[1:-1].strip()

    if not raw_age or not (raw_age.isascii() and raw_age.isdigit()):
        return _header_entry(
            "strict-transport-security",
            present=True,
            value=first_value,
            status="weak",
            reason="HSTS max-age value is missing or non-numeric.",
        )

    age = int(raw_age)
    if age == 0:
        return _header_entry(
            "strict-transport-security",
            present=True,
            value=first_value,
            status="weak",
            reason="HSTS max-age is 0, which disables HSTS.",
        )

    if age < HSTS_MIN_MAX_AGE:
        return _header_entry(
            "strict-transport-security",
            present=True,
            value=first_value,
            status="weak",
            reason=f"HSTS max-age ({age}s) is below {HSTS_MIN_MAX_AGE}s (180 days).",
        )

    return _header_entry(
        "strict-transport-security",
        present=True,
        value=first_value,
        status="pass",
        reason=f"HSTS max-age is {age}s.",
    )


def _evaluate_x_frame_options(
    xfo_values: list[str],
    csp_policies: list[dict[str, list[str]]],
) -> dict:
    has_xfo = len(xfo_values) > 0
    xfo_joined = ", ".join(xfo_values) if has_xfo else None

    frame_ancestors_list = [
        policy["frame-ancestors"]
        for policy in csp_policies
        if "frame-ancestors" in policy
    ]
    if frame_ancestors_list:
        any_restrictive = any(
            not any(_is_broad_csp_source(t) for t in tokens)
            for tokens in frame_ancestors_list
        )
        if any_restrictive:
            if has_xfo:
                reason = "CSP frame-ancestors restricts framing (takes precedence over X-Frame-Options)."
            else:
                reason = "X-Frame-Options is absent, but CSP frame-ancestors restricts framing."
            return _header_entry(
                "x-frame-options",
                present=has_xfo,
                value=xfo_joined,
                status="pass",
                reason=reason,
            )
        return _header_entry(
            "x-frame-options",
            present=has_xfo,
            value=xfo_joined,
            status="weak",
            reason="CSP frame-ancestors is too permissive (takes precedence over X-Frame-Options).",
        )

    if not has_xfo:
        return _header_entry(
            "x-frame-options",
            present=False,
            value=None,
            status="missing",
            reason="X-Frame-Options header is missing and no CSP frame-ancestors directive is set.",
        )

    tokens = [
        part.strip().upper()
        for raw_val in xfo_values
        for part in raw_val.split(",")
    ]
    if tokens and (all(t == "DENY" for t in tokens) or all(t == "SAMEORIGIN" for t in tokens)):
        return _header_entry(
            "x-frame-options",
            present=True,
            value=xfo_joined,
            status="pass",
            reason=f"X-Frame-Options is set to {tokens[0]}.",
        )

    return _header_entry(
        "x-frame-options",
        present=True,
        value=xfo_joined,
        status="weak",
        reason="X-Frame-Options has a deprecated, conflicting, or invalid value.",
    )


def _evaluate_x_content_type_options(xcto_values: list[str]) -> dict:
    if not xcto_values:
        return _header_entry(
            "x-content-type-options",
            present=False,
            value=None,
            status="missing",
            reason="X-Content-Type-Options header is missing.",
        )

    joined = ", ".join(xcto_values)
    first_token = joined.split(",", 1)[0].strip().lower()
    if first_token == "nosniff":
        return _header_entry(
            "x-content-type-options",
            present=True,
            value=joined,
            status="pass",
            reason="X-Content-Type-Options is set to nosniff.",
        )

    return _header_entry(
        "x-content-type-options",
        present=True,
        value=joined,
        status="weak",
        reason="X-Content-Type-Options first value is not nosniff.",
    )


def _evaluate_referrer_policy(rp_values: list[str]) -> dict:
    if not rp_values:
        return _header_entry(
            "referrer-policy",
            present=False,
            value=None,
            status="missing",
            reason="Referrer-Policy header is missing.",
        )

    joined = ", ".join(rp_values)
    recognised = PASS_REFERRER_TOKENS | WEAK_REFERRER_TOKENS
    effective = None
    for raw_val in rp_values:
        for part in raw_val.split(","):
            token = part.strip().lower()
            if token in recognised:
                effective = token

    if effective is None:
        return _header_entry(
            "referrer-policy",
            present=True,
            value=joined,
            status="weak",
            reason="Referrer-Policy contains no recognised policy token.",
        )

    if effective in PASS_REFERRER_TOKENS:
        return _header_entry(
            "referrer-policy",
            present=True,
            value=joined,
            status="pass",
            reason=f"Effective Referrer-Policy is '{effective}'.",
        )

    return _header_entry(
        "referrer-policy",
        present=True,
        value=joined,
        status="weak",
        reason=f"Effective Referrer-Policy '{effective}' can leak referrer details.",
    )


def _split_outside_quotes_and_parens(raw: str, sep: str) -> list[str] | None:
    parts = []
    current = []
    depth = 0
    in_quotes = False
    for ch in raw:
        if ch == '"' and not (current and current[-1] == "\\"):
            in_quotes = not in_quotes
        elif not in_quotes:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    return None
            elif ch == sep and depth == 0:
                parts.append("".join(current).strip())
                current = []
                continue
        current.append(ch)
    if in_quotes or depth != 0:
        return None
    parts.append("".join(current).strip())
    return parts


def _evaluate_permissions_policy(pp_values: list[str]) -> dict:
    if not pp_values:
        return _header_entry(
            "permissions-policy",
            present=False,
            value=None,
            status="missing",
            reason="Permissions-Policy header is missing.",
        )

    joined = ", ".join(pp_values)
    entries = _split_outside_quotes_and_parens(joined, ",")
    if not entries:
        return _header_entry(
            "permissions-policy",
            present=True,
            value=joined,
            status="weak",
            reason="Permissions-Policy syntax could not be parsed.",
        )

    feature_values: dict[str, str] = {}
    for entry in entries:
        if not entry:
            return _header_entry(
                "permissions-policy",
                present=True,
                value=joined,
                status="weak",
                reason="Permissions-Policy contains an empty or invalid entry.",
            )
        segments = _split_outside_quotes_and_parens(entry, ";")
        if not segments or not segments[0]:
            return _header_entry(
                "permissions-policy",
                present=True,
                value=joined,
                status="weak",
                reason="Permissions-Policy syntax is invalid.",
            )
        match = PERMISSIONS_ENTRY_RE.match(segments[0])
        if not match:
            return _header_entry(
                "permissions-policy",
                present=True,
                value=joined,
                status="weak",
                reason="Permissions-Policy syntax is invalid.",
            )
        for param in segments[1:]:
            if not param or not PERMISSIONS_PARAM_RE.match(param):
                return _header_entry(
                    "permissions-policy",
                    present=True,
                    value=joined,
                    status="weak",
                    reason="Permissions-Policy contains an invalid parameter.",
                )
        feature_values[match.group(1).lower()] = match.group(2)

    open_sensitive = [
        feature
        for feature in SENSITIVE_PERMISSIONS_FEATURES
        if "*" in feature_values.get(feature, "")
    ]
    if open_sensitive:
        return _header_entry(
            "permissions-policy",
            present=True,
            value=joined,
            status="weak",
            reason=f"Permissions-Policy allows '*' for {', '.join(open_sensitive)}.",
        )

    return _header_entry(
        "permissions-policy",
        present=True,
        value=joined,
        status="pass",
        reason="Permissions-Policy is validly formatted and restricts sensitive features.",
    )


def _evaluate_headers(response_headers) -> dict:
    csp_entry, csp_policies = _evaluate_csp(response_headers.get_list("content-security-policy"))
    return {
        "content-security-policy": csp_entry,
        "strict-transport-security": _evaluate_hsts(
            response_headers.get_list("strict-transport-security")
        ),
        "x-frame-options": _evaluate_x_frame_options(
            response_headers.get_list("x-frame-options"),
            csp_policies,
        ),
        "x-content-type-options": _evaluate_x_content_type_options(
            response_headers.get_list("x-content-type-options")
        ),
        "referrer-policy": _evaluate_referrer_policy(
            response_headers.get_list("referrer-policy")
        ),
        "permissions-policy": _evaluate_permissions_policy(
            response_headers.get_list("permissions-policy")
        ),
    }


def _failed_result(
    final_url: str | None,
    status_code: int | None,
    different_host_redirect: bool,
    stopped_reason: str,
    error_message: str,
) -> dict:
    return {
        "status": "failed",
        "final_url": final_url,
        "status_code": status_code,
        "different_host_redirect": different_host_redirect,
        "stopped_reason": stopped_reason,
        "error": error_message,
        "headers": _unknown_headers(error_message),
    }


def analyze_security_headers(url: str, max_hops: int = MAX_REDIRECT_HOPS) -> dict:
    """Fetch HTTPS response headers (no HTTP fallback) and validate values."""
    try:
        current_url, initial_host = _build_https_target_url(url)
    except ValueError:
        return _failed_result(
            final_url=None,
            status_code=None,
            different_host_redirect=False,
            stopped_reason="invalid_url",
            error_message="Invalid URL.",
        )

    ssl_context = ssl.create_default_context(cafile=certifi.where())
    visited = set()
    final_url = sanitize_url_for_log(current_url)
    last_status_code = None
    different_host_redirect = False

    with httpx.Client(follow_redirects=False, timeout=10.0, verify=ssl_context) as client:
        for hop_index in range(max_hops + 1):
            current_url = validate_hop_url(current_url)
            safe_current_url = sanitize_url_for_log(current_url)

            if safe_current_url in visited:
                return _failed_result(
                    final_url=safe_current_url,
                    status_code=last_status_code,
                    different_host_redirect=different_host_redirect,
                    stopped_reason="redirect_loop",
                    error_message="Redirect loop detected.",
                )

            visited.add(safe_current_url)
            final_url = safe_current_url

            try:
                with client.stream("GET", current_url) as response:
                    status_code = response.status_code
                    last_status_code = status_code
                    location = response.headers.get("location")
                    response_headers = response.headers
            except Exception as error:
                return _failed_result(
                    final_url=final_url,
                    status_code=last_status_code,
                    different_host_redirect=different_host_redirect,
                    stopped_reason="request_failed",
                    error_message=_classify_httpx_error(error),
                )

            if status_code in REDIRECT_STATUS_CODES:
                if not location or not location.strip():
                    return _failed_result(
                        final_url=final_url,
                        status_code=status_code,
                        different_host_redirect=different_host_redirect,
                        stopped_reason="missing_location",
                        error_message="Redirect response missing Location header.",
                    )

                try:
                    next_url = urljoin(current_url, location.strip())
                    parsed_next = urlsplit(next_url)
                    next_host = parsed_next.hostname.lower() if parsed_next.hostname else None
                except ValueError:
                    return _failed_result(
                        final_url=final_url,
                        status_code=status_code,
                        different_host_redirect=different_host_redirect,
                        stopped_reason="invalid_location",
                        error_message="Redirect Location header is invalid.",
                    )

                safe_next_url = sanitize_url_for_log(next_url)
                next_scheme = parsed_next.scheme.lower()

                if next_scheme in {"http", "https"} and next_host and next_host != initial_host:
                    different_host_redirect = True

                if next_scheme == "http":
                    return _failed_result(
                        final_url=safe_next_url,
                        status_code=status_code,
                        different_host_redirect=different_host_redirect,
                        stopped_reason="http_downgrade",
                        error_message="Redirect downgraded to HTTP; headers were not evaluated.",
                    )

                if next_scheme != "https":
                    return _failed_result(
                        final_url=safe_next_url,
                        status_code=status_code,
                        different_host_redirect=different_host_redirect,
                        stopped_reason="non_http_scheme",
                        error_message="Redirect targeted a non-HTTPS scheme.",
                    )

                if hop_index >= max_hops:
                    return _failed_result(
                        final_url=safe_next_url,
                        status_code=status_code,
                        different_host_redirect=different_host_redirect,
                        stopped_reason="max_hops_exceeded",
                        error_message="Too many redirects.",
                    )

                current_url = next_url
                continue

            if (200 <= status_code < 300) or status_code == 404:
                return {
                    "status": "success",
                    "final_url": final_url,
                    "status_code": status_code,
                    "different_host_redirect": different_host_redirect,
                    "headers": _evaluate_headers(response_headers),
                }

            return _failed_result(
                final_url=final_url,
                status_code=status_code,
                different_host_redirect=different_host_redirect,
                stopped_reason="unexpected_status",
                error_message=f"Unexpected HTTP status {status_code}; headers were not evaluated.",
            )

    return _failed_result(
        final_url=final_url,
        status_code=last_status_code,
        different_host_redirect=different_host_redirect,
        stopped_reason="max_hops_exceeded",
        error_message="Too many redirects.",
    )
