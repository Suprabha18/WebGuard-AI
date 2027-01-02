def calculate_security_score(scan_result: dict):
    """
    Calculate a website security score based on
    HTTPS, SSL, redirects, and security headers.
    """

    score = 0
    checks = []

    # 1. HTTPS — 15 points
    if scan_result.get("https_enabled"):
        score += 15
        checks.append({
            "check": "HTTPS Enabled",
            "status": "passed",
            "points": 15
        })
    else:
        checks.append({
            "check": "HTTPS Enabled",
            "status": "failed",
            "points": 0
        })

    # 2. Valid SSL certificate — 20 points
    if scan_result.get("ssl_valid"):
        score += 20
        checks.append({
            "check": "Valid SSL Certificate",
            "status": "passed",
            "points": 20
        })
    else:
        checks.append({
            "check": "Valid SSL Certificate",
            "status": "failed",
            "points": 0
        })

    # 3. Certificate expiry — 10 points
    certificate = scan_result.get("certificate", {})
    days_remaining = certificate.get("days_until_expiry")

    if days_remaining is not None:
        if days_remaining > 30:
            score += 10
            status = "passed"
            points = 10
        elif days_remaining >= 0:
            score += 5
            status = "warning"
            points = 5
        else:
            status = "failed"
            points = 0

        checks.append({
            "check": "Certificate Expiry",
            "status": status,
            "points": points
        })

    # 4. HTTP → HTTPS redirect — 15 points
    redirect_info = scan_result.get("http_redirect", {})

    if redirect_info.get("redirects_to_https"):
        score += 15
        checks.append({
            "check": "HTTP to HTTPS Redirect",
            "status": "passed",
            "points": 15
        })
    else:
        checks.append({
            "check": "HTTP to HTTPS Redirect",
            "status": "failed",
            "points": 0
        })

    # 5. Security headers — 40 points
    security_headers = scan_result.get(
        "security_headers",
        {}
    )

    headers = security_headers.get("headers", {})

    header_weights = {
        "content-security-policy": 10,
        "strict-transport-security": 8,
        "x-frame-options": 6,
        "x-content-type-options": 6,
        "referrer-policy": 5,
        "permissions-policy": 5
    }

    for header, points in header_weights.items():

        header_info = headers.get(header, {})
        header_status = header_info.get("status")
        check_name = header_info.get("name", header)

        if header_status == "pass":
            score += points
            checks.append({
                "check": check_name,
                "status": "passed",
                "points": points
            })
        elif header_status == "weak":
            checks.append({
                "check": check_name,
                "status": "warning",
                "points": 0
            })
        else:
            checks.append({
                "check": check_name,
                "status": "failed",
                "points": 0
            })

    # Determine security level
    if score >= 85:
        security_level = "Excellent"
    elif score >= 70:
        security_level = "Good"
    elif score >= 50:
        security_level = "Moderate"
    else:
        security_level = "Poor"

    return {
        "security_score": score,
        "max_score": 100,
        "security_level": security_level,
        "checks": checks
    }