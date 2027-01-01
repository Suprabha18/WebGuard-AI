import json
from app.ai.gemini_analyzer import _build_evidence


def test_build_evidence_uses_only_failed_and_warning_checks():
    scan = {
        "hostname": "example.com",
        "https_enabled": True,
        "ssl_valid": True,
        "ssl_status": "Valid",
        "certificate": {"days_until_expiry": 90},
        "http_redirect": {"redirects_to_https": True},
        "security_score": {
            "security_score": 75,
            "security_level": "Good",
            "checks": [
                {"check": "HTTPS Enabled", "status": "passed", "points": 15},
                {"check": "Missing CSP", "status": "failed", "points": 0},
                {"check": "Certificate Expiry", "status": "warning", "points": 5},
            ],
        },
    }
    evidence = _build_evidence(scan)
    assert evidence["hostname"] == "example.com"
    assert len(evidence["failed_or_warning_checks"]) == 2
    assert all(x["status"] in {"failed", "warning"} for x in evidence["failed_or_warning_checks"])
