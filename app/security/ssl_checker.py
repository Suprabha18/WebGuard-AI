import socket
import ssl
import httpx

from urllib.parse import urlparse
from datetime import datetime, timezone
from app.security.header_checker import analyze_security_headers
from app.security.scoring_engine import calculate_security_score


def format_certificate_name(certificate_field):
    """Convert certificate information into a dictionary."""

    if not certificate_field:
        return {}

    result = {}

    for item in certificate_field:
        for key, value in item:
            result[key] = value

    return result


def check_https_redirect(hostname):
    """Check whether HTTP redirects users to HTTPS."""

    http_url = f"http://{hostname}"

    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=10.0
        ) as client:

            response = client.get(http_url)

            final_url = str(response.url)

            return {
                "http_url": http_url,
                "final_url": final_url,
                "redirects_to_https": response.url.scheme == "https",
                "status_code": response.status_code
            }

    except Exception as error:
        return {
            "http_url": http_url,
            "redirects_to_https": False,
            "error": str(error)
        }


def analyze_website(url: str):

    parsed_url = urlparse(str(url))
    hostname = parsed_url.hostname

    result = {
        "url": url,
        "hostname": hostname,
        "https_enabled": parsed_url.scheme == "https",
        "ssl_valid": False,
        "ssl_status": "Not Checked",
        "certificate": {},
        "http_redirect": {}
    }

    # Check HTTP → HTTPS redirect
    result["http_redirect"] = check_https_redirect(hostname)
    result["security_headers"] = analyze_security_headers(str(url))

    # Check SSL certificate
    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                result["ssl_valid"] = True

                expiry_date = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                current_date = datetime.now(timezone.utc)

                days_remaining = (
                    expiry_date - current_date
                ).days

                if days_remaining < 0:
                    ssl_status = "Expired"
                elif days_remaining <= 30:
                    ssl_status = "Expiring Soon"
                else:
                    ssl_status = "Valid"

                result["ssl_status"] = ssl_status

                result["certificate"] = {
                    "subject": format_certificate_name(
                        certificate.get("subject")
                    ),
                    "issuer": format_certificate_name(
                        certificate.get("issuer")
                    ),
                    "not_before": certificate.get("notBefore"),
                    "not_after": certificate.get("notAfter"),
                    "days_until_expiry": days_remaining
                }

    except Exception as error:

        result["ssl_status"] = "Invalid or Unavailable"
        result["ssl_error"] = str(error)
    result["security_score"] = calculate_security_score(result)

    return result