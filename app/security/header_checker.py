import httpx


SECURITY_HEADERS = {
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "description": "Helps protect against Cross-Site Scripting (XSS)"
    },
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "description": "Forces browsers to use HTTPS"
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "description": "Helps protect against clickjacking"
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME-type sniffing"
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "description": "Controls referrer information shared with other websites"
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "description": "Controls browser feature permissions"
    }
}


def analyze_security_headers(url: str):

    results = {}

    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=10.0
        ) as client:

            response = client.get(url)

            for header, info in SECURITY_HEADERS.items():

                header_value = response.headers.get(header)

                results[header] = {
                    "name": info["name"],
                    "present": header_value is not None,
                    "value": header_value,
                    "description": info["description"]
                }

            return {
                "status": "success",
                "final_url": str(response.url),
                "headers": results
            }

    except Exception as error:

        return {
            "status": "failed",
            "error": str(error),
            "headers": results
        }