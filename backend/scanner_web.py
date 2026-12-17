import ssl
import socket
from datetime import datetime, timezone

import requests


SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


def check_http_headers(url: str, timeout: float = 5.0) -> dict[str, str]:
    result = {}
    try:
        resp = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
        for header in SECURITY_HEADERS:
            value = resp.headers.get(header)
            result[header] = value if value else "Missing"
    except requests.RequestException:
        for header in SECURITY_HEADERS:
            result[header] = "Error: tidak dapat terhubung"
    return result


def check_ssl(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    not_after = cert.get("notAfter", "")
                    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    return {
                        "enabled": True,
                        "expires_at": expires.isoformat(),
                        "status": "Expired" if expires < now else "Valid",
                    }
    except ssl.SSLCertVerificationError:
        return {
            "enabled": True,
            "expires_at": None,
            "status": "Sertifikat tidak valid (self-signed / expired)",
        }
    except (ssl.SSLError, OSError, socket.timeout):
        pass

    return {
        "enabled": False,
        "expires_at": None,
        "status": "Tidak menggunakan HTTPS",
    }
