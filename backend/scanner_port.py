import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    80: "http",
    443: "https",
    3306: "mysql",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
}

RISK_MAP = {
    21: "Tinggi",
    22: "Sedang",
    80: "Info",
    443: "Info",
    3306: "Tinggi",
    8000: "Sedang",
    8080: "Sedang",
    8443: "Sedang",
}


HTTP_PORTS = {80, 8000, 8080}
HTTPS_PORTS = {443, 8443}

CDN_SIGNATURES = {
    "cloudflare": lambda h: "cf-ray" in h or h.get("server", "").lower() == "cloudflare",
    "akamai": lambda h: any(k.startswith("x-akamai") for k in h),
    "fastly": lambda h: "x-served-by" in h and "cache" in h.get("x-served-by", "").lower(),
    "cloudfront": lambda h: "x-amz-cf-id" in h or "cloudfront" in h.get("via", "").lower(),
}


def _detect_cdn(headers: dict) -> str | None:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for name, check in CDN_SIGNATURES.items():
        if check(lower_headers):
            return name
    return None


def _verify_http(host: str, port: int, timeout: float) -> dict | None:
    scheme = "https" if port in HTTPS_PORTS else "http"
    url = f"{scheme}://{host}:{port}" if port not in (80, 443) else f"{scheme}://{host}"
    try:
        resp = requests.head(url, timeout=timeout, allow_redirects=False, verify=False)
        cdn = _detect_cdn(dict(resp.headers))

        if port in HTTP_PORTS:
            location = resp.headers.get("Location", "")
            if resp.status_code in (301, 302, 307, 308) and location.startswith("https://"):
                status = "redirect → HTTPS"
                if cdn:
                    status += f" (via {cdn})"
                return {"status": status, "risk": "Info"}

        risk = RISK_MAP.get(port, "Info")
        status = "open"
        if cdn:
            status = f"open (via {cdn})"
            risk = "Info"

        return {"status": status, "risk": risk}
    except requests.RequestException:
        return None


def _verify_banner(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.sendall(b"\r\n")
            data = s.recv(256)
            return len(data) > 0
    except (socket.timeout, OSError):
        return False


def scan_port(host: str, port: int, timeout: float = 2.0) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return None
    except (socket.timeout, OSError):
        return None

    service = COMMON_PORTS.get(port, "unknown")

    if port in HTTP_PORTS or port in HTTPS_PORTS:
        result = _verify_http(host, port, timeout)
        if result is None:
            return None
        return {
            "port": port,
            "service": service,
            "status": result["status"],
            "risk": result["risk"],
        }

    if not _verify_banner(host, port, timeout):
        return None

    return {
        "port": port,
        "service": service,
        "status": "open",
        "risk": RISK_MAP.get(port, "Sedang"),
    }


def scan_ports(host: str, ports: list[int] | None = None, timeout: float = 1.5) -> list[dict]:
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    results = []
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            res = future.result()
            if res is not None:
                results.append(res)

    results.sort(key=lambda r: r["port"])
    return results
