from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from scanner_port import scan_ports
from scanner_web import check_http_headers, check_ssl

app = FastAPI(title="NetGuard Audit API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["POST"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    target: str


@app.post("/api/scan")
def run_scan(req: ScanRequest):
    raw = req.target.strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Target tidak boleh kosong")

    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    host = parsed.hostname
    if not host:
        raise HTTPException(status_code=400, detail="Target tidak valid")

    ports = scan_ports(host)
    headers = check_http_headers(raw if "://" in raw else f"http://{raw}")

    ssl_port = parsed.port or (443 if parsed.scheme == "https" else 443)
    ssl_info = check_ssl(host, ssl_port)

    return {
        "target": host,
        "ports": ports,
        "http_headers": headers,
        "ssl_info": ssl_info,
    }
