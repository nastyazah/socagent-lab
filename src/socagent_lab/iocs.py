"""IOC extraction and base64 decoding. Reused later as agent tools (extract_iocs, decode_payload)."""
from __future__ import annotations

import base64
import ipaddress
import re

_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_HOST = re.compile(r"https?://(?P<host>[^/\s:'\"]+)", re.I)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")


def decode_base64_blobs(text: str) -> list[tuple[str, str]]:
    """Find base64-looking blobs and return (blob, decoded) for those that decode to printable text.

    Heuristics keep false positives low: length % 4 == 0, mixed case, decoded text printable.
    """
    out = []
    for blob in _B64.findall(text):
        if len(blob) % 4 or not (any(c.islower() for c in blob) and any(c.isupper() for c in blob)):
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except Exception:
            continue
        if len(decoded) >= 8 and all(c.isprintable() or c in "\n\t" for c in decoded):
            out.append((blob, decoded.strip()))
    return out


def extract_iocs(text: str) -> dict[str, list[str]]:
    ips: list[str] = []
    domains: list[str] = []
    for cand in _IP.findall(text):
        try:
            ip = str(ipaddress.ip_address(cand))
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    for m in _URL_HOST.finditer(text):
        host = m["host"].lower()
        try:
            ip = str(ipaddress.ip_address(host))
            if ip not in ips:
                ips.append(ip)
        except ValueError:
            if host not in domains:
                domains.append(host)
    return {"ips": ips, "domains": domains}
