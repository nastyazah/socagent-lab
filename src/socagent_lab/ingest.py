"""Ingest-time normalisation of log text, before it reaches the parser.

Real logs come in shapes the strict parser does not expect. This module repairs the harmless ones *outside* the parser
(parser.py is part of the pipeline fingerprint: touching it would invalidate every held-out result), and only when the
evidence is overwhelming, so a log that is already fine passes through byte for byte.

Currently handled: every line wrapped in one extra pair of double quotes, a CSV export artefact that turns
`1.2.3.4 - - [..] "GET / HTTP/1.1" 200 5 "-" "UA"` into `"1.2.3.4 - - [..] "GET / HTTP/1.1" 200 5 "-" "UA""`
(found in the public apache-http-logs scanner dataset, where the parser understood 0 of 6539 lines).
"""
from __future__ import annotations

import gzip
import re

from .cowrie import cowrie_to_syslog, looks_like_cowrie

SAMPLE = 200          # lines inspected to decide
THRESHOLD = 0.9       # share of sampled lines that must look wrapped
_WRAPPED = re.compile(r'^"(?=[0-9a-fA-F:.]+\s|\S+\s+\S+\s+\S+\s+\[).*"\s*$')


def _looks_wrapped(line: str) -> bool:
    return bool(_WRAPPED.match(line.rstrip("\r")))


def normalize_log_text(text: str) -> tuple[str, list[str]]:
    """Return (text, notes). notes is empty when nothing was changed."""
    lines = text.split("\n")
    sample = [ln for ln in lines if ln.strip()][:SAMPLE]
    if len(sample) >= 5 and sum(_looks_wrapped(ln) for ln in sample) / len(sample) >= THRESHOLD:
        out = []
        for ln in lines:
            cr = "\r" if ln.endswith("\r") else ""
            body = ln[:-1] if cr else ln
            if body.startswith('"') and body.rstrip().endswith('"'):
                body = body.rstrip()[1:-1]
            out.append(body + cr)
        return "\n".join(out), ["every line was wrapped in an extra pair of double quotes: unwrapped before parsing"]
    return text, []


MAX_UNPACKED = 400 * 1024 * 1024


def _unwrap_gzip(data: bytes) -> tuple[bytes, int]:
    """Peel gzip layers (the cyberlab files are gzipped twice), with a size cap against decompression bombs."""
    layers = 0
    while data[:2] == b"\x1f\x8b" and layers < 4:
        with gzip.GzipFile(fileobj=__import__("io").BytesIO(data)) as g:
            data = g.read(MAX_UNPACKED + 1)
        if len(data) > MAX_UNPACKED:
            raise ValueError("unpacked log is too large")
        layers += 1
    return data, layers


def normalize_log_bytes(data: bytes) -> tuple[bytes, list[str]]:
    data, layers = _unwrap_gzip(data)
    notes = [f"unpacked {layers} extra gzip layer(s)"] if layers else []
    text = data.decode("utf-8", errors="replace")
    if looks_like_cowrie(text):
        out, st = cowrie_to_syslog(text)
        notes.append(f"Cowrie honeypot JSON: {st['events']} events converted to sshd/cowrie lines "
                     f"({sum(st['emitted'].values())} kept, {st['addresses']} hashed source ids mapped to pseudo-IPs 198.18.0.0/15)")
        return out.encode("utf-8"), notes
    fixed, more = normalize_log_text(text)
    notes += more
    return (fixed.encode("utf-8") if notes else data), notes
