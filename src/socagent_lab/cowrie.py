"""Cowrie honeypot JSON -> syslog-style lines the existing parser already understands.

Why an adapter and not a new parser: parser.py is part of the pipeline fingerprint and already handles sshd lines.
Cowrie's login events map 1:1 onto sshd's, so the whole SSH rule layer (brute force, success after burst, external
login) works unchanged. Honeypot-only behaviour (commands, downloads, port forwarding) is emitted as `cowrie[...]`
lines; the parser keeps them as event_type=other and the honeypot_* rules read them.

Format seen in the public "cyberlab" dataset: a JSON array of {session_id: [event, ...]} objects, usually gzip-wrapped
twice. Plain Cowrie JSON lines (one event per line) are accepted as well.

Source addresses in that dataset are SHA-256 identifiers, not IPs. They are mapped to stable pseudo-addresses in
198.18.0.0/15 (RFC 2544 benchmark range, never a real host), so one attacker stays one address across files.
Attacker-controlled text (usernames, commands, URLs) is stripped of control characters and whitespace before it is
written into a line, so it cannot forge extra log lines.
"""
from __future__ import annotations

import hashlib
import json
import re

_CTRL = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_WS = re.compile(r"\s+")
HOST = "honeypot"


def looks_like_cowrie(text: str) -> bool:
    head = text[:4000]
    return '"eventid"' in head and "cowrie." in head and head.lstrip()[:1] in "[{"


def _events(text: str) -> list[dict]:
    text = text.strip()
    out: list[dict] = []
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    except ValueError:                      # JSON lines
        items = []
        for ln in text.split("\n"):
            try:
                items.append(json.loads(ln))
            except ValueError:
                continue
    for it in items:
        if not isinstance(it, dict):
            continue
        if "eventid" in it:
            out.append(it)
        else:                                # {session_id: [events]}
            for evs in it.values():
                if isinstance(evs, list):
                    out.extend(e for e in evs if isinstance(e, dict) and "eventid" in e)
    return out


def _clean(value, limit: int = 2000, keep_spaces: bool = False) -> str:
    """Control characters (newlines, NUL, U+2028...) always go: they could forge extra log lines. Whitespace becomes '_'
    for fields that must stay one token (user names, URLs); commands keep single spaces."""
    text = _CTRL.sub(" ", str(value or ""))
    return (_WS.sub(" " if keep_spaces else "_", text).strip())[:limit] or "-"


class _Addr:
    """Stable pseudo-IP per identifier; collisions are resolved by probing, never merged."""
    def __init__(self) -> None:
        self.by_id: dict[str, str] = {}
        self.used: set[int] = set()

    def get(self, ident: str | None) -> str:
        ident = ident or "unknown"
        if ident in self.by_id:
            return self.by_id[ident]
        n = int(hashlib.sha256(ident.encode()).hexdigest()[:8], 16) % (2 ** 17)
        while n in self.used:
            n = (n + 1) % (2 ** 17)
        self.used.add(n)
        ip = f"198.{18 + (n >> 16)}.{(n >> 8) & 255}.{n & 255}"
        self.by_id[ident] = ip
        return ip


def cowrie_to_syslog(text: str) -> tuple[str, dict]:
    """Return (auth.log style text, stats). Lines are sorted by time."""
    events = _events(text)
    addr = _Addr()
    port: dict[str, int] = {}
    pid: dict[str, int] = {}
    for e in events:
        sid = str(e.get("session_id"))
        pid.setdefault(sid, 1000 + len(pid))
        if e.get("eventid") == "cowrie.session.connect" and e.get("src_port"):
            port[sid] = int(e["src_port"])
    rows: list[tuple[str, int, str]] = []
    kinds: dict[str, int] = {}
    for i, e in enumerate(events):
        ev, ts, sid = e.get("eventid", ""), e.get("timestamp"), str(e.get("session_id"))
        if not ts:
            continue
        ip, p, prt = addr.get(e.get("src_ip_identifier")), pid[sid], port.get(sid, 22)
        pre = f"{ts} {HOST} "
        line = None
        if ev == "cowrie.login.failed":
            line = f"{pre}sshd[{p}]: Failed password for invalid user {_clean(e.get('username'), 64)} from {ip} port {prt} ssh2"
        elif ev == "cowrie.login.success":
            line = f"{pre}sshd[{p}]: Accepted password for {_clean(e.get('username'), 64)} from {ip} port {prt} ssh2"
        elif ev in ("cowrie.command.success", "cowrie.command.failed", "cowrie.command.input"):
            line = f"{pre}cowrie[{p}]: command src={ip} {_clean(e.get('input') or str(e.get('message', '')).split(': ', 1)[-1], keep_spaces=True)}"
        elif ev == "cowrie.session.file_download":
            line = f"{pre}cowrie[{p}]: download src={ip} url={_clean(e.get('url'))} sha256={_clean(e.get('shasum'), 64)}"
        elif ev == "cowrie.direct-tcpip.request":
            line = f"{pre}cowrie[{p}]: tcpip_forward src={ip}"
        if line:
            kinds[ev] = kinds.get(ev, 0) + 1
            rows.append((ts, i, line))
    rows.sort()
    return "\n".join(r[2] for r in rows) + ("\n" if rows else ""), {"events": len(events), "emitted": kinds,
                                                                 "addresses": len(addr.by_id)}
