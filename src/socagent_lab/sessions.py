"""Session reconstruction: ties sudo/cron activity back to the SSH login (and source IP) behind it."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from . import schema as S
from .schema import NormalizedEvent


@dataclass
class Session:
    pid: int | None
    user: str
    src_ip: str
    method: str | None
    start: datetime
    end: datetime | None
    refs: list[str] = field(default_factory=list)  # accepted, opened, closed lines


def build_sessions(events: list[NormalizedEvent]) -> list[Session]:
    opened: dict[tuple, list[NormalizedEvent]] = {}
    closed: dict[tuple, list[NormalizedEvent]] = {}
    for e in events:
        if e.process == "sshd" and e.attrs.get("service") == "sshd":
            key = (e.pid, e.user)
            if e.event_type == S.SESSION_OPENED:
                opened.setdefault(key, []).append(e)
            elif e.event_type == S.SESSION_CLOSED:
                closed.setdefault(key, []).append(e)
    sessions = []
    for e in events:
        if e.event_type != S.SSH_ACCEPTED or e.ts is None:
            continue
        key = (e.pid, e.user)
        op = next((x for x in opened.get(key, []) if x.ts and x.ts >= e.ts), None)
        cl = next((x for x in closed.get(key, []) if x.ts and x.ts >= e.ts), None)
        refs = [e.source_ref] + [x.source_ref for x in (op, cl) if x]
        sessions.append(Session(e.pid, e.user, e.src_ip, e.attrs.get("method"), e.ts, cl.ts if cl else None, refs))
    return sorted(sessions, key=lambda s: s.start)


def session_for(sessions: list[Session], user: str | None, ts: datetime | None) -> Session | None:
    """The most recently started session of `user` that was active at `ts`."""
    if not user or ts is None:
        return None
    live = [s for s in sessions if s.user == user and s.start <= ts and (s.end is None or ts <= s.end)]
    return max(live, key=lambda s: s.start) if live else None
