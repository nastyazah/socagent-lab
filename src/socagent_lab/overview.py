"""Deterministic triage overview given to the agent up front (what a SIEM dashboard would show).

It contains COUNTS and LISTS, never verdicts. Without it a 3B model on CPU would burn its few tool calls
just discovering what exists. Switchable (--no-overview) so its contribution can be measured by ablation.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from . import schema as S
from .profile import EnvironmentProfile
from .iocs import decode_payloads
from .schema import NormalizedEvent
from .sessions import build_sessions, session_for
from .tools import _ip, fmt_event, wrap

_ROUTINE_CRON = re.compile(r"run-parts --report|debian-sa1")
MAX_LIST = 12


def _cap(lines: list[str], n: int, hint: str) -> list[str]:
    return lines[:n] + ([f"  ... {len(lines) - n} more ({hint})"] if len(lines) > n else [])


def build_overview(events: list[NormalizedEvent], profile: EnvironmentProfile, enrich: bool = True) -> str:
    """enrich=True adds two harness-side facts: failed logins before each success (same IP) and decoded payload previews."""
    evs = sorted((e for e in events if e.ts), key=lambda e: (e.ts, e.file, e.line_no))
    if not evs:
        return "No parsed events."
    sessions = build_sessions(evs)
    L = []
    per_file = Counter(e.file for e in evs)
    L.append(f"Window {evs[0].ts:%Y-%m-%d %H:%M}..{evs[-1].ts:%Y-%m-%d %H:%M} UTC. Events: "
             + ", ".join(f"{f} {n}" for f, n in sorted(per_file.items())) + ".")

    fails = [e for e in evs if e.event_type == S.SSH_FAILED]
    if fails:
        by_ip = defaultdict(list)
        for e in fails:
            by_ip[e.src_ip].append(e)
        L.append(f"SSH failed passwords: {len(fails)} attempts from {len(by_ip)} source IPs. Top sources:")
        for ip, es in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:5]:
            L.append(f"  {_ip(profile, ip)}: {len(es)} attempts, {es[0].ts:%d %H:%M}..{es[-1].ts:%d %H:%M}, "
                     f"{len({e.user for e in es})} distinct names tried")
        ranked = sorted(by_ip.items(), key=lambda kv: -len(kv[1]))
        if len(ranked) > 5:
            rest = ranked[5:35]
            L.append("  other sources: " + ", ".join(f"{_ip(profile, ip)} x{len(es)}" for ip, es in rest)
                     + (f" (+{len(ranked) - 35} more)" if len(ranked) > 35 else ""))
        top = Counter(e.user for e in fails).most_common(3)
        L.append("  most targeted names: " + ", ".join(f"{wrap(u, 'user')} x{n}" for u, n in top))
    else:
        L.append("SSH failed passwords: none.")

    ok = [e for e in evs if e.event_type == S.SSH_ACCEPTED]
    L.append(f"SSH successful logins: {len(ok)}.")
    def login_row(e):
        row = f"  {e.source_ref} {e.ts:%d %H:%M:%S} user={e.user} ip={_ip(profile, e.src_ip)} method={e.attrs.get('method')}"
        prior = sum(1 for f in fails if f.src_ip == e.src_ip and f.ts < e.ts)
        return row + (f" prior_failed_logins_from_this_ip={prior}" if enrich and prior else "")
    L += _cap([login_row(e) for e in ok], MAX_LIST, "use get_sessions")

    sudo = [e for e in evs if e.event_type == S.SUDO_COMMAND]
    L.append(f"sudo commands: {len(sudo)}. Administrators allowed: {', '.join(sorted(profile.sudo_users)) or 'none'}.")
    rows = []
    for e in sudo:
        s = session_for(sessions, e.user, e.ts)
        via = f" via {_ip(profile, s.src_ip)}" if s else ""
        dec = decode_payloads(e.attrs["command"]) if enrich else []
        extra = f" decoded={wrap(dec[0]['decoded'], 'command')}" if dec else ""
        rows.append("  " + fmt_event(e, profile).replace(f"{e.event_type} ", "", 1) + via + extra)
    L += _cap(rows, 15, "use search_logs event_type=sudo_command")
    af = Counter(e.user for e in evs if e.event_type == S.SUDO_AUTH_FAILURE)
    if af:
        L.append("sudo password failures: " + ", ".join(f"{u} x{n}" for u, n in af.items()))

    created = [e for e in evs if e.event_type in (S.USER_CREATED, S.GROUP_MODIFIED)]
    if created:
        L.append("Account changes:")
        L += _cap(["  " + fmt_event(e, profile) for e in created], 8, "use search_logs")

    edits = [e for e in evs if e.event_type == S.CRON_EDIT and e.attrs.get("action") == "REPLACE"]
    cron = Counter((e.user, e.attrs["command"]) for e in evs
                   if e.event_type == S.CRON_CMD and not _ROUTINE_CRON.search(e.attrs["command"]))
    if edits or cron:
        L.append("Cron activity (non-routine):")
        L += [f"  crontab changed: {e.source_ref} user={e.user}" for e in edits[:5]]
        L += _cap([f"  {n}x user={u} cmd={wrap(c, 'command')}" for (u, c), n in cron.items()], 6, "use search_logs")

    http = [e for e in evs if e.event_type == S.HTTP_REQUEST]
    if http:
        ips = {e.src_ip for e in http}
        L.append(f"HTTP: {len(http)} requests from {len(ips)} IPs.")
        err = defaultdict(list)
        for e in http:
            if e.attrs["status"] >= 400:
                err[e.src_ip].append(e)
        heavy = [(ip, es) for ip, es in err.items() if len(es) >= 5]
        for ip, es in sorted(heavy, key=lambda kv: -len(kv[1]))[:5]:
            L.append(f"  {_ip(profile, ip)}: {len(es)} error responses (4xx/5xx), {len({e.attrs['path'] for e in es})} distinct paths")
        if not heavy:
            L.append("  no source with 5+ error responses.")
    return "\n".join(L)
