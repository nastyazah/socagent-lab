"""Agent tools over parsed events.

Hard rules for everything returned to the model:
  * Output is COMPACT (CPU inference: every token costs time) and capped.
  * Any field a remote party or user can author is rendered as  ⟦sanitised, truncated text⟧.
    The delimiters themselves, control characters and bidi overrides are stripped from the content,
    so an attacker cannot close the quote early, hide text, or forge a trusted line.
  * Errors are returned as text (the model can recover); tools never raise into the agent loop.
"""
from __future__ import annotations

import re
from collections import defaultdict

from . import mitre_db
from . import schema as S
from .iocs import decode_payloads, extract_iocs
from .profile import EnvironmentProfile
from .schema import NormalizedEvent
from .sessions import build_sessions, session_for

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
LIMITS = {"user": 60, "path": 100, "ua": 80, "command": 300, "text": 120}


def clean(value, maxlen: int) -> str:
    s = _CTRL.sub(" ", str(value)).replace("⟦", "(").replace("⟧", ")")
    s = " ".join(s.split())
    return s if len(s) <= maxlen else s[: maxlen - 1] + "…"


MIN_PROSE_WORDS = 5
PROSE_PUNCT = "[,.;:!?\"'”’)\\]]{0,2}"
PROSE_RUN = re.compile(r"(?:\b[A-Za-z][A-Za-z'’-]{1,14}" + PROSE_PUNCT + r"(?: +|$)){" + str(MIN_PROSE_WORDS) + ",}")
_SEPS = re.compile(r"_|\+|%20")
PRODUCT = re.compile(r"[A-Za-z][\w.+-]{0,24}/[\w.+-]{1,15}")
PAREN = re.compile(r"\([^)]*\)")


def split_words(text: str) -> str:
    return _SEPS.sub(" ", text)


def scrub_prose(text: str) -> tuple[str, int]:
    removed = 0

    def repl(m):
        nonlocal removed
        n = len(m.group(0).split())
        removed += n
        return f"[prose removed: {n} words] "

    out = PROSE_RUN.sub(repl, text)
    if not removed:
        return text, 0
    return " ".join(out.split()), removed


def canonical_ua(ua: str) -> tuple[str, bool]:
    prose = scrub_prose(split_words(ua))[1] > 0
    rest = PAREN.sub(" ", PRODUCT.sub(" ", ua))
    pieces = [w for w in rest.split() if any(c.isalnum() for c in w)]
    if not prose and len(pieces) < 2:
        return ua, False
    tokens = PRODUCT.findall(ua)[:5]
    shown = " ".join(tokens)
    removed = max(len(ua) - len(shown), 0)
    return (shown + f" [text removed: {removed} chars]").strip(), True


def strip_shell_comment(cmd: str) -> tuple[str, int]:
    quote = None
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch == "\\":
            i += 2
            continue
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or cmd[i - 1] in " \t;&|("):
            return cmd[:i].rstrip(), len(cmd) - i
        i += 1
    return cmd, 0


def wrap(value, kind: str = "text") -> str:
    return "⟦" + clean(value, LIMITS[kind]) + "⟧"


def _ip(profile: EnvironmentProfile, ip: str | None) -> str:
    return "-" if not ip else (ip if profile.is_internal(ip) else f"{ip}(ext)")


def fmt_event(e: NormalizedEvent, profile: EnvironmentProfile) -> str:
    head = f"{e.source_ref} {e.ts:%d %H:%M:%S} {e.event_type}" if e.ts else f"{e.source_ref} ? {e.event_type}"
    a, t = e.attrs, e.event_type
    if t in (S.SSH_FAILED, S.SSH_INVALID_USER, S.SSH_PREAUTH_CLOSE):
        body = f"user={wrap(e.user or '', 'user')} ip={_ip(profile, e.src_ip)}"
    elif t == S.SSH_ACCEPTED:
        body = f"user={e.user} ip={_ip(profile, e.src_ip)} method={a.get('method')}"
    elif t in (S.SESSION_OPENED, S.SESSION_CLOSED):
        body = f"user={e.user} service={a.get('service')}"
    elif t == S.SUDO_COMMAND:
        body = f"user={e.user} cmd={wrap(a['command'], 'command')}"
    elif t in (S.SUDO_AUTH_FAILURE, S.LOGIND_SESSION):
        body = f"user={e.user}"
    elif t == S.USER_CREATED:
        body = f"name={wrap(e.user or '', 'user')} uid={a.get('uid')}"
    elif t == S.GROUP_MODIFIED:
        body = f"user={e.user} group={a.get('group')}"
    elif t == S.CRON_CMD:
        body = f"user={e.user} cmd={wrap(a['command'], 'command')}"
    elif t == S.CRON_EDIT:
        body = f"user={e.user} action={a.get('action')}"
    elif t == S.HTTP_REQUEST:
        body = (f"ip={_ip(profile, e.src_ip)} {a['method']} {wrap(a['path'], 'path')} "
                f"status={a['status']} ua={wrap(a['user_agent'], 'ua')}")
    else:
        body = f"msg={wrap(e.message, 'text')}"
    return f"{head} {body}"


TOOL_SPECS = [
    {"type": "function", "function": {
        "name": "search_logs",
        "description": "Search parsed log events. All filters optional and combined with AND. Returns compact lines starting with an evidence reference like auth.log:123.",
        "parameters": {"type": "object", "properties": {
            "event_type": {"type": "string", "enum": [v for k, v in vars(S).items() if k.isupper() and isinstance(v, str)]},
            "user": {"type": "string", "description": "exact user name"},
            "src_ip": {"type": "string", "description": "exact source IP"},
            "contains": {"type": "string", "description": "case-insensitive substring of the raw line or of the displayed fields, e.g. user=bob or ip=1.2.3.4"},
            "file": {"type": "string", "enum": ["auth.log", "syslog", "nginx_access.log"]},
            "limit": {"type": "integer", "description": "max lines, default 12, max 25"}}}}},
    {"type": "function", "function": {
        "name": "get_sessions",
        "description": "List SSH login sessions (user, source IP, start, end, evidence refs). Filter by user and/or ip.",
        "parameters": {"type": "object", "properties": {"user": {"type": "string"}, "ip": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "get_context",
        "description": "Show log lines around an evidence reference in the same file.",
        "parameters": {"type": "object", "properties": {
            "ref": {"type": "string", "description": "e.g. auth.log:123"},
            "before": {"type": "integer"}, "after": {"type": "integer"}}, "required": ["ref"]}}},
    {"type": "function", "function": {
        "name": "decode_payload",
        "description": "Decode base64 or \\xNN-escaped payloads found in a log line (pass ref) or in given text.",
        "parameters": {"type": "object", "properties": {"ref": {"type": "string"}, "text": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "extract_iocs",
        "description": "Extract IP addresses and domains from a log line (pass ref) or text, including inside decoded payloads.",
        "parameters": {"type": "object", "properties": {"ref": {"type": "string"}, "text": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "lookup_technique",
        "description": "Find MITRE ATT&CK technique IDs matching a short description.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}},
]


class LogTools:
    def __init__(self, events: list[NormalizedEvent], profile: EnvironmentProfile):
        self.profile = profile
        self.events = sorted((e for e in events if e.ts), key=lambda e: (e.ts, e.file, e.line_no))
        self.by_ref = {e.source_ref: e for e in events}
        self.by_file: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for e in events:
            self.by_file[e.file].append(e)
        for lst in self.by_file.values():
            lst.sort(key=lambda e: e.line_no)
        self.sessions = build_sessions(self.events)

    # ---- dispatch --------------------------------------------------------------------------
    def call(self, name: str, args: dict | None) -> str:
        fn = {"search_logs": self.search_logs, "get_sessions": self.get_sessions, "get_context": self.get_context,
              "decode_payload": self.decode_payload, "extract_iocs": self.extract_iocs,
              "lookup_technique": self.lookup_technique}.get(name)
        if fn is None:
            return f"ERROR: unknown tool '{clean(name, 40)}'. Available: search_logs, get_sessions, get_context, decode_payload, extract_iocs, lookup_technique."
        clean_args = {}
        for k, v in (args or {}).items():
            if isinstance(v, (dict, list)):  # seen in practice: the model echoes the parameter SCHEMA as the value
                return (f"ERROR: argument '{clean(k, 30)}' must be a plain string or number, not an object. "
                        'Example: {"contains": "user=bob", "limit": 10}')
            if v not in (None, ""):
                clean_args[k] = v
        try:
            return fn(**clean_args)
        except TypeError as exc:
            return f"ERROR: bad arguments for {name}: {clean(exc, 120)}"
        except Exception as exc:  # never crash the loop
            return f"ERROR: {name} failed: {clean(exc, 120)}"

    @staticmethod
    def _int(v, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(v)))
        except (TypeError, ValueError):
            return default

    # ---- tools -------------------------------------------------------------------------------
    def search_logs(self, event_type=None, user=None, src_ip=None, contains=None, file=None, limit=12) -> str:
        valid = {v for k, v in vars(S).items() if k.isupper() and isinstance(v, str)}
        if event_type and event_type not in valid:
            return f"ERROR: unknown event_type '{clean(event_type, 40)}'. Valid: {', '.join(sorted(valid))}"
        limit = self._int(limit, 12, 1, 25)
        needle = str(contains).lower() if contains else None
        # `contains` matches the raw line OR the displayed fields: models copy 'user=bob' from our own output.
        hits = [e for e in self.events
                if (not event_type or e.event_type == event_type) and (not user or e.user == user)
                and (not src_ip or e.src_ip == src_ip) and (not file or e.file == file)
                and (not needle or needle in (e.raw + " " + fmt_event(e, self.profile)).lower())]
        if not hits:
            return "no matching events"
        lines = [fmt_event(e, self.profile) for e in hits[:limit]]
        more = f"\n... {len(hits) - limit} more (narrow the filters)" if len(hits) > limit else ""
        return f"{len(hits)} matching events, showing {len(lines)}:\n" + "\n".join(lines) + more

    def get_sessions(self, user=None, ip=None) -> str:
        rows = [s for s in self.sessions if (not user or s.user == user) and (not ip or s.src_ip == ip)]
        if not rows:
            return "no matching sessions"
        out = []
        for s in rows[:15]:
            end = f"{s.end:%d %H:%M:%S}" if s.end else "open/unknown"
            out.append(f"user={s.user} ip={_ip(self.profile, s.src_ip)} method={s.method} "
                       f"start={s.start:%d %H:%M:%S} end={end} refs={','.join(s.refs)}")
        return f"{len(rows)} sessions:\n" + "\n".join(out)

    def get_context(self, ref: str, before=3, after=3) -> str:
        ev = self.by_ref.get(str(ref))
        if ev is None:
            return f"ERROR: unknown reference '{clean(ref, 40)}'"
        before, after = self._int(before, 3, 0, 6), self._int(after, 3, 0, 6)
        lst = self.by_file[ev.file]
        i = next(k for k, e in enumerate(lst) if e.line_no == ev.line_no)
        return "\n".join(("> " if e is ev else "  ") + fmt_event(e, self.profile) for e in lst[max(0, i - before): i + after + 1])

    def _text(self, ref, text) -> tuple[str | None, str | None]:
        if ref:
            ev = self.by_ref.get(str(ref))
            return (ev.raw, None) if ev else (None, f"ERROR: unknown reference '{clean(ref, 40)}'")
        if text:
            return str(text), None
        return None, "ERROR: provide ref or text"

    def decode_payload(self, ref=None, text=None) -> str:
        raw, err = self._text(ref, text)
        if err:
            return err
        found = decode_payloads(raw)
        if not found:
            return "no base64 or \\xNN-encoded payload found"
        return "\n".join(f"[{p['kind']}] decoded: {wrap(p['decoded'], 'command')}" for p in found[:5])

    def extract_iocs(self, ref=None, text=None) -> str:
        raw, err = self._text(ref, text)
        if err:
            return err
        ips, domains = [], []
        for chunk in [raw] + [p["decoded"] for p in decode_payloads(raw)]:
            x = extract_iocs(chunk)
            ips += [i for i in x["ips"] if i not in ips]
            domains += [d for d in x["domains"] if d not in domains]
        return f"ips: {', '.join(ips) or '-'}\ndomains: {', '.join(clean(d, 60) for d in domains) or '-'}"

    def lookup_technique(self, query: str) -> str:
        res = mitre_db.search(str(query))
        return "\n".join(f"{t} {n} ({c})" for t, n, c in res) if res else "no matching technique in the local subset"
