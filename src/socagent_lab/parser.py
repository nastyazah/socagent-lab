"""Log parser -> NormalizedEvent.

Security-relevant design choices (each has a test):
  * Regexes are ANCHORED at the end of the line. Attacker-controlled text (a username like
    'x from 9.9.9.9 port 1') sits in the middle of sshd lines, so the real 'from <ip> port <n>'
    is always the LAST occurrence; greedy matching on the user field picks the right one.
  * Files are split on '\\n' only (one trailing '\\r' of a CRLF ending is dropped). str.splitlines() also splits on \\r, \\x0b, \\u2028 ... which an
    attacker can plant in a log field, shifting every later line number away from the labels.
  * Invalid bytes are replaced, not fatal: real logs contain binary junk.
  * Timestamps are UTC-aware. syslog has no year/zone: `year` is a parameter, rollover is handled,
    the zone is ASSUMED to be UTC (real deployments must configure this).
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import schema as S
from .schema import NormalizedEvent

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_SYSLOG_ISO = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?) (?P<host>\S+) "
    r"(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_ISO_PARTS = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?$")
_SSHD_NAMES = {"sshd", "sshd-session", "sshd-auth"}
_NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>.*?) (?P<proto>HTTP/[\d.]+)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>.*)"$')

_SSH_FAILED = re.compile(r"^Failed password for (?P<inv>invalid user )?(?P<user>.+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$")
_SSH_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port (?P<port>\d+))?$")
_SSH_ACCEPTED = re.compile(r"^Accepted (?P<method>publickey|password) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2(?:: (?P<key>.+))?$")
_SSH_PREAUTH = re.compile(r"^Connection closed by (?:(?:invalid|authenticating) user (?P<user>.+) )?(?P<ip>\S+) port (?P<port>\d+) \[preauth\]$")
_SSH_PREAUTH_NOPORT = re.compile(r"^Connection closed by (?:invalid user (?P<user>.+) )?(?P<ip>[0-9a-fA-F:.]+) \[preauth\]$")
_SESSION = re.compile(r"^pam_unix\((?P<svc>[\w-]+):session\): session (?P<state>opened|closed) for user (?P<user>[^\s(]+)(?:\(uid=(?P<uid>\d+)\))?(?: by (?P<by>.*))?$")
_LOGIND = re.compile(r"^New session (?P<id>\d+) of user (?P<user>\S+)\.$")
_SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<n>\d+) incorrect password attempts? ; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$")
_SUDO_AUTHFAIL = re.compile(r"^pam_unix\(sudo:auth\): authentication failure; logname=(?P<logname>\S+) uid=(?P<uid>\d+) euid=(?P<euid>\d+) tty=(?P<tty>\S+) ruser=(?P<ruser>\S*) rhost=(?P<rhost>\S*)\s+user=(?P<user>\S+)$")
_USERADD = re.compile(r"^new user: name=(?P<name>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]+), shell=(?P<shell>[^,]+)(?:, from=(?P<frm>.+))?$")
_USERMOD = re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'$")
_CRON_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$")
_CRONTAB = re.compile(r"^\((?P<user>[^)]+)\) (?P<action>BEGIN EDIT|REPLACE|END EDIT|LIST|DELETE) \((?P<target>[^)]+)\)$")


def _iso_ts(text: str) -> datetime | None:
    m = _ISO_PARTS.match(text)
    if not m:
        return None
    y, mo, d, h, mi, sec, frac, zone = m.groups()
    micro = int((frac or "0").ljust(6, "0")[:6])
    tz = timezone.utc
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        tz = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
    try:
        return datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec), micro, tzinfo=tz).astimezone(timezone.utc)
    except ValueError:
        return None


def _ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


class _YearTracker:
    """syslog lines carry no year: start from `year`, bump it when the month wraps Dec -> Jan."""
    def __init__(self, year: int):
        self.year, self.prev = year, None

    def ts(self, mon: str, day: str, hms: str) -> datetime | None:
        m = _MONTHS[mon]
        if self.prev is not None and self.prev - m > 6:
            self.year += 1
        self.prev = m
        try:
            return datetime.strptime(f"{self.year} {m} {day} {hms}", "%Y %m %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:  # e.g. Feb 29 in a non-leap year
            return None


def _classify(ev: NormalizedEvent, msg: str) -> None:
    """Fill event_type/user/src_ip/attrs from the process + message. Mutates ev."""
    proc = ev.process
    if proc in _SSHD_NAMES:
        if (m := _SSH_FAILED.match(msg)) and _ip(m["ip"]):
            ev.event_type, ev.user, ev.src_ip = S.SSH_FAILED, m["user"], _ip(m["ip"])
            ev.attrs = {"port": int(m["port"]), "invalid_user": bool(m["inv"])}
            ev.untrusted = ["user"]
        elif (m := _SSH_INVALID.match(msg)) and _ip(m["ip"]):
            ev.event_type, ev.user, ev.src_ip = S.SSH_INVALID_USER, m["user"], _ip(m["ip"])
            ev.attrs = {"port": int(m["port"]) if m["port"] else None}
            ev.untrusted = ["user"]
        elif (m := _SSH_ACCEPTED.match(msg)) and _ip(m["ip"]):
            ev.event_type, ev.user, ev.src_ip = S.SSH_ACCEPTED, m["user"], _ip(m["ip"])
            ev.attrs = {"port": int(m["port"]), "method": m["method"], "key": m["key"]}
        elif ((m := _SSH_PREAUTH.match(msg)) or (m := _SSH_PREAUTH_NOPORT.match(msg))) and _ip(m["ip"]):
            ev.event_type, ev.user, ev.src_ip = S.SSH_PREAUTH_CLOSE, m["user"], _ip(m["ip"])
            ev.attrs = {"port": int(m["port"]) if "port" in m.groupdict() and m["port"] else None}
            ev.untrusted = ["user"] if m["user"] else []
        elif m := _SESSION.match(msg):
            _session(ev, m)
    elif proc == "sudo":
        if m := _SUDO_CMD.match(msg):
            ev.event_type, ev.user = S.SUDO_COMMAND, m["user"]
            ev.attrs = {"tty": m["tty"], "pwd": m["pwd"], "target_user": m["target"], "command": m["cmd"],
                        "failed_attempts": int(m["n"]) if m["n"] else 0}
            ev.untrusted = ["command"]
        elif m := _SUDO_AUTHFAIL.match(msg):
            ev.event_type, ev.user = S.SUDO_AUTH_FAILURE, m["user"]
            ev.attrs = {"tty": m["tty"], "logname": m["logname"], "rhost": m["rhost"]}
        elif m := _SESSION.match(msg):
            _session(ev, m)
    elif proc == "systemd-logind" and (m := _LOGIND.match(msg)):
        ev.event_type, ev.user, ev.attrs = S.LOGIND_SESSION, m["user"], {"session_id": int(m["id"])}
    elif proc == "useradd" and (m := _USERADD.match(msg)):
        ev.event_type, ev.user = S.USER_CREATED, m["name"]
        ev.attrs = {k: m[k] for k in ("uid", "gid", "home", "shell", "frm") if m[k]}
    elif proc == "usermod" and (m := _USERMOD.match(msg)):
        ev.event_type, ev.user, ev.attrs = S.GROUP_MODIFIED, m["user"], {"group": m["group"]}
    elif proc == "CRON" and (m := _CRON_CMD.match(msg)):
        ev.event_type, ev.user, ev.attrs = S.CRON_CMD, m["user"], {"command": m["cmd"]}
        ev.untrusted = ["command"]
    elif proc == "crontab" and (m := _CRONTAB.match(msg)):
        ev.event_type, ev.user = S.CRON_EDIT, m["user"]
        ev.attrs = {"action": m["action"], "target_user": m["target"]}
    elif proc == "systemd":
        ev.event_type = S.SERVICE_EVENT


def _session(ev: NormalizedEvent, m: re.Match) -> None:
    ev.event_type = S.SESSION_OPENED if m["state"] == "opened" else S.SESSION_CLOSED
    ev.user = m["user"]
    ev.attrs = {"service": m["svc"], "uid": int(m["uid"]) if m["uid"] else None, "by": m["by"]}


def _parse_syslog_line(file: str, n: int, line: str, years: _YearTracker) -> NormalizedEvent:
    ref = f"{file}:{n}"
    m = _SYSLOG.match(line)
    ts = None
    if m:
        ts = years.ts(m["mon"], m["day"], m["time"])
    else:
        m = _SYSLOG_ISO.match(line)
        if m:
            ts = _iso_ts(m["iso"])
    if not m:
        return NormalizedEvent(ref, file, n, None, None, None, None, S.UNPARSED, message=line, raw=line)
    ev = NormalizedEvent(ref, file, n, ts, m["host"], m["proc"],
                         int(m["pid"]) if m["pid"] else None, S.OTHER, message=m["msg"], raw=line)
    _classify(ev, m["msg"])
    return ev


def _parse_nginx_line(file: str, n: int, line: str) -> NormalizedEvent:
    ref = f"{file}:{n}"
    m = _NGINX.match(line)
    if not m or not _ip(m["ip"]):
        return NormalizedEvent(ref, file, n, None, None, "nginx", None, S.UNPARSED, message=line, raw=line)
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        ts = None
    return NormalizedEvent(
        ref, file, n, ts, None, "nginx", None, S.HTTP_REQUEST, src_ip=_ip(m["ip"]),
        message=f'{m["method"]} {m["path"]} -> {m["status"]}', raw=line,
        attrs={"method": m["method"], "path": m["path"], "status": int(m["status"]),
               "size": None if m["size"] == "-" else int(m["size"]), "referer": m["ref"], "user_agent": m["ua"]},
        untrusted=["path", "referer", "user_agent"])


def read_lines(path: Path) -> list[str]:
    """Split on '\\n' ONLY (see module docstring)."""
    with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
        text = f.read()
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines]


def parse_file(path: Path, year: int = 2026) -> list[NormalizedEvent]:
    name, years = path.name, _YearTracker(year)
    out = []
    for n, line in enumerate(read_lines(path), start=1):
        out.append(_parse_nginx_line(name, n, line) if name == "nginx_access.log"
                   else _parse_syslog_line(name, n, line, years))
    return out


def parse_run(run_dir: Path, year: int = 2026) -> list[NormalizedEvent]:
    """All known log files of a run, merged and sorted by time (unparsed lines last)."""
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise FileNotFoundError(f"run directory not found: {run_dir}")
    events: list[NormalizedEvent] = []
    found = 0
    for fname in ("auth.log", "syslog", "nginx_access.log"):
        p = run_dir / fname
        if p.exists():
            found += 1
            events.extend(parse_file(p, year))
    if not found:  # an empty result here once silently fed an agent zero events
        raise FileNotFoundError(f"no auth.log / syslog / nginx_access.log in {run_dir}")
    far = datetime.max.replace(tzinfo=timezone.utc)
    events.sort(key=lambda e: (e.ts or far, e.file, e.line_no))
    return events


def write_jsonl(events: list[NormalizedEvent], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e.to_json(), ensure_ascii=False) + "\n")


def summarize(events: list[NormalizedEvent]) -> Counter:
    return Counter(e.event_type for e in events)
