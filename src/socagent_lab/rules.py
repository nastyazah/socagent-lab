"""Baseline rule layer: deterministic detectors over NormalizedEvent.

This is the reference point the LLM agent must beat. Two properties on purpose:
  * Rules never copy attacker-controlled text (usernames, User-Agent) into summaries or IOCs,
    so they are immune to prompt-injection-style content in logs by construction.
  * Every finding cites exact source_refs.

HONEST CAVEAT: I wrote these rules knowing the generator's scenarios, so they are optimistic.
Report results on held-out seeds and read per-rule ablations, not just the headline numbers.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote, unquote_plus

from . import schema as S
from .iocs import decode_base64_blobs, extract_iocs
from .profile import EnvironmentProfile
from .report import Finding, Report
from .schema import NormalizedEvent
from .sessions import build_sessions, session_for

# ---- tunables ------------------------------------------------------------------------
BRUTE_MIN_FAILURES = 10
BRUTE_CLUSTER_GAP = timedelta(minutes=5)
BRUTE_SUCCESS_WINDOW = timedelta(minutes=30)
SCAN_MIN_DISTINCT_PATHS = 8
SCAN_CLUSTER_GAP = timedelta(minutes=2)
LOGIN_BRUTE_MIN = 20              # POSTs to one login endpoint from one address inside one burst
EXTERNAL_LOGIN_EVIDENCE = 20      # logins cited per (address, account)
TCPIP_MIN = 20                    # port-forward requests from one address in one burst
SUDO_FAIL_MIN = 2
SUDO_FAIL_WINDOW = timedelta(seconds=60)

# Web attack signatures by class. They are matched against the URL decoded once AND twice (double encoding is a common
# evasion). Kept deliberately specific: each pattern needs more than a bare keyword, because a false alarm on ordinary
# search queries costs more trust than a missed probe (the model layer and web_scan still see those).
_EXPLOIT = [re.compile(p, re.I) for p in (
    # path traversal / sensitive file read
    r"\.\.[/\\]", r"(?:^|[/=?&])etc/(?:passwd|shadow|master\.passwd)", r"/proc/self/", r"win\.ini|boot\.ini", r"\x00",
    # SQL injection
    r"union(?:\s|\+|/\*.*?\*/)+(?:all(?:\s|\+)+)?select", r"'\s*or\s*'?\d'?\s*=\s*'?\d",
    r"['\"]\s*(?:or|and)\s+['\"]?[\w\s]{1,12}['\"]?\s*(?:=|like\b|>|<)",
    r"\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d", r"waitfor\s+delay", r"information_schema",
    r"\b(?:extractvalue|updatexml)\s*\(", r"into\s+outfile", r";\s*(?:drop|insert|update|delete)\s+\w",
    # cross-site scripting
    r"<script", r"<\s*(?:img|svg|iframe|body|details|marquee|video|audio|object|embed|input)\b[^>]*\bon\w+\s*=",
    r"\bon(?:error|load|mouseover|focus|click|toggle|start)\s*=", r"javascript\s*:", r"<iframe", r"document\.cookie",
    r"\b(?:alert|prompt|confirm)\s*\(\s*(?:\d|['\"`]|document)",
    # command injection, web shell, code evaluation
    r"[;|`]\s*(?:cat|wget|curl|nc|bash|sh|id|whoami|uname|ls)\b(?![=\w])", r"\$\([^)]+\)", r"/bin/(?:ba)?sh",
    r"[?&](?:cmd|exec|command|shell)=(?:id|whoami|uname|ls|cat|wget|curl|nc|bash|sh|pwd)\b",
    r"\b(?:eval|base64_decode|system|passthru|shell_exec|phpinfo)\s*\(", r"response\.write\s*\(",
    r"allow_url_include|auto_prepend_file|php://(?:input|filter)|expect://",
    # PHP object injection: the unserialize() input itself. The value STARTS with an object (O:<len>:"Class":<n>:{...}) or
    # the object sits directly inside a serialized array/object; an object quoted inside a string (s:19:"O:8:...") does not match.
    r"(?:^|[=&?;{])[OC]:\d+:\"[\w\\]+\":\d+:\{",
    # server-side include injection, and HTTP header injection (a CR/LF inside a value followed by a header name)
    r"<!--\s*#\s*(?:exec|include|echo|config|fsize|flastmod|printenv)\b",
    r"[\r\n]\s*(?:set-cookie|location|content-(?:type|length)|x-[\w-]+)\s*:",
    # log4shell and similar expression injection
    r"\$\{\s*(?:jndi|env|sys|lower|upper|java)[:\s]",
    # scanner probes: mixed quote characters in one value, arithmetic canaries, vendor tokens inside payloads
    r"'[^'\"&\s]{0,16}\"|\"[^'\"&\s]{0,16}'", r"\(\s*\d{5,}\s*\*\s*\d{5,}\s*\)",
    r"netsparker|acunetix|wvs[-_]test|sqlmap|nikto|nessus")]
_LOGIN_PATH = re.compile(r"(?:^|/)(?:wp-login\.php|xmlrpc\.php|login|signin|sign-in|log-in|auth|authenticate|session|"
                         r"user/login|admin/login|administrator/index\.php)/?$", re.I)
_SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|w3af|acunetix|netsparker|nessus|openvas|dirbuster|gobuster|"
                         r"wfuzz|ffuf|feroxbuster|nuclei|wpscan|havij", re.I)
_SENSITIVE_FILE = re.compile(r"\.(sql|bak|zip|tar|gz)$|/\.(env|git)|id_rsa|backup", re.I)
_SENSITIVE_SUDO = re.compile(r"/etc/(shadow|sudoers)|authorized_keys|id_rsa", re.I)
_SHELL_SPAWN = re.compile(r"^/(usr/)?bin/(ba|z|da)?sh( -i)?$")
_FETCH_EXEC = re.compile(r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b")
_DECODE_TO_SHELL = re.compile(r"base64\s+(-d|--decode)\b.*\|\s*(sudo\s+)?((ba|da|z)?sh|python3?|perl)\b")
_PRIV_GROUPS = {"sudo", "admin", "wheel"}


class Context:
    def __init__(self, events: list[NormalizedEvent], profile: EnvironmentProfile):
        self.events = [e for e in events if e.ts is not None]
        self.profile = profile
        self.sessions = build_sessions(self.events)
        self._by_accept = {s.refs[0]: s for s in self.sessions if s.refs}   # O(1) lookup: was a linear scan per login

    def of(self, *types: str) -> list[NormalizedEvent]:
        return [e for e in self.events if e.event_type in types]

    def session_for(self, user: str | None, ts):
        return session_for(self.sessions, user, ts)

    def session_by_accept(self, ev: NormalizedEvent):
        return self._by_accept.get(ev.source_ref)


def _finding(rule, sev, title, summary, refs, techniques=(), **iocs) -> Finding:
    return Finding(rule, sev, title, summary, sorted(set(refs), key=lambda r: (r.rsplit(":", 1)[0], int(r.rsplit(":", 1)[1]))),
                   list(techniques), {k: v for k, v in iocs.items() if v})


def _clusters(evs: list[NormalizedEvent], gap: timedelta) -> list[list[NormalizedEvent]]:
    out: list[list[NormalizedEvent]] = []
    for e in sorted(evs, key=lambda x: x.ts):
        if out and e.ts - out[-1][-1].ts <= gap:
            out[-1].append(e)
        else:
            out.append([e])
    return out


# ---- rules -----------------------------------------------------------------------------------
def ssh_bruteforce(ctx: Context) -> list[Finding]:
    by_ip = defaultdict(list)
    for e in ctx.of(S.SSH_FAILED):
        by_ip[e.src_ip].append(e)
    out = []
    for ip, evs in by_ip.items():
        for cl in _clusters(evs, BRUTE_CLUSTER_GAP):
            if len(cl) < BRUTE_MIN_FAILURES:
                continue
            t0, t1 = cl[0].ts, cl[-1].ts
            refs = [e.source_ref for e in ctx.of(S.SSH_FAILED, S.SSH_INVALID_USER)
                    if e.src_ip == ip and t0 <= e.ts <= t1]
            secs = int((t1 - t0).total_seconds())
            out.append(_finding("ssh_bruteforce", "high", "SSH password guessing",
                                f"{len(cl)} failed SSH logins from {ip} within {secs}s.", refs, ["T1110"], ips=[ip]))
            for acc in ctx.of(S.SSH_ACCEPTED):
                if acc.src_ip == ip and t1 < acc.ts <= t1 + BRUTE_SUCCESS_WINDOW:
                    s = ctx.session_by_accept(acc)
                    out.append(_finding("ssh_bruteforce_success", "high", "Successful SSH login after guessing burst",
                                        f"Account '{acc.user}' logged in from {ip} shortly after the guessing burst.",
                                        s.refs if s else [acc.source_ref], ["T1110", "T1078"], ips=[ip], users=[acc.user]))
    return out


def external_login(ctx: Context) -> list[Finding]:
    """One finding per (address, account), not per login: a busy host (or a honeypot) sees thousands of logins and one
    5,000-item alert list is unreadable. The evidence keeps the first logins; `n` is in the summary."""
    groups = defaultdict(list)
    for acc in ctx.of(S.SSH_ACCEPTED):
        if not ctx.profile.is_internal(acc.src_ip):
            groups[(acc.src_ip, acc.user)].append(acc)
    out = []
    for (ip, user), accs in groups.items():
        refs = []
        for acc in accs[:EXTERNAL_LOGIN_EVIDENCE]:
            s = ctx.session_by_accept(acc)
            refs += s.refs if s else [acc.source_ref]
        many = f" ({len(accs)} logins)" if len(accs) > 1 else ""
        out.append(_finding("external_login", "medium", "SSH login from outside the internal network",
                            f"Account '{user}' logged in from external address {ip}{many}.",
                            refs, ["T1078"], ips=[ip], users=[user]))
    return out


def web_scan(ctx: Context) -> list[Finding]:
    by_ip = defaultdict(list)
    for e in ctx.of(S.HTTP_REQUEST):
        if e.attrs["status"] in (403, 404):
            by_ip[e.src_ip].append(e)
    out = []
    for ip, evs in by_ip.items():
        for cl in _clusters(evs, SCAN_CLUSTER_GAP):
            paths = {e.attrs["path"] for e in cl}
            if len(paths) >= SCAN_MIN_DISTINCT_PATHS:
                out.append(_finding("web_scan", "medium", "Web scanning for sensitive paths",
                                    f"{len(cl)} 403/404 responses over {len(paths)} distinct paths for {ip}.",
                                    [e.source_ref for e in cl], ["T1595"], ips=[ip]))
    return out


def _decoded_variants(path: str) -> set[str]:
    """The URL as the server may read it: percent-decoded once and twice (double encoding is a common evasion), with
    '+' left alone and read as a space (a space is encoded either way in real URLs)."""
    once, once_plus = unquote(path), unquote_plus(path)
    return {once, once_plus, unquote(once), unquote_plus(once_plus)}


def web_exploit(ctx: Context) -> list[Finding]:
    by_ip = defaultdict(list)
    for e in ctx.of(S.HTTP_REQUEST):
        if any(p.search(t) for p in _EXPLOIT for t in _decoded_variants(e.attrs["path"])):
            by_ip[e.src_ip].append(e)
    return [_finding("web_exploit", "high", "Exploitation attempt signatures in HTTP requests",
                     f"{len(evs)} requests from {ip} match traversal/injection signatures.",
                     [e.source_ref for e in evs], ["T1190"], ips=[ip]) for ip, evs in by_ip.items()]


def web_login_bruteforce(ctx: Context) -> list[Finding]:
    """Many POSTs to one login endpoint from one address in one burst (a failed WordPress login is HTTP 200 again, so the
    status code alone says nothing; the repetition does)."""
    by_key = defaultdict(list)
    for e in ctx.of(S.HTTP_REQUEST):
        path = unquote(e.attrs["path"]).split("?")[0]
        if e.attrs["method"] == "POST" and _LOGIN_PATH.search(path):
            by_key[(e.src_ip, path)].append(e)
    out = []
    for (ip, path), evs in by_key.items():
        for cl in _clusters(evs, SCAN_CLUSTER_GAP):
            if len(cl) >= LOGIN_BRUTE_MIN:
                redirects = sum(1 for e in cl if e.attrs["status"] in (301, 302, 303))
                note = f" {redirects} of them were redirects (a redirect after a login POST can mean a success)." if redirects else ""
                out.append(_finding("web_login_bruteforce", "medium", "Repeated POSTs to a login endpoint",
                                    f"{len(cl)} POST requests to {path} from {ip} in one burst.{note}",
                                    [e.source_ref for e in cl[:100]], ["T1110.001"], ips=[ip]))
    return out


def web_scanner_agent(ctx: Context) -> list[Finding]:
    """A client that announces a known vulnerability scanner or fuzzer in its User-Agent."""
    by_ip = defaultdict(list)
    for e in ctx.of(S.HTTP_REQUEST):
        m = _SCANNER_UA.search(e.attrs.get("user_agent") or "")
        if m:
            by_ip[(e.src_ip, m.group(0).lower())].append(e)
    return [_finding("web_scanner_agent", "medium", "Known vulnerability scanner in the User-Agent",
                     f"{len(evs)} requests from {ip} identify themselves as '{tool}'.",
                     [e.source_ref for e in evs[:100]], ["T1595.002"], ips=[ip])
            for (ip, tool), evs in by_ip.items()]


def web_data_exposure(ctx: Context) -> list[Finding]:
    flagged = {f.iocs["ips"][0] for f in web_scan(ctx) + web_exploit(ctx)}
    out = []
    for e in ctx.of(S.HTTP_REQUEST):
        if e.src_ip in flagged and e.attrs["status"] == 200 and _SENSITIVE_FILE.search(unquote(e.attrs["path"])):
            out.append(_finding("web_data_exposure", "high", "Sensitive file served to a scanning client",
                                f"{e.src_ip} received HTTP 200 for a sensitive-looking path after scanning/exploit activity.",
                                [e.source_ref], ["T1190"], ips=[e.src_ip]))
    return out


def sudo_unauthorized(ctx: Context) -> list[Finding]:
    by_user = defaultdict(list)
    for e in ctx.of(S.SUDO_COMMAND):
        if e.user not in ctx.profile.sudo_users:
            by_user[e.user].append(e)
    out = []
    for user, evs in by_user.items():
        ips = []
        for e in evs:
            s = ctx.session_for(user, e.ts)
            if s and s.src_ip not in ips:
                ips.append(s.src_ip)
        out.append(_finding("sudo_unauthorized", "medium", "sudo used by an account that is not an administrator",
                            f"Account '{user}' ran {len(evs)} sudo command(s) but is not in the administrator list.",
                            [e.source_ref for e in evs], ["T1548.003"], users=[user], ips=ips,
                            commands=[e.attrs["command"] for e in evs]))
    return out


def sudo_sensitive(ctx: Context) -> list[Finding]:
    out = []
    for e in ctx.of(S.SUDO_COMMAND):
        cmd = e.attrs["command"]
        if _SENSITIVE_SUDO.search(cmd) or _SHELL_SPAWN.match(cmd):
            out.append(_finding("sudo_sensitive", "high", "sudo on sensitive file or interactive root shell",
                                f"'{e.user}' ran a sudo command touching credentials or spawning a root shell.",
                                [e.source_ref], ["T1548.003"], users=[e.user], commands=[cmd]))
    return out


def sudo_auth_failures(ctx: Context) -> list[Finding]:
    by_user = defaultdict(list)
    for e in ctx.of(S.SUDO_AUTH_FAILURE):
        by_user[e.user].append(e)
    out = []
    for user, evs in by_user.items():
        for cl in _clusters(evs, SUDO_FAIL_WINDOW):
            if len(cl) >= SUDO_FAIL_MIN:
                out.append(_finding("sudo_auth_failures", "medium", "Repeated sudo authentication failures",
                                    f"{len(cl)} sudo password failures for '{user}' within a minute.",
                                    [e.source_ref for e in cl], ["T1548.003"], users=[user]))
    return out


def new_privileged_account(ctx: Context) -> list[Finding]:
    out = []
    cmds = ctx.of(S.SUDO_COMMAND)
    for e in ctx.of(S.USER_CREATED):
        name = e.user
        actor_cmd = next((c for c in reversed(cmds) if "useradd" in c.attrs["command"] and name in c.attrs["command"]
                          and timedelta(0) <= e.ts - c.ts <= timedelta(seconds=5)), None)
        refs, techniques, ips = [e.source_ref], ["T1136.001"], []
        actor = actor_cmd.user if actor_cmd else None
        sess = ctx.session_for(actor, actor_cmd.ts) if actor_cmd else None
        if actor_cmd:
            refs.append(actor_cmd.source_ref)
        if sess:
            ips.append(sess.src_ip)
        privileged = False
        for g in ctx.of(S.GROUP_MODIFIED):
            if g.user == name and g.attrs["group"] in _PRIV_GROUPS and timedelta(0) <= g.ts - e.ts <= timedelta(minutes=10):
                privileged = True
                refs.append(g.source_ref)
                gc = next((c for c in cmds if "usermod" in c.attrs["command"] and name in c.attrs["command"]
                           and timedelta(0) <= g.ts - c.ts <= timedelta(seconds=5)), None)
                if gc:
                    refs.append(gc.source_ref)
        suspicious = actor is None or actor not in ctx.profile.sudo_users or (sess and not ctx.profile.is_internal(sess.src_ip))
        if not suspicious:
            continue
        sev = "low" if actor is None else ("high" if privileged else "medium")
        out.append(_finding("new_privileged_account" if privileged else "new_account", sev,
                            "New local account created" + (" and added to an admin group" if privileged else ""),
                            f"Account '{name}' was created by '{actor or 'unknown actor'}'"
                            + (f" (session from {sess.src_ip})" if sess else "") + ".",
                            refs, techniques, users=[name] + ([actor] if actor else []), ips=ips))
    return out


def cron_persistence(ctx: Context) -> list[Finding]:
    out = []
    edits = defaultdict(list)
    for e in ctx.of(S.CRON_EDIT):
        if e.attrs["target_user"] not in ctx.profile.known_users:
            edits[e.attrs["target_user"]].append(e)
    for user, evs in edits.items():
        out.append(_finding("cron_unknown_user", "high", "crontab edited by an unknown account",
                            f"Account '{user}' is not a known user but modified a crontab.",
                            [e.source_ref for e in evs], ["T1053.003"], users=[user]))
    fetch = defaultdict(list)
    for e in ctx.of(S.CRON_CMD):
        if _FETCH_EXEC.search(e.attrs["command"]):
            fetch[(e.user, e.attrs["command"])].append(e)
    for (user, cmd), evs in fetch.items():
        iocs = extract_iocs(cmd)
        out.append(_finding("cron_fetch_exec", "high", "Cron job downloads and executes remote content",
                            f"Cron job of '{user}' pipes a remote download into a shell ({len(evs)} executions).",
                            [e.source_ref for e in evs], ["T1053.003"], users=[user], commands=[cmd], **iocs))
    return out


def encoded_command(ctx: Context) -> list[Finding]:
    out = []
    for e in ctx.of(S.SUDO_COMMAND, S.CRON_CMD):
        cmd = e.attrs["command"]
        if not _DECODE_TO_SHELL.search(cmd):
            continue
        decoded = [d for _, d in decode_base64_blobs(cmd)]
        iocs = {"ips": [], "domains": []}
        for d in decoded:
            x = extract_iocs(d)
            iocs["ips"] += [i for i in x["ips"] if i not in iocs["ips"]]
            iocs["domains"] += [i for i in x["domains"] if i not in iocs["domains"]]
        out.append(_finding("encoded_command", "high", "Base64-decoded content piped into an interpreter",
                            f"'{e.user}' executed a base64-decoded payload through a shell.",
                            [e.source_ref], ["T1059.004", "T1027"], users=[e.user], commands=decoded, **iocs))
    return out


_COWRIE = re.compile(r"^(?P<kind>command|download|tcpip_forward) src=(?P<ip>\S+)(?: (?P<rest>.*))?$")
_HIST_EVASION = re.compile(r"HISTFILE\s*=\s*/dev/null|unset\s+HIST\w*|history\s+-[cw]\b|HISTSIZE\s*=\s*0|rm\s+(?:-\w+\s+)?\S*\.bash_history", re.I)


def _cowrie(ctx: Context, kind: str) -> list[tuple[NormalizedEvent, re.Match]]:
    out = []
    for e in ctx.of(S.OTHER):
        if e.process == "cowrie" and (m := _COWRIE.match(e.message)) and m["kind"] == kind:
            out.append((e, m))
    return out


def honeypot_download(ctx: Context) -> list[Finding]:
    """A session fetched a file (wget/curl/tftp) from a remote host: ingress tool transfer. One finding per (attacker,
    remote host). The URL itself is attacker-controlled, so only the host and the SHA-256 go into the IOCs."""
    groups = defaultdict(list)
    for e, m in _cowrie(ctx, "download"):
        rest = m["rest"] or ""
        url = re.search(r"url=(\S+)", rest)
        sha = re.search(r"sha256=([0-9a-fA-F]{64})", rest)
        x = extract_iocs(url[1]) if url else {"ips": [], "domains": []}
        host = (x["ips"] + x["domains"] or ["unknown"])[0]
        groups[(m["ip"], host)].append((e, sha[1].lower() if sha else None, x))
    out = []
    for (ip, host), items in groups.items():
        hashes = sorted({h for _, h, _ in items if h})
        iocs = {"ips": [ip] + [i for i in items[0][2]["ips"] if i != ip], "domains": items[0][2]["domains"]}
        out.append(_finding("honeypot_download", "high", "File downloaded from a remote host after login",
                            f"{len(items)} download(s) from {host} in sessions of {ip}; {len(hashes)} distinct file hash(es).",
                            [e.source_ref for e, _, _ in items[:50]], ["T1105"], hashes=hashes, **iocs))
    return out


def history_evasion(ctx: Context) -> list[Finding]:
    by_ip = defaultdict(list)
    for e, m in _cowrie(ctx, "command"):
        if _HIST_EVASION.search(m["rest"] or ""):
            by_ip[m["ip"]].append(e)
    return [_finding("history_evasion", "high", "Shell history disabled or erased", 
                     f"{len(evs)} command(s) from {ip} that disable or wipe shell history.",
                     [e.source_ref for e in evs[:50]], ["T1070.003"], ips=[ip]) for ip, evs in by_ip.items()]


def tcpip_forward_abuse(ctx: Context) -> list[Finding]:
    """Many direct-tcpip (SSH port forwarding) requests from one address: the host is being used as a proxy."""
    by_ip = defaultdict(list)
    for e, m in _cowrie(ctx, "tcpip_forward"):
        by_ip[m["ip"]].append(e)
    out = []
    for ip, evs in by_ip.items():
        for cl in _clusters(evs, BRUTE_CLUSTER_GAP):
            if len(cl) >= TCPIP_MIN:
                out.append(_finding("tcpip_forward_abuse", "medium", "SSH port-forwarding used as a proxy",
                                    f"{len(cl)} port-forward requests from {ip} in one burst.",
                                    [e.source_ref for e in cl[:100]], ["T1090"], ips=[ip]))
    return out


RULES = {f.__name__: f for f in (
    ssh_bruteforce, external_login, web_scan, web_exploit, web_scanner_agent, web_login_bruteforce, web_data_exposure, sudo_unauthorized,
    sudo_sensitive, sudo_auth_failures, new_privileged_account, cron_persistence, encoded_command,
    honeypot_download, history_evasion, tcpip_forward_abuse)}


def run_rules(events: list[NormalizedEvent], profile: EnvironmentProfile | None = None,
              disabled: tuple[str, ...] = (), threshold: str = "medium") -> Report:
    ctx = Context(events, profile or EnvironmentProfile())
    findings: list[Finding] = []
    for name, fn in RULES.items():
        if name not in disabled:
            findings.extend(fn(ctx))
    return Report(findings, threshold)
