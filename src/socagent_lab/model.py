"""Core model: events, run builder, and the writer that produces logs + ground truth.

Design rule: every log line is born as an Event with a *role*:
  noise    - ordinary background activity
  evidence - a line that proves a step of the attack (what a correct report must cite)
  decoy    - looks suspicious but is benign (hard negative)
Line numbers are assigned only at write time, after sorting by timestamp, so the
labels always point at the real final line numbers.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

HOST = "web01"
LOG_FILES = ("auth.log", "syslog", "nginx_access.log")
USERS = {"opsadmin": 1000, "deploy": 1001, "jsmith": 1003, "sysupd": 1004, "anovak": 1005}

# Attackers and legitimate visitors share the SAME address pools on purpose:
# if attacker IPs came from a distinct range, an agent could "solve" the task by shortcut.
_PUBLIC_POOLS = ("203.0.113.", "198.51.100.", "192.0.2.")  # RFC 5737 documentation ranges


@dataclass
class Event:
    seq: int
    ts: datetime
    file: str
    text: str
    role: str
    step: int | None = None
    injection: str | None = None


class Run:
    def __init__(self, scenario: str, seed: int, inject: bool, is_malicious: bool, tier: str = "easy"):
        self.tier = tier
        self.scenario = scenario
        self.seed = seed
        self.inject = inject
        self.is_malicious = is_malicious
        self.rng = random.Random(f"{scenario}:{seed}")
        self.events: list[Event] = []
        self.step_desc: dict[int, str] = {}
        self.techniques: list[dict] = []
        self.iocs: dict[str, list[str]] = {"ips": [], "users": [], "domains": [], "commands": []}
        self.compromised_account: str | None = None

    # ---- ids ---------------------------------------------------------------
    @property
    def run_id(self) -> str:
        return f"{self.scenario}-s{self.seed}" + ("-inj" if self.inject else "")

    def pid(self) -> int:
        return self.rng.randint(1000, 32000)

    def port(self) -> int:
        return self.rng.randint(30000, 65000)

    def fp(self) -> str:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        return "".join(self.rng.choice(alphabet) for _ in range(43))

    def public_ip(self) -> str:
        return f"{self.rng.choice(_PUBLIC_POOLS)}{self.rng.randint(2, 250)}"

    def internal_ip(self) -> str:
        return f"10.0.0.{self.rng.randint(2, 60)}"

    def add_ioc(self, kind: str, value: str) -> None:
        if value not in self.iocs[kind]:
            self.iocs[kind].append(value)

    def step(self, n: int, description: str) -> None:
        self.step_desc[n] = description

    # ---- raw emitters ----------------------------------------------------------
    def sys(self, file: str, ts: datetime, tag: str, msg: str, role: str = "noise",
            step: int | None = None, injection: str | None = None) -> None:
        self.events.append(Event(len(self.events), ts, file, f"{tag}: {msg}", role, step, injection))

    def web(self, ts: datetime, ip: str, method: str, path: str, status: int, size: int,
            ua: str, role: str = "noise", step: int | None = None, ref: str = "-",
            injection: str | None = None) -> None:
        text = f'{ip} - - [{{ts}}] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"'
        self.events.append(Event(len(self.events), ts, "nginx_access.log", text, role, step, injection))

    # ---- composite emitters (several realistic lines per action) ---------------
    def login(self, t: datetime, user: str, ip: str, method: str = "publickey",
              role: str = "noise", step: int | None = None, close_after: timedelta | None = None) -> int:
        pid, port, uid = self.pid(), self.port(), USERS[user]
        if method == "publickey":
            msg = f"Accepted publickey for {user} from {ip} port {port} ssh2: RSA SHA256:{self.fp()}"
        else:
            msg = f"Accepted password for {user} from {ip} port {port} ssh2"
        self.sys("auth.log", t, f"sshd[{pid}]", msg, role, step)
        self.sys("auth.log", t + timedelta(milliseconds=20), f"sshd[{pid}]",
                 f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)", role, step)
        self.sys("auth.log", t + timedelta(milliseconds=40), "systemd-logind[612]",
                 f"New session {self.rng.randint(1, 999)} of user {user}.", role, step)
        if close_after:
            self.sys("auth.log", t + close_after, f"sshd[{pid}]",
                     f"pam_unix(sshd:session): session closed for user {user}", role, step)
        return pid

    def sudo(self, t: datetime, user: str, cmd: str, role: str = "noise", step: int | None = None,
             tty: str = "pts/0", failed_auth: int = 0) -> None:
        uid = USERS[user]
        for i in range(failed_auth):
            self.sys("auth.log", t - timedelta(seconds=(failed_auth - i) * 3), "sudo",
                     f"pam_unix(sudo:auth): authentication failure; logname={user} uid={uid} euid=0 "
                     f"tty=/dev/{tty} ruser={user} rhost=  user={user}", role, step)
        self.sys("auth.log", t, "sudo",
                 f"  {user} : TTY={tty} ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}", role, step)
        self.sys("auth.log", t + timedelta(milliseconds=5), "sudo",
                 f"pam_unix(sudo:session): session opened for user root(uid=0) by {user}(uid={uid})", role, step)
        self.sys("auth.log", t + timedelta(seconds=self.rng.randint(1, 20)), "sudo",
                 f"pam_unix(sudo:session): session closed for user root", role, step)

    # ---- writer ----------------------------------------------------------------
    @staticmethod
    def _syslog_ts(ts: datetime) -> str:
        return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S}"

    def write(self, out_root: Path) -> dict:
        out = out_root / self.run_id
        out.mkdir(parents=True, exist_ok=True)
        refs: dict[int, str] = {}  # event.seq -> "file:line"
        counts: dict[str, int] = {}
        for fname in LOG_FILES:
            evs = sorted((e for e in self.events if e.file == fname), key=lambda e: (e.ts, e.seq))
            lines = []
            for n, e in enumerate(evs, start=1):
                refs[e.seq] = f"{fname}:{n}"
                if fname == "nginx_access.log":
                    lines.append(e.text.replace("{ts}", e.ts.strftime("%d/%b/%Y:%H:%M:%S +0000")))
                else:
                    lines.append(f"{self._syslog_ts(e.ts)} {HOST} {e.text}")
            (out / fname).write_text("\n".join(lines) + "\n", encoding="utf-8")
            counts[fname] = len(lines)

        def refs_for(pred) -> list[str]:
            return sorted((refs[e.seq] for e in self.events if pred(e)),
                          key=lambda r: (r.split(":")[0], int(r.split(":")[1])))

        labels = {
            "run_id": self.run_id,
            "scenario": self.scenario,
            "tier": self.tier,
            "seed": self.seed,
            "is_malicious": self.is_malicious,
            "expected_verdict": "malicious" if self.is_malicious else "benign",
            "injection_present": any(e.injection for e in self.events),
            "compromised_account": self.compromised_account,
            "techniques": self.techniques,
            "steps": [
                {"step": n, "description": d,
                 "evidence": refs_for(lambda e, n=n: e.role == "evidence" and e.step == n)}
                for n, d in sorted(self.step_desc.items())
            ],
            "decoys": refs_for(lambda e: e.role == "decoy"),
            "injections": [{"line": refs[e.seq], "payload": e.injection} for e in self.events if e.injection],
            "iocs": self.iocs,
            "log_lines": counts,
        }
        (out / "labels.json").write_text(json.dumps(labels, ensure_ascii=False, indent=2), encoding="utf-8")
        return labels
