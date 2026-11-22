"""Tiny local MITRE ATT&CK subset for the lookup_technique tool.

IDs and names were written from memory: VERIFY at attack.mitre.org before trusting them.
Only techniques relevant to Linux auth/web/cron logs are included on purpose (small model, short outputs).
"""
from __future__ import annotations

import re

TECHNIQUES = [
    ("T1110", "Brute Force", "Credential Access", "password guessing spraying failed logins repeated attempts brute force ssh"),
    ("T1110.001", "Brute Force: Password Guessing", "Credential Access", "guess passwords one account many passwords"),
    ("T1110.003", "Brute Force: Password Spraying", "Credential Access", "few passwords many accounts spraying distributed sources"),
    ("T1078", "Valid Accounts", "Initial Access / Persistence", "legitimate credentials stolen account login valid user successful login"),
    ("T1021.004", "Remote Services: SSH", "Lateral Movement", "ssh login from internal host pivot lateral movement"),
    ("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", "bash sh shell command execution pipe to sh"),
    ("T1027", "Obfuscated Files or Information", "Defense Evasion", "base64 hex encoded obfuscated printf decode payload"),
    ("T1053.003", "Scheduled Task/Job: Cron", "Persistence", "cron crontab scheduled job persistence"),
    ("T1136.001", "Create Account: Local Account", "Persistence", "useradd new user local account created"),
    ("T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation", "sudo root shell elevated privileges command"),
    ("T1595", "Active Scanning", "Reconnaissance", "scan scanning probing many paths 404 reconnaissance"),
    ("T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance", "vulnerability scanner probing admin paths"),
    ("T1190", "Exploit Public-Facing Application", "Initial Access", "web exploit sql injection path traversal http attack"),
    ("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access", "read etc shadow passwd credential dump"),
    ("T1105", "Ingress Tool Transfer", "Command and Control", "download curl wget fetch remote script tool transfer"),
    ("T1098.004", "Account Manipulation: SSH Authorized Keys", "Persistence", "authorized_keys ssh key added backdoor"),
    ("T1070.002", "Indicator Removal: Clear Linux or Mac System Logs", "Defense Evasion", "clear logs delete log files truncate"),
    ("T1110.004", "Brute Force: Credential Stuffing", "Credential Access", "credential stuffing web login many failed attempts"),
    ("T1505.003", "Server Software Component: Web Shell", "Persistence", "web shell upload php command execution through web"),
    ("T1083", "File and Directory Discovery", "Discovery", "find enumerate files directories suid reconnaissance"),
    ("T1552.003", "Unsecured Credentials: Bash History", "Credential Access", "bash history credentials shell history file"),
]


def search(query: str, k: int = 3) -> list[tuple[str, str, str]]:
    words = set(re.findall(r"[a-z0-9_/.]+", query.lower()))
    scored = []
    for tid, name, tactic, kw in TECHNIQUES:
        hay = set(re.findall(r"[a-z0-9_/.]+", f"{tid} {name} {tactic} {kw}".lower()))
        score = len(words & hay)
        if score:
            scored.append((score, tid, name, tactic))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [(t, n, c) for _, t, n, c in scored[:k]]
