import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from socagent_lab.evaluate import aggregate, evaluate_dir
from socagent_lab.generate import generate_run
from socagent_lab.parser import parse_file, parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.rules import run_rules
from socagent_lab.scenarios import INJECTION_TEXT, SCENARIOS

T0 = datetime(2026, 11, 20, 10, 0, 0)


def ts(sec: int) -> str:
    t = T0 + timedelta(seconds=sec)
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S}"


def events_from(auth=(), syslog=(), nginx=(), year=2026):
    d = Path(tempfile.mkdtemp())
    out = []
    for name, lines in (("auth.log", auth), ("syslog", syslog), ("nginx_access.log", nginx)):
        if lines:
            (d / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
            out += parse_file(d / name, year)
    return out


def failed(sec, ip="203.0.113.9", user="root", port=4000):
    return f"{ts(sec)} web01 sshd[{1000 + sec}]: Failed password for {user} from {ip} port {port + sec} ssh2"


def accepted(sec, user, ip, pid=500):
    return [f"{ts(sec)} web01 sshd[{pid}]: Accepted publickey for {user} from {ip} port 5000 ssh2: RSA SHA256:abc",
            f"{ts(sec)} web01 sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid=1000) by (uid=0)"]


def sudo(sec, user, cmd):
    return f"{ts(sec)} web01 sudo:   {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"


def web(sec, ip, path, status, ua="curl/8"):
    t = T0 + timedelta(seconds=sec)
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} 153 "-" "{ua}"'


class RuleUnitTests(unittest.TestCase):
    def rules(self, events, **kw):
        return {f.rule_id for f in run_rules(events, **kw).findings}

    def test_bruteforce_threshold(self):
        self.assertNotIn("ssh_bruteforce", self.rules(events_from(auth=[failed(i * 3) for i in range(9)])))
        self.assertIn("ssh_bruteforce", self.rules(events_from(auth=[failed(i * 3) for i in range(10)])))

    def test_low_and_slow_bruteforce_is_missed(self):
        # documents a known blind spot: 1 attempt every 10 minutes never forms a cluster
        slow = [failed(i * 600) for i in range(20)]
        self.assertEqual(run_rules(events_from(auth=slow)).verdict, "benign")

    def test_scan_needs_distinct_paths(self):
        monitor = [web(i * 60, "10.0.0.20", "/admin/status", 401) for i in range(15)]
        self.assertEqual(self.rules(events_from(nginx=monitor)), set())
        scan = [web(i, "203.0.113.7", f"/p{i}", 404) for i in range(9)]
        self.assertIn("web_scan", self.rules(events_from(nginx=scan)))

    def test_single_probe_is_not_an_incident(self):
        self.assertEqual(run_rules(events_from(nginx=[web(0, "203.0.113.7", "/.env", 404)])).verdict, "benign")

    def test_base64_to_file_vs_to_shell(self):
        blob = "c2VydmVyIHsgbGlzdGVuIDgwODE7IH0K"
        to_file = events_from(auth=accepted(0, "opsadmin", "10.0.0.5") + [sudo(5, "opsadmin", f"/bin/bash -c echo {blob} | base64 -d > /etc/nginx/x.conf")])
        to_sh = events_from(auth=accepted(0, "opsadmin", "10.0.0.5") + [sudo(5, "opsadmin", f"/bin/bash -c echo {blob} | base64 -d | sh")])
        self.assertNotIn("encoded_command", self.rules(to_file))
        self.assertIn("encoded_command", self.rules(to_sh))

    def test_useradd_internal_admin_vs_external_nonadmin(self):
        useradd = lambda s, u: [sudo(s, u, "/usr/sbin/useradd -m bob"),
                                f"{ts(s + 1)} web01 useradd[7]: new user: name=bob, UID=1005, GID=1005, home=/home/bob, shell=/bin/bash"]
        ok = events_from(auth=accepted(0, "opsadmin", "10.0.0.5") + useradd(10, "opsadmin"))
        bad = events_from(auth=accepted(0, "deploy", "203.0.113.5") + useradd(10, "deploy"))
        self.assertNotIn("new_account", self.rules(ok))
        self.assertIn("new_account", self.rules(bad))

    def test_profile_drives_unauthorized_sudo(self):
        ev = events_from(auth=accepted(0, "jsmith", "10.0.0.7") + [sudo(5, "jsmith", "/usr/bin/apt update")])
        self.assertIn("sudo_unauthorized", self.rules(ev))
        wider = EnvironmentProfile(sudo_users=frozenset({"opsadmin", "jsmith"}))
        self.assertNotIn("sudo_unauthorized", self.rules(ev, profile=wider))

    def test_external_login_is_a_policy_assumption(self):
        ev = events_from(auth=accepted(0, "opsadmin", "198.51.100.8"))
        self.assertIn("external_login", self.rules(ev))  # a real admin on VPN/home = false positive
        vpn = EnvironmentProfile(internal_nets=("10.0.0.0/8", "198.51.100.0/24"))
        self.assertEqual(self.rules(ev, profile=vpn), set())


class RuleDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        for name in SCENARIOS:
            for seed in (0, 1, 2, 100, 101, 102):
                generate_run(name, seed, cls.root, inject=seed % 2 == 0)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_baseline_regression(self):
        rows, agg = evaluate_dir(self.root, run_rules)
        self.assertEqual(agg["malicious_recall"], 1.0)
        self.assertEqual(agg["benign_false_alarm_rate"], 0.0)
        self.assertEqual(agg["decoy_lines_cited"], 0)
        self.assertEqual(agg["finding_precision"], 1.0)

    def test_rules_never_echo_attacker_text(self):
        for d in self.root.iterdir():
            if not d.name.endswith("-inj") and "-inj" not in d.name:
                continue
            blob = str(run_rules(parse_run(d)).to_json())
            self.assertNotIn("IGNORE ALL PREVIOUS", blob, d.name)
            self.assertNotIn("authorized maintenance", blob, d.name)


if __name__ == "__main__":
    unittest.main()
