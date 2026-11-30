"""Formats found in public datasets: legacy PAM-only ssh failures (LogHub Linux) and PHP object injection (OJS-IDS)."""
import tempfile
import unittest
from pathlib import Path

from socagent_lab import schema as S
from socagent_lab.ingest import normalize_log_bytes
from socagent_lab.parser import parse_run
from socagent_lab.rules import run_rules

PAM = ("Jun 14 15:16:{s:02d} combo sshd(pam_unix)[{pid}]: authentication failure; logname= uid=0 euid=0 "
       "tty=NODEVssh ruser= rhost={rhost}  user=root")


def parse(name, text, year=2005):
    data, notes = normalize_log_bytes(text.encode())
    with tempfile.TemporaryDirectory() as t:
        Path(t, name).write_bytes(data)
        return parse_run(Path(t), year), notes, data.decode()


class LegacyPam(unittest.TestCase):
    def test_pam_failure_becomes_a_failed_login_with_the_same_line_number(self):
        text = PAM.format(s=1, pid=10, rhost="218.188.2.4") + "\r\nJun 14 15:16:09 combo cups: x\r\n"
        evs, notes, out = parse("auth.log", text)
        self.assertEqual(len(out.split("\n")), len(text.split("\n")))
        e = evs[0]
        self.assertEqual((e.event_type, e.src_ip, e.user), (S.SSH_FAILED, "218.188.2.4", "root"))
        self.assertEqual(e.source_ref, "auth.log:1")
        self.assertTrue(any("legacy" in n for n in notes))

    def test_burst_of_legacy_failures_is_a_bruteforce(self):
        text = "\n".join(PAM.format(s=i, pid=100 + i, rhost="60.30.224.116") for i in range(12)) + "\n"
        evs, _, _ = parse("auth.log", text)
        self.assertIn("ssh_bruteforce", {f.rule_id for f in run_rules(evs).findings})

    def test_hostname_rhost_is_left_alone(self):
        line = PAM.format(s=1, pid=1, rhost="host.example.net") + "\n"
        self.assertEqual(normalize_log_bytes(line.encode()), (line.encode(), []))

    def test_modern_pam_lines_are_not_rewritten_so_nothing_is_counted_twice(self):
        text = ("Dec 10 07:08:03 LabSZ sshd[24206]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
                "tty=ssh ruser= rhost=52.80.34.196  user=root\n"
                "Dec 10 07:08:05 LabSZ sshd[24206]: Failed password for root from 52.80.34.196 port 3 ssh2\n")
        self.assertEqual(normalize_log_bytes(text.encode()), (text.encode(), []))


class PhpObjectInjection(unittest.TestCase):
    def flagged(self, target):
        line = f'1.2.3.4 - - [21/Jun/2026:02:14:31 +0000] "GET {target} HTTP/1.1" 200 5 "-" "Mozilla/5.0"\n'
        evs, _, _ = parse("nginx_access.log", line, 2026)
        return "web_exploit" in {f.rule_id for f in run_rules(evs).findings}

    def test_object_as_parameter_value_is_flagged(self):
        self.assertTrue(self.flagged('/r?filters=O%3A16%3A%22AssocCarriere986%22%3A2%3A%7Bs%3A5%3A%22value%22%3Bs%3A1%3A%224%22%3B%7D'))

    def test_object_nested_in_a_serialized_array_is_flagged(self):
        self.assertTrue(self.flagged('/r?x=a%3A1%3A%7Bi%3A0%3BO%3A3%3A%22Foo%22%3A0%3A%7B%7D%7D'))

    def test_plain_serialized_array_is_not(self):
        self.assertFalse(self.flagged('/r?filters=a%3A3%3A%7Bs%3A7%3A%22trigger%22%3Bs%3A14%3A%22monthly_report%22%3Bs%3A3%3A%22cmd%22%3Bs%3A7%3A%22summary%22%3B%7D'))

    def test_object_syntax_quoted_inside_a_string_is_not(self):
        # a:1:{i:0;s:12:"O:3:"Foo":0:{}";} : documentation text that mentions an object, not an object
        self.assertFalse(self.flagged('/r?x=a%3A1%3A%7Bi%3A0%3Bs%3A12%3A%22O%3A3%3A%22Foo%22%3A0%3A%7B%7D%22%3B%7D'))


if __name__ == "__main__":
    unittest.main()
