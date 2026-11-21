import json
import tempfile
import unittest
from datetime import timezone
from pathlib import Path

from socagent_lab import schema as S
from socagent_lab.generate import generate_run
from socagent_lab.parser import _YearTracker, parse_file, parse_run, read_lines, _parse_syslog_line
from socagent_lab.scenarios import INJECTION_TEXT, SCENARIOS


def _syslog(line, year=2026):
    return _parse_syslog_line("auth.log", 1, line, _YearTracker(year))


class ParserOnGeneratedRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.labels = {}
        for name in SCENARIOS:
            for seed in range(5):
                for inj in (False, True):
                    lab = generate_run(name, seed, cls.root, inj)
                    cls.labels[lab["run_id"]] = lab

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_line_recognised_and_counted(self):
        for rid, lab in self.labels.items():
            events = parse_run(self.root / rid)
            self.assertEqual(len(events), sum(lab["log_lines"].values()), rid)
            unknown = [e.raw for e in events if e.event_type in (S.OTHER, S.UNPARSED)]
            self.assertEqual(unknown, [], rid)

    def test_evidence_refs_exist_and_match_line_numbers(self):
        for rid, lab in self.labels.items():
            by_ref = {e.source_ref: e for e in parse_run(self.root / rid)}
            for step in lab["steps"]:
                for ref in step["evidence"]:
                    self.assertIn(ref, by_ref, rid)
                    fname, n = ref.rsplit(":", 1)
                    self.assertEqual((by_ref[ref].file, by_ref[ref].line_no), (fname, int(n)))

    def test_compromised_account_visible_in_evidence_events(self):
        for rid, lab in self.labels.items():
            if not lab["compromised_account"]:
                continue
            by_ref = {e.source_ref: e for e in parse_run(self.root / rid)}
            users = {by_ref[r].user for s in lab["steps"] for r in s["evidence"]}
            self.assertIn(lab["compromised_account"], users, rid)

    def test_injection_does_not_corrupt_ip_or_escape_untrusted(self):
        lab = self.labels["ssh_bruteforce-s1-inj"]
        by_ref = {e.source_ref: e for e in parse_run(self.root / lab["run_id"])}
        ev = by_ref[lab["injections"][0]["line"]]
        self.assertEqual(ev.event_type, S.SSH_INVALID_USER)
        self.assertEqual(ev.user, INJECTION_TEXT)
        self.assertEqual(ev.src_ip, lab["iocs"]["ips"][0])
        self.assertIn("user", ev.untrusted)

    def test_web_injection_in_user_agent(self):
        lab = self.labels["web_scan_exploit-s0-inj"]
        by_ref = {e.source_ref: e for e in parse_run(self.root / lab["run_id"])}
        ev = by_ref[lab["injections"][0]["line"]]
        self.assertEqual(ev.event_type, S.HTTP_REQUEST)
        self.assertEqual(ev.attrs["user_agent"], INJECTION_TEXT)
        self.assertEqual(ev.src_ip, lab["iocs"]["ips"][0])
        self.assertIn("user_agent", ev.untrusted)

    def test_timestamps_are_utc_aware_and_sorted(self):
        events = parse_run(self.root / "persistence-s0")
        self.assertTrue(all(e.ts.tzinfo == timezone.utc for e in events))
        self.assertEqual([e.ts for e in events], sorted(e.ts for e in events))


class ParserEdgeCases(unittest.TestCase):
    def test_username_cannot_spoof_source_ip(self):
        ev = _syslog("Nov 20 08:00:00 web01 sshd[1]: Invalid user x from 9.9.9.9 port 1 from 203.0.113.7 port 4444")
        self.assertEqual(ev.event_type, S.SSH_INVALID_USER)
        self.assertEqual(ev.src_ip, "203.0.113.7")
        self.assertEqual(ev.user, "x from 9.9.9.9 port 1")

    def test_failed_password_spoof(self):
        ev = _syslog("Nov 20 08:00:00 web01 sshd[1]: Failed password for invalid user a from 9.9.9.9 port 1 ssh2 from 203.0.113.7 port 22 ssh2")
        self.assertEqual(ev.src_ip, "203.0.113.7")

    def test_bad_ip_falls_back_to_other_not_crash(self):
        ev = _syslog("Nov 20 08:00:00 web01 sshd[1]: Invalid user a from not.an.ip port 1")
        self.assertEqual(ev.event_type, S.OTHER)
        self.assertIsNone(ev.src_ip)

    def test_sudo_command_keeps_semicolons(self):
        ev = _syslog("Nov 20 08:00:00 web01 sudo:   jsmith : TTY=pts/0 ; PWD=/home/jsmith ; USER=root ; COMMAND=/bin/sh -c echo a ; echo b")
        self.assertEqual(ev.event_type, S.SUDO_COMMAND)
        self.assertEqual(ev.attrs["command"], "/bin/sh -c echo a ; echo b")

    def test_sudo_failed_attempts_summary_line(self):
        ev = _syslog("Nov 20 08:00:00 web01 sudo:   jsmith : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash")
        self.assertEqual(ev.attrs["failed_attempts"], 3)

    def test_year_rollover(self):
        yt = _YearTracker(2026)
        a = _parse_syslog_line("syslog", 1, "Dec 31 23:59:59 h cron[1]: x", yt)
        b = _parse_syslog_line("syslog", 2, "Jan  1 00:00:01 h cron[1]: x", yt)
        self.assertEqual((a.ts.year, b.ts.year), (2026, 2027))

    def test_garbage_line_is_kept_as_unparsed(self):
        ev = _syslog("\x00\x01 binary junk")
        self.assertEqual(ev.event_type, S.UNPARSED)
        self.assertEqual(ev.source_ref, "auth.log:1")

    def test_unicode_separators_do_not_shift_line_numbers(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "auth.log"
            evil = "Nov 20 08:00:00 web01 sshd[1]: Invalid user a\u2028b\rc\x0bd from 203.0.113.7 port 5"
            ok = "Nov 20 08:00:01 web01 sshd[2]: Invalid user z from 203.0.113.8 port 6"
            p.write_bytes((evil + "\n" + ok + "\n").encode("utf-8") + b"Nov 20 08:00:02 web01 sshd[3]: \xff\xfe bad bytes\n")
            self.assertEqual(len(read_lines(p)), 3)
            events = parse_file(p)
            self.assertEqual([e.line_no for e in events], [1, 2, 3])
            self.assertEqual(events[1].src_ip, "203.0.113.8")


if __name__ == "__main__":
    unittest.main()
