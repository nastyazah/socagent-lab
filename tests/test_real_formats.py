import gzip
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

try:
    from fastapi.testclient import TestClient
    from socagent_lab.api import Settings, create_app
    HAVE_API = True
except ImportError:
    HAVE_API = False

from socagent_lab import schema as S
from socagent_lab.coverage import coverage_report
from socagent_lab.llm import LLMResponse, ScriptedBackend
from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.triage import build_items


def events_of(text, name="auth.log", raw=None):
    d = Path(tempfile.mkdtemp())
    (d / name).write_bytes(raw if raw is not None else text.encode("utf-8"))
    return parse_run(d, 2026)


class FormatTests(unittest.TestCase):
    def test_iso_timestamps_with_microseconds_and_offset(self):
        ev = events_of("2026-11-12T13:40:00.123456+02:00 web01 sshd[8462]: Accepted publickey for deploy from 203.0.113.5 port 52544 ssh2: ED25519 SHA256:abc\n")[0]
        self.assertEqual(ev.event_type, S.SSH_ACCEPTED)
        self.assertEqual(ev.ts, datetime(2026, 11, 12, 11, 40, 0, 123456, tzinfo=timezone.utc))

    def test_journald_short_iso_without_colon_in_offset(self):
        ev = events_of("2026-11-12T11:40:00+0000 web01 sshd[1]: Failed password for invalid user x from 203.0.113.9 port 4000 ssh2\n")[0]
        self.assertEqual(ev.event_type, S.SSH_FAILED)
        self.assertEqual(ev.ts.hour, 11)

    def test_zulu_and_missing_zone_are_utc(self):
        a, b = events_of("2026-11-12T11:40:00Z web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
                         "2026-11-12 11:40:01 web01 sshd[1]: Failed password for root from 203.0.113.9 port 2 ssh2\n")
        self.assertEqual((a.ts.hour, b.ts.hour, b.ts.tzinfo), (11, 11, timezone.utc))

    def test_openssh_98_process_names(self):
        for proc in ("sshd-session", "sshd-auth"):
            ev = events_of(f"Nov 12 11:40:00 web01 {proc}[8462]: Accepted publickey for deploy from 203.0.113.5 port 52544 ssh2\n")[0]
            self.assertEqual(ev.event_type, S.SSH_ACCEPTED, proc)

    def test_ipv6_sources(self):
        a, b = events_of("Nov 12 11:40:00 web01 sshd[1]: Failed password for root from 2001:db8::1 port 4000 ssh2\n"
                         "Nov 12 11:40:01 web01 sshd[1]: Accepted password for root from 2001:db8::2 port 4001 ssh2\n")
        self.assertEqual((a.src_ip, b.src_ip), ("2001:db8::1", "2001:db8::2"))

    def test_older_openssh_lines_without_a_port(self):
        a, b, c = events_of("Nov 12 11:40:00 web01 sshd[1]: Invalid user admin from 203.0.113.9\n"
                            "Nov 12 11:40:01 web01 sshd[1]: Connection closed by 203.0.113.9 [preauth]\n"
                            "Nov 12 11:40:02 web01 sshd[1]: Connection closed by invalid user bob 203.0.113.9 [preauth]\n")
        self.assertEqual([x.event_type for x in (a, b, c)], [S.SSH_INVALID_USER, S.SSH_PREAUTH_CLOSE, S.SSH_PREAUTH_CLOSE])
        self.assertEqual(c.user, "bob")

    def test_crlf_bom_and_bad_bytes(self):
        raw = b"\xef\xbb\xbfNov 12 11:40:00 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\r\n" \
              b"Nov 12 11:40:01 web01 sshd[1]: Failed password for caf\xe9 from 203.0.113.9 port 2 ssh2\r\n"
        a, b = events_of("", raw=raw)
        self.assertEqual((a.event_type, b.event_type), (S.SSH_FAILED, S.SSH_FAILED))
        self.assertFalse(a.raw.endswith("\r"))

    def test_bare_carriage_returns_inside_a_line_still_do_not_shift_line_numbers(self):
        ev = events_of("Nov 12 11:40:00 web01 sshd[1]: Failed password for a\rb from 203.0.113.9 port 1 ssh2\n"
                       "Nov 12 11:40:01 web01 sshd[1]: Failed password for root from 203.0.113.9 port 2 ssh2\n")
        self.assertEqual([e.line_no for e in ev], [1, 2])

    def test_spoofed_ip_inside_the_username_is_still_ignored(self):
        ev = events_of("Nov 12 11:40:00 web01 sshd[1]: Invalid user x from 9.9.9.9 from 203.0.113.9\n")[0]
        self.assertEqual(ev.src_ip, "203.0.113.9")

    def test_traditional_format_still_works(self):
        ev = events_of("Nov 12 11:40:00 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n")[0]
        self.assertEqual((ev.event_type, ev.ts.year), (S.SSH_FAILED, 2026))


class CoverageTests(unittest.TestCase):
    def test_clean_supported_log_has_no_warnings(self):
        lines = "".join(f"Nov 12 11:40:{i:02d} web01 sshd[1]: Failed password for root from 203.0.113.9 port {i} ssh2\n" for i in range(10))
        self.assertEqual(coverage_report(events_of(lines))["warnings"], [])

    def test_unsupported_timestamp_format_is_reported(self):
        lines = "".join(f"[2026-11-12 11:40:{i:02d}] sshd: Failed password for root from 203.0.113.9\n" for i in range(10))
        rep = coverage_report(events_of(lines))
        self.assertTrue(any("could not be read at all" in w for w in rep["warnings"]))

    def test_unknown_message_variant_is_reported(self):
        lines = "".join(f"Nov 12 11:40:{i:02d} web01 sshd[1]: Failed password for root from 203.0.113.9 via tty{i}\n" for i in range(10))
        rep = coverage_report(events_of(lines))
        self.assertTrue(any("'failed password'" in w and "not understood" in w for w in rep["warnings"]))

    def test_custom_nginx_format_is_reported(self):
        lines = "".join(f"203.0.113.9 - - [12/Nov/2026:11:40:{i:02d} +0000] GET /x 404 153 0.002\n" for i in range(10))
        rep = coverage_report(events_of(lines, name="nginx_access.log"))
        self.assertTrue(any("custom log format" in w for w in rep["warnings"]))

    def test_samples_in_warnings_are_cleaned(self):
        lines = "".join(f"Nov 12 11:40:{i:02d} web01 sshd[1]: Failed password for \u202eroot\x07 via tty\n" for i in range(5))
        text = " ".join(coverage_report(events_of(lines))["warnings"])
        self.assertNotIn("\u202e", text)
        self.assertNotIn("\x07", text)

    def test_the_item_cap_is_visible(self):
        lines = "".join(f"Nov 12 11:{i // 60:02d}:{i % 60:02d} web01 sudo: opsadmin : TTY=pts/0 ; PWD=/home/opsadmin ; USER=root ; COMMAND=/usr/bin/cat /etc/file{i}\n"
                         for i in range(30))
        items = build_items(events_of(lines), EnvironmentProfile(), True, True, True)
        self.assertGreater(len(items["commands"]), 20)


class SizeTests(unittest.TestCase):
    def test_a_large_log_is_processed_quickly(self):
        lines = "".join(f"Nov 12 {(i // 3600) % 24:02d}:{(i // 60) % 60:02d}:{i % 60:02d} web01 sshd[{i % 900}]: Failed password for invalid user u{i % 40} from 203.0.113.{i % 250 + 1} port {1024 + i % 60000} ssh2\n"
                         for i in range(60000))
        t = time.time()
        ev = events_of(lines)
        items = build_items(ev, EnvironmentProfile(), True, True, True)
        self.assertLess(time.time() - t, 20)
        self.assertEqual(len(items["ssh_failures"]), 1)


@unittest.skipUnless(os.environ.get("SOCAGENT_REAL_SSH_LOG"), "set SOCAGENT_REAL_SSH_LOG to a real OpenSSH log to run this")
class RealLogTests(unittest.TestCase):
    def test_real_openssh_log(self):
        ev = events_of("", raw=Path(os.environ["SOCAGENT_REAL_SSH_LOG"]).read_bytes())
        rep = coverage_report(ev)
        self.assertEqual(rep["warnings"], [])
        failed = [e for e in ev if e.event_type == S.SSH_FAILED]
        self.assertGreater(len(failed), 100)
        items = build_items(ev, EnvironmentProfile(), True, True, True)
        self.assertEqual(len(items["ssh_failures"]), 1)


def judge_none(messages, kw):
    return LLMResponse('{"verdict": "routine", "suspicious": []}')


@unittest.skipUnless(HAVE_API, "fastapi is not installed")
class ApiRealWorldTests(unittest.TestCase):
    def client(self, **kw):
        be = ScriptedBackend(judge_none)
        return TestClient(create_app(Settings(**kw), lambda s: be, lambda s: {"reachable": True, "present": True, "detail": None}))

    def post(self, data, name="auth_log", filename="auth.log", **kw):
        return self.client(**kw).post("/investigate", files={name: (filename, data, "application/octet-stream")})

    GOOD = "".join(f"Nov 12 11:40:{i:02d} web01 sshd[1]: Failed password for root from 203.0.113.9 port {i} ssh2\n" for i in range(10)).encode()

    def test_gzip_upload_gives_the_same_result(self):
        plain = self.post(self.GOOD).json()
        packed = self.post(gzip.compress(self.GOOD)).json()
        self.assertEqual(plain["items_total"], packed["items_total"])
        self.assertEqual(plain["events"], packed["events"])

    def test_gzip_bomb_is_rejected_without_unpacking_it(self):
        bomb = gzip.compress(b"0" * (300 * 1024 * 1024), compresslevel=9)
        self.assertLess(len(bomb), 2 * 1024 * 1024)
        t = time.time()
        r = self.post(bomb, max_unpacked_mb=20)
        self.assertEqual(r.status_code, 413)
        self.assertLess(time.time() - t, 10)

    def test_truncated_and_broken_gzip(self):
        packed = gzip.compress(self.GOOD)
        self.assertEqual(self.post(packed[:-10]).status_code, 422)
        self.assertEqual(self.post(b"\x1f\x8bnot gzip at all").status_code, 422)

    def test_an_unsupported_format_makes_the_report_unreliable(self):
        text = "".join(f"[2026-11-12 11:40:{i:02d}] sshd: Failed password for root from 203.0.113.9\n" for i in range(20))
        good = "Nov 12 11:40:00 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
        r = self.post((good + text).encode())
        body = r.json()
        self.assertFalse(body["reliable"])
        self.assertTrue(any("could not be read" in w for w in body["warnings"]))
        self.assertEqual(body["coverage"]["lines"], 21)

    def test_truncation_is_reported(self):
        lines = "".join(f"Nov 12 11:{i // 60:02d}:{i % 60:02d} web01 sudo: opsadmin : TTY=pts/0 ; PWD=/home/opsadmin ; USER=root ; COMMAND=/usr/bin/cat /etc/file{i}\n"
                         for i in range(30))
        body = self.post(lines.encode(), complete=False).json()
        self.assertEqual((body["items_total"], body["items_judged"]), (30, 20))
        self.assertFalse(body["reliable"])
        self.assertTrue(any("not judged" in w for w in body["warnings"]))

    def test_clean_input_is_reliable_apart_from_the_profile_note(self):
        body = self.post(self.GOOD).json()
        self.assertEqual(body["coverage"]["understood_lines"], 10)
        # GOOD is 10 failed logins from one IP, exactly the rule layer's threshold, and the scripted model says
        # "routine": the rule/model disagreement warning is expected here, and nothing about coverage or truncation
        rest = [w for w in body["warnings"] if "default environment profile" not in w and "rule layer" not in w]
        self.assertEqual(rest, [])
        self.assertTrue(any("rule layer" in w for w in body["warnings"]))


if __name__ == "__main__":
    unittest.main()
