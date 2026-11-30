import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from socagent_lab.ingest import normalize_log_bytes, normalize_log_text
from socagent_lab.parser import parse_run
from socagent_lab.product_cli import cmd_analyze

PLAIN = ('203.0.113.7 - - [22/Dec/2016:16:30:52 +0300] "GET /a HTTP/1.1" 404 10 "-" "Mozilla/5.0"\n' * 10)
WRAPPED = "".join('"' + ln + '"\n' for ln in PLAIN.splitlines())


class Ingest(unittest.TestCase):
    def test_wrapped_lines_are_unwrapped(self):
        fixed, notes = normalize_log_text(WRAPPED)
        self.assertEqual(fixed, PLAIN)
        self.assertEqual(len(notes), 1)

    def test_crlf_is_kept_and_wrapped_lines_still_unwrapped(self):
        fixed, notes = normalize_log_text(WRAPPED.replace("\n", "\r\n"))
        self.assertEqual(fixed, PLAIN.replace("\n", "\r\n"))
        self.assertTrue(notes)

    def test_a_log_that_is_already_fine_passes_through_byte_for_byte(self):
        data = PLAIN.encode()
        out, notes = normalize_log_bytes(data)
        self.assertIs(out, data)
        self.assertEqual(notes, [])

    def test_only_a_few_wrapped_lines_are_not_touched(self):
        mixed = WRAPPED.splitlines()[:2] + PLAIN.splitlines()[:8]
        text = "\n".join(mixed) + "\n"
        self.assertEqual(normalize_log_text(text), (text, []))

    def test_tiny_samples_are_not_touched(self):
        text = '"' + PLAIN.splitlines()[0] + '"\n'
        self.assertEqual(normalize_log_text(text), (text, []))

    def test_the_parser_understands_nothing_before_and_everything_after(self):
        for text, expected in ((WRAPPED, 0), (normalize_log_text(WRAPPED)[0], 10)):
            d = Path(tempfile.mkdtemp())
            (d / "nginx_access.log").write_text(text, encoding="utf-8")
            self.assertEqual(sum(e.event_type == "http_request" for e in parse_run(d, 2016)), expected)

    def test_analyze_repairs_a_wrapped_scanner_log_end_to_end(self):
        lines = "".join(f'"198.51.100.9 - - [22/Dec/2016:16:30:{i % 60:02d} +0000] "GET /probe{i} HTTP/1.1" 404 10 "-" "x"x"\n'
                        for i in range(30))
        lines = lines.replace('"x"x"', '"x""')           # the CSV artefact: UA closing quote + wrapping quote
        d = Path(tempfile.mkdtemp())
        (d / "access.log").write_text(lines, encoding="utf-8")
        args = Namespace(auth=None, syslog=None, nginx=str(d / "access.log"), year=2016, profile=None, internal_nets=None,
                         known_users=None, sudo_users=None, no_llm=True, quick=False, model="m", host_ollama=None,
                         num_ctx=8192, timeout=60.0, html=None, json=None)
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cmd_analyze(args)
        self.assertEqual(code, 1)
        self.assertIn("extra pair of double quotes", err.getvalue())
        self.assertIn("Web scanning", out.getvalue())


if __name__ == "__main__":
    unittest.main()
