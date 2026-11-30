"""Signature classes seen in the CSIC 2010 dataset: server-side include injection and HTTP header injection."""
import tempfile
import unittest
from pathlib import Path

from socagent_lab.parser import parse_run
from socagent_lab.rules import run_rules


def flagged(target):
    line = f'1.2.3.4 - - [21/Jun/2026:02:14:31 +0000] "GET {target} HTTP/1.1" 200 5 "-" "Mozilla/5.0"\n'
    with tempfile.TemporaryDirectory() as t:
        Path(t, "nginx_access.log").write_text(line)
        evs = parse_run(Path(t), 2026)
    return "web_exploit" in {f.rule_id for f in run_rules(evs).findings}


class Ssi(unittest.TestCase):
    def test_exec_and_include_are_flagged(self):
        self.assertTrue(flagged('/p?x=%3C!--%23EXEC%20cmd%3D%22ls%20%2F%22--%3E'))
        self.assertTrue(flagged('/p?x=%3C!--%23include%20file%3D%22secret%22%20--%3E'))

    def test_plain_html_comment_or_hash_is_not(self):
        self.assertFalse(flagged('/p?x=%3C!--%20note%20--%3E'))
        self.assertFalse(flagged('/p?tag=%23include'))


class HeaderInjection(unittest.TestCase):
    def test_crlf_then_header_is_flagged_plain_and_double_encoded(self):
        self.assertTrue(flagged('/p?name=any%0D%0ASet-Cookie%3A%20a%3D1'))
        self.assertTrue(flagged('/p?name=any%250D%250ASet-cookie%253A'))
        self.assertTrue(flagged('/p?r=x%0aLocation:%20http://evil.example/'))

    def test_header_words_without_a_line_break_are_not(self):
        self.assertFalse(flagged('/p?q=location:paris'))
        self.assertFalse(flagged('/p?q=set-cookie%20policy'))
        self.assertFalse(flagged('/p?q=content-type:json'))


if __name__ == "__main__":
    unittest.main()
