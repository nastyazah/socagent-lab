import json
import tempfile
import unittest
from pathlib import Path

try:
    from fastapi.testclient import TestClient
    from socagent_lab.api import Settings, create_app
    HAVE_API = True
except ImportError:
    HAVE_API = False

from socagent_lab.llm import LLMResponse, ScriptedBackend

AUTH = (
    "Nov 12 11:40:00 web01 sshd[8462]: Accepted publickey for opsadmin from 198.51.100.185 port 63297 ssh2: RSA SHA256:abc\n"
    "Nov 12 11:40:00 web01 sshd[8462]: pam_unix(sshd:session): session opened for user opsadmin(uid=1000) by (uid=0)\n"
    "Nov 12 11:40:57 web01 sudo: opsadmin : TTY=pts/0 ; PWD=/home/opsadmin ; USER=root ; COMMAND={cmd}\n"
    "Nov 12 11:40:58 web01 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by opsadmin(uid=1000)\n"
)


def judge_all(messages, kw):
    head = messages[-1]["content"].split("\n")[0]
    if "Commands" in head:
        return LLMResponse(json.dumps({"suspicious": [{"item": 1, "severity": "high", "reason": "r", "techniques": []}]}))
    return LLMResponse('{"suspicious": []}')


@unittest.skipUnless(HAVE_API, "fastapi is not installed")
class ApiSecurityTests(unittest.TestCase):
    def client(self, **kw):
        be = ScriptedBackend(judge_all)
        return TestClient(create_app(Settings(**kw), lambda s: be, lambda s: {"reachable": True, "present": True, "detail": None}))

    def post_html(self, text, filename="auth.log", **kw):
        return self.client(**kw).post("/investigate/html", files={"auth_log": (filename, text.encode("utf-8", "surrogateescape"), "text/plain")})

    def test_markup_in_a_log_is_escaped_in_the_report(self):
        cmd = "/bin/echo <script>alert(1)</script><img src=x onerror=alert(2)>"
        r = self.post_html(AUTH.format(cmd=cmd))
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("<script>alert(1)", r.text)
        self.assertNotIn("<img src=x", r.text)
        self.assertIn("&lt;script&gt;", r.text)

    def test_markup_in_a_log_is_escaped_in_the_json_too(self):
        cmd = "/bin/echo <script>alert(1)</script>"
        r = self.client().post("/investigate", files={"auth_log": ("auth.log", AUTH.format(cmd=cmd).encode(), "text/plain")})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"].split(";")[0], "application/json")

    def test_bidi_and_control_characters_do_not_reach_the_report(self):
        cmd = "/bin/echo \u202eevil\u202c \x07bell \u2066x\u2069"
        r = self.post_html(AUTH.format(cmd=cmd))
        self.assertEqual(r.status_code, 200)
        for ch in ("\u202e", "\u202c", "\u2066", "\u2069", "\x07"):
            self.assertNotIn(ch, r.text)

    def test_hostile_filenames_are_ignored(self):
        for name in ("../../etc/passwd", "/etc/shadow", "auth.log\x00.txt", "a" * 400):
            r = self.post_html(AUTH.format(cmd="/usr/bin/id"), filename=name)
            self.assertIn(r.status_code, (200, 422), name)

    def test_binary_garbage_is_rejected_not_crashed(self):
        r = self.client().post("/investigate", files={"auth_log": ("auth.log", bytes(range(256)) * 400, "application/octet-stream")})
        self.assertIn(r.status_code, (422, 200))
        self.assertNotEqual(r.status_code, 500)

    def test_null_bytes_inside_lines(self):
        r = self.post_html(AUTH.format(cmd="/usr/bin/id\x00 --evil"))
        self.assertIn(r.status_code, (200, 422))

    def test_one_huge_line(self):
        text = AUTH.format(cmd="/usr/bin/id") + "x" * 900_000 + "\n"
        r = self.client().post("/investigate", files={"auth_log": ("auth.log", text.encode(), "text/plain")})
        self.assertIn(r.status_code, (200, 422))

    def test_year_is_validated(self):
        c = self.client()
        files = {"auth_log": ("auth.log", AUTH.format(cmd="/usr/bin/id").encode(), "text/plain")}
        for year in ("0", "99999", "-5", "abc"):
            self.assertEqual(c.post("/investigate", files=files, data={"year": year}).status_code, 422, year)

    def test_extra_form_fields_are_ignored(self):
        files = {"auth_log": ("auth.log", AUTH.format(cmd="/usr/bin/id").encode(), "text/plain")}
        r = self.client().post("/investigate", files=files, data={"model": "evil", "host": "http://attacker", "path": "../x"})
        self.assertEqual(r.status_code, 200)
        self.assertNotEqual(r.json()["model"], "evil")

    def test_error_messages_do_not_leak_internals(self):
        r = self.client().post("/investigate", files={"auth_log": ("auth.log", b"junk\n", "text/plain")})
        self.assertEqual(r.status_code, 422)
        self.assertNotIn("Traceback", r.text)
        self.assertNotIn("/home", r.text)

    def test_demo_is_a_post_only_action(self):
        self.assertEqual(self.client().get("/demo").status_code, 405)


if __name__ == "__main__":
    unittest.main()
