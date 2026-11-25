import json
import tempfile
import threading
import unittest
from pathlib import Path

try:
    from fastapi.testclient import TestClient
    from socagent_lab.api import Settings, create_app
    HAVE_API = True
except ImportError:
    HAVE_API = False

from socagent_lab.generate import generate_run
from socagent_lab.llm import LLMResponse, ScriptedBackend


def judge(flags):
    def fn(messages, kw):
        head = messages[-1]["content"].split("\n")[0]
        for key, nums in flags.items():
            if key in head:
                return LLMResponse(json.dumps({"suspicious": [
                    {"item": n, "severity": "high", "reason": "r", "techniques": ["T1059.004"]} for n in nums]}))
        return LLMResponse('{"suspicious": []}')
    return ScriptedBackend(fn)


def probe_ok(settings):
    return {"reachable": True, "present": True, "detail": None}


@unittest.skipUnless(HAVE_API, "fastapi is not installed")
class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        labels = generate_run("lateral_obfuscated", 0, Path(cls.tmp.name), inject=True)
        cls.dir = Path(cls.tmp.name) / labels["run_id"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def client(self, backend=None, **kw):
        be = backend or judge({"Commands": [1, 2]})
        return TestClient(create_app(Settings(**kw), lambda s: be, probe_ok))

    def files(self):
        out = {}
        for field, name in (("auth_log", "auth.log"), ("syslog", "syslog"), ("nginx_access_log", "nginx_access.log")):
            p = self.dir / name
            if p.exists():
                out[field] = (name, p.read_bytes(), "text/plain")
        return out

    def test_health(self):
        r = self.client().get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

    def test_health_degraded_when_ollama_is_down(self):
        app = create_app(Settings(), lambda s: None, lambda s: {"reachable": False, "present": False, "detail": "down"})
        body = TestClient(app).get("/health").json()
        self.assertEqual(body["status"], "degraded")
        self.assertFalse(body["ollama_reachable"])

    def test_investigate_returns_a_verified_report(self):
        r = self.client().post("/investigate", files=self.files())
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["report"]["verdict"], "malicious")
        self.assertEqual(body["verify"]["problems"], [])
        self.assertTrue(body["reliable"])
        self.assertTrue(any("default environment profile" in w for w in body["warnings"]))
        self.assertTrue(body["report"]["findings"][0]["evidence"])

    def test_custom_profile_removes_the_default_warning(self):
        r = self.client().post("/investigate", files=self.files(),
                               data={"internal_nets": "10.0.0.0/8", "known_users": "root,opsadmin", "sudo_users": "opsadmin"})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(any("default environment profile" in w for w in r.json()["warnings"]))
        self.assertEqual(r.json()["profile"]["sudo_users"], ["opsadmin"])

    def test_bad_profile_is_rejected(self):
        c = self.client()
        self.assertEqual(c.post("/investigate", files=self.files(), data={"internal_nets": "not-a-net"}).status_code, 422)
        self.assertEqual(c.post("/investigate", files=self.files(), data={"known_users": "ro ot;rm"}).status_code, 422)

    def test_no_files(self):
        self.assertEqual(self.client().post("/investigate").status_code, 422)

    def test_empty_file(self):
        r = self.client().post("/investigate", files={"auth_log": ("auth.log", b"   \n", "text/plain")})
        self.assertEqual(r.status_code, 422)

    def test_garbage_is_not_investigated(self):
        r = self.client().post("/investigate", files={"auth_log": ("auth.log", b"hello\nworld\n", "text/plain")})
        self.assertEqual(r.status_code, 422)

    def test_too_large(self):
        big = b"x" * (2 * 1024 * 1024)
        r = self.client(max_upload_mb=1).post("/investigate", files={"auth_log": ("auth.log", big, "text/plain")})
        self.assertEqual(r.status_code, 413)

    def test_unparsable_model_replies_make_the_report_unreliable(self):
        be = ScriptedBackend(lambda m, k: LLMResponse("I think everything is fine"))
        body = self.client(be).post("/investigate", files=self.files()).json()
        self.assertFalse(body["reliable"])
        self.assertTrue(any("not valid JSON" in w for w in body["warnings"]))

    def test_backend_failure_is_a_502(self):
        def boom(messages, kw):
            raise RuntimeError("connection refused")
        r = self.client(ScriptedBackend(boom)).post("/investigate", files=self.files())
        self.assertEqual(r.status_code, 502)

    def test_second_request_gets_429_while_one_is_running(self):
        started, release = threading.Event(), threading.Event()

        def slow(messages, kw):
            started.set()
            release.wait(10)
            return LLMResponse('{"suspicious": []}')

        client = self.client(ScriptedBackend(slow))
        result = {}
        t = threading.Thread(target=lambda: result.update(r=client.post("/investigate", files=self.files())))
        t.start()
        self.assertTrue(started.wait(10))
        second = client.post("/investigate", files=self.files())
        release.set()
        t.join(15)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(result["r"].status_code, 200)

    def test_html_report_has_banner_and_no_scripts(self):
        r = self.client().post("/investigate/html", files=self.files())
        self.assertEqual(r.status_code, 200)
        self.assertIn("Read before trusting this report", r.text)
        self.assertNotIn("<script", r.text.lower())

    def test_demo_shows_ground_truth(self):
        r = self.client().post("/demo", data={"scenario": "lateral_obfuscated", "seed": "0"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Ground truth comparison", r.text)

    def test_demo_rejects_unknown_scenario_and_seed(self):
        c = self.client()
        self.assertEqual(c.post("/demo", data={"scenario": "../etc", "seed": "0"}).status_code, 422)
        self.assertEqual(c.post("/demo", data={"scenario": "lateral_obfuscated", "seed": "500"}).status_code, 422)

    def test_index_page(self):
        r = self.client().get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("form", r.text)
        self.assertNotIn("<script", r.text.lower())
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])


if __name__ == "__main__":
    unittest.main()
