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


def silent_model():
    """A model that flags nothing, like a small model that missed an attack."""
    return ScriptedBackend(lambda messages, kw: LLMResponse('{"verdict": "routine", "suspicious": []}'))


def brute_force_log(n=60):
    return "".join(f"Nov 12 10:00:{i % 60:02d} h sshd[1]: Failed password for root from 203.0.113.9 port {4000 + i} ssh2\n"
                   for i in range(n))


def probe_ok(settings):
    return {"reachable": True, "present": True, "detail": None}


@unittest.skipUnless(HAVE_API, "fastapi is not installed")
class RulesLayerTests(unittest.TestCase):
    def client(self):
        return TestClient(create_app(Settings(), lambda s: silent_model(), probe_ok))

    def investigate(self):
        files = {"auth_log": ("auth.log", brute_force_log().encode(), "text/plain")}
        return self.client().post("/investigate", files=files, data={"year": "2026"})

    def test_rule_layer_is_returned_next_to_the_model_report(self):
        body = self.investigate().json()
        self.assertEqual(body["report"]["verdict"], "benign")            # the model said nothing
        self.assertEqual(body["rules"]["verdict"], "malicious")          # the rules did
        self.assertEqual(body["rules"]["findings"][0]["rule_id"], "ssh_bruteforce")

    def test_disagreement_makes_the_report_unreliable_and_says_why(self):
        body = self.investigate().json()
        self.assertFalse(body["reliable"])
        self.assertTrue(any("rule layer" in w for w in body["warnings"]), body["warnings"])

    def test_combined_verdict_and_sources_are_exposed(self):
        body = self.investigate().json()
        self.assertEqual((body["verdict"], body["agreement"], body["mode"]), ("malicious", "rules_only", "model+rules"))
        self.assertEqual({f["source"] for f in body["combined"]["findings"]}, {"rules"})

    def test_model_verdict_is_not_overwritten_by_rules(self):
        # the model's pipeline is unchanged: the rule layer is shown, never merged into the model's verdict
        self.assertEqual(self.investigate().json()["report"]["verdict"], "benign")

    def test_index_page_states_the_defaults_and_the_year_hint(self):
        text = self.client().get("/").text
        self.assertIn("opsadmin", text)               # the lab defaults are spelled out, not hidden behind grey placeholders
        self.assertIn("only an example", text)
        self.assertIn("carry no year", text)


if __name__ == "__main__":
    unittest.main()
