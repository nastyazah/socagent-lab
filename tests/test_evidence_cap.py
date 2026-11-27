import tempfile
import unittest
from pathlib import Path

from socagent_lab.parser import parse_run
from socagent_lab.profile import EnvironmentProfile
from socagent_lab.triage import build_items
from socagent_lab.verify import verify_report


def _log(n_ips=40, per_ip=5, success_from=0):
    """Sources attack one after another (blocks), so the first 90 lines cover only ~18 of them;
    one login after the brute force comes last."""
    lines, t = [], 0
    for i in range(n_ips):
        for _ in range(per_ip):
            t += 1
            lines.append(f"Nov 12 {t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d} h sshd[1]: "
                         f"Failed password for root from 203.0.113.{i + 1} port {4000 + t} ssh2")
    t += 1
    lines.append(f"Nov 12 {t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d} h sshd[2]: "
                 f"Accepted password for root from 203.0.113.{success_from + 1} port 5000 ssh2")
    return "\n".join(lines) + "\n"


class EvidenceCapTests(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp())
        (d / "auth.log").write_text(_log(success_from=39), encoding="utf-8")
        self.events = parse_run(d, 2026)
        self.item = build_items(self.events, EnvironmentProfile())["ssh_failures"][0]
        self.by_ref = {e.source_ref: e for e in self.events}

    def test_every_claimed_ip_is_cited(self):
        cited = {self.by_ref[r].src_ip for r in self.item.refs}
        self.assertTrue(set(self.item.ips) <= cited, set(self.item.ips) - cited)

    def test_login_after_bruteforce_survives_the_cap(self):
        self.assertTrue(any(self.by_ref[r].event_type == "ssh_accepted" for r in self.item.refs))

    def test_verify_finds_no_unsupported_ioc(self):
        f = {"severity": "high", "evidence": self.item.refs, "iocs": {"ips": self.item.ips}}
        self.assertEqual(verify_report({"verdict": "malicious", "findings": [f]}, self.events)["problems"], [])


if __name__ == "__main__":
    unittest.main()
