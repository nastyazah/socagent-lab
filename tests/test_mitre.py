import json
import tempfile
import unittest
from pathlib import Path

from socagent_lab import mitre_db
from socagent_lab.generate import generate_run
from socagent_lab.mitre_build import build
from socagent_lab.scenarios import ALL_SCENARIOS


class MitreDbTests(unittest.TestCase):
    def test_version_is_recorded(self):
        self.assertTrue(mitre_db.META["attack_version"])
        self.assertGreater(mitre_db.META["count"], 500)

    def test_curated_are_all_active(self):
        for tid, _name, _tactic, _kw in mitre_db.TECHNIQUES:
            self.assertTrue(mitre_db.is_active(tid), tid)

    def test_gold_techniques_of_every_scenario_are_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ALL_SCENARIOS:
                labels = generate_run(name, 0, Path(tmp), False)
                for t in labels["techniques"]:
                    self.assertTrue(mitre_db.is_active(t["id"]), f"{name}: {t['id']}")
                    self.assertTrue(t["verified"])

    def test_revoked_technique_points_to_its_replacement(self):
        self.assertEqual(mitre_db.status("T1070.002"), "revoked")
        self.assertEqual(mitre_db.replacement("T1070.002"), "T1685.006")

    def test_unknown_id(self):
        self.assertEqual(mitre_db.status("T9999"), "unknown")
        self.assertFalse(mitre_db.is_active("T9999"))

    def test_subtechnique_name_has_parent(self):
        self.assertTrue(mitre_db.full_name("T1110.001").startswith("Brute Force: "))

    def test_search_finds_cron(self):
        self.assertEqual(mitre_db.search("crontab job")[0][0], "T1053.003")

    def test_build_from_small_stix(self):
        stix = {"objects": [
            {"type": "x-mitre-collection", "x_mitre_version": "9.9", "modified": "2026-01-01T00:00:00Z"},
            {"type": "attack-pattern", "id": "attack-pattern--a", "name": "Old", "revoked": True,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1"}]},
            {"type": "attack-pattern", "id": "attack-pattern--b", "name": "New",
             "kill_chain_phases": [{"phase_name": "execution"}],
             "description": "First sentence (Citation: x). Second sentence.",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T2"}]},
            {"type": "relationship", "relationship_type": "revoked-by",
             "source_ref": "attack-pattern--a", "target_ref": "attack-pattern--b"},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp) / "s.json", Path(tmp) / "o.json"
            src.write_text(json.dumps(stix), encoding="utf-8")
            meta = build(src, out)
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(meta["attack_version"], "9.9")
        self.assertEqual(data["techniques"]["T1"]["status"], "revoked")
        self.assertEqual(data["techniques"]["T1"]["replaced_by"], "T2")
        self.assertEqual(data["techniques"]["T2"]["desc"], "First sentence")
        self.assertEqual(data["techniques"]["T2"]["tactics"], ["execution"])


if __name__ == "__main__":
    unittest.main()
