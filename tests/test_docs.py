"""Documentation must not drift away from the code: counts, versions, links and the changelog fingerprint."""
import re
import unittest
from pathlib import Path

import socagent_lab
from socagent_lab.provenance import fingerprint
from socagent_lab.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


class DocsMatchCode(unittest.TestCase):
    def test_readme_test_count_is_current(self):
        actual = unittest.defaultTestLoader.discover(str(ROOT / "tests")).countTestCases()
        claimed = {int(n) for n in re.findall(r"(\d+) (?:tests|тестів)", README)}
        self.assertEqual(claimed, {actual}, f"README says {sorted(claimed)} tests, the suite has {actual}")

    def test_readme_rule_count_is_current(self):
        claimed = {int(n) for n in re.findall(r"правила \((\d+)\)", README)}
        self.assertEqual(claimed, {len(RULES)}, f"README says {sorted(claimed)} rules, the code has {len(RULES)}")

    def test_versions_agree_everywhere(self):
        v = socagent_lab.__version__
        self.assertIn(f'version = "{v}"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn(f'version="{v}"', (ROOT / "src/socagent_lab/api.py").read_text(encoding="utf-8"))
        self.assertEqual(re.search(r"^## (\S+)", CHANGELOG, re.M).group(1), v, "latest changelog section is not the current version")

    def test_changelog_fingerprint_is_the_current_one(self):
        m = re.search(r"fingerprint is now `([0-9a-f]{12})`", CHANGELOG)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), fingerprint(), "pipeline changed: add the new fingerprint to the changelog")

    def test_local_links_in_docs_exist(self):
        for doc in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
            for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", doc.read_text(encoding="utf-8")):
                if re.match(r"[a-z]+://", target):
                    continue
                self.assertTrue((doc.parent / target).exists(), f"{doc.name}: broken link {target}")

    def test_scripts_named_in_docs_exist(self):
        text = README + (ROOT / "docs/PUBLIC_DATASETS.md").read_text(encoding="utf-8")
        for name in set(re.findall(r"scripts/([\w.]+\.py)", text)):
            self.assertTrue((ROOT / "scripts" / name).exists(), f"docs mention missing script {name}")


if __name__ == "__main__":
    unittest.main()
