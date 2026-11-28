import re
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

import socagent_lab
from socagent_lab.cli import main

ROOT = Path(__file__).resolve().parents[1]


class Packaging(unittest.TestCase):
    def test_version_is_the_same_in_pyproject_and_package(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(re.search(r'^version = "([^"]+)"', text, re.M).group(1), socagent_lab.__version__)

    def test_entry_point_points_at_main(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('socagent = "socagent_lab.cli:main"', text)

    def test_version_flag(self):
        out = StringIO()
        with mock.patch.object(sys, "argv", ["socagent", "--version"]), redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                main()
        self.assertEqual(cm.exception.code, 0)
        self.assertIn(socagent_lab.__version__, out.getvalue())

    def test_changelog_mentions_the_current_version(self):
        self.assertIn(f"## {socagent_lab.__version__}", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
