import argparse
import tempfile
import unittest
from pathlib import Path

from socagent_lab.agent_cli import cmd_run
from socagent_lab.generate import generate_run
from socagent_lab.llm import ScriptedBackend
from socagent_lab.parser import parse_run


class MissingRunTests(unittest.TestCase):
    def test_missing_directory_raises(self):
        with self.assertRaises(FileNotFoundError):
            parse_run(Path("/nonexistent/run-s0"))

    def test_directory_without_logs_raises(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):
                parse_run(Path(d))

    def test_agent_run_suggests_inj_variant_instead_of_running_on_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            lab = generate_run("lateral_obfuscated", 0, root, inject=True)
            self.assertTrue(lab["run_id"].endswith("-inj"))
            backend = ScriptedBackend([])
            args = argparse.Namespace(run_dir=root / "lateral_obfuscated-s0", year=2026, no_overview=False, num_ctx=4096,
                                      model="fake")
            self.assertEqual(cmd_run(args, backend=backend), 2)
            self.assertEqual(backend.calls, [])  # the model was never called


if __name__ == "__main__":
    unittest.main()
