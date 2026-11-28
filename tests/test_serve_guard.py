import os
import unittest
from argparse import Namespace
from contextlib import redirect_stderr
from io import StringIO
from unittest import mock

from socagent_lab.agent_cli import cmd_serve, remote_bind_refused


class ServeGuard(unittest.TestCase):
    def test_loopback_hosts_are_allowed(self):
        for host in ("127.0.0.1", "localhost", "::1", "127.0.0.2"):
            self.assertIsNone(remote_bind_refused(host, False), host)

    def test_anything_else_is_refused_without_an_explicit_opt_in(self):
        for host in ("0.0.0.0", "::", "192.168.1.5", "example.com"):
            self.assertIn("no authentication", remote_bind_refused(host, False), host)
            self.assertIsNone(remote_bind_refused(host, True), host)

    def test_cmd_serve_exits_2_and_says_why(self):
        args = Namespace(host="0.0.0.0", port=8000, model=None, host_ollama=None, allow_remote=False)
        err = StringIO()
        with mock.patch.dict(os.environ, {}, clear=False), redirect_stderr(err):
            os.environ.pop("SOCAGENT_ALLOW_REMOTE", None)
            self.assertEqual(cmd_serve(args), 2)
        self.assertIn("refusing to listen on 0.0.0.0", err.getvalue())


if __name__ == "__main__":
    unittest.main()
