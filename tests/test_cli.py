import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from prguard import __version__
from prguard.cli import main


class CliTest(unittest.TestCase):
    def test_version(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), __version__)

    def test_no_command_prints_help_and_fails(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = main([])
        self.assertEqual(code, 2)
        self.assertIn("usage: prguard", err.getvalue())


if __name__ == "__main__":
    unittest.main()
