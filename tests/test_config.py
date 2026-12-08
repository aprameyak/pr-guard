import tempfile
import unittest
from pathlib import Path

from prguard.config import (
    Config,
    ConfigError,
    find_config,
    glob_to_regex,
    load_config,
    parse_config,
    path_allowed,
)
from prguard.models import Severity


class ParseTest(unittest.TestCase):
    def test_defaults(self):
        config = parse_config(None)
        self.assertEqual(config, Config())
        self.assertEqual(config.block_severity, Severity.CRITICAL)
        self.assertEqual(config.review_severity, Severity.HIGH)
        self.assertIsNone(config.detectors)

    def test_full_document(self):
        config = parse_config(
            {
                "version": 1,
                "detectors": ["secrets", "code"],
                "block_severity": "high",
                "review_severity": "medium",
                "overrides": {"workflow.new": "off", "code.raw-ip": "high"},
                "allow_paths": ["tests/**"],
                "judge": {"enabled": True},
                "sandbox": {"timeout": 60},
                "redteam": {"scan_mode": "pr"},
            }
        )
        self.assertEqual(config.detectors, ["secrets", "code"])
        self.assertEqual(config.block_severity, Severity.HIGH)
        self.assertEqual(config.review_severity, Severity.MEDIUM)
        self.assertEqual(config.overrides, {"workflow.new": None, "code.raw-ip": Severity.HIGH})
        self.assertEqual(config.allow_paths, ["tests/**"])
        self.assertEqual(config.judge, {"enabled": True})
        self.assertEqual(config.redteam, {"scan_mode": "pr"})

    def test_rejects_bad_input(self):
        bad = [
            [],
            {"nope": 1},
            {"version": 2},
            {"detectors": "secrets"},
            {"detectors": [1]},
            {"block_severity": "huge"},
            {"review_severity": "critical", "block_severity": "high"},
            {"overrides": []},
            {"overrides": {"x": "loud"}},
            {"overrides": {1: "low"}},
            {"allow_paths": "tests"},
            {"judge": []},
        ]
        for data in bad:
            with self.assertRaises(ConfigError, msg=str(data)):
                parse_config(data)

    def test_unquoted_off_in_yaml_means_off(self):
        import yaml

        config = parse_config(yaml.safe_load("overrides:\n  a.b: off\n  c.d: high\n"))
        self.assertEqual(config.overrides, {"a.b": None, "c.d": Severity.HIGH})

    def test_true_is_not_a_severity(self):
        with self.assertRaises(ConfigError):
            parse_config({"overrides": {"a.b": True}})

    def test_null_sections_are_empty(self):
        self.assertEqual(parse_config({"judge": None}).judge, {})


class GlobTest(unittest.TestCase):
    def test_patterns(self):
        cases = [
            ("tests/**", "tests/a/b.py", True),
            ("tests/**", "src/tests/a.py", False),
            ("**/fixtures/**", "a/b/fixtures/c.txt", True),
            ("**/fixtures/**", "fixtures/c.txt", True),
            ("*.md", "README.md", True),
            ("*.md", "docs/README.md", False),
            ("docs/*.md", "docs/a.md", True),
            ("docs/*.md", "docs/x/a.md", False),
            ("a?c", "abc", True),
            ("a?c", "a/c", False),
            ("file.(x)", "file.(x)", True),
        ]
        for pattern, path, expected in cases:
            self.assertEqual(bool(glob_to_regex(pattern).match(path)), expected, (pattern, path))

    def test_path_allowed(self):
        self.assertTrue(path_allowed(["tests/**"], "tests/a.py"))
        self.assertFalse(path_allowed(["tests/**"], None))
        self.assertFalse(path_allowed([], "a.py"))


class LoadTest(unittest.TestCase):
    def write(self, tmp, text, name=".prguard.yml"):
        path = Path(tmp, name)
        path.write_text(text, encoding="utf-8")
        return path

    def test_load_and_find(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "block_severity: high\nallow_paths: [docs/**]\n")
            self.assertEqual(find_config(tmp), path)
            config = load_config(path)
            self.assertEqual(config.block_severity, Severity.HIGH)

    def test_find_returns_none_when_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(find_config(tmp))

    def test_none_path_gives_defaults(self):
        self.assertEqual(load_config(None), Config())

    def test_missing_file(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/.prguard.yml")

    def test_invalid_yaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "a: [unclosed\n")
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(load_config(self.write(tmp, "")), Config())

    def test_oversized_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "x: " + "a" * 200_000)
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_yaml_tags_are_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "a: !!python/object/apply:os.system ['echo hi']\n")
            with self.assertRaises(ConfigError):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
